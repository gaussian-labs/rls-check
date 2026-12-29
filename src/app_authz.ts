import { readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import type { RlsFinding } from "./prober.js";

const IGNORED_DIRS = new Set([
  "node_modules",
  ".git",
  ".next",
  "dist",
  "build",
  "out",
  ".turbo",
  ".vercel",
  "coverage",
  ".cache",
  "__pycache__",
]);

const CODE_EXTS = new Set([".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"]);
const ENV_FILES = new Set([".env", ".env.local", ".env.production", ".env.development", ".env.example"]);
const MAX_FILES = 1500;
const MAX_FILE_BYTES = 512 * 1024;

export interface AppAuthzResult {
  filesScanned: number;
  findings: RlsFinding[];
}

function lineNumberAt(content: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < content.length; i++) {
    if (content.charCodeAt(i) === 10) line++;
  }
  return line;
}

function walkFiles(rootDir: string, out: string[]): void {
  if (out.length >= MAX_FILES) return;
  let entries;
  try {
    entries = readdirSync(rootDir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const ent of entries) {
    if (out.length >= MAX_FILES) return;
    const full = path.join(rootDir, ent.name);
    if (ent.isDirectory()) {
      if (!IGNORED_DIRS.has(ent.name)) {
        walkFiles(full, out);
      }
    } else if (ent.isFile()) {
      const ext = path.extname(ent.name).toLowerCase();
      if (CODE_EXTS.has(ext) || ENV_FILES.has(ent.name)) {
        out.push(full);
      }
    }
  }
}

function isServerRouteOrAction(relPath: string, content: string): boolean {
  const norm = relPath.replace(/\\/g, "/").toLowerCase();
  if (
    /(?:^|\/)(?:pages\/api|app\/(?:.*\/)?api|supabase\/functions|server|routes|api)\//.test(norm) ||
    /(?:^|\/)route\.(?:ts|js|mjs)$/.test(norm) ||
    /(?:^|\/)actions?\.(?:ts|js|tsx|jsx)$/.test(norm)
  ) {
    return true;
  }
  return /^\s*["']use server["']\s*;?/m.test(content);
}

function isWebhookRoute(relPath: string): boolean {
  const norm = relPath.replace(/\\/g, "/").toLowerCase();
  return /(?:webhook|webhooks|stripe-hook|paystack-hook|paddle-hook|lemonsqueezy-hook|flutterwave-hook)/.test(norm);
}

function hasCallerAuthCheck(content: string): boolean {
  return (
    /\bauth\.getUser\s*\(/.test(content) ||
    /\bgetServerSession\s*\(/.test(content) ||
    /\bcurrentUser\s*\(/.test(content) ||
    /\brequireAuth\s*\(/.test(content) ||
    /\bverifyJwt\s*\(/.test(content) ||
    /\bjwtVerify\s*\(/.test(content) ||
    /\bgetAuth\s*\(/.test(content) ||
    /\bclerkAuth\s*\(/.test(content) ||
    /\bconst\s*\{\s*userId\s*\}\s*=\s*(?:await\s+)?auth\s*\(/.test(content) ||
    /\bheaders\s*(?:\(\s*\))?\s*\.\s*get\s*\(\s*["']authorization["']\s*\)/i.test(content) ||
    /\bCRON_SECRET\b/.test(content) ||
    /\bWEBHOOK_SECRET\b/.test(content)
  );
}

function hasWebhookSignatureCheck(content: string): boolean {
  return (
    /\bconstructEvent(?:Async)?\s*\(/.test(content) ||
    /\bcreateHmac\s*\(/.test(content) ||
    /\btimingSafeEqual\s*\(/.test(content) ||
    /\bsvix\b/i.test(content) ||
    /\bverifyWebhook\s*\(/.test(content) ||
    /\bverifySignature\s*\(/.test(content) ||
    /\bx-paystack-signature\b/i.test(content) ||
    /\bverif-hash\b/i.test(content) ||
    /\bpaddle-signature\b/i.test(content) ||
    /\bx-signature\b/i.test(content) ||
    /\bstripe-signature\b/i.test(content)
  );
}

const CLIENT_SECRET_RE =
  /\b((?:NEXT_PUBLIC|VITE|EXPO_PUBLIC|PUBLIC|REACT_APP|NUXT_PUBLIC)_[A-Z0-9_]*(?:SERVICE_ROLE(?:_KEY)?|PRIVATE_KEY|SECRET_KEY|ADMIN_KEY|DATABASE_URL|STRIPE_SECRET|OPENAI_API_KEY|ANTHROPIC_API_KEY|RESEND_API_KEY))\b/g;

const SERVICE_ROLE_RE = /\b(?:SUPABASE_SERVICE_ROLE_KEY|SERVICE_ROLE_KEY|supabaseServiceRoleKey)\b/;

export function scanAppAuthz(rootDir: string): AppAuthzResult {
  const absRoot = path.resolve(rootDir);
  const files: string[] = [];
  walkFiles(absRoot, files);
  const findings: RlsFinding[] = [];
  let filesScanned = 0;

  for (const file of files) {
    let st;
    try {
      st = statSync(file);
    } catch {
      continue;
    }
    if (st.size > MAX_FILE_BYTES) continue;

    let content: string;
    try {
      content = readFileSync(file, "utf8");
    } catch {
      continue;
    }
    filesScanned++;
    const rel = path.relative(absRoot, file).replace(/\\/g, "/");
    const isTestFile = /(?:^|\/)(?:tests?|__tests__|spec)\/|\.(?:test|spec)\.[tj]sx?$/i.test(rel);
    if (isTestFile) continue;

    // APP-002: Secret env var exposed via client-bundle prefix
    const seenClientSecrets = new Set<string>();
    for (const m of content.matchAll(CLIENT_SECRET_RE)) {
      const varName = m[1];
      if (seenClientSecrets.has(varName)) continue;
      seenClientSecrets.add(varName);
      findings.push({
        ruleId: "APP-002",
        severity: "CRITICAL",
        category: "security",
        table: varName,
        file: rel,
        line: lineNumberAt(content, m.index ?? 0),
        title: `Client-exposed secret env var \`${varName}\` in \`${rel}\``,
        counterexample: `Variables prefixed with client-bundle prefixes (NEXT_PUBLIC_*, VITE_*, EXPO_PUBLIC_*, PUBLIC_*, REACT_APP_*) are shipped straight into browser JavaScript.`,
        help: `Remove the client prefix so \`${varName}\` stays strictly server-side, and rotate the exposed key immediately if already deployed.`,
      });
    }

    if (ENV_FILES.has(path.basename(file))) continue;

    const isServerFile = isServerRouteOrAction(rel, content);
    const isWebhook = isWebhookRoute(rel);

    // APP-004: Payment/webhook route missing signature verification
    if (isWebhook && /(?:POST|handler|Deno\.serve|export\s+default)/i.test(content) && !hasWebhookSignatureCheck(content)) {
      findings.push({
        ruleId: "APP-004",
        severity: "HIGH",
        category: "security",
        table: rel,
        file: rel,
        line: 1,
        title: `Webhook handler \`${rel}\` appears to lack signature verification`,
        counterexample: `No HMAC/signature verification call (e.g., constructEvent, createHmac, svix, timingSafeEqual) was found in this webhook endpoint.`,
        help: `Verify the provider's cryptographic webhook signature against the raw request body before mutating database or billing state.`,
      });
    }

    if (!isServerFile) continue;

    // APP-001: service_role key used in server route/action without caller auth or webhook sig check
    const srMatch = content.match(SERVICE_ROLE_RE);
    if (srMatch && !hasCallerAuthCheck(content) && !(isWebhook && hasWebhookSignatureCheck(content))) {
      findings.push({
        ruleId: "APP-001",
        severity: "CRITICAL",
        category: "security",
        table: rel,
        file: rel,
        line: lineNumberAt(content, srMatch.index ?? 0),
        title: `\`${srMatch[0]}\` used in \`${rel}\` with no detected caller auth check (bypasses RLS)`,
        counterexample: `The Supabase service_role key bypasses ALL Row-Level Security policies; no auth check (getUser, getServerSession, auth, verifyJwt, etc.) was found in this handler.`,
        help: `Verify caller identity and tenant ownership (using \`supabase.auth.getUser()\`) before running service_role queries, or switch to the caller-scoped anon key client.`,
      });
    }

    // APP-003: Server-side getSession() trusted without getUser()
    const gsMatch = content.match(/\bauth\.getSession\s*\(/);
    if (gsMatch && !/\bauth\.getUser\s*\(/.test(content)) {
      findings.push({
        ruleId: "APP-003",
        severity: "HIGH",
        category: "security",
        table: rel,
        file: rel,
        line: lineNumberAt(content, gsMatch.index ?? 0),
        title: `Server handler \`${rel}\` calls \`auth.getSession()\` without \`auth.getUser()\``,
        counterexample: `Supabase's \`getSession()\` reads unverified cookie data on the server without revalidating the JWT against Supabase Auth.`,
        help: `Replace \`supabase.auth.getSession()\` with \`supabase.auth.getUser()\` on server routes, middleware, and Server Actions.`,
      });
    }
  }

  return { filesScanned, findings };
}
