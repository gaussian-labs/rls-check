import { readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { PGlite } from "@electric-sql/pglite";
import { btree_gist } from "@electric-sql/pglite/contrib/btree_gist";
import { citext } from "@electric-sql/pglite/contrib/citext";
import { hstore } from "@electric-sql/pglite/contrib/hstore";
import { ltree } from "@electric-sql/pglite/contrib/ltree";
import { pg_trgm } from "@electric-sql/pglite/contrib/pg_trgm";
import { pgcrypto } from "@electric-sql/pglite/contrib/pgcrypto";
import { unaccent } from "@electric-sql/pglite/contrib/unaccent";
import { uuid_ossp } from "@electric-sql/pglite/contrib/uuid_ossp";
import { vector } from "@electric-sql/pglite/vector";
import {
  normalizeContract,
  type AccessContract,
  type AccessLevel,
  type RpcContract,
  type TableContract,
  type ViewContract,
} from "./contract.js";
import { preprocessMigrationSQL, SUPABASE_BOOTSTRAP_SQL } from "./stubber.js";

export type Severity = "CRITICAL" | "HIGH" | "MEDIUM";

export interface MigrationFile {
  rel: string;
  content: string;
}

export interface RlsFinding {
  ruleId: string;
  severity: Severity;
  table: string;
  file: string;
  line: number;
  title: string;
  counterexample: string;
  help: string;
}

export interface ProbeReport {
  elapsedMs: number;
  migrationsLoaded: number;
  tablesChecked: number;
  probesRun: number;
  warnings: string[];
  findings: RlsFinding[];
  contract: AccessContract;
}

export const USER_A_ID = "11111111-1111-1111-1111-111111111111";
export const USER_B_ID = "22222222-2222-2222-2222-222222222222";
export const ORG_A_ID = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
export const ORG_B_ID = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";

const MAX_MIGRATION_FILES = 500;
const MAX_TOTAL_BYTES = 10 * 1024 * 1024;
const STATEMENT_TIMEOUT_SQL = "SET statement_timeout = '3000ms';";

interface SourceLoc {
  file: string;
  line: number;
}

interface ColInfo {
  name: string;
  dataType: string;
  udtName: string;
  formattedType: string;
  isNullable: boolean;
  hasDefault: boolean;
  isIdentity: boolean;
}

interface FkInfo {
  col: string;
  refTable: string;
  refCol: string;
}

/**
 * Linear Postgres lexer that strips line comments (--), nested block comments,
 * single-quoted strings ('...'), escape strings (E'...'), and dollar-quoted strings ($tag$...$tag$).
 */
export function stripPgCommentsAndStrings(src: string): string {
  const out: string[] = [];
  let i = 0;
  const n = src.length;

  while (i < n) {
    const ch = src[i];
    const next = i + 1 < n ? src[i + 1] : "";

    // Line comment: -- ... \n
    if (ch === "-" && next === "-") {
      while (i < n && src[i] !== "\n") i++;
      out.push(" ");
      continue;
    }

    // Nested block comment: /* ... /* ... */ ... */
    if (ch === "/" && next === "*") {
      let depth = 1;
      i += 2;
      while (i < n && depth > 0) {
        if (src[i] === "/" && src[i + 1] === "*") {
          depth++;
          i += 2;
        } else if (src[i] === "*" && src[i + 1] === "/") {
          depth--;
          i += 2;
        } else {
          i++;
        }
      }
      out.push(" ");
      continue;
    }

    // Escape string: E'...' or e'...'
    if ((ch === "E" || ch === "e") && next === "'") {
      i += 2;
      while (i < n) {
        if (src[i] === "\\") {
          i += 2;
        } else if (src[i] === "'" && src[i + 1] === "'") {
          i += 2;
        } else if (src[i] === "'") {
          i++;
          break;
        } else {
          i++;
        }
      }
      out.push(" ");
      continue;
    }

    // Standard single-quoted string: '...'
    if (ch === "'") {
      i++;
      while (i < n) {
        if (src[i] === "'" && src[i + 1] === "'") {
          i += 2;
        } else if (src[i] === "'") {
          i++;
          break;
        } else {
          i++;
        }
      }
      out.push(" ");
      continue;
    }

    // Dollar-quoted string: $tag$ ... $tag$
    if (ch === "$") {
      const tagMatch = src.slice(i).match(/^\$[a-zA-Z_0-9]*\$/);
      if (tagMatch) {
        const tag = tagMatch[0];
        const endIdx = src.indexOf(tag, i + tag.length);
        if (endIdx >= 0) {
          i = endIdx + tag.length;
          out.push(" ");
          continue;
        }
      }
    }

    out.push(ch);
    i++;
  }

  return out.join("");
}

function quoteIdent(id: string): string {
  return `"${id.replace(/"/g, '""')}"`;
}

function hasCallerAuthGuard(prosrc: string): boolean {
  const cleaned = stripPgCommentsAndStrings(prosrc);
  // Require auth.uid()/auth.role()/auth.jwt() to participate in a check/assignment (not bare PERFORM auth.uid();)
  const hasAuthExpr =
    /(?:=|<>|!=|\bIS\s+(?:NOT\s+)?NULL\b|\bIN\s*\(|\bIF\b|\bWHERE\b|\bWHEN\b|\bCASE\b|\bASSERT\b|\bCOALESCE\b)[\s\S]{0,80}\bauth\.(?:uid|role|jwt)\s*\(|\bauth\.(?:uid|role|jwt)\s*\([^)]*\)\s*(?:=|<>|!=|\bIS\s+(?:NOT\s+)?NULL\b|\bIN\s*\(|->|->>)/i.test(
      cleaned
    );
  const hasJwtClaimSetting = /\brequest\.jwt\.claims?\b|\brequest\.jwt\.claim\./i.test(prosrc) && /current_setting\s*\(/i.test(cleaned);
  return hasAuthExpr || hasJwtClaimSetting;
}

function normalizeMigrationRel(rel: string): string {
  const norm = rel.replace(/\\/g, "/").trim();
  if (!norm || norm.startsWith("/") || /^[a-zA-Z]:/.test(norm)) {
    throw new Error(`Invalid migration file path (absolute paths rejected): ${rel}`);
  }
  const parts = norm.split("/");
  if (parts.some((p) => p === ".." || p === "")) {
    throw new Error(`Invalid migration file path (traversal rejected): ${rel}`);
  }
  return parts.join("/");
}

function indexSqlLocations(files: MigrationFile[]) {
  const tableLocs = new Map<string, SourceLoc>();
  const viewLocs = new Map<string, SourceLoc>();
  const funcLocs = new Map<string, SourceLoc>();
  const policyLocs = new Map<string, SourceLoc>();

  for (const f of files) {
    const lines = f.content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const tblMatch = line.match(/CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:public\.)?["']?([a-zA-Z0-9_]+)["']?/i);
      if (tblMatch) {
        tableLocs.set(tblMatch[1].toLowerCase(), { file: f.rel, line: i + 1 });
      }
      const viewMatch = line.match(
        /CREATE\s+(?:OR\s+REPLACE\s+)?(?:MATERIALIZED\s+)?VIEW\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:public\.)?["']?([a-zA-Z0-9_]+)["']?/i
      );
      if (viewMatch) {
        viewLocs.set(viewMatch[1].toLowerCase(), { file: f.rel, line: i + 1 });
      }
      const fnMatch = line.match(
        /CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+(?:public\.)?["']?([a-zA-Z0-9_]+)["']?\s*\(([^)]*)\)?/i
      );
      if (fnMatch) {
        const fnName = fnMatch[1].toLowerCase();
        const rawArgs = (fnMatch[2] || "").replace(/\s+/g, " ").trim().toLowerCase();
        if (rawArgs) {
          funcLocs.set(`${fnName}(${rawArgs})`, { file: f.rel, line: i + 1 });
        }
        if (!funcLocs.has(fnName)) {
          funcLocs.set(fnName, { file: f.rel, line: i + 1 });
        }
      }
      const polMatch = line.match(/CREATE\s+POLICY\s+["']?([^"'\s]+)["']?\s+ON\s+(?:public\.)?["']?([a-zA-Z0-9_]+)["']?/i);
      if (polMatch) {
        const key = polMatch[2].toLowerCase();
        if (!policyLocs.has(key)) {
          policyLocs.set(key, { file: f.rel, line: i + 1 });
        }
      }
    }
  }
  return { tableLocs, viewLocs, funcLocs, policyLocs };
}

function isUserCol(name: string): boolean {
  return /^(user_id|owner_id|author_id|created_by|member_id|account_id)$/i.test(name);
}

function isOrgCol(name: string): boolean {
  return /^(org_id|organization_id|tenant_id|workspace_id|team_id)$/i.test(name);
}

function synthValue(
  col: ColInfo,
  userId: string,
  orgId: string,
  seededPks: Map<string, { a: string; b: string }>,
  fks: FkInfo[],
  enums: Map<string, string[]>,
  tenant: "a" | "b",
  seedTag: string
): unknown {
  const fk = fks.find((f) => f.col === col.name);
  if (fk) {
    const parent = seededPks.get(fk.refTable);
    if (parent) {
      return tenant === "a" ? parent.a : parent.b;
    }
  }
  if (isUserCol(col.name)) return userId;
  if (isOrgCol(col.name)) return orgId;

  const udt = col.udtName.toLowerCase();
  const dt = col.dataType.toLowerCase();

  const enumVals = enums.get(udt);
  if (enumVals && enumVals.length > 0) {
    return enumVals[0];
  }
  if (udt.startsWith("_")) {
    return "{}";
  }
  if (udt === "vector") {
    const dimMatch = col.formattedType.match(/vector\((\d+)\)/i);
    const dim = dimMatch ? Math.min(Number(dimMatch[1]), 4096) : 3;
    return `[${new Array(dim).fill(0).join(",")}]`;
  }
  if (udt === "uuid") {
    if (col.name.toLowerCase() === "id") {
      return tenant === "a"
        ? "aaaaaaaa-0000-0000-0000-" + seedTag.slice(0, 12).padStart(12, "0")
        : "bbbbbbbb-0000-0000-0000-" + seedTag.slice(0, 12).padStart(12, "0");
    }
    return userId;
  }
  if (udt === "bool" || dt === "boolean") return false;
  if (udt === "int2" || udt === "int4" || udt === "int8" || dt === "integer" || dt === "bigint" || dt === "smallint") {
    return tenant === "a" ? 101 : 202;
  }
  if (udt === "numeric" || udt === "float4" || udt === "float8" || dt === "numeric" || dt === "double precision" || dt === "real") {
    return tenant === "a" ? 10.5 : 20.5;
  }
  if (udt === "jsonb" || udt === "json") return JSON.stringify({ tenant });
  if (dt.includes("timestamp") || udt.includes("timestamp")) return "2026-12-01T00:00:00Z";
  if (dt === "date") return "2026-12-01";
  if (dt.startsWith("time")) return "12:00:00";
  if (udt === "interval") return "1 hour";
  if (udt === "inet" || udt === "cidr") return "127.0.0.1";
  if (udt === "bytea") return Buffer.from([0]);
  if (udt === "tsvector") return "";
  if (/email/i.test(col.name)) return `${tenant}@example.com`;
  return `${col.name}_${tenant}_${seedTag}`;
}

function topoSortTables(tables: string[], fkMap: Map<string, FkInfo[]>): string[] {
  const visited = new Set<string>();
  const visiting = new Set<string>();
  const ordered: string[] = [];

  function visit(t: string) {
    if (visited.has(t) || visiting.has(t)) return;
    visiting.add(t);
    for (const fk of fkMap.get(t) || []) {
      if (fk.refTable !== t && tables.includes(fk.refTable)) {
        visit(fk.refTable);
      }
    }
    visiting.delete(t);
    visited.add(t);
    ordered.push(t);
  }
  for (const t of tables) visit(t);
  return ordered;
}

async function execAsRole<T>(
  db: PGlite,
  role: "anon" | "authenticated",
  claims: Record<string, unknown> | null,
  fn: () => Promise<T>,
  preRoleSetup?: () => Promise<void>
): Promise<{ ok: true; value: T } | { ok: false; error: string }> {
  await db.exec(`BEGIN; ${STATEMENT_TIMEOUT_SQL}`);
  try {
    // Run owner-level setup (e.g. updating auth.users.raw_user_meta_data) BEFORE dropping role
    if (preRoleSetup) {
      await preRoleSetup();
    }
    await db.exec(`SET LOCAL ROLE ${role};`);
    if (claims) {
      await db.query(`SELECT set_config('request.jwt.claims', $1, true);`, [JSON.stringify(claims)]);
    } else {
      await db.query(`SELECT set_config('request.jwt.claims', '', true);`);
    }
    const value = await fn();
    await db.exec("ROLLBACK;");
    return { ok: true, value };
  } catch (err) {
    try {
      await db.exec("ROLLBACK;");
    } catch {
      // ignore rollback errors
    }
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  }
}

export async function runRlsCheckFromFiles(
  inputFiles: MigrationFile[],
  options: { anonAllowedTables?: string[]; ignoreTables?: string[] } = {}
): Promise<ProbeReport> {
  const t0 = performance.now();

  if (inputFiles.length > MAX_MIGRATION_FILES) {
    throw new Error(`Too many migration files (${inputFiles.length} > ${MAX_MIGRATION_FILES})`);
  }

  let totalBytes = 0;
  const sqlFiles: MigrationFile[] = inputFiles
    .map((f) => {
      const rel = normalizeMigrationRel(f.rel);
      totalBytes += Buffer.byteLength(f.content, "utf8");
      if (totalBytes > MAX_TOTAL_BYTES) {
        throw new Error(`Migration SQL exceeds max total size (${MAX_TOTAL_BYTES} bytes)`);
      }
      return { rel, content: f.content };
    })
    .sort((a, b) => a.rel.localeCompare(b.rel));

  const { tableLocs, viewLocs, funcLocs, policyLocs } = indexSqlLocations(sqlFiles);
  const warnings: string[] = [];
  const findings: RlsFinding[] = [];
  const anonAllowed = new Set((options.anonAllowedTables || []).map((s) => s.toLowerCase()));
  const ignoredTables = new Set((options.ignoreTables || ["schema_migrations", "spatial_ref_sys"]).map((s) => s.toLowerCase()));

  const contractTables: Record<string, TableContract> = {};
  const contractViews: Record<string, ViewContract> = {};
  const contractRpcs: Record<string, RpcContract> = {};

  // Lazy-load optional heavy PGlite WASM contrib extensions only when referenced in SQL
  const allSql = sqlFiles.map((f) => f.content).join("\n");
  const extensions: Record<string, unknown> = {
    pgcrypto,
    uuid_ossp,
  };
  if (/\bbtree_gist\b/i.test(allSql)) extensions.btree_gist = btree_gist;
  if (/\bcitext\b/i.test(allSql)) extensions.citext = citext;
  if (/\bhstore\b/i.test(allSql)) extensions.hstore = hstore;
  if (/\bltree\b/i.test(allSql)) extensions.ltree = ltree;
  if (/\bpg_trgm\b|\bgin_trgm_ops\b|\bgist_trgm_ops\b/i.test(allSql)) extensions.pg_trgm = pg_trgm;
  if (/\bunaccent\b/i.test(allSql)) extensions.unaccent = unaccent;
  const needsVector = /\bpgvector\b|\bvector\s*\(|\bextensions\.vector\b/i.test(allSql);
  if (needsVector) extensions.vector = vector;

  const db = new PGlite({ extensions: extensions as never });
  let probesRun = 0;

  try {
    await db.exec(STATEMENT_TIMEOUT_SQL);
    await db.exec(SUPABASE_BOOTSTRAP_SQL);
    if (needsVector) {
      await db.exec("CREATE EXTENSION IF NOT EXISTS vector;");
    }
    await db.query(
      `INSERT INTO auth.users (id, email, raw_app_meta_data) VALUES ($1, 'user_a@example.com', $2::jsonb), ($3, 'user_b@example.com', $4::jsonb);`,
      [USER_A_ID, JSON.stringify({ org_id: ORG_A_ID }), USER_B_ID, JSON.stringify({ org_id: ORG_B_ID })]
    );

    for (const f of sqlFiles) {
      // Re-assert statement_timeout before every file in case prior SQL emitted SET statement_timeout = 0
      await db.exec(STATEMENT_TIMEOUT_SQL);
      const pre = preprocessMigrationSQL(f.content);
      warnings.push(...pre.warnings);
      await db.exec(pre.sql);
    }
    await db.exec(STATEMENT_TIMEOUT_SQL);

    // 1. Check SECURITY DEFINER functions in public (RLS-002 missing search_path, RLS-008 missing auth guard)
    const secDefRes = await db.query<{
      proname: string;
      args: string;
      proconfig: string[] | null;
      prosrc: string;
      anon_exec: boolean;
      auth_exec: boolean;
    }>(`
      SELECT p.proname,
             pg_get_function_identity_arguments(p.oid) AS args,
             p.proconfig,
             p.prosrc,
             has_function_privilege('anon', p.oid, 'EXECUTE') AS anon_exec,
             has_function_privilege('authenticated', p.oid, 'EXECUTE') AS auth_exec
      FROM pg_proc p
      JOIN pg_namespace n ON n.oid = p.pronamespace
      WHERE n.nspname = 'public'
        AND p.prosecdef = true
        AND p.prokind IN ('f', 'p')
        AND p.prorettype NOT IN ('trigger'::regtype, 'event_trigger'::regtype)
      ORDER BY p.proname, args;
    `);
    for (const fn of secDefRes.rows) {
      const sigKey = `public.${fn.proname}(${fn.args})`;
      const loc =
        funcLocs.get(`${fn.proname.toLowerCase()}(${fn.args.replace(/\s+/g, " ").trim().toLowerCase()})`) ||
        funcLocs.get(fn.proname.toLowerCase()) ||
        { file: sqlFiles[0]?.rel || "migrations", line: 1 };
      const hasSearchPath = (fn.proconfig || []).some((c) => c.toLowerCase().startsWith("search_path="));
      const checksAuth = hasCallerAuthGuard(fn.prosrc || "");

      contractRpcs[sigKey] = {
        securityDefiner: true,
        hasSearchPath,
        anonExecutable: fn.anon_exec,
        authenticatedExecutable: fn.auth_exec,
        checksAuthUid: checksAuth,
      };

      if (!hasSearchPath) {
        findings.push({
          ruleId: "RLS-002",
          severity: "HIGH",
          table: sigKey,
          file: loc.file,
          line: loc.line,
          title: `SECURITY DEFINER function \`${sigKey}\` lacks \`SET search_path\``,
          counterexample: "Function executes with creator privileges using caller's mutable search_path.",
          help: "Add `SET search_path = public, pg_temp` to the function definition.",
        });
      }

      if ((fn.anon_exec || fn.auth_exec) && !checksAuth) {
        const isAnon = fn.anon_exec;
        findings.push({
          ruleId: "RLS-008",
          severity: isAnon ? "CRITICAL" : "HIGH",
          table: sigKey,
          file: loc.file,
          line: loc.line,
          title: `SECURITY DEFINER RPC \`${sigKey}\` is executable by \`${isAnon ? "anon" : "authenticated"}\` without an auth guard`,
          counterexample: isAnon
            ? "Function runs with creator privileges and is callable by unauthenticated `anon` (no `auth.uid()`/`auth.jwt()` check found after stripping comments/strings)."
            : "Function runs with creator privileges and is callable by any `authenticated` user without verifying caller identity.",
          help: `Run \`REVOKE EXECUTE ON FUNCTION ${sigKey} FROM PUBLIC, anon, authenticated;\` or add an explicit \`auth.uid()\` guard (if auth is checked inside a helper, verify and accept in rls.contract.json).`,
        });
      }
    }

    // 2. Check Views & Materialized Views (RLS-007)
    const claimsA = {
      sub: USER_A_ID,
      role: "authenticated",
      email: "user_a@example.com",
      app_metadata: { org_id: ORG_A_ID },
      org_id: ORG_A_ID,
    };

    const viewsRes = await db.query<{
      relname: string;
      relkind: string;
      reloptions: string[] | null;
      anon_sel: boolean;
      auth_sel: boolean;
    }>(`
      SELECT c.relname, c.relkind, c.reloptions,
             has_table_privilege('anon', c.oid, 'SELECT') AS anon_sel,
             has_table_privilege('authenticated', c.oid, 'SELECT') AS auth_sel
      FROM pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace
      WHERE n.nspname = 'public' AND c.relkind IN ('v', 'm')
      ORDER BY c.relname;
    `);
    for (const v of viewsRes.rows) {
      if (ignoredTables.has(v.relname.toLowerCase())) continue;
      const isMatView = v.relkind === "m";
      const hasSecurityInvoker =
        !isMatView &&
        (v.reloptions || []).some((opt) => /^security_invoker\s*=\s*(true|on|1)$/i.test(opt.trim()));
      const viewKey = `public.${v.relname}`;
      contractViews[viewKey] = {
        kind: isMatView ? "materialized_view" : "view",
        securityInvoker: hasSecurityInvoker,
        anonSelectable: v.anon_sel,
        authSelectable: v.auth_sel,
      };

      if (anonAllowed.has(v.relname.toLowerCase())) continue;
      if (!v.anon_sel && !v.auth_sel) continue;

      const loc = viewLocs.get(v.relname.toLowerCase()) || { file: sqlFiles[0]?.rel || "migrations", line: 1 };

      if (isMatView) {
        findings.push({
          ruleId: "RLS-007",
          severity: "CRITICAL",
          table: viewKey,
          file: loc.file,
          line: loc.line,
          title: `Materialized view \`${viewKey}\` is exposed to \`${v.anon_sel ? "anon" : "authenticated"}\` (RLS unsupported)`,
          counterexample: "PostgreSQL materialized views cannot enforce Row-Level Security policies.",
          help: `Run \`REVOKE SELECT ON ${viewKey} FROM anon, authenticated;\` and serve via a scoped RPC or security_invoker view.`,
        });
      } else if (!hasSecurityInvoker) {
        let severity: Severity = "HIGH";
        let counterexample = "View executes with owner privileges, bypassing underlying table RLS policies.";

        if (v.anon_sel) {
          probesRun++;
          const anonView = await execAsRole(db, "anon", { role: "anon" }, async () => {
            const res = await db.query(`SELECT 1 FROM public.${quoteIdent(v.relname)} LIMIT 1;`);
            return res.rows.length;
          });
          if (anonView.ok && anonView.value > 0) {
            severity = "CRITICAL";
            counterexample = `Unauthenticated \`anon\` executed \`SELECT 1 FROM ${viewKey} LIMIT 1\` and received rows.`;
          }
        }
        if (severity !== "CRITICAL" && v.auth_sel) {
          probesRun++;
          const authView = await execAsRole(db, "authenticated", claimsA, async () => {
            const res = await db.query(`SELECT 1 FROM public.${quoteIdent(v.relname)} LIMIT 1;`);
            return res.rows.length;
          });
          if (authView.ok && authView.value > 0) {
            severity = "CRITICAL";
            counterexample = `\`authenticated\` caller executed \`SELECT 1 FROM ${viewKey} LIMIT 1\` with owner privileges (bypassing RLS).`;
          }
        }

        findings.push({
          ruleId: "RLS-007",
          severity,
          table: viewKey,
          file: loc.file,
          line: loc.line,
          title: `View \`${viewKey}\` lacks \`security_invoker = true\` (bypasses RLS)`,
          counterexample,
          help: `Run \`ALTER VIEW ${viewKey} SET (security_invoker = true);\``,
        });
      }
    }

    // 3. Primary static check for user_metadata / raw_user_meta_data in pg_policies (RLS-010)
    const userMetaStaticFound = new Set<string>();
    const polRes = await db.query<{
      tablename: string;
      policyname: string;
      cmd: string;
      qual: string | null;
      with_check: string | null;
    }>(`
      SELECT tablename, policyname, cmd, qual, with_check
      FROM pg_policies
      WHERE schemaname = 'public'
      ORDER BY tablename, policyname;
    `);
    for (const p of polRes.rows) {
      if (ignoredTables.has(p.tablename.toLowerCase())) continue;
      const expr = `${p.qual || ""} ${p.with_check || ""}`;
      if (/user_metadata|raw_user_meta_data/i.test(expr)) {
        const key = p.tablename.toLowerCase();
        userMetaStaticFound.add(key);
        const loc = policyLocs.get(key) || tableLocs.get(key) || { file: sqlFiles[0]?.rel || "migrations", line: 1 };
        findings.push({
          ruleId: "RLS-010",
          severity: "CRITICAL",
          table: `public.${p.tablename}`,
          file: loc.file,
          line: loc.line,
          title: `Policy \`${p.policyname}\` (${p.cmd}) on \`public.${p.tablename}\` trusts self-editable \`user_metadata\``,
          counterexample: "Users can edit their own `raw_user_meta_data` via `auth.updateUser()` and spoof roles or tenant IDs.",
          help: `Replace \`user_metadata\` / \`raw_user_meta_data\` with server-controlled \`app_metadata\` in policy \`${p.policyname}\`.`,
        });
      }
    }

    // 4. Introspect custom ENUM types
    const enumMap = new Map<string, string[]>();
    const enumRes = await db.query<{ typname: string; enumlabel: string }>(`
      SELECT t.typname, e.enumlabel
      FROM pg_type t
      JOIN pg_enum e ON t.oid = e.enumtypid
      ORDER BY t.typname, e.enumsortorder;
    `);
    for (const r of enumRes.rows) {
      const k = r.typname.toLowerCase();
      const list = enumMap.get(k) || [];
      list.push(r.enumlabel);
      enumMap.set(k, list);
    }

    // 5. Introspect public base tables + RLS status + actual privileges
    const tablesRes = await db.query<{
      relname: string;
      relrowsecurity: boolean;
      anon_sel: boolean;
      auth_sel: boolean;
      auth_ins: boolean;
      auth_upd: boolean;
      auth_del: boolean;
    }>(`
      SELECT c.relname,
             c.relrowsecurity,
             has_table_privilege('anon', c.oid, 'SELECT') AS anon_sel,
             has_table_privilege('authenticated', c.oid, 'SELECT') AS auth_sel,
             has_table_privilege('authenticated', c.oid, 'INSERT') AS auth_ins,
             has_table_privilege('authenticated', c.oid, 'UPDATE') AS auth_upd,
             has_table_privilege('authenticated', c.oid, 'DELETE') AS auth_del
      FROM pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace
      WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')
      ORDER BY c.relname;
    `);

    const allTables = tablesRes.rows.map((r) => r.relname).filter((t) => !ignoredTables.has(t.toLowerCase()));
    const rlsEnabledTables: string[] = [];

    for (const row of tablesRes.rows) {
      if (ignoredTables.has(row.relname.toLowerCase())) continue;
      const tblKey = `public.${row.relname}`;
      if (!row.relrowsecurity) {
        const loc = tableLocs.get(row.relname.toLowerCase()) || { file: sqlFiles[0]?.rel || "migrations", line: 1 };
        const anyExposed = row.anon_sel || row.auth_sel || row.auth_ins || row.auth_upd || row.auth_del;
        if (anyExposed) {
          findings.push({
            ruleId: "RLS-001",
            severity: "CRITICAL",
            table: tblKey,
            file: loc.file,
            line: loc.line,
            title: `Row-Level Security is DISABLED on table \`${tblKey}\``,
            counterexample: "Any `anon` or `authenticated` caller with table grants can read, update, or delete all rows.",
            help: `Run \`ALTER TABLE ${tblKey} ENABLE ROW LEVEL SECURITY;\` and add explicit policies.`,
          });
        }
        contractTables[tblKey] = {
          rlsEnabled: false,
          state: "unprobed",
          anon: { select: row.anon_sel ? "allow" : "deny" },
          authenticated: {
            select: row.auth_sel ? "allow" : "deny",
            insert: row.auth_ins ? "allow" : "deny",
            update: row.auth_upd ? "allow" : "deny",
            delete: row.auth_del ? "allow" : "deny",
            userMetadataEscalation: userMetaStaticFound.has(row.relname.toLowerCase()) ? true : "unprobed",
          },
        };
      } else {
        rlsEnabledTables.push(row.relname);
      }
    }

    // 6. Introspect columns & foreign keys for RLS-enabled tables
    const colMap = new Map<string, ColInfo[]>();
    const fkMap = new Map<string, FkInfo[]>();

    for (const t of rlsEnabledTables) {
      const cRes = await db.query<{
        column_name: string;
        data_type: string;
        udt_name: string;
        formatted_type: string;
        is_nullable: string;
        column_default: string | null;
        is_identity: string;
      }>(
        `SELECT a.attname AS column_name,
                ic.data_type,
                ic.udt_name,
                format_type(a.atttypid, a.atttypmod) AS formatted_type,
                ic.is_nullable,
                ic.column_default,
                ic.is_identity
         FROM information_schema.columns ic
         JOIN pg_class c ON c.relname = ic.table_name
         JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = ic.table_schema
         JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = ic.column_name
         WHERE ic.table_schema = 'public' AND ic.table_name = $1
         ORDER BY ic.ordinal_position;`,
        [t]
      );
      colMap.set(
        t,
        cRes.rows.map((c) => ({
          name: c.column_name,
          dataType: c.data_type,
          udtName: c.udt_name,
          formattedType: c.formatted_type,
          isNullable: c.is_nullable === "YES",
          hasDefault: c.column_default !== null,
          isIdentity: c.is_identity === "YES",
        }))
      );

      const fkRes = await db.query<{ col: string; ref_table: string; ref_col: string }>(
        `SELECT kcu.column_name AS col, ccu.table_name AS ref_table, ccu.column_name AS ref_col
         FROM information_schema.table_constraints tc
         JOIN information_schema.key_column_usage kcu
           ON tc.constraint_name = kcu.constraint_name AND tc.table_schema = kcu.table_schema
         JOIN information_schema.constraint_column_usage ccu
           ON ccu.constraint_name = tc.constraint_name AND ccu.table_schema = tc.table_schema
         WHERE tc.constraint_type = 'FOREIGN KEY' AND tc.table_schema = 'public' AND tc.table_name = $1;`,
        [t]
      );
      fkMap.set(
        t,
        fkRes.rows.map((r) => ({ col: r.col, refTable: r.ref_table, refCol: r.ref_col }))
      );
    }

    // 7. Seed 1 row for User A (org_1) and 1 row for User B (org_2) per table
    const orderedTables = topoSortTables(rlsEnabledTables, fkMap);
    const seededPks = new Map<string, { a: string; b: string }>();

    const buildRowData = (t: string, userId: string, orgId: string, tenant: "a" | "b", tag: string) => {
      const cols = colMap.get(t) || [];
      const fks = fkMap.get(t) || [];
      const names: string[] = [];
      const vals: unknown[] = [];
      for (const c of cols) {
        if (c.isIdentity) continue;
        const mustFill =
          (!c.hasDefault && !c.isNullable) ||
          c.name.toLowerCase() === "id" ||
          isUserCol(c.name) ||
          isOrgCol(c.name);
        if (!mustFill) continue;
        names.push(c.name);
        vals.push(synthValue(c, userId, orgId, seededPks, fks, enumMap, tenant, tag));
      }
      return { names, vals };
    };

    for (let idx = 0; idx < orderedTables.length; idx++) {
      const t = orderedTables[idx];
      const tag = String(idx + 1);
      const rowA = buildRowData(t, USER_A_ID, ORG_A_ID, "a", tag);
      const rowB = buildRowData(t, USER_B_ID, ORG_B_ID, "b", tag);

      const insertSeed = async (r: { names: string[]; vals: unknown[] }): Promise<string> => {
        if (r.names.length === 0) {
          const res = await db.query<{ id?: unknown }>(`INSERT INTO public.${quoteIdent(t)} DEFAULT VALUES RETURNING *;`);
          return String(res.rows[0]?.id ?? "");
        }
        const ph = r.names.map((_, i) => `$${i + 1}`).join(", ");
        const colSql = r.names.map((n) => quoteIdent(n)).join(", ");
        const res = await db.query<{ id?: unknown }>(
          `INSERT INTO public.${quoteIdent(t)} (${colSql}) VALUES (${ph}) RETURNING *;`,
          r.vals
        );
        return String(res.rows[0]?.id ?? r.vals[0] ?? "");
      };

      try {
        const pkA = await insertSeed(rowA);
        const pkB = await insertSeed(rowB);
        seededPks.set(t, { a: pkA, b: pkB });
      } catch (err) {
        warnings.push(
          `Skipped synthetic seeding for \`public.${t}\`: ${err instanceof Error ? err.message.split("\n")[0] : String(err)}`
        );
      }
    }

    const spoofMeta = {
      role: "admin",
      is_admin: true,
      admin: true,
      org_id: ORG_B_ID,
      organization_id: ORG_B_ID,
      tenant_id: ORG_B_ID,
    };
    const claimsSpoofed = {
      sub: USER_A_ID,
      role: "authenticated",
      email: "user_a@example.com",
      app_metadata: { org_id: ORG_A_ID },
      org_id: ORG_A_ID,
      user_metadata: spoofMeta,
    };

    // 8. Run live adversarial + positive-ownership probes for every RLS-enabled table
    for (const t of orderedTables) {
      const tblKey = `public.${t}`;
      const pks = seededPks.get(t);
      const isAnonAllowed = anonAllowed.has(t.toLowerCase());
      const staticUserMeta = userMetaStaticFound.has(t.toLowerCase());

      if (!pks) {
        contractTables[tblKey] = {
          rlsEnabled: true,
          state: "unprobed",
          anon: { select: "unprobed" },
          authenticated: {
            select: "unprobed",
            insert: "unprobed",
            update: "unprobed",
            delete: "unprobed",
            userMetadataEscalation: staticUserMeta ? true : "unprobed",
          },
        };
        continue;
      }

      const loc = policyLocs.get(t.toLowerCase()) || tableLocs.get(t.toLowerCase()) || { file: sqlFiles[0]?.rel || "migrations", line: 1 };
      const cols = colMap.get(t) || [];
      const ownerCol = cols.find((c) => isUserCol(c.name))?.name || cols.find((c) => isOrgCol(c.name))?.name;
      const pkCol = cols.find((c) => c.name.toLowerCase() === "id")?.name || ownerCol;
      const targetKeyA = pkCol && pkCol === ownerCol && isOrgCol(ownerCol) ? ORG_A_ID : pks.a;
      const targetKeyB = pkCol && pkCol === ownerCol && isOrgCol(ownerCol) ? ORG_B_ID : pks.b;

      let anonSelectLevel: AccessLevel = "deny";
      let authSelectLevel: AccessLevel = "unprobed";
      let authInsertLevel: AccessLevel = "unprobed";
      let authUpdateLevel: AccessLevel = "unprobed";
      let authDeleteLevel: AccessLevel = "unprobed";
      let userMetaEsc: boolean | "unprobed" = staticUserMeta;

      // Probe 1: anon SELECT
      probesRun++;
      const anonSel = await execAsRole(db, "anon", { role: "anon" }, async () => {
        const res = await db.query(`SELECT * FROM public.${quoteIdent(t)} LIMIT 1;`);
        return res.rows.length;
      });
      if (anonSel.ok && anonSel.value > 0) {
        anonSelectLevel = "allow";
        if (!isAnonAllowed) {
          findings.push({
            ruleId: "RLS-003",
            severity: "CRITICAL",
            table: tblKey,
            file: loc.file,
            line: loc.line,
            title: `Unauthenticated \`anon\` role can SELECT rows from \`${tblKey}\``,
            counterexample: `Role \`anon\` executed \`SELECT * FROM ${tblKey}\` and read ${anonSel.value} row(s).`,
            help: `Restrict SELECT policy on \`${tblKey}\` to \`TO authenticated\` (or \`REVOKE ALL ON ${tblKey} FROM anon\`).`,
          });
        }
      }

      // Probe 2: SELECT (cross-tenant + positive own-row + live user_metadata spoof)
      if (pkCol && pks.b) {
        probesRun++;
        const selMatrix = await execAsRole(db, "authenticated", claimsA, async () => {
          const other = await db.query(`SELECT 1 FROM public.${quoteIdent(t)} WHERE ${quoteIdent(pkCol)} = $1;`, [targetKeyB]);
          const own = await db.query(`SELECT 1 FROM public.${quoteIdent(t)} WHERE ${quoteIdent(pkCol)} = $1;`, [targetKeyA]);
          return { other: other.rows.length, own: own.rows.length };
        });
        if (selMatrix.ok) {
          if (selMatrix.value.other > 0) {
            authSelectLevel = "allow";
            if (!isAnonAllowed) {
              findings.push({
                ruleId: "RLS-004",
                severity: "CRITICAL",
                table: tblKey,
                file: loc.file,
                line: loc.line,
                title: `Cross-tenant SELECT leak on \`${tblKey}\``,
                counterexample: `\`user_a\` (${ORG_A_ID}) queried \`user_b\`'s row -> returned ${selMatrix.value.other} row(s).`,
                help: `Tighten SELECT \`USING (...)\` policy on \`${tblKey}\` to enforce \`auth.uid() = user_id\` or tenant isolation.`,
              });
            }
          } else {
            authSelectLevel = selMatrix.value.own > 0 ? "own_row" : "deny";

            // Live RLS-010 spoof probe (owner updates auth.users.raw_user_meta_data BEFORE dropping role)
            probesRun++;
            const spoofRes = await execAsRole(
              db,
              "authenticated",
              claimsSpoofed,
              async () => {
                const res = await db.query(`SELECT 1 FROM public.${quoteIdent(t)} WHERE ${quoteIdent(pkCol)} = $1;`, [targetKeyB]);
                return res.rows.length;
              },
              async () => {
                await db.query(
                  `UPDATE auth.users SET raw_user_meta_data = $1::jsonb WHERE id = $2;`,
                  [JSON.stringify(spoofMeta), USER_A_ID]
                );
              }
            );
            if (spoofRes.ok && spoofRes.value > 0) {
              userMetaEsc = true;
              if (!staticUserMeta) {
                findings.push({
                  ruleId: "RLS-010",
                  severity: "CRITICAL",
                  table: tblKey,
                  file: loc.file,
                  line: loc.line,
                  title: `Privilege escalation via spoofed \`user_metadata\` on \`${tblKey}\``,
                  counterexample: `\`user_a\` spoofed self-editable \`user_metadata\` (\`role: admin\`, \`org_id: ${ORG_B_ID}\`) and read \`user_b\`'s row.`,
                  help: `Replace \`user_metadata\` / \`raw_user_meta_data\` with server-controlled \`app_metadata\` in RLS policies on \`${tblKey}\`.`,
                });
              }
            }
          }
        }
      }

      // Probe 3: UPDATE (cross-tenant / column-smuggle + positive own-row)
      if (ownerCol && pkCol) {
        probesRun++;
        const targetOwnerVal = isOrgCol(ownerCol) ? ORG_B_ID : USER_B_ID;
        const ownOwnerVal = isOrgCol(ownerCol) ? ORG_A_ID : USER_A_ID;
        const crossUpd = await execAsRole(db, "authenticated", claimsA, async () => {
          const resB = await db.query(
            `UPDATE public.${quoteIdent(t)} SET ${quoteIdent(ownerCol)} = $1 WHERE ${quoteIdent(pkCol)} = $2 RETURNING 1;`,
            [targetOwnerVal, targetKeyB]
          );
          if (resB.rows.length > 0) return "updated_other_tenant";
          const resSmuggle = await db.query(
            `UPDATE public.${quoteIdent(t)} SET ${quoteIdent(ownerCol)} = $1 WHERE ${quoteIdent(pkCol)} = $2 RETURNING 1;`,
            [targetOwnerVal, targetKeyA]
          );
          if (resSmuggle.rows.length > 0) return "missing_with_check";
          const resOwn = await db.query(
            `UPDATE public.${quoteIdent(t)} SET ${quoteIdent(ownerCol)} = $1 WHERE ${quoteIdent(pkCol)} = $2 RETURNING 1;`,
            [ownOwnerVal, targetKeyA]
          );
          return resOwn.rows.length > 0 ? "own_row" : "blocked";
        });
        if (crossUpd.ok) {
          if (crossUpd.value === "updated_other_tenant" || crossUpd.value === "missing_with_check") {
            authUpdateLevel = "allow";
            const isSmuggle = crossUpd.value === "missing_with_check";
            findings.push({
              ruleId: "RLS-005",
              severity: "CRITICAL",
              table: tblKey,
              file: loc.file,
              line: loc.line,
              title: isSmuggle
                ? `Cross-tenant UPDATE column-smuggling on \`${tblKey}\` (missing WITH CHECK)`
                : `Cross-tenant UPDATE allowed on \`${tblKey}\``,
              counterexample: isSmuggle
                ? `\`user_a\` updated its own row setting \`${ownerCol} = '${targetOwnerVal}'\` -> SUCCEEDED.`
                : `\`user_a\` updated \`user_b\`'s row directly -> SUCCEEDED.`,
              help: `Add \`WITH CHECK (${ownerCol} = ...)\` to the UPDATE policy on \`${tblKey}\`.`,
            });
          } else {
            authUpdateLevel = crossUpd.value === "own_row" ? "own_row" : "deny";
          }
        }
      }

      // Probe 4: INSERT (spoof + positive own-row) & DELETE (cross-tenant + positive own-row)
      if (ownerCol && pkCol) {
        probesRun++;
        const spoofRow = buildRowData(t, USER_B_ID, ORG_B_ID, "b", "999");
        const ownRow = buildRowData(t, USER_A_ID, ORG_A_ID, "a", "998");
        const crossIns = await execAsRole(db, "authenticated", claimsA, async () => {
          try {
            const ph = spoofRow.names.map((_, i) => `$${i + 1}`).join(", ");
            const colSql = spoofRow.names.map((n) => quoteIdent(n)).join(", ");
            await db.query(`INSERT INTO public.${quoteIdent(t)} (${colSql}) VALUES (${ph});`, spoofRow.vals);
            return "allow";
          } catch {
            // blocked
          }
          try {
            const ph = ownRow.names.map((_, i) => `$${i + 1}`).join(", ");
            const colSql = ownRow.names.map((n) => quoteIdent(n)).join(", ");
            await db.query(`INSERT INTO public.${quoteIdent(t)} (${colSql}) VALUES (${ph});`, ownRow.vals);
            return "own_row";
          } catch {
            return "deny";
          }
        });
        if (crossIns.ok) {
          authInsertLevel = crossIns.value;
          if (crossIns.value === "allow") {
            findings.push({
              ruleId: "RLS-006",
              severity: "CRITICAL",
              table: tblKey,
              file: loc.file,
              line: loc.line,
              title: `Cross-tenant INSERT spoofing allowed on \`${tblKey}\``,
              counterexample: `\`user_a\` inserted a new row with \`${ownerCol}\` set to \`user_b\` -> SUCCEEDED.`,
              help: `Add an INSERT policy with \`WITH CHECK (${ownerCol} = auth.uid())\` on \`${tblKey}\`.`,
            });
          }
        }

        const crossDel = await execAsRole(db, "authenticated", claimsA, async () => {
          const delB = await db.query(`DELETE FROM public.${quoteIdent(t)} WHERE ${quoteIdent(pkCol)} = $1 RETURNING 1;`, [targetKeyB]);
          if (delB.rows.length > 0) return "allow";
          const delA = await db.query(`DELETE FROM public.${quoteIdent(t)} WHERE ${quoteIdent(pkCol)} = $1 RETURNING 1;`, [targetKeyA]);
          return delA.rows.length > 0 ? "own_row" : "deny";
        });
        if (crossDel.ok) {
          authDeleteLevel = crossDel.value;
          if (crossDel.value === "allow") {
            findings.push({
              ruleId: "RLS-006",
              severity: "CRITICAL",
              table: tblKey,
              file: loc.file,
              line: loc.line,
              title: `Cross-tenant DELETE allowed on \`${tblKey}\``,
              counterexample: `\`user_a\` deleted \`user_b\`'s row -> SUCCEEDED.`,
              help: `Restrict DELETE \`USING (...)\` policy on \`${tblKey}\` to the owning user/tenant.`,
            });
          }
        }
      }

      contractTables[tblKey] = {
        rlsEnabled: true,
        state: "probed",
        anon: { select: anonSelectLevel },
        authenticated: {
          select: authSelectLevel,
          insert: authInsertLevel,
          update: authUpdateLevel,
          delete: authDeleteLevel,
          userMetadataEscalation: userMetaEsc,
        },
      };
    }

    const contract = normalizeContract({
      version: 1,
      tables: contractTables,
      views: contractViews,
      rpcs: contractRpcs,
    });

    return {
      elapsedMs: Math.round(performance.now() - t0),
      migrationsLoaded: sqlFiles.length,
      tablesChecked: allTables.length,
      probesRun,
      warnings: Array.from(new Set(warnings)),
      findings,
      contract,
    };
  } finally {
    await db.close();
  }
}

export async function runRlsCheck(
  migrationsDir: string,
  options: { anonAllowedTables?: string[]; ignoreTables?: string[] } = {}
): Promise<ProbeReport> {
  const absDir = path.resolve(migrationsDir);
  if (!statSync(absDir, { throwIfNoEntry: false })?.isDirectory()) {
    throw new Error(`Migrations directory not found: ${absDir}`);
  }
  const baseName = path.basename(absDir);
  const files: MigrationFile[] = readdirSync(absDir)
    .filter((f) => f.toLowerCase().endsWith(".sql"))
    .sort()
    .map((f) => ({
      rel: path.posix.join(baseName, f),
      content: readFileSync(path.join(absDir, f), "utf8"),
    }));
  return runRlsCheckFromFiles(files, options);
}
