import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { scanAppAuthz } from "../src/app_authz.js";

test("scanAppAuthz catches APP-001..APP-004 and passes hardened routes cleanly", () => {
  const tmp = mkdtempSync(path.join(os.tmpdir(), "rls-check-app-authz-"));
  try {
    mkdirSync(path.join(tmp, "app/api/admin"), { recursive: true });
    mkdirSync(path.join(tmp, "app/api/stripe-webhook"), { recursive: true });
    mkdirSync(path.join(tmp, "app/api/safe"), { recursive: true });
    mkdirSync(path.join(tmp, "app/api/safe-webhook"), { recursive: true });
    mkdirSync(path.join(tmp, "lib"), { recursive: true });

    // Vulnerable: service_role without auth check (APP-001) + getSession without getUser (APP-003)
    writeFileSync(
      path.join(tmp, "app/api/admin/route.ts"),
      `
import { createClient } from "@supabase/supabase-js";
export async function POST() {
  const db = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);
  const { data: session } = await db.auth.getSession();
  return Response.json({ session });
}
`,
      "utf8"
    );

    // Vulnerable: client-exposed secret (APP-002)
    writeFileSync(
      path.join(tmp, "lib/env.ts"),
      `export const KEY = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY;`,
      "utf8"
    );

    // Vulnerable: webhook without signature verification (APP-004)
    writeFileSync(
      path.join(tmp, "app/api/stripe-webhook/route.ts"),
      `export async function POST(req: Request) { const body = await req.json(); return Response.json(body); }`,
      "utf8"
    );

    // Safe: service_role WITH getUser() check
    writeFileSync(
      path.join(tmp, "app/api/safe/route.ts"),
      `
export async function POST(supabase: any) {
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return new Response("Unauthorized", { status: 401 });
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY;
  return Response.json({ ok: Boolean(key) });
}
`,
      "utf8"
    );

    // Safe: webhook WITH constructEvent() signature check
    writeFileSync(
      path.join(tmp, "app/api/safe-webhook/route.ts"),
      `
export async function POST(req: Request, stripe: any) {
  const sig = req.headers.get("stripe-signature");
  const event = stripe.webhooks.constructEvent(await req.text(), sig, process.env.STRIPE_WEBHOOK_SECRET);
  return Response.json({ ok: Boolean(event) });
}
`,
      "utf8"
    );

    const res = scanAppAuthz(tmp);
    const ids = new Set(res.findings.map((f) => f.ruleId));
    assert.ok(ids.has("APP-001"), `expected APP-001 in ${JSON.stringify(res.findings)}`);
    assert.ok(ids.has("APP-002"), `expected APP-002 in ${JSON.stringify(res.findings)}`);
    assert.ok(ids.has("APP-003"), `expected APP-003 in ${JSON.stringify(res.findings)}`);
    assert.ok(ids.has("APP-004"), `expected APP-004 in ${JSON.stringify(res.findings)}`);
    assert.ok(!res.findings.some((f) => f.file.includes("safe/")), "did not expect findings in app/api/safe");
    assert.ok(!res.findings.some((f) => f.file.includes("safe-webhook/")), "did not expect findings in app/api/safe-webhook");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
