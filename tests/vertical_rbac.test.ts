import assert from "node:assert/strict";
import test from "node:test";
import { runRlsCheckFromFiles } from "../src/prober.js";

test("RLS-013 detects vertical RBAC self-promotion on role and is_admin columns even outside policy text", async () => {
  const sql = `
    CREATE TABLE public.org_memberships (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      user_id uuid NOT NULL,
      display_name text NOT NULL DEFAULT 'user',
      role text NOT NULL DEFAULT 'member',
      is_admin boolean NOT NULL DEFAULT false
    );
    ALTER TABLE public.org_memberships ENABLE ROW LEVEL SECURITY;
    CREATE POLICY om_sel ON public.org_memberships FOR SELECT TO authenticated USING (user_id = (select auth.uid()));
    CREATE POLICY om_upd ON public.org_memberships FOR UPDATE TO authenticated
      USING (user_id = (select auth.uid())) WITH CHECK (user_id = (select auth.uid()));
  `;
  const report = await runRlsCheckFromFiles([{ rel: "001_members.sql", content: sql }]);
  const r013 = report.findings.filter((f) => f.ruleId === "RLS-013");
  assert.ok(r013.some((f) => /role/.test(f.title) && f.severity === "CRITICAL"), `expected RLS-013 on role, got ${JSON.stringify(r013)}`);
  assert.ok(r013.some((f) => /is_admin/.test(f.title) && f.severity === "CRITICAL"), `expected RLS-013 on is_admin, got ${JSON.stringify(r013)}`);
  const roleFix = r013.find((f) => /role/.test(f.title))?.verifiedPatch;
  assert.ok(roleFix && /REVOKE UPDATE/i.test(roleFix) && /GRANT UPDATE \("display_name"\)/i.test(roleFix), `unexpected patch: ${roleFix}`);
});

test("RLS-013 passes cleanly when column-level UPDATE excludes role and is_admin", async () => {
  const sql = `
    CREATE TABLE public.safe_memberships (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      user_id uuid NOT NULL,
      display_name text NOT NULL DEFAULT 'user',
      role text NOT NULL DEFAULT 'member',
      is_admin boolean NOT NULL DEFAULT false
    );
    ALTER TABLE public.safe_memberships ENABLE ROW LEVEL SECURITY;
    CREATE POLICY sm_sel ON public.safe_memberships FOR SELECT TO authenticated USING (user_id = (select auth.uid()));
    CREATE POLICY sm_upd ON public.safe_memberships FOR UPDATE TO authenticated
      USING (user_id = (select auth.uid())) WITH CHECK (user_id = (select auth.uid()));
    REVOKE UPDATE ON public.safe_memberships FROM authenticated;
    GRANT UPDATE (display_name) ON public.safe_memberships TO authenticated;
  `;
  const report = await runRlsCheckFromFiles([{ rel: "001_safe.sql", content: sql }]);
  assert.equal(report.findings.filter((f) => f.ruleId === "RLS-013").length, 0);
});
