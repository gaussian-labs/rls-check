import assert from "node:assert/strict";
import test from "node:test";
import { formatMarkdownReport, formatTextReport } from "../src/diagnostics.js";
import { runRlsCheckFromFiles } from "../src/prober.js";

test("RLS-011 does not leak storage.objects.name or auth.uid() into unrelated tables", async () => {
  const sql = `
    CREATE TABLE public.projects (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      user_id uuid NOT NULL,
      name text NOT NULL,
      auth text
    );
    ALTER TABLE public.projects ENABLE ROW LEVEL SECURITY;
    CREATE POLICY "own select" ON public.projects FOR SELECT TO authenticated USING (auth.uid() = user_id);
    CREATE POLICY "own update" ON public.projects FOR UPDATE TO authenticated USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id);

    CREATE POLICY "avatar name read" ON storage.objects FOR SELECT TO authenticated
      USING (bucket_id = 'avatars' AND name IS NOT NULL);
  `;
  const report = await runRlsCheckFromFiles([{ rel: "001_projects.sql", content: sql }]);
  const rls011 = report.findings.filter((f) => f.ruleId === "RLS-011");
  assert.equal(rls011.length, 0, `Expected 0 RLS-011 FPs, got: ${JSON.stringify(rls011)}`);

  // RLS-012 should be tagged performance / LOW and grouped cleanly
  const rls012 = report.findings.filter((f) => f.ruleId === "RLS-012");
  assert.ok(rls012.length >= 1, "Expected RLS-012 perf advisory for unwrapped auth.uid()");
  for (const f of rls012) {
    assert.equal(f.category, "performance");
    assert.equal(f.severity, "LOW");
  }
  const textOut = formatTextReport(report);
  assert.match(textOut, /PERF\[RLS-012\]/);
  assert.match(textOut, /RLS Matrix Passed/);
  const mdOut = formatMarkdownReport(report);
  assert.match(mdOut, /rls-check passed/);
  assert.match(mdOut, /Performance advisory/);
});

test("RLS-008 downgrades private schemas to LOW and token-gated RPCs to MEDIUM while keeping public RPCs CRITICAL", async () => {
  const sql = `
    CREATE SCHEMA IF NOT EXISTS private;
    CREATE FUNCTION private.erase_guest_data() RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $$
    BEGIN
      PERFORM 1;
    END;
    $$;

    CREATE FUNCTION public.read_share_link(p_token_hash text) RETURNS text
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $$
    BEGIN
      RETURN p_token_hash;
    END;
    $$;

    CREATE FUNCTION public.admin_list_users() RETURNS text
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $$
    BEGIN
      RETURN 'ok';
    END;
    $$;
  `;
  const report = await runRlsCheckFromFiles([{ rel: "001_rpcs.sql", content: sql }]);
  const rls008 = report.findings.filter((f) => f.ruleId === "RLS-008");

  const privFn = rls008.find((f) => f.table.includes("private.erase_guest_data"));
  assert.ok(privFn, "Expected private.erase_guest_data finding");
  assert.equal(privFn.severity, "LOW");
  assert.equal(privFn.verifiedPatch, undefined);

  const tokenFn = rls008.find((f) => f.table.includes("public.read_share_link"));
  assert.ok(tokenFn, "Expected public.read_share_link finding");
  assert.equal(tokenFn.severity, "MEDIUM");
  assert.equal(tokenFn.verifiedPatch, undefined);

  const adminFn = rls008.find((f) => f.table.includes("public.admin_list_users"));
  assert.ok(adminFn, "Expected public.admin_list_users finding");
  assert.equal(adminFn.severity, "CRITICAL");
  assert.ok(adminFn.verifiedPatch?.includes("REVOKE EXECUTE"));
});
