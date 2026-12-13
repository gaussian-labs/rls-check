import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { loadRlsConfig } from "../src/config.js";
import { formatSarifReport, formatTextReport } from "../src/diagnostics.js";
import { runRlsCheck } from "../src/prober.js";

test("detects RLS-001..RLS-006 on vulnerable Supabase migration with pg_net/pg_cron/publications", async () => {
  const tmp = mkdtempSync(path.join(os.tmpdir(), "rls-vuln-"));
  try {
    const migDir = path.join(tmp, "supabase", "migrations");
    mkdirSync(migDir, { recursive: true });
    writeFileSync(
      path.join(migDir, "0001_init.sql"),
      `
CREATE EXTENSION IF NOT EXISTS pg_net;
SELECT cron.schedule('nightly-job', '0 0 * * *', $$SELECT 1$$);

CREATE TABLE public.secrets_leak (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL,
  api_key text NOT NULL
);

CREATE OR REPLACE FUNCTION public.unsafe_rpc()
RETURNS text
LANGUAGE sql
SECURITY DEFINER
AS $$ SELECT 'ok'; $$;

CREATE TABLE public.notes (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL,
  body text NOT NULL
);
ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;
CREATE POLICY notes_all ON public.notes FOR ALL USING (true) WITH CHECK (true);
ALTER PUBLICATION supabase_realtime ADD TABLE public.notes;

CREATE TABLE public.orders (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL,
  total integer NOT NULL
);
ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;
CREATE POLICY ord_sel ON public.orders FOR SELECT TO authenticated USING (user_id = auth.uid());
CREATE POLICY ord_ins_bad ON public.orders FOR INSERT TO authenticated WITH CHECK (true);
CREATE POLICY ord_upd ON public.orders FOR UPDATE TO authenticated USING (user_id = auth.uid()) WITH CHECK (user_id = auth.uid());
CREATE POLICY ord_del ON public.orders FOR DELETE TO authenticated USING (user_id = auth.uid());
`,
      "utf8"
    );

    const report = await runRlsCheck(migDir);
    const rules = new Set(report.findings.map((f) => f.ruleId));

    assert.ok(report.warnings.some((w) => w.includes("pg_net")), "expected pg_net stub warning");
    assert.ok(report.warnings.some((w) => w.includes("PUBLICATION")), "expected publication stub warning");
    assert.ok(rules.has("RLS-001"), `expected RLS-001, got ${[...rules]}`);
    assert.ok(rules.has("RLS-002"), `expected RLS-002, got ${[...rules]}`);
    assert.ok(rules.has("RLS-003"), `expected RLS-003, got ${[...rules]}`);
    assert.ok(rules.has("RLS-004"), `expected RLS-004, got ${[...rules]}`);
    assert.ok(rules.has("RLS-005"), `expected RLS-005, got ${[...rules]}`);
    assert.ok(rules.has("RLS-006"), `expected RLS-006, got ${[...rules]}`);

    const text = formatTextReport(report);
    assert.match(text, /ERROR\[RLS-005\]/);
    const sarif = JSON.parse(formatSarifReport(report));
    assert.equal(sarif.version, "2.1.0");
    assert.ok(sarif.runs[0].results.length >= 6);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("hardened multi-tenant migration with ENUM, text[], org_members join, and rls.toml passes cleanly", async () => {
  const tmp = mkdtempSync(path.join(os.tmpdir(), "rls-clean-"));
  try {
    const migDir = path.join(tmp, "supabase", "migrations");
    mkdirSync(migDir, { recursive: true });
    writeFileSync(
      path.join(tmp, "rls.toml"),
      `anon_allowed = ["public_posts"]\nfail_on = "high"\n`,
      "utf8"
    );
    writeFileSync(
      path.join(migDir, "0001_hardened.sql"),
      `
CREATE TYPE public.plan_tier AS ENUM ('free', 'pro');

CREATE OR REPLACE FUNCTION public.safe_rpc()
RETURNS text
LANGUAGE sql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$ SELECT 'ok'; $$;

CREATE TABLE public.public_posts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  title text NOT NULL,
  tags text[] NOT NULL DEFAULT '{}'
);
ALTER TABLE public.public_posts ENABLE ROW LEVEL SECURITY;
CREATE POLICY posts_read ON public.public_posts FOR SELECT TO anon, authenticated USING (true);

CREATE TABLE public.org_members (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id uuid NOT NULL,
  user_id uuid NOT NULL,
  tier public.plan_tier NOT NULL
);
ALTER TABLE public.org_members ENABLE ROW LEVEL SECURITY;
CREATE POLICY mem_sel ON public.org_members FOR SELECT TO authenticated USING (user_id = auth.uid());
CREATE POLICY mem_ins ON public.org_members FOR INSERT TO authenticated WITH CHECK (user_id = auth.uid());
CREATE POLICY mem_upd ON public.org_members FOR UPDATE TO authenticated USING (user_id = auth.uid()) WITH CHECK (user_id = auth.uid());
CREATE POLICY mem_del ON public.org_members FOR DELETE TO authenticated USING (user_id = auth.uid());

CREATE TABLE public.projects (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id uuid NOT NULL,
  name text NOT NULL
);
ALTER TABLE public.projects ENABLE ROW LEVEL SECURITY;

CREATE POLICY proj_sel ON public.projects FOR SELECT TO authenticated
  USING (EXISTS (SELECT 1 FROM public.org_members m WHERE m.org_id = projects.org_id AND m.user_id = auth.uid()));
CREATE POLICY proj_ins ON public.projects FOR INSERT TO authenticated
  WITH CHECK (EXISTS (SELECT 1 FROM public.org_members m WHERE m.org_id = projects.org_id AND m.user_id = auth.uid()));
CREATE POLICY proj_upd ON public.projects FOR UPDATE TO authenticated
  USING (EXISTS (SELECT 1 FROM public.org_members m WHERE m.org_id = projects.org_id AND m.user_id = auth.uid()))
  WITH CHECK (EXISTS (SELECT 1 FROM public.org_members m WHERE m.org_id = projects.org_id AND m.user_id = auth.uid()));
CREATE POLICY proj_del ON public.projects FOR DELETE TO authenticated
  USING (EXISTS (SELECT 1 FROM public.org_members m WHERE m.org_id = projects.org_id AND m.user_id = auth.uid()));
`,
      "utf8"
    );

    const cfg = loadRlsConfig(migDir);
    const report = await runRlsCheck(migDir, {
      anonAllowedTables: cfg.anonAllowed,
      ignoreTables: cfg.ignoreTables,
    });
    assert.deepEqual(report.findings, []);
    assert.equal(report.tablesChecked, 3);

    const cliPath = path.resolve("dist/src/cli.js");
    execFileSync(process.execPath, [cliPath, "init", "--dir", tmp], { encoding: "utf8" });
    const hookCfg = JSON.parse(readFileSync(path.join(tmp, ".claude", "settings.json"), "utf8"));
    assert.ok(JSON.stringify(hookCfg).includes("rls-check"));
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
