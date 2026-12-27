import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { loadRlsConfig, parseRlsToml } from "../src/config.js";
import { diffContracts } from "../src/contract.js";
import { formatMarkdownReport, formatSarifReport, formatTextReport } from "../src/diagnostics.js";
import { runRlsCheck, runRlsCheckFromFiles, stripPgCommentsAndStrings } from "../src/prober.js";
import { SNAPSHOT_EXPORT_SQL, snapshotToMigrationSql } from "../src/snapshot.js";
import { preprocessMigrationSQL } from "../src/stubber.js";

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
    assert.equal(sarif.runs[0].tool.driver.version, "0.4.3");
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
REVOKE EXECUTE ON FUNCTION public.safe_rpc() FROM PUBLIC, anon, authenticated;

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
CREATE POLICY mem_sel ON public.org_members FOR SELECT TO authenticated USING (user_id = (select auth.uid()));
CREATE POLICY mem_ins ON public.org_members FOR INSERT TO authenticated WITH CHECK (user_id = (select auth.uid()));
CREATE POLICY mem_upd ON public.org_members FOR UPDATE TO authenticated USING (user_id = (select auth.uid())) WITH CHECK (user_id = (select auth.uid()));
CREATE POLICY mem_del ON public.org_members FOR DELETE TO authenticated USING (user_id = (select auth.uid()));
-- Prevent authenticated users from mutating org_id on their own org_members row (RLS-011)
REVOKE UPDATE ON public.org_members FROM authenticated;
GRANT UPDATE (tier) ON public.org_members TO authenticated;

CREATE TABLE public.projects (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id uuid NOT NULL,
  name text NOT NULL
);
ALTER TABLE public.projects ENABLE ROW LEVEL SECURITY;

CREATE POLICY proj_sel ON public.projects FOR SELECT TO authenticated
  USING (EXISTS (SELECT 1 FROM public.org_members m WHERE m.org_id = projects.org_id AND m.user_id = (select auth.uid())));
CREATE POLICY proj_ins ON public.projects FOR INSERT TO authenticated
  WITH CHECK (EXISTS (SELECT 1 FROM public.org_members m WHERE m.org_id = projects.org_id AND m.user_id = (select auth.uid())));
CREATE POLICY proj_upd ON public.projects FOR UPDATE TO authenticated
  USING (EXISTS (SELECT 1 FROM public.org_members m WHERE m.org_id = projects.org_id AND m.user_id = (select auth.uid())))
  WITH CHECK (EXISTS (SELECT 1 FROM public.org_members m WHERE m.org_id = projects.org_id AND m.user_id = (select auth.uid())));
CREATE POLICY proj_del ON public.projects FOR DELETE TO authenticated
  USING (EXISTS (SELECT 1 FROM public.org_members m WHERE m.org_id = projects.org_id AND m.user_id = (select auth.uid())));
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

test("detects RLS-007 (views/matviews/nested outer view), RLS-008 (comment bypass & trigger exclusion), and RLS-010 (user_metadata)", async () => {
  // Verify linear lexer handles nested comments, E'...', and dollar quotes
  const stripped = stripPgCommentsAndStrings("SELECT /* outer /* inner */ auth.uid() */ E'it\\'s auth.uid()' || $q$auth.uid()$q$ -- auth.uid()\n FROM x;");
  assert.ok(!stripped.includes("auth.uid"), `expected auth.uid stripped, got: ${stripped}`);

  const report = await runRlsCheckFromFiles(
    [
      {
        rel: "migrations/0001_v030.sql",
        content: `
CREATE TABLE public.accounts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL,
  secret text NOT NULL
);
ALTER TABLE public.accounts ENABLE ROW LEVEL SECURITY;
CREATE POLICY acc_sel ON public.accounts FOR SELECT TO authenticated USING (user_id = auth.uid());
CREATE POLICY acc_ins_bad ON public.accounts FOR INSERT TO authenticated WITH CHECK ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin');

-- Safe inner view with security_invoker = on
CREATE VIEW public.accounts_inner WITH (security_invoker = on) AS SELECT id, user_id FROM public.accounts;

-- Unsafe outer view wrapping safe inner view (runs as outer owner!)
CREATE VIEW public.accounts_outer AS SELECT id, user_id FROM public.accounts_inner;

-- Intentionally public view allowed via anon_allowed
CREATE VIEW public.public_stats AS SELECT count(*) AS cnt FROM public.accounts;

-- Exposed materialized view (RLS unsupported)
CREATE MATERIALIZED VIEW public.accounts_mv AS SELECT id, secret FROM public.accounts;

-- Comment bypass must NOT suppress RLS-008
CREATE OR REPLACE FUNCTION public.comment_bypass_rpc()
RETURNS text
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
  -- auth.uid()
  RETURN 'leaked';
END;
$$;

-- Trigger function returning trigger must be excluded from RLS-008
CREATE OR REPLACE FUNCTION public.audit_trigger()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
  RETURN NEW;
END;
$$;

-- Table joining auth.users.raw_user_meta_data for live RLS-010 probe
CREATE TABLE public.docs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL,
  title text NOT NULL
);
ALTER TABLE public.docs ENABLE ROW LEVEL SECURITY;
CREATE POLICY docs_sel ON public.docs FOR SELECT TO authenticated
  USING (
    user_id = auth.uid()
    OR EXISTS (SELECT 1 FROM auth.users u WHERE u.id = auth.uid() AND u.raw_user_meta_data->>'role' = 'admin')
  );
`,
      },
    ],
    { anonAllowedTables: ["public_stats"] }
  );

  const byRule = (id: string) => report.findings.filter((f) => f.ruleId === id);

  // RLS-007: accounts_outer + accounts_mv flagged; accounts_inner + public_stats clean
  const r007 = byRule("RLS-007").map((f) => f.table);
  assert.ok(r007.includes("public.accounts_outer"), `expected accounts_outer in ${r007}`);
  assert.ok(r007.includes("public.accounts_mv"), `expected accounts_mv in ${r007}`);
  assert.ok(!r007.includes("public.accounts_inner"), `did not expect accounts_inner in ${r007}`);
  assert.ok(!r007.includes("public.public_stats"), `did not expect public_stats in ${r007}`);

  // RLS-008: comment_bypass_rpc flagged; audit_trigger excluded
  const r008 = byRule("RLS-008").map((f) => f.table);
  assert.ok(r008.some((t) => t.includes("comment_bypass_rpc")), `expected comment_bypass_rpc in ${r008}`);
  assert.ok(!r008.some((t) => t.includes("audit_trigger")), `did not expect audit_trigger in ${r008}`);

  // RLS-010: caught on both accounts (INSERT static) and docs (auth.users join)
  const r010 = byRule("RLS-010").map((f) => f.table);
  assert.ok(r010.includes("public.accounts"), `expected public.accounts in ${r010}`);
  assert.ok(r010.includes("public.docs"), `expected public.docs in ${r010}`);

  // Contract derived positive own_row for accounts.authenticated.select
  assert.equal(report.contract.tables["public.accounts"].authenticated.select, "own_row");
  assert.equal(report.contract.tables["public.accounts"].state, "probed");

  // Markdown formatting escapes cleanly
  const md = formatMarkdownReport(report);
  assert.match(md, /\| Severity \| Rule \|/);

  // Path traversal rejected inside runRlsCheckFromFiles
  await assert.rejects(
    () => runRlsCheckFromFiles([{ rel: "../evil.sql", content: "SELECT 1;" }]),
    /traversal rejected/i
  );
});

test("contract diff detects widenings, handles tightening, and --write refuses without --accept-existing", async () => {
  const tmp = mkdtempSync(path.join(os.tmpdir(), "rls-contract-"));
  try {
    const migDir = path.join(tmp, "supabase", "migrations");
    mkdirSync(migDir, { recursive: true });
    writeFileSync(
      path.join(migDir, "0001_base.sql"),
      `
CREATE TABLE public.items (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL,
  name text NOT NULL
);
ALTER TABLE public.items ENABLE ROW LEVEL SECURITY;
CREATE POLICY items_all ON public.items FOR ALL USING (true) WITH CHECK (true);
`,
      "utf8"
    );

    const cliPath = path.resolve("dist/src/cli.js");
    const contractPath = path.join(tmp, "rls.contract.json");

    // Must refuse to write dirty contract without --accept-existing
    assert.throws(() => {
      execFileSync(process.execPath, [cliPath, "contract", migDir, "--write", contractPath], { encoding: "utf8", stdio: "pipe" });
    });

    // Succeeds with --accept-existing and persists acceptedFindings
    execFileSync(process.execPath, [cliPath, "contract", migDir, "--write", contractPath, "--accept-existing"], {
      encoding: "utf8",
    });
    const saved = JSON.parse(readFileSync(contractPath, "utf8"));
    assert.ok(Array.isArray(saved.acceptedFindings) && saved.acceptedFindings.length > 0);

    // diff passes on PR with the exact same accepted baseline
    const diffOut = execFileSync(process.execPath, [cliPath, "diff", migDir, "--base", contractPath, "--format", "markdown"], {
      encoding: "utf8",
    });
    assert.match(diffOut, /rls-check passed/i);

    // Unit-check diffContracts tightening vs widening
    const tightened = structuredClone(saved);
    tightened.tables["public.items"].anon.select = "deny";
    const tDrifts = diffContracts(saved, tightened);
    assert.ok(tDrifts.some((d) => d.kind === "tightening"));

    const widened = structuredClone(saved);
    widened.tables["public.items"].rlsEnabled = false;
    const wDrifts = diffContracts(saved, widened);
    assert.ok(wDrifts.some((d) => d.kind === "widening"));
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("regression: RLS-006 reports both INSERT and DELETE independently, quoted identifiers work, and RLS-008 rejects bare PERFORM/TimeZone", async () => {
  const report = await runRlsCheckFromFiles([
    {
      rel: "migrations/0001_audit.sql",
      content: `
CREATE TABLE public."weird""name" (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL,
  note text NOT NULL
);
ALTER TABLE public."weird""name" ENABLE ROW LEVEL SECURITY;
CREATE POLICY bad_all ON public."weird""name" FOR ALL USING (true) WITH CHECK (true);

-- Bare PERFORM auth.uid() must NOT suppress RLS-008
CREATE OR REPLACE FUNCTION public.fake_guard_perform()
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
  PERFORM auth.uid();
  RETURN 'secret';
END;
$$;

-- Unrelated current_setting('TimeZone') must NOT suppress RLS-008
CREATE OR REPLACE FUNCTION public.fake_guard_tz()
RETURNS text LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT current_setting('TimeZone');
$$;

-- Table with RLS disabled AND all privileges revoked should not report RLS-001 CRITICAL
CREATE TABLE public.internal_only (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  secret text NOT NULL
);
REVOKE ALL ON TABLE public.internal_only FROM PUBLIC, anon, authenticated;

-- SECURITY DEFINER procedure without search_path
CREATE PROCEDURE public.unsafe_proc()
LANGUAGE plpgsql SECURITY DEFINER AS $$
BEGIN
  NULL;
END;
$$;
`,
    },
  ]);

  const r006 = report.findings.filter((f) => f.ruleId === "RLS-006" && f.table.includes("weird"));
  assert.ok(r006.some((f) => /INSERT/i.test(f.title)), "expected RLS-006 INSERT finding");
  assert.ok(r006.some((f) => /DELETE/i.test(f.title)), "expected RLS-006 DELETE finding (must not be suppressed by INSERT)");

  const r008 = report.findings.filter((f) => f.ruleId === "RLS-008").map((f) => f.table);
  assert.ok(r008.some((t) => t.includes("fake_guard_perform")), `expected fake_guard_perform in ${r008}`);
  assert.ok(r008.some((t) => t.includes("fake_guard_tz")), `expected fake_guard_tz in ${r008}`);
  assert.ok(r008.some((t) => t.includes("unsafe_proc")), `expected unsafe_proc in ${r008}`);

  assert.ok(!report.findings.some((f) => f.ruleId === "RLS-001" && f.table === "public.internal_only"));
  assert.equal(report.contract.tables["public.internal_only"].anon.select, "deny");
});

test("unit: stubber handles balanced dollar-quoting, multi-line TOML, storage.buckets limits, and contract edge diffs", async () => {
  const pre = preprocessMigrationSQL(
    `SELECT cron.schedule('job', '* * * * *', $$DELETE FROM a; INSERT INTO b;$$);\nSELECT 'pgvector CREATE INDEX CONCURRENTLY' AS txt;\nCREATE EXTENSION IF NOT EXISTS pgjwt;\nCREATE EXTENSION IF NOT EXISTS pgvector;`
  );
  assert.ok(pre.warnings.some((w) => w.includes("cron.schedule")));
  assert.ok(pre.warnings.some((w) => w.includes("pgjwt")));
  assert.ok(pre.sql.includes("'pgvector CREATE INDEX CONCURRENTLY'"), "must not mutate string literals");
  assert.ok(pre.sql.includes("CREATE EXTENSION IF NOT EXISTS vector"), "must alias pgvector extension");

  const cfg = parseRlsToml(`
anon_allowed = [
  "public_posts", # trailing comment
  "foo#bar",
]
fail_on = "critical"
`);
  assert.deepEqual(cfg.anonAllowed, ["public_posts", "foo#bar"]);
  assert.equal(cfg.failOn, "critical");

  // storage.buckets file_size_limit / allowed_mime_types replay cleanly
  const bucketReport = await runRlsCheckFromFiles([
    {
      rel: "migrations/0001_buckets.sql",
      content: `INSERT INTO storage.buckets (id, name, public, file_size_limit, allowed_mime_types) VALUES ('avatars', 'avatars', false, 5242880, ARRAY['image/png']);`,
    },
  ]);
  assert.equal(bucketReport.findings.length, 0);

  // Lazy-loaded vector(3) auto-enables even without explicit CREATE EXTENSION vector;
  const vecReport = await runRlsCheckFromFiles([
    {
      rel: "migrations/0001_vec.sql",
      content: `
CREATE TABLE public.embeddings (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL,
  vec vector(3) NOT NULL
);
ALTER TABLE public.embeddings ENABLE ROW LEVEL SECURITY;
CREATE POLICY emb_sel ON public.embeddings FOR SELECT TO authenticated USING (user_id = (select auth.uid()));
CREATE POLICY emb_ins ON public.embeddings FOR INSERT TO authenticated WITH CHECK (user_id = (select auth.uid()));
CREATE POLICY emb_upd ON public.embeddings FOR UPDATE TO authenticated USING (user_id = (select auth.uid())) WITH CHECK (user_id = (select auth.uid()));
CREATE POLICY emb_del ON public.embeddings FOR DELETE TO authenticated USING (user_id = (select auth.uid()));
`,
    },
  ]);
  assert.deepEqual(vecReport.findings, []);

  // diffContracts catches new authenticated allow, new RPC missing search_path, and unprobed -> true escalation
  const emptyBase = { version: 1 as const, tables: {}, views: {}, rpcs: {} };
  const cur = {
    version: 1 as const,
    tables: {
      "public.t1": {
        rlsEnabled: true,
        state: "probed" as const,
        anon: { select: "deny" as const },
        authenticated: { select: "allow" as const, insert: "deny" as const, update: "deny" as const, delete: "deny" as const, userMetadataEscalation: true as boolean | "unprobed" },
      },
    },
    views: {},
    rpcs: {
      "public.r1()": {
        securityDefiner: true,
        hasSearchPath: false,
        anonExecutable: false,
        authenticatedExecutable: true,
        checksAuthUid: true,
      },
    },
  };
  const drifts = diffContracts(emptyBase, cur);
  assert.ok(drifts.some((d) => d.kind === "widening" && d.field === "authenticated.select"));
  assert.ok(drifts.some((d) => d.kind === "widening" && d.field === "authenticated.userMetadataEscalation"));
  assert.ok(drifts.some((d) => d.kind === "widening" && d.field === "hasSearchPath"));

  const unprobedBase = structuredClone(cur);
  unprobedBase.tables["public.t1"].authenticated.userMetadataEscalation = "unprobed";
  const escDrifts = diffContracts(unprobedBase, cur);
  assert.ok(escDrifts.some((d) => d.kind === "widening" && d.field === "authenticated.userMetadataEscalation"));
});

test("partial replay, multi-schema isolation, RLS-009 storage probing, semantic RLS-011, and SAVEPOINT verified patches", async () => {
  // 1. Partial replay continues past failing migration and reports replayStatus = "partial"
  const partialReport = await runRlsCheckFromFiles([
    { rel: "migrations/0001_broken.sql", content: `SELECT * FROM nonexistent_table_xyz;` },
    {
      rel: "migrations/0002_good.sql",
      content: `
CREATE TABLE public.after_fail (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL,
  data text NOT NULL
);
ALTER TABLE public.after_fail ENABLE ROW LEVEL SECURITY;
CREATE POLICY af_all ON public.after_fail FOR ALL TO authenticated USING (true) WITH CHECK (true);
`,
    },
  ]);
  assert.equal(partialReport.replayStatus, "partial");
  assert.equal(partialReport.failedMigrations.length, 1);
  assert.equal(partialReport.contract.replayStatus, "partial");
  const af004 = partialReport.findings.find((f) => f.ruleId === "RLS-004" && f.table === "public.after_fail");
  assert.ok(af004, "expected RLS-004 on table created after failed migration");
  assert.ok(af004.verifiedPatch && /AS RESTRICTIVE/i.test(af004.verifiedPatch), "expected SAVEPOINT-verified restrictive patch");
  const mdPartial = formatMarkdownReport(partialReport);
  assert.match(mdPartial, /Partial replay/i);
  assert.match(mdPartial, /Verified SQL fixes/i);

  // 2. Multi-schema isolation + cross-schema FK + RLS-009 storage + semantic RLS-011
  const deepReport = await runRlsCheckFromFiles([
    {
      rel: "migrations/0001_deep.sql",
      content: `
CREATE SCHEMA IF NOT EXISTS app;
GRANT USAGE ON SCHEMA app TO anon, authenticated, service_role;
ALTER DEFAULT PRIVILEGES IN SCHEMA app GRANT ALL ON TABLES TO anon, authenticated, service_role;

CREATE TABLE public.profiles (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL,
  bio text,
  plan_level text NOT NULL DEFAULT 'free'
);
ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
CREATE POLICY prof_sel ON public.profiles FOR SELECT TO authenticated USING (user_id = auth.uid());
CREATE POLICY prof_ins ON public.profiles FOR INSERT TO authenticated WITH CHECK (user_id = auth.uid());
CREATE POLICY prof_upd ON public.profiles FOR UPDATE TO authenticated USING (user_id = auth.uid()) WITH CHECK (user_id = auth.uid());
CREATE POLICY prof_del ON public.profiles FOR DELETE TO authenticated USING (user_id = auth.uid());

-- Policy referencing plan_level proves plan_level is auth-bearing for semantic RLS-011
CREATE TABLE app.billing (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL,
  profile_id uuid NOT NULL REFERENCES public.profiles(id),
  amount integer NOT NULL
);
ALTER TABLE app.billing ENABLE ROW LEVEL SECURITY;
CREATE POLICY bill_sel ON app.billing FOR SELECT TO authenticated
  USING (EXISTS (SELECT 1 FROM public.profiles p WHERE p.id = billing.profile_id AND p.user_id = auth.uid() AND p.plan_level = 'pro'));

-- Storage buckets & leaky policy (RLS-009)
INSERT INTO storage.buckets (id, name, public) VALUES ('public_assets', 'public_assets', true);
INSERT INTO storage.buckets (id, name, public) VALUES ('docs', 'docs', false);
CREATE POLICY docs_bad_all ON storage.objects FOR ALL TO anon, authenticated USING (true) WITH CHECK (true);
`,
    },
  ]);

  assert.equal(deepReport.replayStatus, "complete");
  // Multi-schema tables tracked independently
  assert.ok(deepReport.contract.tables["public.profiles"], "expected public.profiles in contract");
  assert.ok(deepReport.contract.tables["app.billing"], "expected app.billing in contract");

  // RLS-011 flags auth-bearing plan_level (with verified REVOKE UPDATE patch), NOT unreferenced bio
  const r011 = deepReport.findings.filter((f) => f.ruleId === "RLS-011");
  assert.ok(r011.some((f) => f.table === "public.profiles" && /plan_level/.test(f.title)), `expected RLS-011 on plan_level, got ${JSON.stringify(r011)}`);
  assert.ok(!r011.some((f) => /\bbio\b/.test(f.title)), "did not expect RLS-011 on unreferenced bio column");
  const planFix = r011.find((f) => /plan_level/.test(f.title))?.verifiedPatch;
  assert.ok(planFix && /REVOKE UPDATE/i.test(planFix), "expected verified REVOKE UPDATE patch for RLS-011");
  assert.deepEqual(deepReport.contract.tables["public.profiles"].authenticated.selfEscalationCols, ["plan_level"]);

  // RLS-009 flags public_assets (public=true) and docs (anon/cross-tenant leak)
  const r009 = deepReport.findings.filter((f) => f.ruleId === "RLS-009");
  assert.ok(r009.some((f) => f.table === "storage:public_assets"), "expected RLS-009 for public_assets bucket");
  assert.ok(r009.some((f) => f.table === "storage:docs" && /anon/i.test(f.title)), "expected RLS-009 anon leak on docs bucket");
  assert.ok(r009.some((f) => f.table === "storage:docs" && /SELECT/i.test(f.title)), "expected RLS-009 cross-tenant SELECT on docs bucket");
  assert.ok(deepReport.contract.storage?.docs, "expected docs in contract.storage");

  // 3. Hardened private bucket with foldername(name)[1] = auth.uid()::text passes RLS-009 cleanly
  const safeStorage = await runRlsCheckFromFiles([
    {
      rel: "migrations/0001_safe_storage.sql",
      content: `
INSERT INTO storage.buckets (id, name, public) VALUES ('private_docs', 'private_docs', false);
CREATE POLICY pd_sel ON storage.objects FOR SELECT TO authenticated USING (bucket_id = 'private_docs' AND (storage.foldername(name))[1] = auth.uid()::text);
CREATE POLICY pd_ins ON storage.objects FOR INSERT TO authenticated WITH CHECK (bucket_id = 'private_docs' AND (storage.foldername(name))[1] = auth.uid()::text);
CREATE POLICY pd_del ON storage.objects FOR DELETE TO authenticated USING (bucket_id = 'private_docs' AND (storage.foldername(name))[1] = auth.uid()::text);
`,
    },
  ]);
  assert.deepEqual(safeStorage.findings.filter((f) => f.ruleId === "RLS-009"), []);
  assert.equal(safeStorage.contract.storage?.private_docs.authSelect, "own_row");
  assert.equal(safeStorage.contract.storage?.private_docs.anonSelect, "deny");
});

test("detects RLS-012 initPlan perf trap and runs zero-cred --snapshot schema.json end-to-end", async () => {
  // 1. RLS-012 catches unwrapped auth.uid() and passes (select auth.uid())
  const perfReport = await runRlsCheckFromFiles([
    {
      rel: "migrations/0001_perf.sql",
      content: `
CREATE TABLE public.slow_tbl (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL
);
ALTER TABLE public.slow_tbl ENABLE ROW LEVEL SECURITY;
CREATE POLICY slow_sel ON public.slow_tbl FOR SELECT TO authenticated USING (user_id = auth.uid());

CREATE TABLE public.fast_tbl (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL
);
ALTER TABLE public.fast_tbl ENABLE ROW LEVEL SECURITY;
CREATE POLICY fast_sel ON public.fast_tbl FOR SELECT TO authenticated USING (user_id = (select auth.uid()));
`,
    },
  ]);
  const r012 = perfReport.findings.filter((f) => f.ruleId === "RLS-012");
  assert.ok(r012.some((f) => f.table === "public.slow_tbl" && f.severity === "LOW" && f.category === "performance"), "expected RLS-012 on slow_tbl");
  assert.ok(!r012.some((f) => f.table === "public.fast_tbl"), "did not expect RLS-012 on fast_tbl");

  // 2. Snapshot SQL is strictly metadata-only (no user table SELECT *)
  assert.ok(SNAPSHOT_EXPORT_SQL.includes("pg_policies"));
  assert.ok(SNAPSHOT_EXPORT_SQL.includes("storage.buckets"));
  assert.ok(!/SELECT\s+\*\s+FROM/i.test(SNAPSHOT_EXPORT_SQL));

  // 3. snapshotToMigrationSql feeds straight into runRlsCheckFromFiles & catches drift
  const sql = snapshotToMigrationSql({
    version: 1,
    schemas: ["public"],
    tables: [
      {
        schema: "public",
        name: "live_drift_docs",
        rlsEnabled: true,
        columns: [
          { name: "id", type: "uuid", notNull: true, defaultExpr: "gen_random_uuid()" },
          { name: "user_id", type: "uuid", notNull: true },
          { name: "secret", type: "text", notNull: true },
        ],
        primaryKey: ["id"],
      },
    ],
    grants: [
      { schema: "public", table: "live_drift_docs", anonSelect: true, authSelect: true, authInsert: true, authUpdate: true, authDelete: true },
    ],
    policies: [
      {
        schema: "public",
        table: "live_drift_docs",
        name: "open_all",
        permissive: "PERMISSIVE",
        cmd: "ALL",
        roles: ["anon", "authenticated"],
        qual: "true",
        withCheck: "true",
      },
    ],
  });
  const snapReport = await runRlsCheckFromFiles([{ rel: "snapshot/schema.sql", content: sql }]);
  assert.ok(snapReport.findings.some((f) => f.ruleId === "RLS-003" && f.table === "public.live_drift_docs"));
  assert.ok(snapReport.findings.some((f) => f.ruleId === "RLS-004" && f.table === "public.live_drift_docs"));

  // 4. CLI --snapshot works cleanly
  const tmp = mkdtempSync(path.join(os.tmpdir(), "rls-snap-"));
  try {
    const snapPath = path.join(tmp, "schema.json");
    writeFileSync(snapPath, JSON.stringify({ version: 1, tables: [], policies: [] }), "utf8");
    const cliPath = path.resolve("dist/src/cli.js");
    const out = execFileSync(process.execPath, [cliPath, "--snapshot", snapPath, "--format", "json"], { encoding: "utf8" });
    const parsed = JSON.parse(out);
    assert.equal(parsed.replayStatus, "complete");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("mcp stdio server handles initialize, tools/list, get_snapshot_sql, and inline check_rls", async () => {
  const cliPath = path.resolve("dist/src/cli.js");
  const requests = [
    { jsonrpc: "2.0", id: 1, method: "initialize", params: {} },
    { jsonrpc: "2.0", method: "notifications/initialized" },
    { jsonrpc: "2.0", id: 2, method: "tools/list" },
    { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "get_snapshot_sql", arguments: {} } },
    {
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: {
        name: "check_rls",
        arguments: {
          sqlFiles: [
            {
              rel: "migrations/0001_leak.sql",
              content: `CREATE TABLE public.mcp_notes (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), user_id uuid NOT NULL, body text NOT NULL);`,
            },
          ],
        },
      },
    },
  ]
    .map((r) => JSON.stringify(r))
    .join("\n") + "\n";

  const out = execFileSync(process.execPath, [cliPath, "mcp"], { input: requests, encoding: "utf8" });
  const lines = out
    .trim()
    .split(/\r?\n/)
    .map((l) => JSON.parse(l));
  assert.equal(lines.length, 4);
  assert.equal(lines[0].result.serverInfo.name, "rls-check-cli");
  assert.deepEqual(
    lines[1].result.tools.map((t: { name: string }) => t.name),
    ["check_rls", "diff_rls_contract", "get_snapshot_sql"]
  );
  assert.ok(lines[2].result.content[0].text.includes("pg_policies"));
  const checkPayload = JSON.parse(lines[3].result.content[0].text);
  assert.ok(checkPayload.findings.some((f: { ruleId: string }) => f.ruleId === "RLS-001"));
});

test("detects unauthenticated anon INSERT when FOR INSERT WITH CHECK (true) omits TO authenticated", async () => {
  const report = await runRlsCheckFromFiles([
    {
      rel: "migrations/0001_anon_insert.sql",
      content: `
CREATE TABLE public.submissions (
  id serial PRIMARY KEY,
  user_id uuid DEFAULT auth.uid(),
  body text
);
ALTER TABLE public.submissions ENABLE ROW LEVEL SECURITY;
CREATE POLICY sel_own ON public.submissions FOR SELECT TO authenticated USING (user_id = (select auth.uid()));
CREATE POLICY ins_any ON public.submissions FOR INSERT WITH CHECK (true);
`,
    },
  ]);

  const anonInsert = report.findings.find(
    (f) => f.ruleId === "RLS-003" && f.table === "public.submissions" && f.title.includes("INSERT")
  );
  assert.ok(anonInsert, `expected RLS-003 anon INSERT finding, got ${JSON.stringify(report.findings)}`);
  assert.ok(anonInsert.verifiedPatch?.includes("REVOKE INSERT"), `expected verified REVOKE INSERT patch, got ${anonInsert.verifiedPatch}`);

  const clean = await runRlsCheckFromFiles([
    {
      rel: "migrations/0001_auth_insert.sql",
      content: `
CREATE TABLE public.submissions (
  id serial PRIMARY KEY,
  user_id uuid NOT NULL DEFAULT auth.uid(),
  body text
);
ALTER TABLE public.submissions ENABLE ROW LEVEL SECURITY;
CREATE POLICY sel_own ON public.submissions FOR SELECT TO authenticated USING (user_id = (select auth.uid()));
CREATE POLICY ins_own ON public.submissions FOR INSERT TO authenticated WITH CHECK (user_id = (select auth.uid()));
`,
    },
  ]);
  assert.equal(clean.findings.length, 0, `expected 0 findings on hardened schema, got ${JSON.stringify(clean.findings)}`);
});
