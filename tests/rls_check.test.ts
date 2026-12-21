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
    assert.equal(sarif.runs[0].tool.driver.version, "0.3.0");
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
CREATE POLICY emb_sel ON public.embeddings FOR SELECT TO authenticated USING (user_id = auth.uid());
CREATE POLICY emb_ins ON public.embeddings FOR INSERT TO authenticated WITH CHECK (user_id = auth.uid());
CREATE POLICY emb_upd ON public.embeddings FOR UPDATE TO authenticated USING (user_id = auth.uid()) WITH CHECK (user_id = auth.uid());
CREATE POLICY emb_del ON public.embeddings FOR DELETE TO authenticated USING (user_id = auth.uid());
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
