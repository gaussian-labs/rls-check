# `rls-check` Product & Engineering Invariants

Read this before proposing features, rules, or refactors. Coding agents make code cheap; these invariants protect **trust, precision, and product taste**.

## 1. Identity (What `rls-check` IS and IS NOT)
- **IS:** A sub-second, zero-credential PGlite WASM borrow checker that proves Postgres/Supabase RLS access boundaries offline by executing adversarial role probes, enforcing a git-committed `rls.contract.json`, signing optional `gl-proof/v1` Ed25519 receipts, and offering an opt-in local server-side AuthZ bypass check (`rls-check app` / `--app-dir` for `APP-001`–`004`: unauthenticated `service_role`, client-prefixed secrets, `getSession()`, unsigned webhooks).
- **IS NOT:** A hosted prod database monitor, a general XSS/CSRF/dependency-CVE scanner, a destructive-DDL linter (`DROP`/`TRUNCATE`), or a SOC 2 PDF generator.

## 2. Trust & Privacy Boundaries
- **Zero DB credentials on hosted infra:** `rls-check-app` must never ask for, accept, or store customer Postgres DSNs. Live schema drift (when added) must run strictly via a zero-row pure-SQL catalog snapshot inside the user's own CI/DBA boundary (`rls-check --snapshot schema.json`).
- **SQL-only scope in the hosted GitHub App:** Fetch only `.sql` migrations, `rls.toml`, and `rls.contract.json`. Never fetch private application source code (`app/**`, `pages/**`, `supabase/functions/**`).
- **Immutable base-branch contract:** PR checks must always read `rls.toml` and `rls.contract.json` from the base branch so a PR (or agent) cannot self-approve widenings.

## 3. Execution & Patch Safety
- **Never emit an unverified fix:** Every `verifiedPatch` must be applied inside a `SAVEPOINT` on the live PGlite instance and re-tested against **both** the exploit probe **and** legitimate `own_row` access before being emitted.
- **Never grant UPDATE on ownership/identity columns:** Auto-generated `GRANT UPDATE (...)` column lists (`RLS-011`) must exclude primary keys, `user_id`/`owner_id`/`org_id` columns, audit timestamps, and policy-referenced columns.
- **Never auto-revoke active RLS helpers:** `RLS-008` must trace 1-hop helper delegation (including `private.*`) and must never emit `REVOKE EXECUTE` for a function referenced inside an active `pg_policies` expression.
- **Never seed test users as admins:** Synthetic probes must skip privileged-only RBAC enum grant tables and prefer non-privileged enum values when seeding `user_a` / `user_b`.
- **Never fail silently on partial replay:** If any migration fails during replay, `replayStatus` must be `"partial"` and `failedMigrations` must be surfaced loudly in both text and Markdown reports.

## 4. Verification Gate Before Any Release
1. `npm test` passes (unit + integration + regression fixtures).
2. Side-by-side shadow eval across the cached real-world corpus checking:
   - zero new `COMPLETE → PARTIAL` replay regressions,
   - median replay latency stays sub-2s,
   - hard false-positive rate reviewed by inspecting **every** new finding verbatim.
3. Blind subagent audit on a sample of real repos before introducing any new blocking rule.

## 5. UX Taste (5-Second Rule)
- Lead with the **concrete counterexample** (`user_a` read `user_b`'s row) and the **verified SQL fix**, not rule IDs or analyst prose.
- Every new warning, flag, or config option must justify why it won't hurt the 5-second scan.
