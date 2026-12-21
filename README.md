# rls-check

Sub-second **PGlite WASM** borrow checker and auto-derived access contract for Postgres & Supabase Row-Level Security (RLS).

Replays your `supabase/migrations/*.sql` ephemerally in memory (zero Docker, zero network, zero cloud keys), seeds synthetic tenants (`user_a` / `org_1` vs `user_b` / `org_2`), and executes live `SET LOCAL ROLE` adversarial + positive-ownership probes to catch leaks static linters miss:

- **`RLS-001` (`CRITICAL`):** RLS disabled on a `public` table
- **`RLS-002` (`HIGH`):** `SECURITY DEFINER` function missing `SET search_path`
- **`RLS-003` (`CRITICAL`):** `anon` role `SELECT` leak
- **`RLS-004` (`CRITICAL`):** Cross-tenant `SELECT` leak
- **`RLS-005` (`CRITICAL`):** Cross-tenant `UPDATE` / `WITH CHECK` column-smuggling
- **`RLS-006` (`CRITICAL`):** Cross-tenant `INSERT` spoofing / `DELETE`
- **`RLS-007` (`HIGH`/`CRITICAL`):** Views lacking `security_invoker = true` (including nested outer views) & exposed materialized views
- **`RLS-008` (`HIGH`/`CRITICAL`):** Executable `SECURITY DEFINER` RPCs missing caller `auth.uid()` guards (comment-stripped linear Postgres lexer; excludes triggers)
- **`RLS-010` (`CRITICAL`):** Policies trusting self-editable `user_metadata` / `raw_user_meta_data` (static `pg_policies` check + live spoof probe)

## Quickstart

```bash
# Run against ./supabase/migrations
npx rls-check-cli

# Output clean PR-ready Markdown
npx rls-check-cli --format markdown

# Derive an Argus-style access contract (auto-generated, sorted, committed to git)
npx rls-check-cli contract --write
# If existing debt exists, explicitly acknowledge it:
npx rls-check-cli contract --write --accept-existing

# Fail CI only on privilege widenings or new unaccepted CRITICAL/HIGH findings
npx rls-check-cli diff --base rls.contract.json --format markdown

# Install Claude Code PostToolUse hook (auto-runs on SQL edits)
npx rls-check-cli init

# Emit OASIS SARIF v2.1.0 for GitHub Code Scanning
npx rls-check-cli --format sarif > rls.sarif
```

## Optional `rls.toml`

```toml
anon_allowed = ["public_posts", "pricing_plans"]
ignore_tables = ["schema_migrations"]
fail_on = "high" # critical | high | medium
```

## GitHub Action

```yaml
- uses: gaussian-labs/rls-check@main
  with:
    migrations-dir: supabase/migrations
```

## Security Model

- Replays SQL purely in-memory via PGlite WASM with `SET statement_timeout = '3000ms'` re-asserted before every migration file and probe transaction.
- `runRlsCheckFromFiles()` validates relative paths (rejecting `..` and leading `/`) and enforces a `500` file / `10 MB` cap.
