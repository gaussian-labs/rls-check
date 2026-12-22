# rls-check

Fast, offline **PGlite WASM** checker and access contract for Postgres & Supabase Row-Level Security (RLS).

Replays your `supabase/migrations/*.sql` in memory (~1.3s median, zero Docker, zero DB credentials), seeds synthetic users (`user_a` / `org_1` vs `user_b` / `org_2`), runs live `SET LOCAL ROLE` probes, and **tests candidate SQL fixes inside a `SAVEPOINT`** before suggesting them.

## What It Checks (`v0.4.1`)

- **`RLS-001` (`CRITICAL`):** RLS disabled on an exposed table
- **`RLS-002` (`HIGH`):** `SECURITY DEFINER` function/procedure missing `SET search_path`
- **`RLS-003` (`CRITICAL`):** Unauthenticated `anon` `SELECT` leak
- **`RLS-004` (`CRITICAL`):** Cross-tenant `SELECT` leak
- **`RLS-005` (`CRITICAL`):** Cross-tenant `UPDATE` / `WITH CHECK` column-smuggling
- **`RLS-006` (`CRITICAL`):** Cross-tenant `INSERT` spoofing / `DELETE`
- **`RLS-007` (`HIGH`/`CRITICAL`):** Views lacking `security_invoker = true` (including nested outer views) & exposed materialized views
- **`RLS-008` (`HIGH`/`CRITICAL`):** Executable `SECURITY DEFINER` RPCs missing caller `auth.uid()` guards (with 1-hop `private.*` delegation tracing & active-policy safety)
- **`RLS-009` (`HIGH`/`CRITICAL`):** `storage.buckets` (`public = true`) & `storage.objects` cross-tenant read/insert/delete leaks
- **`RLS-010` (`CRITICAL`):** Policies trusting self-editable `user_metadata` / `raw_user_meta_data`
- **`RLS-011` (`HIGH`):** Self-row column escalation (policy-referenced columns mutable via own-row `UPDATE`)
- **`RLS-012` (`MEDIUM`, advisory):** RLS `initPlan` perf trap (unwrapped `auth.uid()`/`auth.jwt()` evaluated per row)

## Quickstart

```bash
# Run against ./supabase/migrations
npx rls-check-cli

# Output clean PR-ready Markdown
npx rls-check-cli --format markdown

# Lock down an Argus-style access contract (committed to git)
npx rls-check-cli contract --write
npx rls-check-cli contract --write --accept-existing

# Fail CI only on privilege widenings or new unaccepted findings
npx rls-check-cli diff --base rls.contract.json --format markdown

# Zero-credential live schema snapshot (metadata ONLY, never reads user rows)
npx rls-check-cli snapshot-sql > snapshot.sql
psql "$READONLY_METADATA_URL" -At -f snapshot.sql > schema.json
npx rls-check-cli diff --snapshot schema.json --base rls.contract.json

# Install Claude Code PostToolUse hook (auto-runs on SQL edits)
npx rls-check-cli init

# Emit OASIS SARIF v2.1.0 for GitHub Code Scanning
npx rls-check-cli --format sarif > rls.sarif
```

## MCP Server (Cursor / Claude Code / Windsurf)

Local `stdio` only (zero credentials, zero network):

```json
{
  "mcpServers": {
    "rls-check": {
      "command": "npx",
      "args": ["-y", "rls-check-cli", "mcp"]
    }
  }
}
```

Tools: `check_rls`, `diff_rls_contract`, `get_snapshot_sql`.

## 1-Click GitHub App

Install free on PRs (read-only contents, zero SQL stored, zero DB creds): https://github.com/apps/rls-check

## Optional `rls.toml`

```toml
anon_allowed = ["public_posts", "storage:public_avatars"]
ignore_tables = ["schema_migrations"]
fail_on = "high" # critical | high | medium
```

## Security Model & Invariants

- Purely in-memory PGlite WASM with `SET statement_timeout = '3000ms'` re-asserted before every migration and probe transaction.
- Partial replay is always explicit (`replayStatus: "partial"` + `failedMigrations`), never silent.
- `verifiedPatch` SQL is emitted **only** when proven inside a `SAVEPOINT` to block the exploit without breaking normal `own_row` access.
- See [INVARIANTS.md](INVARIANTS.md) for product & engineering guardrails.
