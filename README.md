# rls-check

Sub-second **PGlite WASM** borrow checker for Postgres & Supabase Row-Level Security (RLS).

Replays your `supabase/migrations/*.sql` in-memory in ~1 second (zero Docker, zero network), seeds synthetic tenants (`user_a` / `org_1` vs `user_b` / `org_2`), and executes live `SET LOCAL ROLE` adversarial CRUD probes to catch leaks static linters miss:

- **`RLS-001` (`CRITICAL`):** RLS disabled on a `public` table
- **`RLS-002` (`HIGH`):** `SECURITY DEFINER` function missing `SET search_path`
- **`RLS-003` (`CRITICAL`):** `anon` role `SELECT` leak
- **`RLS-004` (`CRITICAL`):** Cross-tenant `SELECT` leak
- **`RLS-005` (`CRITICAL`):** Cross-tenant `UPDATE` / `WITH CHECK` column-smuggling
- **`RLS-006` (`CRITICAL`):** Cross-tenant `INSERT` spoofing / `DELETE`

## Quickstart

```bash
# Run against ./supabase/migrations
npx rls-check

# Install Claude Code PostToolUse hook (auto-runs on SQL edits)
npx rls-check init

# Emit OASIS SARIF v2.1.0 for GitHub Code Scanning
npx rls-check --format sarif > rls.sarif
```

## Optional `rls.toml`

```toml
anon_allowed = ["public_posts", "pricing_plans"]
ignore_tables = ["schema_migrations"]
fail_on = "high" # critical | high | medium
```
