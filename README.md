# rls-check

Catch Postgres & Supabase Row-Level Security (RLS) leaks before they merge.

**[Install 1-Click GitHub App (Free)](https://github.com/apps/rls-check)** · **[Live Landing Page](https://rls-check-app-135010851380.us-central1.run.app)** · **[npm `rls-check-cli`](https://www.npmjs.com/package/rls-check-cli)**

Runs real Postgres in memory (no Docker, no database password, zero SQL stored). It replays your migrations in about a second, tests whether a logged-out visitor or another customer can read, edit, or delete data they shouldn't, and **tests its own SQL fix against your schema** before suggesting it.

---

## Quickstart (1 command)

```bash
npx rls-check-cli
```

Findings are always sorted **`CRITICAL` → `HIGH` → `MEDIUM`** so real leaks appear at the top.

---

## Connect via MCP (ChatGPT, Claude, Cursor, Windsurf)

**Web Connectors (ChatGPT & Claude.ai — zero install):**
```
https://rls-check-app-135010851380.us-central1.run.app/mcp
```

**Local `stdio` (Cursor / Claude Code / Windsurf):**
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

Tools: `check_rls_sql` / `check_rls`, `check_rls_snapshot`, `diff_rls_contract`, `get_snapshot_sql`.

---

## What It Checks (`v0.4.2`)

- **`RLS-001` (`CRITICAL`):** RLS disabled on an exposed table
- **`RLS-002` (`HIGH`):** `SECURITY DEFINER` function missing `SET search_path`
- **`RLS-003` (`CRITICAL`):** Logged-out (`anon`) `SELECT` leak
- **`RLS-004` (`CRITICAL`):** Cross-tenant `SELECT` leak
- **`RLS-005` (`CRITICAL`):** Cross-tenant `UPDATE` / ownership reassignment
- **`RLS-006` (`CRITICAL`):** Cross-tenant `INSERT` spoofing / `DELETE`
- **`RLS-007` (`HIGH`/`CRITICAL`):** Views without `security_invoker = true` & exposed materialized views
- **`RLS-008` (`HIGH`/`CRITICAL`):** Privileged `SECURITY DEFINER` RPCs missing caller auth checks (follows helper delegation)
- **`RLS-009` (`HIGH`/`CRITICAL`):** Public Storage buckets & cross-tenant `storage.objects` leaks
- **`RLS-010` (`CRITICAL`):** Policies trusting self-editable `user_metadata` instead of `app_metadata`
- **`RLS-011` (`HIGH`):** Self-row escalation (policy-referenced columns mutable via own-row `UPDATE`)
- **`RLS-012` (`MEDIUM`, advisory):** Slow row-by-row auth checks (suggests `(select auth.uid())`)

---

## Advanced (CI, Baseline Contracts, Live Drift)

```bash
# Commit a baseline contract so PRs only fail on NEW leaks
npx rls-check-cli contract --write
npx rls-check-cli diff --base rls.contract.json --format markdown

# Check live dashboard drift without sharing DB credentials (metadata only, zero user rows read)
npx rls-check-cli snapshot-sql > snapshot.sql
psql "$READONLY_METADATA_URL" -At -f snapshot.sql > schema.json
npx rls-check-cli diff --snapshot schema.json --base rls.contract.json

# Install Claude Code hook (auto-runs on SQL edits)
npx rls-check-cli init

# PR-ready Markdown or GitHub Code Scanning SARIF
npx rls-check-cli --format markdown
npx rls-check-cli --format sarif > rls.sarif
```

## Optional `rls.toml`

```toml
anon_allowed = ["public_posts", "storage:public_avatars"]
ignore_tables = ["schema_migrations"]
fail_on = "high" # critical | high | medium
```

## Security Model

- Purely in-memory PGlite WASM (`SET statement_timeout = '3000ms'` re-asserted before every migration and probe).
- Partial replay is always explicit (`replayStatus: "partial"`), never silent.
- Suggested SQL fixes are emitted **only** after passing a throwaway transaction test proving the leak is closed without breaking normal own-row access.
- See [INVARIANTS.md](INVARIANTS.md) for product & engineering guardrails.
