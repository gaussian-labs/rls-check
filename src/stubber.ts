/**
 * Deterministic Supabase/Postgres bootstrap shims & SQL preprocessor for PGlite WASM.
 * Allows mature production Supabase migrations (using auth.uid(), auth.jwt(),
 * storage.objects, extensions.*, pg_net, pg_cron, publications, etc.) to replay
 * cleanly inside PGlite without crashing.
 */

export const SUPABASE_BOOTSTRAP_SQL = `
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    CREATE ROLE anon NOLOGIN NOINHERIT;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    CREATE ROLE authenticated NOLOGIN NOINHERIT;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'service_role') THEN
    CREATE ROLE service_role NOLOGIN NOINHERIT BYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'supabase_admin') THEN
    CREATE ROLE supabase_admin NOLOGIN NOINHERIT;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'supabase_auth_admin') THEN
    CREATE ROLE supabase_auth_admin NOLOGIN NOINHERIT;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'supabase_storage_admin') THEN
    CREATE ROLE supabase_storage_admin NOLOGIN NOINHERIT;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dashboard_user') THEN
    CREATE ROLE dashboard_user NOLOGIN NOINHERIT;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticator') THEN
    CREATE ROLE authenticator NOLOGIN NOINHERIT;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pgbouncer') THEN
    CREATE ROLE pgbouncer NOLOGIN NOINHERIT;
  END IF;
END
$$;

GRANT USAGE ON SCHEMA public TO anon, authenticated, service_role;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON TABLES TO anon, authenticated, service_role;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON SEQUENCES TO anon, authenticated, service_role;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON FUNCTIONS TO anon, authenticated, service_role;

CREATE SCHEMA IF NOT EXISTS extensions;
GRANT USAGE ON SCHEMA extensions TO anon, authenticated, service_role;

CREATE EXTENSION IF NOT EXISTS "uuid-ossp" WITH SCHEMA extensions;
CREATE EXTENSION IF NOT EXISTS "pgcrypto" WITH SCHEMA extensions;

CREATE OR REPLACE FUNCTION public.uuid_generate_v4()
RETURNS uuid
LANGUAGE sql
VOLATILE
AS $$
  SELECT gen_random_uuid();
$$;

CREATE OR REPLACE FUNCTION extensions.moddatetime()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION public.moddatetime()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  RETURN NEW;
END;
$$;

CREATE SCHEMA IF NOT EXISTS cron;
CREATE OR REPLACE FUNCTION cron.schedule(job_name text, schedule text, command text)
RETURNS bigint
LANGUAGE sql
AS $$
  SELECT 1::bigint;
$$;
CREATE OR REPLACE FUNCTION cron.unschedule(job_name text)
RETURNS boolean
LANGUAGE sql
AS $$
  SELECT true;
$$;

CREATE SCHEMA IF NOT EXISTS net;
CREATE SCHEMA IF NOT EXISTS vault;
CREATE SCHEMA IF NOT EXISTS realtime;
CREATE SCHEMA IF NOT EXISTS pgmq;
CREATE SCHEMA IF NOT EXISTS supabase_functions;
GRANT USAGE ON SCHEMA realtime TO anon, authenticated, service_role;

CREATE SCHEMA IF NOT EXISTS auth;
GRANT USAGE ON SCHEMA auth TO anon, authenticated, service_role;

CREATE TABLE IF NOT EXISTS auth.users (
  id uuid PRIMARY KEY,
  email text,
  raw_user_meta_data jsonb DEFAULT '{}'::jsonb,
  raw_app_meta_data jsonb DEFAULT '{}'::jsonb,
  created_at timestamptz DEFAULT now()
);

CREATE OR REPLACE FUNCTION auth.jwt()
RETURNS jsonb
LANGUAGE sql
STABLE
AS $$
  SELECT COALESCE(NULLIF(current_setting('request.jwt.claims', true), ''), '{}')::jsonb;
$$;

CREATE OR REPLACE FUNCTION auth.uid()
RETURNS uuid
LANGUAGE sql
STABLE
AS $$
  SELECT NULLIF(auth.jwt() ->> 'sub', '')::uuid;
$$;

CREATE OR REPLACE FUNCTION auth.role()
RETURNS text
LANGUAGE sql
STABLE
AS $$
  SELECT COALESCE(NULLIF(auth.jwt() ->> 'role', ''), current_user::text);
$$;

CREATE OR REPLACE FUNCTION auth.email()
RETURNS text
LANGUAGE sql
STABLE
AS $$
  SELECT NULLIF(auth.jwt() ->> 'email', '');
$$;

GRANT EXECUTE ON FUNCTION auth.jwt() TO anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION auth.uid() TO anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION auth.role() TO anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION auth.email() TO anon, authenticated, service_role;

CREATE SCHEMA IF NOT EXISTS storage;
GRANT USAGE ON SCHEMA storage TO anon, authenticated, service_role;

CREATE TABLE IF NOT EXISTS storage.buckets (
  id text PRIMARY KEY,
  name text NOT NULL,
  owner uuid,
  owner_id text,
  public boolean DEFAULT false,
  file_size_limit bigint,
  allowed_mime_types text[],
  created_at timestamptz DEFAULT now(),
  updated_at timestamptz DEFAULT now()
);

CREATE TABLE IF NOT EXISTS storage.objects (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  bucket_id text REFERENCES storage.buckets(id),
  name text,
  owner uuid,
  owner_id text,
  metadata jsonb DEFAULT '{}'::jsonb,
  path_tokens text[] GENERATED ALWAYS AS (string_to_array(name, '/')) STORED,
  version text,
  user_metadata jsonb DEFAULT '{}'::jsonb,
  created_at timestamptz DEFAULT now(),
  updated_at timestamptz DEFAULT now(),
  last_accessed_at timestamptz DEFAULT now()
);

ALTER TABLE storage.buckets ENABLE ROW LEVEL SECURITY;
ALTER TABLE storage.objects ENABLE ROW LEVEL SECURITY;
GRANT SELECT ON storage.buckets TO anon, authenticated;
GRANT ALL ON storage.buckets TO service_role;
GRANT ALL ON storage.objects TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION storage.foldername(name text)
RETURNS text[]
LANGUAGE sql
IMMUTABLE
AS $$
  SELECT string_to_array(regexp_replace(name, '/[^/]+$', ''), '/');
$$;

CREATE OR REPLACE FUNCTION storage.filename(name text)
RETURNS text
LANGUAGE sql
IMMUTABLE
AS $$
  SELECT regexp_replace(name, '^.*/', '');
$$;

CREATE OR REPLACE FUNCTION storage.extension(name text)
RETURNS text
LANGUAGE sql
IMMUTABLE
AS $$
  SELECT CASE WHEN position('.' in storage.filename(name)) > 0
    THEN regexp_replace(storage.filename(name), '^.*\.', '')
    ELSE ''
  END;
$$;

GRANT EXECUTE ON FUNCTION storage.foldername(text) TO anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION storage.filename(text) TO anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION storage.extension(text) TO anon, authenticated, service_role;
`;

/**
 * Split SQL into top-level semicolon-terminated statements respecting
 * single quotes, escape strings, comments, and balanced dollar-quoted bodies ($$...$$).
 */
function splitSqlStatements(rawSql: string): string[] {
  const stmts: string[] = [];
  let start = 0;
  let i = 0;
  const n = rawSql.length;

  while (i < n) {
    const ch = rawSql[i];
    const next = i + 1 < n ? rawSql[i + 1] : "";

    if (ch === "-" && next === "-") {
      while (i < n && rawSql[i] !== "\n") i++;
      continue;
    }
    if (ch === "/" && next === "*") {
      let depth = 1;
      i += 2;
      while (i < n && depth > 0) {
        if (rawSql[i] === "/" && rawSql[i + 1] === "*") {
          depth++;
          i += 2;
        } else if (rawSql[i] === "*" && rawSql[i + 1] === "/") {
          depth--;
          i += 2;
        } else {
          i++;
        }
      }
      continue;
    }
    if ((ch === "E" || ch === "e") && next === "'") {
      i += 2;
      while (i < n) {
        if (rawSql[i] === "\\") i += 2;
        else if (rawSql[i] === "'" && rawSql[i + 1] === "'") i += 2;
        else if (rawSql[i] === "'") {
          i++;
          break;
        } else i++;
      }
      continue;
    }
    if (ch === "'") {
      i++;
      while (i < n) {
        if (rawSql[i] === "'" && rawSql[i + 1] === "'") i += 2;
        else if (rawSql[i] === "'") {
          i++;
          break;
        } else i++;
      }
      continue;
    }
    if (ch === "$") {
      let j = i + 1;
      while (j < n && /[a-zA-Z_0-9]/.test(rawSql[j])) j++;
      if (j < n && rawSql[j] === "$") {
        const tag = rawSql.slice(i, j + 1);
        const endIdx = rawSql.indexOf(tag, j + 1);
        if (endIdx >= 0) {
          i = endIdx + tag.length;
          continue;
        }
      }
    }
    if (ch === ";") {
      stmts.push(rawSql.slice(start, i + 1));
      start = i + 1;
    }
    i++;
  }
  if (start < n) stmts.push(rawSql.slice(start));
  return stmts;
}

const LEADING_TRIVIA = "(?:\\s|--[^\\n]*\\n|/\\*[\\s\\S]*?\\*/)*";

const UNSUPPORTED_EXT_STMT_RE = new RegExp(
  `^${LEADING_TRIVIA}CREATE\\s+EXTENSION\\s+(?:IF\\s+NOT\\s+EXISTS\\s+)?["']?(pg_net|pg_cron|pgsodium|supautils|pg_graphql|wrappers|supabase_vault|http|pg_stat_statements|moddatetime|postgis|pgrouting|pgjwt|pgmq|pgtap|plpgsql_check|hypopg|pgaudit|pg_repack|timescaledb|pg_partman|pg_hashids|dbdev|rum)["']?`,
  "i"
);

const PUBLICATION_STMT_RE = new RegExp(
  `^${LEADING_TRIVIA}(?:CREATE|ALTER|DROP)\\s+PUBLICATION\\b`,
  "i"
);

const CRON_SCHEDULE_STMT_RE = new RegExp(
  `^${LEADING_TRIVIA}(?:SELECT|PERFORM)\\s+cron\\.schedule\\s*\\(`,
  "i"
);

const NET_HTTP_STMT_RE = new RegExp(
  `^${LEADING_TRIVIA}(?:SELECT|PERFORM)\\s+net\\.http_(?:get|post)\\s*\\(`,
  "i"
);

const PGVECTOR_EXT_STMT_RE = new RegExp(
  `^(${LEADING_TRIVIA}CREATE\\s+EXTENSION\\s+(?:IF\\s+NOT\\s+EXISTS\\s+)?["']?)pgvector(["']?)`,
  "i"
);

const INDEX_CONCURRENTLY_STMT_RE = new RegExp(
  `^(${LEADING_TRIVIA}(?:CREATE\\s+(?:UNIQUE\\s+)?|DROP\\s+)INDEX)\\s+CONCURRENTLY\\s+`,
  "i"
);

export function preprocessMigrationSQL(rawSql: string): { sql: string; warnings: string[] } {
  const warnings: string[] = [];
  const cleaned = rawSql.replace(/^\uFEFF/, "");
  const out = splitSqlStatements(cleaned).map((stmt) => {
    const extMatch = stmt.match(UNSUPPORTED_EXT_STMT_RE);
    if (extMatch) {
      warnings.push(`Stubbed unsupported PGlite extension '${extMatch[1]}'`);
      return `-- [rls-check stubbed] ${stmt.replace(/\r?\n/g, " ")}`;
    }
    if (PUBLICATION_STMT_RE.test(stmt)) {
      warnings.push("Stubbed PUBLICATION statement for local PGlite replay");
      return `-- [rls-check stubbed] ${stmt.replace(/\r?\n/g, " ")}`;
    }
    if (/\b(?:CREATE|ALTER|DROP)\s+PUBLICATION\b/i.test(stmt) && /\bsupabase_realtime\b/i.test(stmt)) {
      warnings.push("Stubbed supabase_realtime PUBLICATION block for local PGlite replay");
      return `-- [rls-check stubbed] ${stmt.replace(/\r?\n/g, " ")}`;
    }
    if (CRON_SCHEDULE_STMT_RE.test(stmt)) {
      warnings.push("Stubbed cron.schedule() call for local replay");
      return `-- [rls-check stubbed] ${stmt.replace(/\r?\n/g, " ")}`;
    }
    if (NET_HTTP_STMT_RE.test(stmt)) {
      warnings.push("Stubbed net.http_*() call for local replay");
      return `-- [rls-check stubbed] ${stmt.replace(/\r?\n/g, " ")}`;
    }
    if (PGVECTOR_EXT_STMT_RE.test(stmt)) {
      return stmt.replace(PGVECTOR_EXT_STMT_RE, "$1vector$2");
    }
    if (INDEX_CONCURRENTLY_STMT_RE.test(stmt)) {
      return stmt.replace(INDEX_CONCURRENTLY_STMT_RE, "$1 ");
    }
    return stmt;
  });

  return { sql: out.join(""), warnings };
}
