/**
 * Zero-credential, zero-row-data catalog snapshot adapter.
 * Users run SNAPSHOT_EXPORT_SQL inside their own CI/DBA boundary, pipe the JSON
 * output to `rls-check --snapshot schema.json`, and get the exact same PGlite
 * probes + rls.contract.json drift check without ever sharing DB credentials.
 */

export interface SnapshotSchema {
  version: 1;
  schemas?: string[];
  enums?: Array<{ schema: string; name: string; labels: string[] }>;
  tables?: Array<{
    schema: string;
    name: string;
    rlsEnabled: boolean;
    columns: Array<{ name: string; type: string; notNull: boolean; defaultExpr?: string | null }>;
    primaryKey?: string[];
  }>;
  foreignKeys?: Array<{
    schema: string;
    table: string;
    column: string;
    refSchema: string;
    refTable: string;
    refColumn: string;
  }>;
  policies?: Array<{
    schema: string;
    table: string;
    name: string;
    permissive: string;
    cmd: string;
    roles: string[];
    qual: string | null;
    withCheck: string | null;
  }>;
  views?: Array<{
    schema: string;
    name: string;
    kind: "v" | "m";
    definition: string;
    reloptions?: string[] | null;
    anonSelect?: boolean;
    authSelect?: boolean;
  }>;
  rpcs?: Array<{
    schema: string;
    name: string;
    definition: string;
    anonExec?: boolean;
    authExec?: boolean;
    args?: string;
    kind?: "f" | "p";
  }>;
  buckets?: Array<{ id: string; name: string; public: boolean }>;
  grants?: Array<{
    schema: string;
    table: string;
    anonSelect: boolean;
    authSelect: boolean;
    authInsert: boolean;
    authUpdate: boolean;
    authDelete: boolean;
  }>;
}

export const SNAPSHOT_EXPORT_SQL = `-- rls-check zero-row-data schema snapshot (metadata ONLY, never reads user rows)
SELECT jsonb_build_object(
  'version', 1,
  'schemas', COALESCE((
    SELECT jsonb_agg(n.nspname ORDER BY n.nspname)
    FROM pg_namespace n
    WHERE n.nspname NOT IN (
      'pg_catalog','information_schema','pg_toast','auth','storage','extensions',
      'cron','net','vault','realtime','supabase_migrations','graphql','graphql_public'
    ) AND n.nspname NOT LIKE 'pg_temp_%' AND n.nspname NOT LIKE 'pg_toast_temp_%'
  ), '[]'::jsonb),
  'enums', COALESCE((
    SELECT jsonb_agg(jsonb_build_object(
      'schema', n.nspname,
      'name', t.typname,
      'labels', (SELECT jsonb_agg(e.enumlabel ORDER BY e.enumsortorder) FROM pg_enum e WHERE e.enumtypid = t.oid)
    ) ORDER BY n.nspname, t.typname)
    FROM pg_type t
    JOIN pg_namespace n ON n.oid = t.typnamespace
    WHERE t.typtype = 'e'
      AND n.nspname NOT IN ('pg_catalog','information_schema','pg_toast','auth','storage','extensions')
  ), '[]'::jsonb),
  'tables', COALESCE((
    SELECT jsonb_agg(jsonb_build_object(
      'schema', n.nspname,
      'name', c.relname,
      'rlsEnabled', c.relrowsecurity,
      'columns', COALESCE((
        SELECT jsonb_agg(jsonb_build_object(
          'name', a.attname,
          'type', format_type(a.atttypid, a.atttypmod),
          'notNull', a.attnotnull,
          'defaultExpr', pg_get_expr(ad.adbin, ad.adrelid)
        ) ORDER BY a.attnum)
        FROM pg_attribute a
        LEFT JOIN pg_attrdef ad ON ad.adrelid = a.attrelid AND ad.adnum = a.attnum
        WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
      ), '[]'::jsonb),
      'primaryKey', COALESCE((
        SELECT jsonb_agg(a.attname ORDER BY u.ord)
        FROM pg_constraint con
        JOIN LATERAL unnest(con.conkey) WITH ORDINALITY AS u(attnum, ord) ON true
        JOIN pg_attribute a ON a.attrelid = con.conrelid AND a.attnum = u.attnum
        WHERE con.conrelid = c.oid AND con.contype = 'p'
      ), '[]'::jsonb)
    ) ORDER BY n.nspname, c.relname)
    FROM pg_class c
    JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE c.relkind IN ('r','p')
      AND n.nspname NOT IN (
        'pg_catalog','information_schema','pg_toast','auth','storage','extensions',
        'cron','net','vault','realtime','supabase_migrations','graphql','graphql_public'
      ) AND n.nspname NOT LIKE 'pg_temp_%' AND n.nspname NOT LIKE 'pg_toast_temp_%'
  ), '[]'::jsonb),
  'policies', COALESCE((
    SELECT jsonb_agg(jsonb_build_object(
      'schema', schemaname,
      'table', tablename,
      'name', policyname,
      'permissive', permissive,
      'cmd', cmd,
      'roles', roles,
      'qual', qual,
      'withCheck', with_check
    ) ORDER BY schemaname, tablename, policyname)
    FROM pg_policies
    WHERE schemaname NOT IN (
      'pg_catalog','information_schema','pg_toast','auth','extensions',
      'cron','net','vault','realtime','supabase_migrations','graphql','graphql_public'
    )
  ), '[]'::jsonb),
  'views', COALESCE((
    SELECT jsonb_agg(jsonb_build_object(
      'schema', n.nspname,
      'name', c.relname,
      'kind', c.relkind,
      'definition', pg_get_viewdef(c.oid, true),
      'reloptions', c.reloptions,
      'anonSelect', has_table_privilege('anon', c.oid, 'SELECT'),
      'authSelect', has_table_privilege('authenticated', c.oid, 'SELECT')
    ) ORDER BY n.nspname, c.relname)
    FROM pg_class c
    JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE c.relkind IN ('v','m')
      AND n.nspname NOT IN (
        'pg_catalog','information_schema','pg_toast','auth','storage','extensions',
        'cron','net','vault','realtime','supabase_migrations','graphql','graphql_public'
      )
  ), '[]'::jsonb),
  'rpcs', COALESCE((
    SELECT jsonb_agg(jsonb_build_object(
      'schema', n.nspname,
      'name', p.proname,
      'kind', p.prokind,
      'args', pg_get_function_identity_arguments(p.oid),
      'definition', pg_get_functiondef(p.oid),
      'anonExec', has_function_privilege('anon', p.oid, 'EXECUTE'),
      'authExec', has_function_privilege('authenticated', p.oid, 'EXECUTE')
    ) ORDER BY n.nspname, p.proname)
    FROM pg_proc p
    JOIN pg_namespace n ON n.oid = p.pronamespace
    WHERE p.prosecdef = true
      AND p.prokind IN ('f','p')
      AND p.prorettype NOT IN ('trigger'::regtype,'event_trigger'::regtype)
      AND n.nspname NOT IN (
        'pg_catalog','information_schema','pg_toast','auth','storage','extensions',
        'cron','net','vault','realtime','supabase_migrations','graphql','graphql_public'
      )
  ), '[]'::jsonb),
  'buckets', COALESCE((
    SELECT jsonb_agg(jsonb_build_object('id', id, 'name', name, 'public', public) ORDER BY id)
    FROM storage.buckets
  ), '[]'::jsonb),
  'grants', COALESCE((
    SELECT jsonb_agg(jsonb_build_object(
      'schema', n.nspname,
      'table', c.relname,
      'anonSelect', has_table_privilege('anon', c.oid, 'SELECT'),
      'authSelect', has_table_privilege('authenticated', c.oid, 'SELECT'),
      'authInsert', has_table_privilege('authenticated', c.oid, 'INSERT'),
      'authUpdate', has_table_privilege('authenticated', c.oid, 'UPDATE'),
      'authDelete', has_table_privilege('authenticated', c.oid, 'DELETE')
    ) ORDER BY n.nspname, c.relname)
    FROM pg_class c
    JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE c.relkind IN ('r','p')
      AND n.nspname NOT IN (
        'pg_catalog','information_schema','pg_toast','auth','storage','extensions',
        'cron','net','vault','realtime','supabase_migrations','graphql','graphql_public'
      )
  ), '[]'::jsonb)
)::text AS snapshot_json;
`;

function qIdent(id: string): string {
  return `"${id.replace(/"/g, '""')}"`;
}

function qLit(s: string): string {
  return `'${s.replace(/'/g, "''")}'`;
}

export function snapshotToMigrationSql(raw: SnapshotSchema): string {
  if (!raw || raw.version !== 1) {
    throw new Error(`Unsupported snapshot version (expected 1)`);
  }

  const lines: string[] = ["-- Generated by rls-check from zero-row-data schema snapshot"];

  for (const s of raw.schemas || []) {
    if (s !== "public") {
      lines.push(`CREATE SCHEMA IF NOT EXISTS ${qIdent(s)};`);
      lines.push(`GRANT USAGE ON SCHEMA ${qIdent(s)} TO anon, authenticated, service_role;`);
    }
  }

  for (const e of raw.enums || []) {
    const labels = e.labels.map(qLit).join(", ");
    lines.push(`DO $$ BEGIN CREATE TYPE ${qIdent(e.schema)}.${qIdent(e.name)} AS ENUM (${labels}); EXCEPTION WHEN duplicate_object THEN NULL; END $$;`);
  }

  for (const b of raw.buckets || []) {
    lines.push(
      `INSERT INTO storage.buckets (id, name, public) VALUES (${qLit(b.id)}, ${qLit(b.name)}, ${b.public ? "true" : "false"}) ON CONFLICT (id) DO NOTHING;`
    );
  }

  for (const t of raw.tables || []) {
    const colDefs = t.columns.map((c) => {
      const safeType = c.type.replace(/;/g, "").trim();
      const parts = [`  ${qIdent(c.name)} ${safeType}`];
      if (c.notNull) parts.push("NOT NULL");
      if (c.defaultExpr) parts.push(`DEFAULT ${c.defaultExpr.replace(/;/g, "").trim()}`);
      return parts.join(" ");
    });
    if (t.primaryKey && t.primaryKey.length > 0) {
      colDefs.push(`  PRIMARY KEY (${t.primaryKey.map(qIdent).join(", ")})`);
    }
    const ref = `${qIdent(t.schema)}.${qIdent(t.name)}`;
    lines.push(`CREATE TABLE IF NOT EXISTS ${ref} (\n${colDefs.join(",\n")}\n);`);
    if (t.rlsEnabled) {
      lines.push(`ALTER TABLE ${ref} ENABLE ROW LEVEL SECURITY;`);
    }
  }

  for (const g of raw.grants || []) {
    const ref = `${qIdent(g.schema)}.${qIdent(g.table)}`;
    lines.push(`REVOKE ALL ON TABLE ${ref} FROM anon, authenticated;`);
    if (g.anonSelect) lines.push(`GRANT SELECT ON TABLE ${ref} TO anon;`);
    const authPrivs: string[] = [];
    if (g.authSelect) authPrivs.push("SELECT");
    if (g.authInsert) authPrivs.push("INSERT");
    if (g.authUpdate) authPrivs.push("UPDATE");
    if (g.authDelete) authPrivs.push("DELETE");
    if (authPrivs.length > 0) {
      lines.push(`GRANT ${authPrivs.join(", ")} ON TABLE ${ref} TO authenticated;`);
    }
  }

  for (const fn of raw.rpcs || []) {
    if (fn.definition) {
      lines.push(fn.definition.trim().endsWith(";") ? fn.definition.trim() : `${fn.definition.trim()};`);
      const kind = fn.kind === "p" ? "PROCEDURE" : "FUNCTION";
      const sig = `${qIdent(fn.schema)}.${qIdent(fn.name)}(${fn.args || ""})`;
      lines.push(`REVOKE EXECUTE ON ${kind} ${sig} FROM PUBLIC, anon, authenticated;`);
      if (fn.anonExec) lines.push(`GRANT EXECUTE ON ${kind} ${sig} TO anon;`);
      if (fn.authExec) lines.push(`GRANT EXECUTE ON ${kind} ${sig} TO authenticated;`);
    }
  }

  for (const v of raw.views || []) {
    const ref = `${qIdent(v.schema)}.${qIdent(v.name)}`;
    const def = v.definition.trim().replace(/;+$/, "");
    if (v.kind === "m") {
      lines.push(`CREATE MATERIALIZED VIEW ${ref} AS ${def};`);
    } else {
      const safeOpts = (v.reloptions || []).filter((o) => /^[a-zA-Z_][a-zA-Z0-9_]*\s*=\s*[a-zA-Z0-9_.'-]+$/.test(o.trim()));
      const opts = safeOpts.length > 0 ? ` WITH (${safeOpts.join(", ")})` : "";
      lines.push(`CREATE OR REPLACE VIEW ${ref}${opts} AS ${def};`);
    }
    lines.push(`REVOKE SELECT ON ${ref} FROM anon, authenticated;`);
    if (v.anonSelect) lines.push(`GRANT SELECT ON ${ref} TO anon;`);
    if (v.authSelect) lines.push(`GRANT SELECT ON ${ref} TO authenticated;`);
  }

  for (const p of raw.policies || []) {
    const ref = `${qIdent(p.schema)}.${qIdent(p.table)}`;
    const mode = p.permissive.toUpperCase() === "RESTRICTIVE" ? "AS RESTRICTIVE" : "AS PERMISSIVE";
    const allowedCmds = new Set(["SELECT", "INSERT", "UPDATE", "DELETE", "ALL"]);
    const cmdUpper = p.cmd.toUpperCase();
    const safeCmd = allowedCmds.has(cmdUpper) ? cmdUpper : "ALL";
    const roles = p.roles.length > 0 ? p.roles.map((r) => (r.toLowerCase() === "public" ? "public" : qIdent(r))).join(", ") : "public";
    const clauses = [
      `CREATE POLICY ${qIdent(p.name)} ON ${ref}`,
      mode,
      `FOR ${safeCmd}`,
      `TO ${roles}`,
    ];
    if (p.qual) clauses.push(`USING (${p.qual.replace(/;/g, "")})`);
    if (p.withCheck) clauses.push(`WITH CHECK (${p.withCheck.replace(/;/g, "")})`);
    lines.push(clauses.join(" ") + ";");
  }

  return lines.join("\n\n") + "\n";
}
