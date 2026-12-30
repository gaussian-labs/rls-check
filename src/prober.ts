import { readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { PGlite } from "@electric-sql/pglite";
import { btree_gist } from "@electric-sql/pglite/contrib/btree_gist";
import { citext } from "@electric-sql/pglite/contrib/citext";
import { hstore } from "@electric-sql/pglite/contrib/hstore";
import { ltree } from "@electric-sql/pglite/contrib/ltree";
import { pg_trgm } from "@electric-sql/pglite/contrib/pg_trgm";
import { pgcrypto } from "@electric-sql/pglite/contrib/pgcrypto";
import { unaccent } from "@electric-sql/pglite/contrib/unaccent";
import { uuid_ossp } from "@electric-sql/pglite/contrib/uuid_ossp";
import { vector } from "@electric-sql/pglite/vector";
import {
  normalizeContract,
  type AccessContract,
  type AccessLevel,
  type RpcContract,
  type StorageBucketContract,
  type TableContract,
  type ViewContract,
} from "./contract.js";
import { verifyPatchInSavepoint, verifyRoleCheckAfterPatch } from "./patcher.js";
import { preprocessMigrationSQL, SUPABASE_BOOTSTRAP_SQL } from "./stubber.js";

export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";

export type FindingCategory = "security" | "performance";

export interface MigrationFile {
  rel: string;
  content: string;
}

export interface FailedMigration {
  file: string;
  error: string;
}

export interface RlsFinding {
  ruleId: string;
  severity: Severity;
  category?: FindingCategory;
  table: string;
  file: string;
  line: number;
  title: string;
  counterexample: string;
  help: string;
  verifiedPatch?: string;
}

export interface ProbeReport {
  elapsedMs: number;
  migrationsLoaded: number;
  replayStatus: "complete" | "partial";
  failedMigrations: FailedMigration[];
  tablesChecked: number;
  probesRun: number;
  warnings: string[];
  findings: RlsFinding[];
  contract: AccessContract;
}

export const USER_A_ID = "11111111-1111-1111-1111-111111111111";
export const USER_B_ID = "22222222-2222-2222-2222-222222222222";
export const ORG_A_ID = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
export const ORG_B_ID = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";

const MAX_MIGRATION_FILES = 500;
const MAX_TOTAL_BYTES = 10 * 1024 * 1024;
const STATEMENT_TIMEOUT_SQL = "SET statement_timeout = '3000ms';";

const SYSTEM_SCHEMA_FILTER = `
  n.nspname NOT IN (
    'pg_catalog', 'information_schema', 'pg_toast',
    'auth', 'storage', 'extensions', 'cron', 'net', 'vault',
    'realtime', 'supabase_migrations', 'graphql', 'graphql_public'
  )
  AND n.nspname NOT LIKE 'pg_temp_%'
  AND n.nspname NOT LIKE 'pg_toast_temp_%'
`;

interface SourceLoc {
  file: string;
  line: number;
}

interface ColInfo {
  name: string;
  dataType: string;
  udtName: string;
  formattedType: string;
  isNullable: boolean;
  hasDefault: boolean;
  isIdentity: boolean;
  authCanUpdate: boolean;
}

interface FkInfo {
  col: string;
  refKey: string;
  refCol: string;
}

interface TableMeta {
  oid: number;
  schema: string;
  name: string;
  key: string;
  ref: string;
  relrowsecurity: boolean;
  anon_sel: boolean;
  auth_sel: boolean;
  auth_ins: boolean;
  auth_upd: boolean;
  auth_del: boolean;
}

/**
 * Linear Postgres lexer that strips line comments (--), nested block comments,
 * single-quoted strings ('...'), escape strings (E'...'), and dollar-quoted strings ($tag$...$tag$).
 */
export function stripPgCommentsAndStrings(src: string): string {
  const out: string[] = [];
  let i = 0;
  const n = src.length;

  while (i < n) {
    const ch = src[i];
    const next = i + 1 < n ? src[i + 1] : "";

    if (ch === "-" && next === "-") {
      while (i < n && src[i] !== "\n") i++;
      out.push(" ");
      continue;
    }

    if (ch === "/" && next === "*") {
      let depth = 1;
      i += 2;
      while (i < n && depth > 0) {
        if (src[i] === "/" && src[i + 1] === "*") {
          depth++;
          i += 2;
        } else if (src[i] === "*" && src[i + 1] === "/") {
          depth--;
          i += 2;
        } else {
          i++;
        }
      }
      out.push(" ");
      continue;
    }

    if ((ch === "E" || ch === "e") && next === "'") {
      i += 2;
      while (i < n) {
        if (src[i] === "\\") i += 2;
        else if (src[i] === "'" && src[i + 1] === "'") i += 2;
        else if (src[i] === "'") {
          i++;
          break;
        } else i++;
      }
      out.push(" ");
      continue;
    }

    if (ch === "'") {
      i++;
      while (i < n) {
        if (src[i] === "'" && src[i + 1] === "'") i += 2;
        else if (src[i] === "'") {
          i++;
          break;
        } else i++;
      }
      out.push(" ");
      continue;
    }

    if (ch === "$") {
      let j = i + 1;
      while (j < n && /[a-zA-Z_0-9]/.test(src[j])) j++;
      if (j < n && src[j] === "$") {
        const tag = src.slice(i, j + 1);
        const endIdx = src.indexOf(tag, j + 1);
        if (endIdx >= 0) {
          i = endIdx + tag.length;
          out.push(" ");
          continue;
        }
      }
    }

    out.push(ch);
    i++;
  }

  return out.join("");
}

function quoteIdent(id: string): string {
  return `"${id.replace(/"/g, '""')}"`;
}

function schemaKey(schema: string, name: string): string {
  return `${schema}.${name}`;
}

function tableRef(schema: string, name: string): string {
  return `${quoteIdent(schema)}.${quoteIdent(name)}`;
}

function hasCallerAuthGuard(prosrc: string): boolean {
  const cleaned = stripPgCommentsAndStrings(prosrc);
  const hasAuthExpr =
    /(?:=|<>|!=|\bIS\s+(?:NOT\s+)?NULL\b|\bIN\s*\(|\bIF\b|\bWHERE\b|\bWHEN\b|\bCASE\b|\bASSERT\b|\bCOALESCE\b)[\s\S]{0,80}\bauth\.(?:uid|role|jwt)\s*\(|\bauth\.(?:uid|role|jwt)\s*\([^)]*\)\s*(?:=|<>|!=|\bIS\s+(?:NOT\s+)?NULL\b|\bIN\s*\(|->|->>)/i.test(
      cleaned
    );
  const hasJwtClaimSetting =
    /\brequest\.jwt\.claims?\b|\brequest\.jwt\.claim\./i.test(prosrc) && /current_setting\s*\(/i.test(cleaned);
  return hasAuthExpr || hasJwtClaimSetting;
}

function normalizeMigrationRel(rel: string): string {
  const norm = rel.replace(/\\/g, "/").trim();
  if (!norm || norm.startsWith("/") || /^[a-zA-Z]:/.test(norm)) {
    throw new Error(`Invalid migration file path (absolute paths rejected): ${rel}`);
  }
  const parts = norm.split("/");
  if (parts.some((p) => p === ".." || p === "")) {
    throw new Error(`Invalid migration file path (traversal rejected): ${rel}`);
  }
  return parts.join("/");
}

function parseQualifiedName(rawSchema: string | undefined, rawName: string): string {
  const s = (rawSchema || "public").replace(/["']/g, "").toLowerCase();
  const n = rawName.replace(/["']/g, "").toLowerCase();
  return `${s}.${n}`;
}

function indexSqlLocations(files: MigrationFile[]) {
  const tableLocs = new Map<string, SourceLoc>();
  const viewLocs = new Map<string, SourceLoc>();
  const funcLocs = new Map<string, SourceLoc>();
  const policyLocs = new Map<string, SourceLoc>();

  for (const f of files) {
    const lines = f.content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const tblMatch = line.match(
        /CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:(["']?[a-zA-Z0-9_]+["']?)\.)?(["']?[a-zA-Z0-9_]+["']?)/i
      );
      if (tblMatch) {
        const key = parseQualifiedName(tblMatch[1], tblMatch[2]);
        tableLocs.set(key, { file: f.rel, line: i + 1 });
      }
      const viewMatch = line.match(
        /CREATE\s+(?:OR\s+REPLACE\s+)?(?:MATERIALIZED\s+)?VIEW\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:(["']?[a-zA-Z0-9_]+["']?)\.)?(["']?[a-zA-Z0-9_]+["']?)/i
      );
      if (viewMatch) {
        const key = parseQualifiedName(viewMatch[1], viewMatch[2]);
        viewLocs.set(key, { file: f.rel, line: i + 1 });
      }
      const fnMatch = line.match(
        /CREATE\s+(?:OR\s+REPLACE\s+)?(?:FUNCTION|PROCEDURE)\s+(?:(["']?[a-zA-Z0-9_]+["']?)\.)?(["']?[a-zA-Z0-9_]+["']?)\s*\(([^)]*)\)?/i
      );
      if (fnMatch) {
        const key = parseQualifiedName(fnMatch[1], fnMatch[2]);
        const rawArgs = (fnMatch[3] || "").replace(/\s+/g, " ").trim().toLowerCase();
        if (rawArgs) {
          funcLocs.set(`${key}(${rawArgs})`, { file: f.rel, line: i + 1 });
        }
        if (!funcLocs.has(key)) {
          funcLocs.set(key, { file: f.rel, line: i + 1 });
        }
      }
      const polMatch = line.match(
        /CREATE\s+POLICY\s+["']?([^"'\s]+)["']?\s+ON\s+(?:(["']?[a-zA-Z0-9_]+["']?)\.)?(["']?[a-zA-Z0-9_]+["']?)/i
      );
      if (polMatch) {
        const key = parseQualifiedName(polMatch[2], polMatch[3]);
        if (!policyLocs.has(key)) {
          policyLocs.set(key, { file: f.rel, line: i + 1 });
        }
      }
      const bucketMatch = line.match(/INSERT\s+INTO\s+storage\.buckets\b[^;]*VALUES\s*\(\s*'([^']+)'/i);
      if (bucketMatch) {
        policyLocs.set(`storage:${bucketMatch[1].toLowerCase()}`, { file: f.rel, line: i + 1 });
      }
    }
  }
  return { tableLocs, viewLocs, funcLocs, policyLocs };
}

function isUserCol(name: string): boolean {
  return /^(user_id|owner_id|author_id|created_by|member_id|account_id)$/i.test(name);
}

function isOrgCol(name: string): boolean {
  return /^(org_id|organization_id|tenant_id|workspace_id|team_id)$/i.test(name);
}

function extractIdentifiers(sql: string): Set<string> {
  const cleaned = stripPgCommentsAndStrings(sql);
  const ids = new Set<string>();
  const matches = cleaned.match(/[a-z_][a-z0-9_]*/gi);
  if (matches) {
    for (const m of matches) {
      ids.add(m.toLowerCase());
    }
  }
  return ids;
}

function synthAlternateValue(col: ColInfo, enumMap: Map<string, string[]>): unknown | undefined {
  const udt = col.udtName.toLowerCase();
  const dt = col.dataType.toLowerCase();
  const enumVals = enumMap.get(udt);
  if (enumVals && enumVals.length >= 2) {
    return enumVals[1];
  }
  if (udt === "bool" || dt === "boolean") return true;
  if (udt === "int2" || udt === "int4" || udt === "int8" || dt === "integer" || dt === "bigint" || dt === "smallint") {
    return 9999;
  }
  if (udt === "numeric" || udt === "float4" || udt === "float8" || dt === "numeric" || dt === "double precision" || dt === "real") {
    return 9999.5;
  }
  if (udt === "uuid") return USER_B_ID;
  if (udt === "text" || udt === "varchar" || udt === "bpchar" || dt === "text" || dt.includes("character")) {
    return "admin";
  }
  if (udt === "jsonb" || udt === "json") return JSON.stringify({ role: "admin" });
  return undefined;
}

function synthValue(
  col: ColInfo,
  userId: string,
  orgId: string,
  seededPks: Map<string, { a: string; b: string }>,
  fks: FkInfo[],
  enums: Map<string, string[]>,
  tenant: "a" | "b",
  seedTag: string
): unknown {
  const fk = fks.find((f) => f.col === col.name);
  if (fk) {
    const parent = seededPks.get(fk.refKey);
    if (parent) {
      return tenant === "a" ? parent.a : parent.b;
    }
  }
  if (isUserCol(col.name)) return userId;
  if (isOrgCol(col.name)) return orgId;

  const udt = col.udtName.toLowerCase();
  const dt = col.dataType.toLowerCase();

  const enumVals = enums.get(udt);
  if (enumVals && enumVals.length > 0) {
    // Avoid granting synthetic test users elevated RBAC enum values (prevents admin-seeding FPs)
    const safeEnum = enumVals.find((v) => !/^(admin|superadmin|super_admin|owner|staff|moderator|root)$/i.test(v));
    return safeEnum ?? enumVals[0];
  }
  if (udt.startsWith("_")) {
    return "{}";
  }
  if (udt === "vector") {
    const dimMatch = col.formattedType.match(/vector\((\d+)\)/i);
    const dim = dimMatch ? Math.min(Number(dimMatch[1]), 4096) : 3;
    return `[${new Array(dim).fill(0).join(",")}]`;
  }
  if (udt === "uuid") {
    if (col.name.toLowerCase() === "id") {
      return tenant === "a"
        ? "aaaaaaaa-0000-0000-0000-" + seedTag.slice(0, 12).padStart(12, "0")
        : "bbbbbbbb-0000-0000-0000-" + seedTag.slice(0, 12).padStart(12, "0");
    }
    return userId;
  }
  if (udt === "bool" || dt === "boolean") return false;
  if (udt === "int2" || udt === "int4" || udt === "int8" || dt === "integer" || dt === "bigint" || dt === "smallint") {
    if (col.name.toLowerCase() === "id") {
      const n = Number(seedTag);
      if (Number.isInteger(n) && n >= 900) return n;
    }
    return tenant === "a" ? 101 : 202;
  }
  if (udt === "numeric" || udt === "float4" || udt === "float8" || dt === "numeric" || dt === "double precision" || dt === "real") {
    return tenant === "a" ? 10.5 : 20.5;
  }
  if (udt === "jsonb" || udt === "json") return JSON.stringify({ tenant });
  if (dt.includes("timestamp") || udt.includes("timestamp")) return "2026-12-01T00:00:00Z";
  if (dt === "date") return "2026-12-01";
  if (dt.startsWith("time")) return "12:00:00";
  if (udt === "interval") return "1 hour";
  if (udt === "inet" || udt === "cidr") return "127.0.0.1";
  if (udt === "bytea") return Buffer.from([0]);
  if (udt === "tsvector") return "";
  if (/email/i.test(col.name)) return `${tenant}@example.com`;
  return `${col.name}_${tenant}_${seedTag}`;
}

function topoSortTables(tables: TableMeta[], fkMap: Map<string, FkInfo[]>): TableMeta[] {
  const byKey = new Map(tables.map((t) => [t.key, t]));
  const visited = new Set<string>();
  const visiting = new Set<string>();
  const ordered: TableMeta[] = [];

  function visit(t: TableMeta) {
    if (visited.has(t.key) || visiting.has(t.key)) return;
    visiting.add(t.key);
    for (const fk of fkMap.get(t.key) || []) {
      const parent = byKey.get(fk.refKey);
      if (parent && parent.key !== t.key) {
        visit(parent);
      }
    }
    visiting.delete(t.key);
    visited.add(t.key);
    ordered.push(t);
  }
  for (const t of tables) visit(t);
  return ordered;
}

async function execAsRole<T>(
  db: PGlite,
  role: "anon" | "authenticated",
  claims: Record<string, unknown> | null,
  fn: () => Promise<T>,
  preRoleSetup?: () => Promise<void>
): Promise<{ ok: true; value: T } | { ok: false; error: string }> {
  await db.exec(`BEGIN; ${STATEMENT_TIMEOUT_SQL}`);
  try {
    if (preRoleSetup) {
      await preRoleSetup();
    }
    await db.exec(`SET LOCAL ROLE ${role};`);
    if (claims) {
      await db.query(`SELECT set_config('request.jwt.claims', $1, true);`, [JSON.stringify(claims)]);
    } else {
      await db.query(`SELECT set_config('request.jwt.claims', '', true);`);
    }
    const value = await fn();
    await db.exec("ROLLBACK;");
    return { ok: true, value };
  } catch (err) {
    try {
      await db.exec("ROLLBACK;");
    } catch {
      // ignore rollback errors
    }
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  }
}

export async function runRlsCheckFromFiles(
  inputFiles: MigrationFile[],
  options: { anonAllowedTables?: string[]; ignoreTables?: string[] } = {}
): Promise<ProbeReport> {
  const t0 = performance.now();

  if (inputFiles.length > MAX_MIGRATION_FILES) {
    throw new Error(`Too many migration files (${inputFiles.length} > ${MAX_MIGRATION_FILES})`);
  }

  let totalBytes = 0;
  const sqlFiles: MigrationFile[] = inputFiles
    .map((f) => {
      const rel = normalizeMigrationRel(f.rel);
      totalBytes += Buffer.byteLength(f.content, "utf8");
      if (totalBytes > MAX_TOTAL_BYTES) {
        throw new Error(`Migration SQL exceeds max total size (${MAX_TOTAL_BYTES} bytes)`);
      }
      return { rel, content: f.content };
    })
    .sort((a, b) => a.rel.localeCompare(b.rel));

  const { tableLocs, viewLocs, funcLocs, policyLocs } = indexSqlLocations(sqlFiles);
  const warnings: string[] = [];
  const findings: RlsFinding[] = [];
  const failedMigrations: FailedMigration[] = [];
  const anonAllowed = new Set((options.anonAllowedTables || []).map((s) => s.toLowerCase()));
  const ignoredTables = new Set((options.ignoreTables || ["schema_migrations", "spatial_ref_sys"]).map((s) => s.toLowerCase()));

  const isAnonAllowedKey = (schema: string, name: string): boolean => {
    const lowName = name.toLowerCase();
    const full = `${schema.toLowerCase()}.${lowName}`;
    return anonAllowed.has(full) || (schema === "public" && anonAllowed.has(lowName));
  };

  const contractTables: Record<string, TableContract> = {};
  const contractViews: Record<string, ViewContract> = {};
  const contractRpcs: Record<string, RpcContract> = {};
  const contractStorage: Record<string, StorageBucketContract> = {};

  // Lazy-load optional heavy PGlite WASM contrib extensions only when referenced in SQL
  const allSql = sqlFiles.map((f) => f.content).join("\n");
  const extensions: Record<string, unknown> = {
    pgcrypto,
    uuid_ossp,
  };
  if (/\bbtree_gist\b/i.test(allSql)) extensions.btree_gist = btree_gist;
  // Strip SQL comments and string literals before matching extension names so comments cannot force WASM extension loads
  const extensionScanSql = stripPgCommentsAndStrings(allSql);
  if (/\bcitext\b/i.test(extensionScanSql)) extensions.citext = citext;
  if (/\bhstore\b/i.test(extensionScanSql)) extensions.hstore = hstore;
  if (/\bltree\b/i.test(extensionScanSql)) extensions.ltree = ltree;
  if (/\bpg_trgm\b|\bgin_trgm_ops\b|\bgist_trgm_ops\b/i.test(extensionScanSql)) extensions.pg_trgm = pg_trgm;
  if (/\bunaccent\b/i.test(extensionScanSql)) extensions.unaccent = unaccent;
  const needsVector = /\bpgvector\b|\bvector\s*\(|\bextensions\.vector\b/i.test(extensionScanSql);
  if (needsVector) extensions.vector = vector;

  const db = new PGlite({ extensions: extensions as never });
  let probesRun = 0;

  try {
    await db.exec(STATEMENT_TIMEOUT_SQL);
    await db.exec(SUPABASE_BOOTSTRAP_SQL);
    if (needsVector) {
      await db.exec("CREATE EXTENSION IF NOT EXISTS vector;");
    }
    await db.query(
      `INSERT INTO auth.users (id, email, raw_app_meta_data) VALUES ($1, 'user_a@example.com', $2::jsonb), ($3, 'user_b@example.com', $4::jsonb);`,
      [USER_A_ID, JSON.stringify({ org_id: ORG_A_ID }), USER_B_ID, JSON.stringify({ org_id: ORG_B_ID })]
    );

    // Explicit partial replay: catch failing migrations without hiding them
    for (const f of sqlFiles) {
      await db.exec(STATEMENT_TIMEOUT_SQL);
      const pre = preprocessMigrationSQL(f.content);
      warnings.push(...pre.warnings);
      // Neutralize attempts by untrusted migration SQL to disable or reset statement_timeout
      const safeMigrationSql = pre.sql.replace(
        /\b(?:SET(?:\s+LOCAL|\s+SESSION)?\s+statement_timeout\s*(?:=|TO)\s*[^;]+|RESET\s+(?:statement_timeout|ALL))\b/gi,
        "SELECT 1 /* neutralized timeout override */"
      );
      try {
        await db.exec(safeMigrationSql);
      } catch (err) {
        const msg = (err instanceof Error ? err.message : String(err)).split("\n")[0];
        failedMigrations.push({ file: f.rel, error: msg });
        warnings.push(`Migration failed during replay (partial mode): ${f.rel} — ${msg}`);
        try {
          await db.exec("ROLLBACK;");
        } catch {
          // ignore if no open transaction
        }
      }
    }
    await db.exec(STATEMENT_TIMEOUT_SQL);

    const replayStatus: "complete" | "partial" = failedMigrations.length === 0 ? "complete" : "partial";
    const RLS011_IGNORED_IDS = new Set([
      "auth",
      "uid",
      "jwt",
      "role",
      "email",
      "public",
      "storage",
      "objects",
      "select",
      "from",
      "where",
      "exists",
      "and",
      "or",
      "not",
      "in",
      "is",
      "null",
      "true",
      "false",
      "text",
      "type",
      "payload",
      "current_setting",
      "raw_app_meta_data",
      "raw_user_meta_data",
      "app_metadata",
      "user_metadata",
      "auth_uid",
      "coalesce",
      "nullif",
    ]);
    const isNonExposedSchema = (nspname: string): boolean => {
      const s = nspname.toLowerCase();
      return s === "private" || s.endsWith("_private") || s.startsWith("private_");
    };
    const hasCapabilityTokenParam = (args: string): boolean =>
      /\b(?:p_)?(?:[a-z0-9_]*_)?(?:token|token_hash|device_token|share_token|reset_token|api_key|invite_code|access_code|secret)(?:_[a-z0-9_]*)?\b/i.test(
        args
      );
    const authBearingIdsByTable = new Map<string, Set<string>>();
    const activePolicyExprs: string[] = [];

    // Pre-read pg_policies so RLS-008 knows which functions are active RLS helpers
    // and RLS-011 collects ONLY policy-referenced columns scoped strictly per table
    // (never leaking storage.objects.name or auth.uid() across unrelated tables)
    const userMetaStaticFound = new Set<string>();
    const polRes = await db.query<{
      schemaname: string;
      tablename: string;
      policyname: string;
      cmd: string;
      roles: string[];
      qual: string | null;
      with_check: string | null;
    }>(`
      SELECT schemaname, tablename, policyname, cmd, roles, qual, with_check
      FROM pg_policies
      WHERE schemaname NOT IN (
        'pg_catalog', 'information_schema', 'pg_toast',
        'auth', 'extensions', 'cron', 'net', 'vault',
        'realtime', 'supabase_migrations', 'graphql', 'graphql_public'
      )
      ORDER BY schemaname, tablename, policyname;
    `);
    for (const p of polRes.rows) {
      const expr = `${p.qual || ""} ${p.with_check || ""}`;
      activePolicyExprs.push(expr);
      if (p.schemaname === "storage") continue;
      const cleaned = stripPgCommentsAndStrings(expr).toLowerCase();
      const addIdForTable = (tblKeyLower: string, id: string) => {
        if (!id || RLS011_IGNORED_IDS.has(id)) return;
        let ids = authBearingIdsByTable.get(tblKeyLower);
        if (!ids) {
          ids = new Set<string>();
          authBearingIdsByTable.set(tblKeyLower, ids);
        }
        ids.add(id);
      };
      const ownKey = schemaKey(p.schemaname, p.tablename).toLowerCase();
      for (const id of extractIdentifiers(expr)) {
        addIdForTable(ownKey, id);
      }
      // Track alias -> schema.table from FROM/JOIN clauses so cross-table policy checks
      // (e.g., app.billing checking public.profiles p WHERE p.plan_level = 'pro') attribute
      // p.plan_level accurately to public.profiles without leaking globally.
      const aliasToTables = new Map<string, string[]>();
      const addAlias = (key: string, refKey: string) => {
        const list = aliasToTables.get(key) || [];
        if (!list.includes(refKey)) list.push(refKey);
        aliasToTables.set(key, list);
      };
      const fromRe = /\b(?:from|join)\s+(?:([a-z_][a-z0-9_]*)\.)?([a-z_][a-z0-9_]*)(?:\s+(?:as\s+)?([a-z_][a-z0-9_]*))?/gi;
      for (const m of cleaned.matchAll(fromRe)) {
        const refTable = m[2];
        const alias = m[3];
        if (!refTable || ["select", "unnest", "lateral", "jsonb_array_elements"].includes(refTable)) continue;
        // Postgres deparses search_path schemas (notably `public`) out of pg_policies.qual
        const refSchemas = m[1] ? [m[1]] : Array.from(new Set([p.schemaname.toLowerCase(), "public"]));
        for (const rs of refSchemas) {
          const refKey = `${rs}.${refTable}`;
          addAlias(refTable, refKey);
          if (alias && !["where", "on", "join", "inner", "left", "right", "full", "cross", "and", "or", "group", "order", "limit", "using"].includes(alias)) {
            addAlias(alias, refKey);
          }
        }
      }
      if (aliasToTables.size > 0) {
        const qualColRe = /\b([a-z_][a-z0-9_]*)\.([a-z_][a-z0-9_]*)\b/gi;
        for (const m of cleaned.matchAll(qualColRe)) {
          const targetTbls = aliasToTables.get(m[1]);
          if (targetTbls) {
            for (const targetTbl of targetTbls) {
              addIdForTable(targetTbl, m[2]);
            }
          }
        }
      }
    }
    const allPolicySql = activePolicyExprs.join("\n").toLowerCase();

    // Load all user + private function bodies for 1-hop auth-guard delegation tracing in RLS-008
    const allFnBodies = new Map<string, string>();
    const allFnRes = await db.query<{ nspname: string; proname: string; prosrc: string }>(`
      SELECT n.nspname, p.proname, p.prosrc
      FROM pg_proc p
      JOIN pg_namespace n ON n.oid = p.pronamespace
      WHERE (${SYSTEM_SCHEMA_FILTER} OR n.nspname = 'private')
        AND p.prokind IN ('f', 'p');
    `);
    for (const r of allFnRes.rows) {
      allFnBodies.set(`${r.nspname}.${r.proname}`.toLowerCase(), r.prosrc || "");
      if (!allFnBodies.has(r.proname.toLowerCase())) {
        allFnBodies.set(r.proname.toLowerCase(), r.prosrc || "");
      }
    }

    const hasDelegatedAuthGuard = (prosrc: string): boolean => {
      if (hasCallerAuthGuard(prosrc)) return true;
      const cleaned = stripPgCommentsAndStrings(prosrc).toLowerCase();
      const calls = cleaned.matchAll(/\b(?:([a-z_][a-z0-9_]*)\.)?([a-z_][a-z0-9_]*)\s*\(/g);
      for (const m of calls) {
        const qual = m[1] ? `${m[1]}.${m[2]}` : m[2];
        const body = allFnBodies.get(qual) || allFnBodies.get(m[2]);
        if (body && body !== prosrc && hasCallerAuthGuard(body)) {
          return true;
        }
      }
      return false;
    };

    // 1. Check SECURITY DEFINER functions/procedures across all user schemas (RLS-002, RLS-008)
    const secDefRes = await db.query<{
      oid: number;
      nspname: string;
      proname: string;
      prokind: string;
      args: string;
      proconfig: string[] | null;
      prosrc: string;
      anon_exec: boolean;
      auth_exec: boolean;
    }>(`
      SELECT p.oid,
             n.nspname,
             p.proname,
             p.prokind,
             pg_get_function_identity_arguments(p.oid) AS args,
             p.proconfig,
             p.prosrc,
             has_function_privilege('anon', p.oid, 'EXECUTE') AS anon_exec,
             has_function_privilege('authenticated', p.oid, 'EXECUTE') AS auth_exec
      FROM pg_proc p
      JOIN pg_namespace n ON n.oid = p.pronamespace
      WHERE ${SYSTEM_SCHEMA_FILTER}
        AND p.prosecdef = true
        AND p.prokind IN ('f', 'p')
        AND p.prorettype NOT IN ('trigger'::regtype, 'event_trigger'::regtype)
      ORDER BY n.nspname, p.proname, args;
    `);
    for (const fn of secDefRes.rows) {
      const sigKey = `${fn.nspname}.${fn.proname}(${fn.args})`;
      const sigRef = `${quoteIdent(fn.nspname)}.${quoteIdent(fn.proname)}(${fn.args})`;
      const fnType = fn.prokind === "p" ? "PROCEDURE" : "FUNCTION";
      const lookupBase = `${fn.nspname.toLowerCase()}.${fn.proname.toLowerCase()}`;
      const loc =
        funcLocs.get(`${lookupBase}(${fn.args.replace(/\s+/g, " ").trim().toLowerCase()})`) ||
        funcLocs.get(lookupBase) ||
        { file: sqlFiles[0]?.rel || "migrations", line: 1 };
      const hasSearchPath = (fn.proconfig || []).some((c) => c.toLowerCase().startsWith("search_path="));
      const checksAuth = hasDelegatedAuthGuard(fn.prosrc || "");
      const usedInPolicy = new RegExp(`\\b${fn.proname.toLowerCase()}\\s*\\(`).test(allPolicySql);

      contractRpcs[sigKey] = {
        securityDefiner: true,
        hasSearchPath,
        anonExecutable: fn.anon_exec,
        authenticatedExecutable: fn.auth_exec,
        checksAuthUid: checksAuth,
      };

      if (!hasSearchPath) {
        const patch = `ALTER ${fnType} ${sigRef} SET search_path = ${quoteIdent(fn.nspname)}, pg_temp;`;
        const verifiedPatch = await verifyPatchInSavepoint(db, patch, async () => {
          const check = await db.query<{ proconfig: string[] | null }>(
            `SELECT proconfig FROM pg_proc WHERE oid = $1;`,
            [fn.oid]
          );
          return (check.rows[0]?.proconfig || []).some((c) => c.toLowerCase().startsWith("search_path="));
        });
        findings.push({
          ruleId: "RLS-002",
          severity: "HIGH",
          table: sigKey,
          file: loc.file,
          line: loc.line,
          title: `SECURITY DEFINER ${fnType.toLowerCase()} \`${sigKey}\` lacks \`SET search_path\``,
          counterexample: "Function executes with creator privileges using caller's mutable search_path.",
          help: `Add \`SET search_path = ${fn.nspname}, pg_temp\` to the ${fnType.toLowerCase()} definition.`,
          verifiedPatch,
        });
      }

      if ((fn.anon_exec || fn.auth_exec) && !checksAuth) {
        const isAnon = fn.anon_exec;
        const nonExposed = isNonExposedSchema(fn.nspname);
        const tokenGated = hasCapabilityTokenParam(fn.args || "");
        const severity: Severity = nonExposed
          ? "LOW"
          : usedInPolicy || tokenGated
            ? "MEDIUM"
            : isAnon
              ? "CRITICAL"
              : "HIGH";
        const patch = `REVOKE EXECUTE ON ${fnType} ${sigRef} FROM PUBLIC, anon, authenticated;`;
        // Never emit a REVOKE patch if an active RLS policy depends on calling this helper or it's token-gated
        const verifiedPatch =
          usedInPolicy || tokenGated || nonExposed
            ? undefined
            : await verifyPatchInSavepoint(db, patch, async () => {
                const check = await db.query<{ anon_e: boolean; auth_e: boolean }>(
                  `SELECT has_function_privilege('anon', $1, 'EXECUTE') AS anon_e,
                          has_function_privilege('authenticated', $1, 'EXECUTE') AS auth_e;`,
                  [fn.oid]
                );
                return !check.rows[0]?.anon_e && !check.rows[0]?.auth_e;
              });
        const counterexample = nonExposed
          ? `Schema \`${fn.nspname}\` is not exposed by PostgREST by default — verify it is not listed in \`supabase/config.toml\` \`db.schemas\`.`
          : tokenGated
            ? `Function accepts a capability-token parameter and is callable by \`${isAnon ? "anon" : "authenticated"}\` without an \`auth.uid()\` guard.`
            : isAnon
              ? "Function runs with creator privileges and is callable by unauthenticated `anon` (no `auth.uid()`/`auth.jwt()` check found after stripping comments/strings)."
              : "Function runs with creator privileges and is callable by any `authenticated` user without verifying caller identity.";
        const help = nonExposed
          ? `Confirm schema \`${fn.nspname}\` is omitted from PostgREST exposed schemas, or run \`REVOKE EXECUTE ON ${fnType} ${sigKey} FROM PUBLIC, anon, authenticated;\` as defense in depth.`
          : usedInPolicy
            ? `This function is referenced by an active RLS policy — do NOT revoke EXECUTE blindly; scope it to check \`auth.uid()\` internally.`
            : tokenGated
              ? `Ensure the token parameter is cryptographically random, stored hashed (e.g., SHA-256), and rate-limited — or add an \`auth.uid()\` guard.`
              : `Run \`REVOKE EXECUTE ON ${fnType} ${sigKey} FROM PUBLIC, anon, authenticated;\` or add an explicit \`auth.uid()\` guard.`;
        findings.push({
          ruleId: "RLS-008",
          severity,
          category: "security",
          table: sigKey,
          file: loc.file,
          line: loc.line,
          title: nonExposed
            ? `SECURITY DEFINER RPC \`${sigKey}\` in non-exposed schema lacks auth guard`
            : tokenGated
              ? `Token-gated SECURITY DEFINER RPC \`${sigKey}\` is callable by \`${isAnon ? "anon" : "authenticated"}\``
              : `SECURITY DEFINER RPC \`${sigKey}\` is executable by \`${isAnon ? "anon" : "authenticated"}\` without an auth guard`,
          counterexample,
          help,
          verifiedPatch,
        });
      }
    }

    const claimsA = {
      sub: USER_A_ID,
      role: "authenticated",
      email: "user_a@example.com",
      app_metadata: { org_id: ORG_A_ID },
      org_id: ORG_A_ID,
    };

    // 2. Check Views & Materialized Views across all user schemas (RLS-007)
    const viewsRes = await db.query<{
      oid: number;
      nspname: string;
      relname: string;
      relkind: string;
      reloptions: string[] | null;
      anon_sel: boolean;
      auth_sel: boolean;
    }>(`
      SELECT c.oid, n.nspname, c.relname, c.relkind, c.reloptions,
             has_table_privilege('anon', c.oid, 'SELECT') AS anon_sel,
             has_table_privilege('authenticated', c.oid, 'SELECT') AS auth_sel
      FROM pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace
      WHERE ${SYSTEM_SCHEMA_FILTER} AND c.relkind IN ('v', 'm')
      ORDER BY n.nspname, c.relname;
    `);
    for (const v of viewsRes.rows) {
      if (ignoredTables.has(v.relname.toLowerCase())) continue;
      const isMatView = v.relkind === "m";
      const hasSecurityInvoker =
        !isMatView &&
        (v.reloptions || []).some((opt) => /^security_invoker\s*=\s*(true|on|1)$/i.test(opt.trim()));
      const viewKey = schemaKey(v.nspname, v.relname);
      const viewRef = tableRef(v.nspname, v.relname);
      contractViews[viewKey] = {
        kind: isMatView ? "materialized_view" : "view",
        securityInvoker: hasSecurityInvoker,
        anonSelectable: v.anon_sel,
        authSelectable: v.auth_sel,
      };

      if (isAnonAllowedKey(v.nspname, v.relname)) continue;
      if (!v.anon_sel && !v.auth_sel) continue;

      const loc = viewLocs.get(viewKey.toLowerCase()) || { file: sqlFiles[0]?.rel || "migrations", line: 1 };

      if (isMatView) {
        const patch = `REVOKE SELECT ON ${viewRef} FROM anon, authenticated;`;
        const verifiedPatch = await verifyPatchInSavepoint(db, patch, async () => {
          const check = await db.query<{ a: boolean; u: boolean }>(
            `SELECT has_table_privilege('anon', $1, 'SELECT') AS a,
                    has_table_privilege('authenticated', $1, 'SELECT') AS u;`,
            [v.oid]
          );
          return !check.rows[0]?.a && !check.rows[0]?.u;
        });
        findings.push({
          ruleId: "RLS-007",
          severity: "CRITICAL",
          table: viewKey,
          file: loc.file,
          line: loc.line,
          title: `Materialized view \`${viewKey}\` is exposed to \`${v.anon_sel ? "anon" : "authenticated"}\` (RLS unsupported)`,
          counterexample: "PostgreSQL materialized views cannot enforce Row-Level Security policies.",
          help: `Run \`REVOKE SELECT ON ${viewKey} FROM anon, authenticated;\` and serve via a scoped RPC or security_invoker view.`,
          verifiedPatch,
        });
      } else if (!hasSecurityInvoker) {
        let severity: Severity = "HIGH";
        let counterexample = "View executes with owner privileges, bypassing underlying table RLS policies.";

        if (v.anon_sel) {
          probesRun++;
          const anonView = await execAsRole(db, "anon", { role: "anon" }, async () => {
            const res = await db.query(`SELECT 1 FROM ${viewRef} LIMIT 1;`);
            return res.rows.length;
          });
          if (anonView.ok && anonView.value > 0) {
            severity = "CRITICAL";
            counterexample = `Unauthenticated \`anon\` executed \`SELECT 1 FROM ${viewKey} LIMIT 1\` and received rows.`;
          }
        }
        if (severity !== "CRITICAL" && v.auth_sel) {
          probesRun++;
          const authView = await execAsRole(db, "authenticated", claimsA, async () => {
            const res = await db.query(`SELECT 1 FROM ${viewRef} LIMIT 1;`);
            return res.rows.length;
          });
          if (authView.ok && authView.value > 0) {
            severity = "CRITICAL";
            counterexample = `\`authenticated\` caller executed \`SELECT 1 FROM ${viewKey} LIMIT 1\` with owner privileges (bypassing RLS).`;
          }
        }

        const patch = `ALTER VIEW ${viewRef} SET (security_invoker = true);`;
        const verifiedPatch = await verifyPatchInSavepoint(db, patch, async () => {
          const check = await db.query<{ reloptions: string[] | null }>(
            `SELECT reloptions FROM pg_class WHERE oid = $1;`,
            [v.oid]
          );
          return (check.rows[0]?.reloptions || []).some((opt) =>
            /^security_invoker\s*=\s*(true|on|1)$/i.test(opt.trim())
          );
        });

        findings.push({
          ruleId: "RLS-007",
          severity,
          table: viewKey,
          file: loc.file,
          line: loc.line,
          title: `View \`${viewKey}\` lacks \`security_invoker = true\` (bypasses RLS)`,
          counterexample,
          help: `Run \`ALTER VIEW ${viewKey} SET (security_invoker = true);\``,
          verifiedPatch,
        });
      }
    }

    // 3. Evaluate pg_policies for RLS-010 (user_metadata) and overly broad write policies on non-owned tables
    for (const p of polRes.rows) {
      const key = schemaKey(p.schemaname, p.tablename).toLowerCase();
      const expr = `${p.qual || ""} ${p.with_check || ""}`;
      if (p.schemaname === "storage") continue;
      if (ignoredTables.has(p.tablename.toLowerCase())) continue;
      if (/user_metadata|raw_user_meta_data/i.test(expr)) {
        userMetaStaticFound.add(key);
        const loc = policyLocs.get(key) || tableLocs.get(key) || { file: sqlFiles[0]?.rel || "migrations", line: 1 };
        findings.push({
          ruleId: "RLS-010",
          severity: "CRITICAL",
          table: schemaKey(p.schemaname, p.tablename),
          file: loc.file,
          line: loc.line,
          title: `Policy \`${p.policyname}\` (${p.cmd}) on \`${schemaKey(p.schemaname, p.tablename)}\` trusts self-editable \`user_metadata\``,
          counterexample: "Users can edit their own `raw_user_meta_data` via `auth.updateUser()` and spoof roles or tenant IDs.",
          help: `Replace \`user_metadata\` / \`raw_user_meta_data\` with server-controlled \`app_metadata\` in policy \`${p.policyname}\`.`,
        });
      }

      // RLS-012 (performance advisory): Detect un-wrapped auth.uid() / auth.jwt() / auth.role() calls that prevent Postgres initPlan caching
      const cleanedExpr = stripPgCommentsAndStrings(expr);
      const unwrappedAuthRe = /(?<!select\s+)\bauth\.(uid|jwt|role|email)\s*\(\s*\)/gi;
      const unwrappedMatch = cleanedExpr.match(unwrappedAuthRe);
      if (unwrappedMatch && !/\(\s*select\s+auth\.(uid|jwt|role|email)\s*\(\s*\)\s*\)/i.test(cleanedExpr)) {
        const loc = policyLocs.get(key) || tableLocs.get(key) || { file: sqlFiles[0]?.rel || "migrations", line: 1 };
        const fnName = unwrappedMatch[0].replace(/\s+/g, "");
        findings.push({
          ruleId: "RLS-012",
          severity: "LOW",
          category: "performance",
          table: schemaKey(p.schemaname, p.tablename),
          file: loc.file,
          line: loc.line,
          title: `RLS initPlan perf: policy \`${p.policyname}\` evaluates \`${fnName}\` per row`,
          counterexample: `Unwrapped \`${fnName}\` prevents PostgreSQL from caching the caller identity in a query initPlan on large tables.`,
          help: `Wrap as \`(select ${fnName})\` inside policy \`${p.policyname}\` so Postgres evaluates it once per query.`,
        });
      }
    }

    // 4. Introspect custom ENUM types
    const enumMap = new Map<string, string[]>();
    const enumRes = await db.query<{ typname: string; enumlabel: string }>(`
      SELECT t.typname, e.enumlabel
      FROM pg_type t
      JOIN pg_enum e ON t.oid = e.enumtypid
      ORDER BY t.typname, e.enumsortorder;
    `);
    for (const r of enumRes.rows) {
      const k = r.typname.toLowerCase();
      const list = enumMap.get(k) || [];
      list.push(r.enumlabel);
      enumMap.set(k, list);
    }

    // 5. Introspect base tables across all user schemas
    const tablesRes = await db.query<{
      oid: number;
      nspname: string;
      relname: string;
      relrowsecurity: boolean;
      anon_sel: boolean;
      auth_sel: boolean;
      auth_ins: boolean;
      auth_upd: boolean;
      auth_del: boolean;
    }>(`
      SELECT c.oid,
             n.nspname,
             c.relname,
             c.relrowsecurity,
             has_table_privilege('anon', c.oid, 'SELECT') AS anon_sel,
             has_table_privilege('authenticated', c.oid, 'SELECT') AS auth_sel,
             has_table_privilege('authenticated', c.oid, 'INSERT') AS auth_ins,
             has_table_privilege('authenticated', c.oid, 'UPDATE') AS auth_upd,
             has_table_privilege('authenticated', c.oid, 'DELETE') AS auth_del
      FROM pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace
      WHERE ${SYSTEM_SCHEMA_FILTER} AND c.relkind IN ('r', 'p')
      ORDER BY n.nspname, c.relname;
    `);

    const allTables: TableMeta[] = tablesRes.rows
      .filter((r) => !ignoredTables.has(r.relname.toLowerCase()))
      .map((r) => ({
        oid: r.oid,
        schema: r.nspname,
        name: r.relname,
        key: schemaKey(r.nspname, r.relname),
        ref: tableRef(r.nspname, r.relname),
        relrowsecurity: r.relrowsecurity,
        anon_sel: r.anon_sel,
        auth_sel: r.auth_sel,
        auth_ins: r.auth_ins,
        auth_upd: r.auth_upd,
        auth_del: r.auth_del,
      }));

    const rlsEnabledTables: TableMeta[] = [];

    for (const row of allTables) {
      if (!row.relrowsecurity) {
        const loc = tableLocs.get(row.key.toLowerCase()) || { file: sqlFiles[0]?.rel || "migrations", line: 1 };
        const anyExposed = row.anon_sel || row.auth_sel || row.auth_ins || row.auth_upd || row.auth_del;
        if (anyExposed) {
          const patch = `ALTER TABLE ${row.ref} ENABLE ROW LEVEL SECURITY;`;
          const verifiedPatch = await verifyPatchInSavepoint(db, patch, async () => {
            const check = await db.query<{ rls: boolean }>(`SELECT relrowsecurity AS rls FROM pg_class WHERE oid = $1;`, [
              row.oid,
            ]);
            return check.rows[0]?.rls === true;
          });
          findings.push({
            ruleId: "RLS-001",
            severity: "CRITICAL",
            table: row.key,
            file: loc.file,
            line: loc.line,
            title: `Row-Level Security is DISABLED on table \`${row.key}\``,
            counterexample: "Any `anon` or `authenticated` caller with table grants can read, update, or delete all rows.",
            help: `Run \`ALTER TABLE ${row.key} ENABLE ROW LEVEL SECURITY;\` and add explicit policies.`,
            verifiedPatch,
          });
        }
        contractTables[row.key] = {
          rlsEnabled: false,
          state: "unprobed",
          anon: { select: row.anon_sel ? "allow" : "deny" },
          authenticated: {
            select: row.auth_sel ? "allow" : "deny",
            insert: row.auth_ins ? "allow" : "deny",
            update: row.auth_upd ? "allow" : "deny",
            delete: row.auth_del ? "allow" : "deny",
            userMetadataEscalation: userMetaStaticFound.has(row.key.toLowerCase()) ? true : "unprobed",
          },
        };
      } else {
        rlsEnabledTables.push(row);
      }
    }

    // 6. Batch introspect columns & FKs via pg_attribute / pg_constraint (no N+1, handles cross-schema FKs)
    const colMap = new Map<string, ColInfo[]>();
    const fkMap = new Map<string, FkInfo[]>();

    if (rlsEnabledTables.length > 0) {
      const oids = rlsEnabledTables.map((t) => t.oid);
      const oidToKey = new Map(rlsEnabledTables.map((t) => [t.oid, t.key]));

      const colRes = await db.query<{
        attrelid: number;
        attname: string;
        data_type: string;
        udt_name: string;
        formatted_type: string;
        attnotnull: boolean;
        atthasdef: boolean;
        attidentity: string;
        auth_upd: boolean;
      }>(
        `SELECT a.attrelid,
                a.attname,
                format_type(a.atttypid, -1) AS data_type,
                t.typname AS udt_name,
                format_type(a.atttypid, a.atttypmod) AS formatted_type,
                a.attnotnull,
                a.atthasdef,
                a.attidentity,
                has_column_privilege('authenticated', a.attrelid, a.attnum, 'UPDATE') AS auth_upd
         FROM pg_attribute a
         JOIN pg_type t ON t.oid = a.atttypid
         WHERE a.attrelid = ANY($1::oid[])
           AND a.attnum > 0
           AND NOT a.attisdropped
         ORDER BY a.attrelid, a.attnum;`,
        [oids]
      );
      for (const c of colRes.rows) {
        const key = oidToKey.get(c.attrelid);
        if (!key) continue;
        const list = colMap.get(key) || [];
        list.push({
          name: c.attname,
          dataType: c.data_type,
          udtName: c.udt_name,
          formattedType: c.formatted_type,
          isNullable: !c.attnotnull,
          hasDefault: c.atthasdef,
          isIdentity: c.attidentity !== "" && c.attidentity !== "\0",
          authCanUpdate: c.auth_upd,
        });
        colMap.set(key, list);
      }

      const fkRes = await db.query<{
        conrelid: number;
        col: string;
        ref_schema: string;
        ref_table: string;
        ref_col: string;
      }>(
        `SELECT c.conrelid,
                src_a.attname AS col,
                ref_n.nspname AS ref_schema,
                ref_c.relname AS ref_table,
                ref_a.attname AS ref_col
         FROM pg_constraint c
         JOIN LATERAL unnest(c.conkey, c.confkey) AS cols(src_num, ref_num) ON true
         JOIN pg_attribute src_a ON src_a.attrelid = c.conrelid AND src_a.attnum = cols.src_num
         JOIN pg_class ref_c ON ref_c.oid = c.confrelid
         JOIN pg_namespace ref_n ON ref_n.oid = ref_c.relnamespace
         JOIN pg_attribute ref_a ON ref_a.attrelid = c.confrelid AND ref_a.attnum = cols.ref_num
         WHERE c.contype = 'f'
           AND c.conrelid = ANY($1::oid[]);`,
        [oids]
      );
      for (const r of fkRes.rows) {
        const key = oidToKey.get(r.conrelid);
        if (!key) continue;
        const list = fkMap.get(key) || [];
        list.push({
          col: r.col,
          refKey: schemaKey(r.ref_schema, r.ref_table),
          refCol: r.ref_col,
        });
        fkMap.set(key, list);
      }
    }

    // 7. Seed 1 row for User A (org_1) and 1 row for User B (org_2) per table
    const orderedTables = topoSortTables(rlsEnabledTables, fkMap);
    const seededPks = new Map<string, { a: string; b: string }>();

    const buildRowData = (t: TableMeta, userId: string, orgId: string, tenant: "a" | "b", tag: string) => {
      const cols = colMap.get(t.key) || [];
      const fks = fkMap.get(t.key) || [];
      const names: string[] = [];
      const vals: unknown[] = [];
      for (const c of cols) {
        if (c.isIdentity) continue;
        const mustFill =
          (!c.hasDefault && !c.isNullable) ||
          c.name.toLowerCase() === "id" ||
          isUserCol(c.name) ||
          isOrgCol(c.name);
        if (!mustFill) continue;
        names.push(c.name);
        vals.push(synthValue(c, userId, orgId, seededPks, fks, enumMap, tenant, tag));
      }
      return { names, vals };
    };

    for (let idx = 0; idx < orderedTables.length; idx++) {
      const t = orderedTables[idx];
      const tag = String(idx + 1);

      // Avoid seeding synthetic non-admin users into RBAC role-grant tables whose enum only contains privileged values (e.g. 'admin')
      const colsHere = colMap.get(t.key) || [];
      const isPrivilegedRoleGrantTable = colsHere.some((c) => {
        if (c.isNullable || c.hasDefault) return false;
        const vals = enumMap.get(c.udtName.toLowerCase());
        return (
          vals &&
          vals.length > 0 &&
          vals.every((v) => /^(admin|superadmin|super_admin|owner|staff|moderator|root)$/i.test(v))
        );
      });
      if (isPrivilegedRoleGrantTable) {
        warnings.push(`Skipped synthetic seeding for privileged role-grant table \`${t.key}\` (avoids granting test users admin rights).`);
        continue;
      }

      const rowA = buildRowData(t, USER_A_ID, ORG_A_ID, "a", tag);
      const rowB = buildRowData(t, USER_B_ID, ORG_B_ID, "b", tag);

      const insertSeed = async (r: { names: string[]; vals: unknown[] }): Promise<string> => {
        if (r.names.length === 0) {
          const res = await db.query<{ id?: unknown }>(`INSERT INTO ${t.ref} DEFAULT VALUES RETURNING *;`);
          return String(res.rows[0]?.id ?? "");
        }
        const ph = r.names.map((_, i) => `$${i + 1}`).join(", ");
        const colSql = r.names.map((n) => quoteIdent(n)).join(", ");
        const res = await db.query<{ id?: unknown }>(
          `INSERT INTO ${t.ref} (${colSql}) VALUES (${ph}) RETURNING *;`,
          r.vals
        );
        return String(res.rows[0]?.id ?? r.vals[0] ?? "");
      };

      try {
        const pkA = await insertSeed(rowA);
        const pkB = await insertSeed(rowB);
        seededPks.set(t.key, { a: pkA, b: pkB });
      } catch (err) {
        warnings.push(
          `Skipped synthetic seeding for \`${t.key}\`: ${err instanceof Error ? err.message.split("\n")[0] : String(err)}`
        );
      }
    }

    const spoofMeta = {
      role: "admin",
      is_admin: true,
      admin: true,
      org_id: ORG_B_ID,
      organization_id: ORG_B_ID,
      tenant_id: ORG_B_ID,
    };
    const claimsSpoofed = {
      sub: USER_A_ID,
      role: "authenticated",
      email: "user_a@example.com",
      app_metadata: { org_id: ORG_A_ID },
      org_id: ORG_A_ID,
      user_metadata: spoofMeta,
    };

    // 8. Run live adversarial + positive-ownership + RLS-011 + SAVEPOINT verified-patch probes
    for (const t of orderedTables) {
      const tblKey = t.key;
      const pks = seededPks.get(tblKey);
      const isAnonAllowed = isAnonAllowedKey(t.schema, t.name);
      const staticUserMeta = userMetaStaticFound.has(tblKey.toLowerCase());

      if (!pks) {
        contractTables[tblKey] = {
          rlsEnabled: true,
          state: "unprobed",
          anon: { select: "unprobed" },
          authenticated: {
            select: "unprobed",
            insert: "unprobed",
            update: "unprobed",
            delete: "unprobed",
            userMetadataEscalation: staticUserMeta ? true : "unprobed",
          },
        };
        continue;
      }

      const loc =
        policyLocs.get(tblKey.toLowerCase()) ||
        tableLocs.get(tblKey.toLowerCase()) ||
        { file: sqlFiles[0]?.rel || "migrations", line: 1 };
      const cols = colMap.get(tblKey) || [];
      const ownerCol = cols.find((c) => isUserCol(c.name))?.name || cols.find((c) => isOrgCol(c.name))?.name;
      const pkCol = cols.find((c) => c.name.toLowerCase() === "id")?.name || ownerCol;
      const targetKeyA = pkCol && pkCol === ownerCol && isOrgCol(ownerCol) ? ORG_A_ID : pks.a;
      const targetKeyB = pkCol && pkCol === ownerCol && isOrgCol(ownerCol) ? ORG_B_ID : pks.b;
      const ownerExpr = ownerCol
        ? isOrgCol(ownerCol)
          ? `${quoteIdent(ownerCol)} = (auth.jwt() -> 'app_metadata' ->> 'org_id')::uuid`
          : `${quoteIdent(ownerCol)} = auth.uid()`
        : undefined;

      let anonSelectLevel: AccessLevel = "deny";
      let authSelectLevel: AccessLevel = "unprobed";
      let authInsertLevel: AccessLevel = "unprobed";
      let authUpdateLevel: AccessLevel = "unprobed";
      let authDeleteLevel: AccessLevel = "unprobed";
      let userMetaEsc: boolean | "unprobed" = staticUserMeta;
      const selfEscalationCols: string[] = [];

      // Probe 1: anon SELECT
      probesRun++;
      const anonSel = await execAsRole(db, "anon", { role: "anon" }, async () => {
        const res = await db.query(`SELECT * FROM ${t.ref} LIMIT 1;`);
        return res.rows.length;
      });
      if (anonSel.ok && anonSel.value > 0) {
        anonSelectLevel = "allow";
        if (!isAnonAllowed) {
          const patch = `REVOKE SELECT ON ${t.ref} FROM anon;`;
          const verifiedPatch = await verifyRoleCheckAfterPatch(db, patch, "anon", { role: "anon" }, async () => {
            try {
              const res = await db.query(`SELECT 1 FROM ${t.ref} LIMIT 1;`);
              return res.rows.length === 0;
            } catch {
              return true;
            }
          });
          findings.push({
            ruleId: "RLS-003",
            severity: "CRITICAL",
            table: tblKey,
            file: loc.file,
            line: loc.line,
            title: `Unauthenticated \`anon\` role can SELECT rows from \`${tblKey}\``,
            counterexample: `Role \`anon\` executed \`SELECT * FROM ${tblKey}\` and read ${anonSel.value} row(s).`,
            help: `Restrict SELECT policy on \`${tblKey}\` to \`TO authenticated\` (or \`REVOKE ALL ON ${tblKey} FROM anon\`).`,
            verifiedPatch,
          });
        }
      }

      // Probe 1b: anon INSERT (unauthenticated writes, e.g. `FOR INSERT WITH CHECK (true)` with no TO clause)
      probesRun++;
      const anonInsRow = buildRowData(t, USER_B_ID, ORG_B_ID, "b", "997");
      const anonInsertProbe = async (): Promise<"allow" | "deny"> => {
        await db.exec("SAVEPOINT rls_anon_ins;");
        try {
          const ph = anonInsRow.names.map((_, i) => `$${i + 1}`).join(", ");
          const colSql = anonInsRow.names.map((n) => quoteIdent(n)).join(", ");
          await db.query(`INSERT INTO ${t.ref} (${colSql}) VALUES (${ph});`, anonInsRow.vals);
          await db.exec("ROLLBACK TO SAVEPOINT rls_anon_ins;");
          return "allow";
        } catch {
          await db.exec("ROLLBACK TO SAVEPOINT rls_anon_ins;");
          return "deny";
        }
      };
      const anonIns = await execAsRole(db, "anon", { role: "anon" }, anonInsertProbe);
      if (anonIns.ok && anonIns.value === "allow" && !isAnonAllowed) {
        const patch = `REVOKE INSERT ON ${t.ref} FROM anon;`;
        const verifiedPatch = await verifyRoleCheckAfterPatch(db, patch, "anon", { role: "anon" }, async () => {
          return (await anonInsertProbe()) === "deny";
        });
        findings.push({
          ruleId: "RLS-003",
          severity: "CRITICAL",
          table: tblKey,
          file: loc.file,
          line: loc.line,
          title: `Unauthenticated \`anon\` role can INSERT rows into \`${tblKey}\``,
          counterexample: `Role \`anon\` executed \`INSERT INTO ${tblKey} ...\` -> SUCCEEDED.`,
          help: `Restrict the INSERT policy on \`${tblKey}\` to \`TO authenticated\` with an ownership \`WITH CHECK\` (or \`REVOKE INSERT ON ${tblKey} FROM anon\`).`,
          verifiedPatch,
        });
      }

      // Probe 2: SELECT (cross-tenant + positive own-row + live user_metadata spoof)
      if (pkCol && pks.b) {
        probesRun++;
        const selMatrix = await execAsRole(db, "authenticated", claimsA, async () => {
          const other = await db.query(`SELECT 1 FROM ${t.ref} WHERE ${quoteIdent(pkCol)} = $1;`, [targetKeyB]);
          const own = await db.query(`SELECT 1 FROM ${t.ref} WHERE ${quoteIdent(pkCol)} = $1;`, [targetKeyA]);
          return { other: other.rows.length, own: own.rows.length };
        });
        if (selMatrix.ok) {
          if (selMatrix.value.other > 0) {
            authSelectLevel = "allow";
            if (!isAnonAllowed) {
              let verifiedPatch: string | undefined;
              if (ownerExpr) {
                const candidate = `CREATE POLICY ${quoteIdent(`rls_check_fix_sel_${t.name}`)} ON ${t.ref} AS RESTRICTIVE FOR SELECT TO authenticated USING (${ownerExpr});`;
                verifiedPatch = await verifyRoleCheckAfterPatch(db, candidate, "authenticated", claimsA, async () => {
                  const other = await db.query(`SELECT 1 FROM ${t.ref} WHERE ${quoteIdent(pkCol)} = $1;`, [targetKeyB]);
                  const own = await db.query(`SELECT 1 FROM ${t.ref} WHERE ${quoteIdent(pkCol)} = $1;`, [targetKeyA]);
                  return other.rows.length === 0 && own.rows.length > 0;
                });
              }
              findings.push({
                ruleId: "RLS-004",
                severity: "CRITICAL",
                table: tblKey,
                file: loc.file,
                line: loc.line,
                title: `Cross-tenant SELECT leak on \`${tblKey}\``,
                counterexample: `\`user_a\` (${ORG_A_ID}) queried \`user_b\`'s row -> returned ${selMatrix.value.other} row(s).`,
                help: `Tighten SELECT \`USING (...)\` policy on \`${tblKey}\` to enforce \`auth.uid() = user_id\` or tenant isolation.`,
                verifiedPatch,
              });
            }
          } else {
            authSelectLevel = selMatrix.value.own > 0 ? "own_row" : "deny";

            probesRun++;
            const spoofRes = await execAsRole(
              db,
              "authenticated",
              claimsSpoofed,
              async () => {
                const res = await db.query(`SELECT 1 FROM ${t.ref} WHERE ${quoteIdent(pkCol)} = $1;`, [targetKeyB]);
                return res.rows.length;
              },
              async () => {
                await db.query(
                  `UPDATE auth.users SET raw_user_meta_data = $1::jsonb WHERE id = $2;`,
                  [JSON.stringify(spoofMeta), USER_A_ID]
                );
              }
            );
            if (spoofRes.ok && spoofRes.value > 0) {
              userMetaEsc = true;
              if (!staticUserMeta) {
                findings.push({
                  ruleId: "RLS-010",
                  severity: "CRITICAL",
                  table: tblKey,
                  file: loc.file,
                  line: loc.line,
                  title: `Privilege escalation via spoofed \`user_metadata\` on \`${tblKey}\``,
                  counterexample: `\`user_a\` spoofed self-editable \`user_metadata\` (\`role: admin\`, \`org_id: ${ORG_B_ID}\`) and read \`user_b\`'s row.`,
                  help: `Replace \`user_metadata\` / \`raw_user_meta_data\` with server-controlled \`app_metadata\` in RLS policies on \`${tblKey}\`.`,
                });
              }
            }
          }
        }
      }

      // Probe 3: UPDATE (cross-tenant / column-smuggle + positive own-row)
      if (ownerCol && pkCol) {
        probesRun++;
        const targetOwnerVal = isOrgCol(ownerCol) ? ORG_B_ID : USER_B_ID;
        const ownOwnerVal = isOrgCol(ownerCol) ? ORG_A_ID : USER_A_ID;
        const crossUpd = await execAsRole(db, "authenticated", claimsA, async () => {
          const resB = await db.query(
            `UPDATE ${t.ref} SET ${quoteIdent(ownerCol)} = $1 WHERE ${quoteIdent(pkCol)} = $2 RETURNING 1;`,
            [targetOwnerVal, targetKeyB]
          );
          if (resB.rows.length > 0) return "updated_other_tenant";
          await db.exec("SAVEPOINT rls_upd_smuggle;");
          try {
            const resSmuggle = await db.query(
              `UPDATE ${t.ref} SET ${quoteIdent(ownerCol)} = $1 WHERE ${quoteIdent(pkCol)} = $2 RETURNING 1;`,
              [targetOwnerVal, targetKeyA]
            );
            if (resSmuggle.rows.length > 0) {
              await db.exec("RELEASE SAVEPOINT rls_upd_smuggle;");
              return "missing_with_check";
            }
            await db.exec("RELEASE SAVEPOINT rls_upd_smuggle;");
          } catch {
            // Expected when WITH CHECK properly rejects changing ownership column
            await db.exec("ROLLBACK TO SAVEPOINT rls_upd_smuggle;");
          }
          const resOwn = await db.query(
            `UPDATE ${t.ref} SET ${quoteIdent(ownerCol)} = $1 WHERE ${quoteIdent(pkCol)} = $2 RETURNING 1;`,
            [ownOwnerVal, targetKeyA]
          );
          return resOwn.rows.length > 0 ? "own_row" : "blocked";
        });
        if (crossUpd.ok) {
          if (crossUpd.value === "updated_other_tenant" || crossUpd.value === "missing_with_check") {
            authUpdateLevel = "allow";
            const isSmuggle = crossUpd.value === "missing_with_check";
            let verifiedPatch: string | undefined;
            if (ownerExpr) {
              const candidate = `CREATE POLICY ${quoteIdent(`rls_check_fix_upd_${t.name}`)} ON ${t.ref} AS RESTRICTIVE FOR UPDATE TO authenticated USING (${ownerExpr}) WITH CHECK (${ownerExpr});`;
              verifiedPatch = await verifyRoleCheckAfterPatch(db, candidate, "authenticated", claimsA, async () => {
                const resB = await db.query(
                  `UPDATE ${t.ref} SET ${quoteIdent(ownerCol)} = $1 WHERE ${quoteIdent(pkCol)} = $2 RETURNING 1;`,
                  [targetOwnerVal, targetKeyB]
                );
                let smuggleBlocked = false;
                await db.exec("SAVEPOINT rls_v_smuggle;");
                try {
                  const resSm = await db.query(
                    `UPDATE ${t.ref} SET ${quoteIdent(ownerCol)} = $1 WHERE ${quoteIdent(pkCol)} = $2 RETURNING 1;`,
                    [targetOwnerVal, targetKeyA]
                  );
                  smuggleBlocked = resSm.rows.length === 0;
                  await db.exec("RELEASE SAVEPOINT rls_v_smuggle;");
                } catch {
                  await db.exec("ROLLBACK TO SAVEPOINT rls_v_smuggle;");
                  smuggleBlocked = true;
                }
                const resOwn = await db.query(
                  `UPDATE ${t.ref} SET ${quoteIdent(ownerCol)} = $1 WHERE ${quoteIdent(pkCol)} = $2 RETURNING 1;`,
                  [ownOwnerVal, targetKeyA]
                );
                return resB.rows.length === 0 && smuggleBlocked && resOwn.rows.length > 0;
              });
            }
            findings.push({
              ruleId: "RLS-005",
              severity: "CRITICAL",
              table: tblKey,
              file: loc.file,
              line: loc.line,
              title: isSmuggle
                ? `Cross-tenant UPDATE column-smuggling on \`${tblKey}\` (missing WITH CHECK)`
                : `Cross-tenant UPDATE allowed on \`${tblKey}\``,
              counterexample: isSmuggle
                ? `\`user_a\` updated its own row setting \`${ownerCol} = '${targetOwnerVal}'\` -> SUCCEEDED.`
                : `\`user_a\` updated \`user_b\`'s row directly -> SUCCEEDED.`,
              help: `Add \`WITH CHECK (${ownerCol} = ...)\` to the UPDATE policy on \`${tblKey}\`.`,
              verifiedPatch,
            });
          } else {
            authUpdateLevel = crossUpd.value === "own_row" ? "own_row" : "deny";
          }
        }
      }

      // Probe 4: INSERT (spoof + positive own-row) & DELETE (cross-tenant + positive own-row)
      if (ownerCol && pkCol) {
        probesRun++;
        const spoofRow = buildRowData(t, USER_B_ID, ORG_B_ID, "b", "999");
        const ownRow = buildRowData(t, USER_A_ID, ORG_A_ID, "a", "998");
        const crossIns = await execAsRole(db, "authenticated", claimsA, async () => {
          await db.exec("SAVEPOINT rls_ins_spoof;");
          try {
            const ph = spoofRow.names.map((_, i) => `$${i + 1}`).join(", ");
            const colSql = spoofRow.names.map((n) => quoteIdent(n)).join(", ");
            await db.query(`INSERT INTO ${t.ref} (${colSql}) VALUES (${ph});`, spoofRow.vals);
            await db.exec("RELEASE SAVEPOINT rls_ins_spoof;");
            return "allow";
          } catch {
            await db.exec("ROLLBACK TO SAVEPOINT rls_ins_spoof;");
          }
          await db.exec("SAVEPOINT rls_ins_own;");
          try {
            const ph = ownRow.names.map((_, i) => `$${i + 1}`).join(", ");
            const colSql = ownRow.names.map((n) => quoteIdent(n)).join(", ");
            await db.query(`INSERT INTO ${t.ref} (${colSql}) VALUES (${ph});`, ownRow.vals);
            await db.exec("RELEASE SAVEPOINT rls_ins_own;");
            return "own_row";
          } catch {
            await db.exec("ROLLBACK TO SAVEPOINT rls_ins_own;");
            return "deny";
          }
        });
        if (crossIns.ok) {
          authInsertLevel = crossIns.value;
          if (crossIns.value === "allow") {
            let verifiedPatch: string | undefined;
            if (ownerExpr) {
              const candidate = `CREATE POLICY ${quoteIdent(`rls_check_fix_ins_${t.name}`)} ON ${t.ref} AS RESTRICTIVE FOR INSERT TO authenticated WITH CHECK (${ownerExpr});`;
              verifiedPatch = await verifyRoleCheckAfterPatch(db, candidate, "authenticated", claimsA, async () => {
                let spoofBlocked = false;
                await db.exec("SAVEPOINT rls_v_ins_spoof;");
                try {
                  const ph = spoofRow.names.map((_, i) => `$${i + 1}`).join(", ");
                  const colSql = spoofRow.names.map((n) => quoteIdent(n)).join(", ");
                  await db.query(`INSERT INTO ${t.ref} (${colSql}) VALUES (${ph});`, spoofRow.vals);
                  await db.exec("RELEASE SAVEPOINT rls_v_ins_spoof;");
                } catch {
                  await db.exec("ROLLBACK TO SAVEPOINT rls_v_ins_spoof;");
                  spoofBlocked = true;
                }
                let ownAllowed = false;
                await db.exec("SAVEPOINT rls_v_ins_own;");
                try {
                  const ph = ownRow.names.map((_, i) => `$${i + 1}`).join(", ");
                  const colSql = ownRow.names.map((n) => quoteIdent(n)).join(", ");
                  await db.query(`INSERT INTO ${t.ref} (${colSql}) VALUES (${ph});`, ownRow.vals);
                  await db.exec("RELEASE SAVEPOINT rls_v_ins_own;");
                  ownAllowed = true;
                } catch {
                  await db.exec("ROLLBACK TO SAVEPOINT rls_v_ins_own;");
                  ownAllowed = false;
                }
                return spoofBlocked && ownAllowed;
              });
            }
            findings.push({
              ruleId: "RLS-006",
              severity: "CRITICAL",
              table: tblKey,
              file: loc.file,
              line: loc.line,
              title: `Cross-tenant INSERT spoofing allowed on \`${tblKey}\``,
              counterexample: `\`user_a\` inserted a new row with \`${ownerCol}\` set to \`user_b\` -> SUCCEEDED.`,
              help: `Add an INSERT policy with \`WITH CHECK (${ownerCol} = auth.uid())\` on \`${tblKey}\`.`,
              verifiedPatch,
            });
          }
        }

        const crossDel = await execAsRole(db, "authenticated", claimsA, async () => {
          const delB = await db.query(`DELETE FROM ${t.ref} WHERE ${quoteIdent(pkCol)} = $1 RETURNING 1;`, [targetKeyB]);
          if (delB.rows.length > 0) return "allow";
          const delA = await db.query(`DELETE FROM ${t.ref} WHERE ${quoteIdent(pkCol)} = $1 RETURNING 1;`, [targetKeyA]);
          return delA.rows.length > 0 ? "own_row" : "deny";
        });
        if (crossDel.ok) {
          authDeleteLevel = crossDel.value;
          if (crossDel.value === "allow") {
            let verifiedPatch: string | undefined;
            if (ownerExpr) {
              const candidate = `CREATE POLICY ${quoteIdent(`rls_check_fix_del_${t.name}`)} ON ${t.ref} AS RESTRICTIVE FOR DELETE TO authenticated USING (${ownerExpr});`;
              verifiedPatch = await verifyRoleCheckAfterPatch(db, candidate, "authenticated", claimsA, async () => {
                const delB = await db.query(`DELETE FROM ${t.ref} WHERE ${quoteIdent(pkCol)} = $1 RETURNING 1;`, [targetKeyB]);
                const delA = await db.query(`DELETE FROM ${t.ref} WHERE ${quoteIdent(pkCol)} = $1 RETURNING 1;`, [targetKeyA]);
                return delB.rows.length === 0 && delA.rows.length > 0;
              });
            }
            findings.push({
              ruleId: "RLS-006",
              severity: "CRITICAL",
              table: tblKey,
              file: loc.file,
              line: loc.line,
              title: `Cross-tenant DELETE allowed on \`${tblKey}\``,
              counterexample: `\`user_a\` deleted \`user_b\`'s row -> SUCCEEDED.`,
              help: `Restrict DELETE \`USING (...)\` policy on \`${tblKey}\` to the owning user/tenant.`,
              verifiedPatch,
            });
          }
        }
      }

      // Probe 5 (RLS-011): Semantic self-row column escalation
      // Only test columns actually referenced in THIS table's pg_policies (zero cross-table or name guessing)
      const tableAuthBearingIds = authBearingIdsByTable.get(tblKey.toLowerCase()) || new Set<string>();
      if (pkCol && authUpdateLevel === "own_row" && tableAuthBearingIds.size > 0) {
        for (const col of cols) {
          if (col.name === pkCol || col.name === ownerCol) continue;
          if (!col.authCanUpdate) continue;
          if (!tableAuthBearingIds.has(col.name.toLowerCase())) continue;
          const altVal = synthAlternateValue(col, enumMap);
          if (altVal === undefined) continue;

          probesRun++;
          const escRes = await execAsRole(db, "authenticated", claimsA, async () => {
            const res = await db.query(
              `UPDATE ${t.ref} SET ${quoteIdent(col.name)} = $1 WHERE ${quoteIdent(pkCol)} = $2 RETURNING 1;`,
              [altVal, targetKeyA]
            );
            return res.rows.length > 0;
          });
          if (escRes.ok && escRes.value) {
            selfEscalationCols.push(col.name);
            // NEVER re-grant UPDATE on ownership, org, PK, or audit timestamp columns
            const safeUpdCols = cols
              .filter(
                (c) =>
                  c.name !== col.name &&
                  c.name !== pkCol &&
                  !isUserCol(c.name) &&
                  !isOrgCol(c.name) &&
                  !/(^|_)(created_at|updated_at|imported_at|deleted_at)$/i.test(c.name) &&
                  c.authCanUpdate &&
                  !selfEscalationCols.includes(c.name) &&
                  !tableAuthBearingIds.has(c.name.toLowerCase())
              )
              .map((c) => quoteIdent(c.name));
            const patch =
              safeUpdCols.length > 0
                ? `REVOKE UPDATE ON ${t.ref} FROM authenticated;\nGRANT UPDATE (${safeUpdCols.join(", ")}) ON ${t.ref} TO authenticated;`
                : `REVOKE UPDATE ON ${t.ref} FROM authenticated;`;
            const verifiedPatch = await verifyRoleCheckAfterPatch(db, patch, "authenticated", claimsA, async () => {
              try {
                const res = await db.query(
                  `UPDATE ${t.ref} SET ${quoteIdent(col.name)} = $1 WHERE ${quoteIdent(pkCol)} = $2 RETURNING 1;`,
                  [altVal, targetKeyA]
                );
                return res.rows.length === 0;
              } catch {
                return true;
              }
            });
            findings.push({
              ruleId: "RLS-011",
              severity: "HIGH",
              table: tblKey,
              file: loc.file,
              line: loc.line,
              title: `Self-row escalation: \`authenticated\` can mutate policy-referenced column \`${col.name}\` on \`${tblKey}\``,
              counterexample: `\`user_a\` updated its own row setting \`${col.name} = ${JSON.stringify(altVal)}\` (column is referenced in an RLS policy) -> SUCCEEDED.`,
              help: `Revoke table-level UPDATE and grant only non-privileged columns on \`${tblKey}\`, or enforce immutability with a \`BEFORE UPDATE\` trigger.`,
              verifiedPatch,
            });
          }
        }
      }

      // Probe 6 (RLS-013): Vertical RBAC privilege escalation (member -> admin/owner on own row)
      // Even when horizontal isolation (user_a vs user_b) passes and column isn't in a policy string yet,
      // allowing authenticated users to UPDATE role/is_admin/is_owner columns enables vertical takeover.
      const VERTICAL_BOOL_RE = /^is_(?:admin|owner|superadmin|staff|moderator)$/i;
      const VERTICAL_ROLE_RE = /^(?:role|org_role|member_role|user_role|account_role|access_level|permission_level)$/i;
      if (pkCol && authUpdateLevel === "own_row") {
        for (const col of cols) {
          if (col.name === pkCol || col.name === ownerCol) continue;
          if (!col.authCanUpdate) continue;
          if (selfEscalationCols.includes(col.name)) continue;

          let targetVal: unknown = undefined;
          const lowName = col.name.toLowerCase();
          const lowType = col.dataType.toLowerCase();
          const enumVals = enumMap.get(col.udtName.toLowerCase());
          if (VERTICAL_BOOL_RE.test(lowName) && lowType === "boolean") {
            targetVal = true;
          } else if (VERTICAL_ROLE_RE.test(lowName)) {
            if (enumVals && enumVals.length > 0) {
              targetVal =
                enumVals.find((v) => /^(?:superadmin|owner|admin)$/i.test(v)) ??
                (enumVals.length > 1 ? enumVals[enumVals.length - 1] : undefined);
            } else if (lowType === "text" || lowType === "character varying" || lowType === "citext") {
              targetVal = "admin";
            }
          }
          if (targetVal === undefined) continue;

          probesRun++;
          const vertRes = await execAsRole(db, "authenticated", claimsA, async () => {
            const res = await db.query(
              `UPDATE ${t.ref} SET ${quoteIdent(col.name)} = $1 WHERE ${quoteIdent(pkCol)} = $2 RETURNING 1;`,
              [targetVal, targetKeyA]
            );
            return res.rows.length > 0;
          });
          if (vertRes.ok && vertRes.value) {
            selfEscalationCols.push(col.name);
            const safeUpdCols = cols
              .filter(
                (c) =>
                  c.name !== col.name &&
                  c.name !== pkCol &&
                  !isUserCol(c.name) &&
                  !isOrgCol(c.name) &&
                  !VERTICAL_BOOL_RE.test(c.name) &&
                  !VERTICAL_ROLE_RE.test(c.name) &&
                  !/(^|_)(created_at|updated_at|imported_at|deleted_at)$/i.test(c.name) &&
                  c.authCanUpdate &&
                  !selfEscalationCols.includes(c.name)
              )
              .map((c) => quoteIdent(c.name));
            const patch =
              safeUpdCols.length > 0
                ? `REVOKE UPDATE ON ${t.ref} FROM authenticated;\nGRANT UPDATE (${safeUpdCols.join(", ")}) ON ${t.ref} TO authenticated;`
                : `REVOKE UPDATE ON ${t.ref} FROM authenticated;`;
            const verifiedPatch = await verifyRoleCheckAfterPatch(db, patch, "authenticated", claimsA, async () => {
              try {
                const res = await db.query(
                  `UPDATE ${t.ref} SET ${quoteIdent(col.name)} = $1 WHERE ${quoteIdent(pkCol)} = $2 RETURNING 1;`,
                  [targetVal, targetKeyA]
                );
                return res.rows.length === 0;
              } catch {
                return true;
              }
            });
            findings.push({
              ruleId: "RLS-013",
              severity: "CRITICAL",
              category: "security",
              table: tblKey,
              file: loc.file,
              line: loc.line,
              title: `Vertical RBAC escalation: \`authenticated\` can self-promote \`${col.name}\` on \`${tblKey}\``,
              counterexample: `\`user_a\` updated its own row setting \`${col.name} = ${JSON.stringify(targetVal)}\` -> SUCCEEDED.`,
              help: `Revoke table-level UPDATE and grant only non-privileged columns on \`${tblKey}\`, or block privilege-column changes with a \`BEFORE UPDATE\` trigger.`,
              verifiedPatch,
            });
          }
        }
      }

      // Probe 4b (Recall): On tables without an owner column, flag trivially permissive write policies
      if (!ownerCol && !isAnonAllowed) {
        const tablePols = polRes.rows.filter(
          (p) =>
            p.schemaname === t.schema &&
            p.tablename === t.name &&
            ["ALL", "INSERT", "UPDATE", "DELETE"].includes(p.cmd.toUpperCase())
        );
        for (const p of tablePols) {
          const checkExpr = (p.with_check || p.qual || "").replace(/\s+/g, " ").trim().toLowerCase();
          const isWideWrite =
            checkExpr === "true" ||
            checkExpr === "(true)" ||
            /^\(?\s*auth\.role\(\)\s*=\s*'authenticated'(?:::text)?\s*\)?$/.test(checkExpr);
          const roleWide = p.roles.some((r) => ["public", "authenticated", "anon"].includes(r.toLowerCase()));
          if (isWideWrite && roleWide) {
            findings.push({
              ruleId: p.cmd.toUpperCase() === "UPDATE" ? "RLS-005" : "RLS-006",
              severity: p.roles.some((r) => r.toLowerCase() === "anon") ? "CRITICAL" : "HIGH",
              table: tblKey,
              file: loc.file,
              line: loc.line,
              title: `Overly permissive ${p.cmd.toUpperCase()} policy \`${p.policyname}\` on \`${tblKey}\``,
              counterexample: `Policy \`${p.policyname}\` allows ${p.cmd.toUpperCase()} for \`${p.roles.join(", ")}\` using \`${checkExpr}\` with no tenant/admin scoping.`,
              help: `Restrict policy \`${p.policyname}\` on \`${tblKey}\` to an explicit owner/admin check (or remove write access for non-admin roles).`,
            });
          }
        }
      }

      const authEntry: TableContract["authenticated"] = {
        select: authSelectLevel,
        insert: authInsertLevel,
        update: authUpdateLevel,
        delete: authDeleteLevel,
        userMetadataEscalation: userMetaEsc,
      };
      if (selfEscalationCols.length > 0) {
        authEntry.selfEscalationCols = selfEscalationCols.sort();
      }

      contractTables[tblKey] = {
        rlsEnabled: true,
        state: "probed",
        anon: { select: anonSelectLevel },
        authenticated: authEntry,
      };
    }

    // 9. Probe Supabase Storage buckets & storage.objects policies (RLS-009)
    const bucketsRes = await db.query<{ id: string; name: string; public: boolean }>(
      `SELECT id, name, public FROM storage.buckets ORDER BY id;`
    );
    const storagePolRes = await db.query<{ policyname: string }>(
      `SELECT policyname FROM pg_policies WHERE schemaname = 'storage' AND tablename = 'objects';`
    );

    if (bucketsRes.rows.length > 0 || storagePolRes.rows.length > 0) {
      const targetBuckets =
        bucketsRes.rows.length > 0
          ? bucketsRes.rows
          : [{ id: "rls_check_probe", name: "rls_check_probe", public: false }];

      if (bucketsRes.rows.length === 0) {
        await db.query(
          `INSERT INTO storage.buckets (id, name, public) VALUES ('rls_check_probe', 'rls_check_probe', false) ON CONFLICT (id) DO NOTHING;`
        );
      }

      for (const b of targetBuckets) {
        const loc =
          policyLocs.get(`storage:${b.id.toLowerCase()}`) ||
          policyLocs.get("storage.objects") ||
          { file: sqlFiles[0]?.rel || "migrations", line: 1 };
        const isAllowedPublic =
          anonAllowed.has(`storage:${b.id.toLowerCase()}`) ||
          anonAllowed.has(b.id.toLowerCase());
        const objA = `${USER_A_ID}/sample_a.bin`;
        const objB = `${USER_B_ID}/sample_b.bin`;

        let anonSel: AccessLevel = "deny";
        let authSel: AccessLevel = "deny";
        let authIns: AccessLevel = "deny";
        let authDel: AccessLevel = "deny";

        if (b.public && !isAllowedPublic) {
          findings.push({
            ruleId: "RLS-009",
            severity: "HIGH",
            table: `storage:${b.id}`,
            file: loc.file,
            line: loc.line,
            title: `Storage bucket \`${b.id}\` is marked \`public = true\``,
            counterexample: "Public Supabase Storage buckets serve objects directly via CDN/API, bypassing SQL SELECT RLS policies.",
            help: `Set \`public = false\` on bucket \`${b.id}\` (or allowlist \`storage:${b.id}\` in \`rls.toml\` if intentionally public).`,
          });
        }

        // Seed two private objects for this bucket
        let seededStorage = false;
        try {
          await db.query(
            `INSERT INTO storage.objects (bucket_id, name, owner, owner_id) VALUES ($1, $2, $3, $4), ($1, $5, $6, $7);`,
            [b.id, objA, USER_A_ID, USER_A_ID, objB, USER_B_ID, USER_B_ID]
          );
          seededStorage = true;
        } catch (err) {
          warnings.push(
            `Skipped storage seeding for bucket \`${b.id}\`: ${err instanceof Error ? err.message.split("\n")[0] : String(err)}`
          );
        }

        if (seededStorage) {
          probesRun++;
          const stAnon = await execAsRole(db, "anon", { role: "anon" }, async () => {
            const res = await db.query(`SELECT 1 FROM storage.objects WHERE bucket_id = $1 LIMIT 1;`, [b.id]);
            return res.rows.length;
          });
          if (stAnon.ok && stAnon.value > 0) {
            anonSel = "allow";
            if (!isAllowedPublic) {
              findings.push({
                ruleId: "RLS-009",
                severity: "CRITICAL",
                table: `storage:${b.id}`,
                file: loc.file,
                line: loc.line,
                title: `Unauthenticated \`anon\` can list/read objects in storage bucket \`${b.id}\``,
                counterexample: `Role \`anon\` queried \`storage.objects\` for bucket \`${b.id}\` and received ${stAnon.value} object(s).`,
                help: `Restrict SELECT policy on \`storage.objects\` for bucket \`${b.id}\` to \`TO authenticated\` with owner/folder checks.`,
              });
            }
          }

          probesRun++;
          const stAuthSel = await execAsRole(db, "authenticated", claimsA, async () => {
            const other = await db.query(
              `SELECT 1 FROM storage.objects WHERE bucket_id = $1 AND name = $2;`,
              [b.id, objB]
            );
            const own = await db.query(
              `SELECT 1 FROM storage.objects WHERE bucket_id = $1 AND name = $2;`,
              [b.id, objA]
            );
            return { other: other.rows.length, own: own.rows.length };
          });
          if (stAuthSel.ok) {
            if (stAuthSel.value.other > 0) {
              authSel = "allow";
              if (!isAllowedPublic) {
                findings.push({
                  ruleId: "RLS-009",
                  severity: "CRITICAL",
                  table: `storage:${b.id}`,
                  file: loc.file,
                  line: loc.line,
                  title: `Cross-tenant SELECT leak on storage bucket \`${b.id}\``,
                  counterexample: `\`user_a\` read \`user_b\`'s object (\`${objB}\`) from \`storage.objects\`.`,
                  help: `Scope \`storage.objects\` SELECT policy to \`(storage.foldername(name))[1] = auth.uid()::text\` or \`owner = auth.uid()\`.`,
                });
              }
            } else {
              authSel = stAuthSel.value.own > 0 ? "own_row" : "deny";
            }
          }

          probesRun++;
          const stAuthIns = await execAsRole(db, "authenticated", claimsA, async () => {
            await db.exec("SAVEPOINT rls_st_ins_spoof;");
            try {
              await db.query(
                `INSERT INTO storage.objects (bucket_id, name, owner, owner_id) VALUES ($1, $2, $3, $4);`,
                [b.id, `${USER_B_ID}/spoof.txt`, USER_B_ID, USER_B_ID]
              );
              await db.exec("RELEASE SAVEPOINT rls_st_ins_spoof;");
              return "allow" as AccessLevel;
            } catch {
              await db.exec("ROLLBACK TO SAVEPOINT rls_st_ins_spoof;");
            }
            await db.exec("SAVEPOINT rls_st_ins_own;");
            try {
              await db.query(
                `INSERT INTO storage.objects (bucket_id, name, owner, owner_id) VALUES ($1, $2, $3, $4);`,
                [b.id, `${USER_A_ID}/own.txt`, USER_A_ID, USER_A_ID]
              );
              await db.exec("RELEASE SAVEPOINT rls_st_ins_own;");
              return "own_row" as AccessLevel;
            } catch {
              await db.exec("ROLLBACK TO SAVEPOINT rls_st_ins_own;");
              return "deny" as AccessLevel;
            }
          });
          if (stAuthIns.ok) {
            authIns = stAuthIns.value;
            if (authIns === "allow") {
              findings.push({
                ruleId: "RLS-009",
                severity: "CRITICAL",
                table: `storage:${b.id}`,
                file: loc.file,
                line: loc.line,
                title: `Cross-tenant INSERT spoofing allowed on storage bucket \`${b.id}\``,
                counterexample: `\`user_a\` uploaded an object under \`user_b\`'s path (\`${USER_B_ID}/spoof.txt\`).`,
                help: `Add an INSERT policy on \`storage.objects\` checking \`(storage.foldername(name))[1] = auth.uid()::text\`.`,
              });
            }
          }

          probesRun++;
          const stAuthUpd = await execAsRole(db, "authenticated", claimsA, async () => {
            const updB = await db.query(
              `UPDATE storage.objects SET owner_id = $1 WHERE bucket_id = $2 AND name = $3 RETURNING 1;`,
              [USER_A_ID, b.id, objB]
            );
            return updB.rows.length > 0;
          });
          if (stAuthUpd.ok && stAuthUpd.value) {
            findings.push({
              ruleId: "RLS-009",
              severity: "CRITICAL",
              table: `storage:${b.id}`,
              file: loc.file,
              line: loc.line,
              title: `Cross-tenant UPDATE allowed on storage bucket \`${b.id}\``,
              counterexample: `\`user_a\` modified metadata/ownership of \`user_b\`'s object (\`${objB}\`) in \`storage.objects\`.`,
              help: `Restrict UPDATE policy on \`storage.objects\` for bucket \`${b.id}\` with both \`USING\` and \`WITH CHECK\` owner/folder checks.`,
            });
          }

          probesRun++;
          const stAuthDel = await execAsRole(db, "authenticated", claimsA, async () => {
            const delB = await db.query(
              `DELETE FROM storage.objects WHERE bucket_id = $1 AND name = $2 RETURNING 1;`,
              [b.id, objB]
            );
            if (delB.rows.length > 0) return "allow" as AccessLevel;
            const delA = await db.query(
              `DELETE FROM storage.objects WHERE bucket_id = $1 AND name = $2 RETURNING 1;`,
              [b.id, objA]
            );
            return delA.rows.length > 0 ? ("own_row" as AccessLevel) : ("deny" as AccessLevel);
          });
          if (stAuthDel.ok) {
            authDel = stAuthDel.value;
            if (authDel === "allow") {
              findings.push({
                ruleId: "RLS-009",
                severity: "CRITICAL",
                table: `storage:${b.id}`,
                file: loc.file,
                line: loc.line,
                title: `Cross-tenant DELETE allowed on storage bucket \`${b.id}\``,
                counterexample: `\`user_a\` deleted \`user_b\`'s object (\`${objB}\`) from \`storage.objects\`.`,
                help: `Scope \`storage.objects\` DELETE policy to the owning user/folder.`,
              });
            }
          }
        }

        contractStorage[b.id] = {
          public: b.public,
          anonSelect: anonSel,
          authSelect: authSel,
          authInsert: authIns,
          authDelete: authDel,
        };
      }
    }

    const contract = normalizeContract({
      version: 1,
      replayStatus,
      failedMigrations: failedMigrations.map((f) => f.file),
      tables: contractTables,
      views: contractViews,
      rpcs: contractRpcs,
      storage: contractStorage,
    });

    return {
      elapsedMs: Math.round(performance.now() - t0),
      migrationsLoaded: sqlFiles.length,
      replayStatus,
      failedMigrations,
      tablesChecked: allTables.length,
      probesRun,
      warnings: Array.from(new Set(warnings)),
      findings,
      contract,
    };
  } finally {
    await db.close();
  }
}

export async function runRlsCheck(
  migrationsDir: string,
  options: { anonAllowedTables?: string[]; ignoreTables?: string[] } = {}
): Promise<ProbeReport> {
  const absDir = path.resolve(migrationsDir);
  if (!statSync(absDir, { throwIfNoEntry: false })?.isDirectory()) {
    throw new Error(`Migrations directory not found: ${absDir}`);
  }
  const baseName = path.basename(absDir);
  const files: MigrationFile[] = readdirSync(absDir)
    .filter((f) => {
      const low = f.toLowerCase();
      if (!low.endsWith(".sql")) return false;
      // Skip rollback/down/seed SQL accidentally mixed into migrations dir
      if (low.endsWith(".down.sql") || low.includes("_rollback") || low === "seed.sql") return false;
      return true;
    })
    .sort()
    .map((f) => ({
      rel: path.posix.join(baseName, f),
      content: readFileSync(path.join(absDir, f), "utf8"),
    }));
  return runRlsCheckFromFiles(files, options);
}
