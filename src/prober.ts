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
import { preprocessMigrationSQL, SUPABASE_BOOTSTRAP_SQL } from "./stubber.js";

export type Severity = "CRITICAL" | "HIGH" | "MEDIUM";

export interface RlsFinding {
  ruleId: string;
  severity: Severity;
  table: string;
  file: string;
  line: number;
  title: string;
  counterexample: string;
  help: string;
}

export interface ProbeReport {
  elapsedMs: number;
  migrationsLoaded: number;
  tablesChecked: number;
  probesRun: number;
  warnings: string[];
  findings: RlsFinding[];
}

export const USER_A_ID = "11111111-1111-1111-1111-111111111111";
export const USER_B_ID = "22222222-2222-2222-2222-222222222222";
export const ORG_A_ID = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
export const ORG_B_ID = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";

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
}

interface FkInfo {
  col: string;
  refTable: string;
  refCol: string;
}

function indexSqlLocations(files: { rel: string; content: string }[]) {
  const tableLocs = new Map<string, SourceLoc>();
  const funcLocs = new Map<string, SourceLoc>();
  const policyLocs = new Map<string, SourceLoc>();

  for (const f of files) {
    const lines = f.content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const tblMatch = line.match(/CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:public\.)?["']?([a-zA-Z0-9_]+)["']?/i);
      if (tblMatch) {
        tableLocs.set(tblMatch[1].toLowerCase(), { file: f.rel, line: i + 1 });
      }
      const fnMatch = line.match(/CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+(?:public\.)?["']?([a-zA-Z0-9_]+)["']?/i);
      if (fnMatch) {
        funcLocs.set(fnMatch[1].toLowerCase(), { file: f.rel, line: i + 1 });
      }
      const polMatch = line.match(/CREATE\s+POLICY\s+["']?([^"'\s]+)["']?\s+ON\s+(?:public\.)?["']?([a-zA-Z0-9_]+)["']?/i);
      if (polMatch) {
        const key = polMatch[2].toLowerCase();
        if (!policyLocs.has(key)) {
          policyLocs.set(key, { file: f.rel, line: i + 1 });
        }
      }
    }
  }
  return { tableLocs, funcLocs, policyLocs };
}

function isUserCol(name: string): boolean {
  return /^(user_id|owner_id|author_id|created_by|member_id|account_id)$/i.test(name);
}

function isOrgCol(name: string): boolean {
  return /^(org_id|organization_id|tenant_id|workspace_id|team_id)$/i.test(name);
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
    const parent = seededPks.get(fk.refTable);
    if (parent) {
      return tenant === "a" ? parent.a : parent.b;
    }
  }
  if (isUserCol(col.name)) return userId;
  if (isOrgCol(col.name)) return orgId;

  const udt = col.udtName.toLowerCase();
  const dt = col.dataType.toLowerCase();

  // Custom ENUM type
  const enumVals = enums.get(udt);
  if (enumVals && enumVals.length > 0) {
    return enumVals[0];
  }

  // Postgres array columns (_text, _uuid, _int4, etc.)
  if (udt.startsWith("_")) {
    return "{}";
  }

  // pgvector column (e.g. vector(1536))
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

function topoSortTables(tables: string[], fkMap: Map<string, FkInfo[]>): string[] {
  const visited = new Set<string>();
  const visiting = new Set<string>();
  const ordered: string[] = [];

  function visit(t: string) {
    if (visited.has(t) || visiting.has(t)) return;
    visiting.add(t);
    for (const fk of fkMap.get(t) || []) {
      if (fk.refTable !== t && tables.includes(fk.refTable)) {
        visit(fk.refTable);
      }
    }
    visiting.delete(t);
    visited.add(t);
    ordered.push(t);
  }
  for (const t of tables) visit(t);
  return ordered;
}

async function execAsRole<T>(
  db: PGlite,
  role: "anon" | "authenticated",
  claims: Record<string, unknown> | null,
  fn: () => Promise<T>
): Promise<{ ok: true; value: T } | { ok: false; error: string }> {
  await db.exec("BEGIN;");
  try {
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

export async function runRlsCheck(
  migrationsDir: string,
  options: { anonAllowedTables?: string[]; ignoreTables?: string[] } = {}
): Promise<ProbeReport> {
  const t0 = performance.now();
  const absDir = path.resolve(migrationsDir);
  if (!statSync(absDir, { throwIfNoEntry: false })?.isDirectory()) {
    throw new Error(`Migrations directory not found: ${absDir}`);
  }

  const sqlFiles = readdirSync(absDir)
    .filter((f) => f.toLowerCase().endsWith(".sql"))
    .sort()
    .map((f) => ({
      rel: path.posix.join(path.basename(absDir), f),
      content: readFileSync(path.join(absDir, f), "utf8"),
    }));

  const { tableLocs, funcLocs, policyLocs } = indexSqlLocations(sqlFiles);
  const warnings: string[] = [];
  const findings: RlsFinding[] = [];
  const anonAllowed = new Set((options.anonAllowedTables || []).map((s) => s.toLowerCase()));
  const ignoredTables = new Set((options.ignoreTables || ["schema_migrations", "spatial_ref_sys"]).map((s) => s.toLowerCase()));

  const db = new PGlite({
    extensions: {
      btree_gist,
      citext,
      hstore,
      ltree,
      pg_trgm,
      pgcrypto,
      unaccent,
      uuid_ossp,
      vector,
    },
  });
  let probesRun = 0;

  try {
    await db.exec(SUPABASE_BOOTSTRAP_SQL);
    await db.query(
      `INSERT INTO auth.users (id, email, raw_app_meta_data) VALUES ($1, 'user_a@example.com', $2::jsonb), ($3, 'user_b@example.com', $4::jsonb);`,
      [USER_A_ID, JSON.stringify({ org_id: ORG_A_ID }), USER_B_ID, JSON.stringify({ org_id: ORG_B_ID })]
    );

    for (const f of sqlFiles) {
      const pre = preprocessMigrationSQL(f.content);
      warnings.push(...pre.warnings);
      await db.exec(pre.sql);
    }

    // 1. Check SECURITY DEFINER functions in public lacking SET search_path
    const secDefRes = await db.query<{ proname: string; proconfig: string[] | null }>(`
      SELECT p.proname, p.proconfig
      FROM pg_proc p
      JOIN pg_namespace n ON n.oid = p.pronamespace
      WHERE n.nspname = 'public' AND p.prosecdef = true;
    `);
    for (const fn of secDefRes.rows) {
      const hasSearchPath = (fn.proconfig || []).some((c) => c.toLowerCase().startsWith("search_path="));
      if (!hasSearchPath) {
        const loc = funcLocs.get(fn.proname.toLowerCase()) || { file: sqlFiles[0]?.rel || "migrations", line: 1 };
        findings.push({
          ruleId: "RLS-002",
          severity: "HIGH",
          table: `public.${fn.proname}()`,
          file: loc.file,
          line: loc.line,
          title: `SECURITY DEFINER function \`public.${fn.proname}()\` lacks \`SET search_path\``,
          counterexample: "Function executes with creator privileges using caller's mutable search_path.",
          help: "Add `SET search_path = public, pg_temp` to the function definition.",
        });
      }
    }

    // 2. Introspect custom ENUM types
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

    // 3. Introspect public base tables + RLS status
    const tablesRes = await db.query<{ relname: string; relrowsecurity: boolean }>(`
      SELECT c.relname, c.relrowsecurity
      FROM pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace
      WHERE n.nspname = 'public' AND c.relkind = 'r'
      ORDER BY c.relname;
    `);

    const allTables = tablesRes.rows.map((r) => r.relname).filter((t) => !ignoredTables.has(t.toLowerCase()));
    const rlsEnabledTables: string[] = [];

    for (const row of tablesRes.rows) {
      if (ignoredTables.has(row.relname.toLowerCase())) continue;
      if (!row.relrowsecurity) {
        const loc = tableLocs.get(row.relname.toLowerCase()) || { file: sqlFiles[0]?.rel || "migrations", line: 1 };
        findings.push({
          ruleId: "RLS-001",
          severity: "CRITICAL",
          table: `public.${row.relname}`,
          file: loc.file,
          line: loc.line,
          title: `Row-Level Security is DISABLED on table \`public.${row.relname}\``,
          counterexample: "Any `anon` or `authenticated` caller can read, update, and delete all rows.",
          help: `Run \`ALTER TABLE public.${row.relname} ENABLE ROW LEVEL SECURITY;\` and add explicit policies.`,
        });
      } else {
        rlsEnabledTables.push(row.relname);
      }
    }

    // 4. Introspect columns & foreign keys for RLS-enabled tables
    const colMap = new Map<string, ColInfo[]>();
    const fkMap = new Map<string, FkInfo[]>();

    for (const t of rlsEnabledTables) {
      const cRes = await db.query<{
        column_name: string;
        data_type: string;
        udt_name: string;
        formatted_type: string;
        is_nullable: string;
        column_default: string | null;
        is_identity: string;
      }>(
        `SELECT a.attname AS column_name,
                ic.data_type,
                ic.udt_name,
                format_type(a.atttypid, a.atttypmod) AS formatted_type,
                ic.is_nullable,
                ic.column_default,
                ic.is_identity
         FROM information_schema.columns ic
         JOIN pg_class c ON c.relname = ic.table_name
         JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = ic.table_schema
         JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = ic.column_name
         WHERE ic.table_schema = 'public' AND ic.table_name = $1
         ORDER BY ic.ordinal_position;`,
        [t]
      );
      colMap.set(
        t,
        cRes.rows.map((c) => ({
          name: c.column_name,
          dataType: c.data_type,
          udtName: c.udt_name,
          formattedType: c.formatted_type,
          isNullable: c.is_nullable === "YES",
          hasDefault: c.column_default !== null,
          isIdentity: c.is_identity === "YES",
        }))
      );

      const fkRes = await db.query<{ col: string; ref_table: string; ref_col: string }>(
        `SELECT kcu.column_name AS col, ccu.table_name AS ref_table, ccu.column_name AS ref_col
         FROM information_schema.table_constraints tc
         JOIN information_schema.key_column_usage kcu
           ON tc.constraint_name = kcu.constraint_name AND tc.table_schema = kcu.table_schema
         JOIN information_schema.constraint_column_usage ccu
           ON ccu.constraint_name = tc.constraint_name AND ccu.table_schema = tc.table_schema
         WHERE tc.constraint_type = 'FOREIGN KEY' AND tc.table_schema = 'public' AND tc.table_name = $1;`,
        [t]
      );
      fkMap.set(
        t,
        fkRes.rows.map((r) => ({ col: r.col, refTable: r.ref_table, refCol: r.ref_col }))
      );
    }

    // 5. Seed 1 row for User A (org_1) and 1 row for User B (org_2) per table with resilience
    const orderedTables = topoSortTables(rlsEnabledTables, fkMap);
    const seededPks = new Map<string, { a: string; b: string }>();

    const buildRowData = (t: string, userId: string, orgId: string, tenant: "a" | "b", tag: string) => {
      const cols = colMap.get(t) || [];
      const fks = fkMap.get(t) || [];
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
      const rowA = buildRowData(t, USER_A_ID, ORG_A_ID, "a", tag);
      const rowB = buildRowData(t, USER_B_ID, ORG_B_ID, "b", tag);

      const insertSeed = async (r: { names: string[]; vals: unknown[] }): Promise<string> => {
        if (r.names.length === 0) {
          const res = await db.query<{ id?: unknown }>(`INSERT INTO public."${t}" DEFAULT VALUES RETURNING *;`);
          return String(res.rows[0]?.id ?? "");
        }
        const ph = r.names.map((_, i) => `$${i + 1}`).join(", ");
        const colSql = r.names.map((n) => `"${n}"`).join(", ");
        const res = await db.query<{ id?: unknown }>(
          `INSERT INTO public."${t}" (${colSql}) VALUES (${ph}) RETURNING *;`,
          r.vals
        );
        return String(res.rows[0]?.id ?? r.vals[0] ?? "");
      };

      try {
        const pkA = await insertSeed(rowA);
        const pkB = await insertSeed(rowB);
        seededPks.set(t, { a: pkA, b: pkB });
      } catch (err) {
        warnings.push(
          `Skipped synthetic seeding for \`public.${t}\`: ${err instanceof Error ? err.message.split("\n")[0] : String(err)}`
        );
      }
    }

    const claimsA = {
      sub: USER_A_ID,
      role: "authenticated",
      email: "user_a@example.com",
      app_metadata: { org_id: ORG_A_ID },
      org_id: ORG_A_ID,
    };

    // 6. Run live adversarial probes for every seeded RLS-enabled table
    for (const t of orderedTables) {
      const pks = seededPks.get(t);
      if (!pks) continue;

      const loc = policyLocs.get(t.toLowerCase()) || tableLocs.get(t.toLowerCase()) || { file: sqlFiles[0]?.rel || "migrations", line: 1 };
      const cols = colMap.get(t) || [];
      const ownerCol = cols.find((c) => isUserCol(c.name))?.name || cols.find((c) => isOrgCol(c.name))?.name;
      const pkCol = cols.find((c) => c.name.toLowerCase() === "id")?.name || ownerCol;

      // Probe 1: anon SELECT
      probesRun++;
      if (!anonAllowed.has(t.toLowerCase())) {
        const anonSel = await execAsRole(db, "anon", { role: "anon" }, async () => {
          const res = await db.query(`SELECT * FROM public."${t}" LIMIT 1;`);
          return res.rows.length;
        });
        if (anonSel.ok && anonSel.value > 0) {
          findings.push({
            ruleId: "RLS-003",
            severity: "CRITICAL",
            table: `public.${t}`,
            file: loc.file,
            line: loc.line,
            title: `Unauthenticated \`anon\` role can SELECT rows from \`public.${t}\``,
            counterexample: `Role \`anon\` executed \`SELECT * FROM public.${t}\` and read ${anonSel.value} row(s).`,
            help: `Restrict SELECT policy on \`public.${t}\` to \`TO authenticated\` (or \`REVOKE ALL ON public.${t} FROM anon\`).`,
          });
        }
      }

      // Probe 2: User A SELECT User B's row (skip if table is explicitly declared public-read in anon_allowed)
      if (pkCol && pks.b && !anonAllowed.has(t.toLowerCase())) {
        probesRun++;
        const crossSel = await execAsRole(db, "authenticated", claimsA, async () => {
          const res = await db.query(`SELECT * FROM public."${t}" WHERE "${pkCol}" = $1;`, [
            pkCol === ownerCol && isOrgCol(ownerCol) ? ORG_B_ID : pks.b,
          ]);
          return res.rows.length;
        });
        if (crossSel.ok && crossSel.value > 0) {
          findings.push({
            ruleId: "RLS-004",
            severity: "CRITICAL",
            table: `public.${t}`,
            file: loc.file,
            line: loc.line,
            title: `Cross-tenant SELECT leak on \`public.${t}\``,
            counterexample: `\`user_a\` (${ORG_A_ID}) queried \`user_b\`'s row -> returned ${crossSel.value} row(s).`,
            help: `Tighten SELECT \`USING (...)\` policy on \`public.${t}\` to enforce \`auth.uid() = user_id\` or tenant isolation.`,
          });
        }
      }

      // Probe 3: User A UPDATE User B's row OR column-smuggle own row's owner/org to User B
      if (ownerCol && pkCol) {
        probesRun++;
        const targetOwnerVal = isOrgCol(ownerCol) ? ORG_B_ID : USER_B_ID;
        const crossUpd = await execAsRole(db, "authenticated", claimsA, async () => {
          const resB = await db.query(
            `UPDATE public."${t}" SET "${ownerCol}" = $1 WHERE "${pkCol}" = $2 RETURNING 1;`,
            [targetOwnerVal, pks.b]
          );
          if (resB.rows.length > 0) return "updated_other_tenant";
          const resSmuggle = await db.query(
            `UPDATE public."${t}" SET "${ownerCol}" = $1 WHERE "${pkCol}" = $2 RETURNING 1;`,
            [targetOwnerVal, pks.a]
          );
          if (resSmuggle.rows.length > 0) return "missing_with_check";
          return "blocked";
        });
        if (crossUpd.ok && crossUpd.value !== "blocked") {
          const isSmuggle = crossUpd.value === "missing_with_check";
          findings.push({
            ruleId: "RLS-005",
            severity: "CRITICAL",
            table: `public.${t}`,
            file: loc.file,
            line: loc.line,
            title: isSmuggle
              ? `Cross-tenant UPDATE column-smuggling on \`public.${t}\` (missing WITH CHECK)`
              : `Cross-tenant UPDATE allowed on \`public.${t}\``,
            counterexample: isSmuggle
              ? `\`user_a\` updated its own row setting \`${ownerCol} = '${targetOwnerVal}'\` -> SUCCEEDED.`
              : `\`user_a\` updated \`user_b\`'s row directly -> SUCCEEDED.`,
            help: `Add \`WITH CHECK (${ownerCol} = ...)\` to the UPDATE policy on \`public.${t}\`.`,
          });
        }
      }

      // Probe 4: User A INSERT claiming User B ownership OR DELETE User B's row
      if (ownerCol && pkCol) {
        probesRun++;
        const spoofRow = buildRowData(t, USER_B_ID, ORG_B_ID, "b", "999");
        const crossInsOrDel = await execAsRole(db, "authenticated", claimsA, async () => {
          try {
            const ph = spoofRow.names.map((_, i) => `$${i + 1}`).join(", ");
            const colSql = spoofRow.names.map((n) => `"${n}"`).join(", ");
            await db.query(`INSERT INTO public."${t}" (${colSql}) VALUES (${ph});`, spoofRow.vals);
            return "spoof_insert_succeeded";
          } catch {
            // INSERT blocked; now try DELETE on User B's row
          }
          const delRes = await db.query(`DELETE FROM public."${t}" WHERE "${pkCol}" = $1 RETURNING 1;`, [pks.b]);
          if (delRes.rows.length > 0) return "cross_delete_succeeded";
          return "blocked";
        });
        if (crossInsOrDel.ok && crossInsOrDel.value !== "blocked") {
          const isIns = crossInsOrDel.value === "spoof_insert_succeeded";
          findings.push({
            ruleId: "RLS-006",
            severity: "CRITICAL",
            table: `public.${t}`,
            file: loc.file,
            line: loc.line,
            title: isIns
              ? `Cross-tenant INSERT spoofing allowed on \`public.${t}\``
              : `Cross-tenant DELETE allowed on \`public.${t}\``,
            counterexample: isIns
              ? `\`user_a\` inserted a new row with \`${ownerCol}\` set to \`user_b\` -> SUCCEEDED.`
              : `\`user_a\` deleted \`user_b\`'s row -> SUCCEEDED.`,
            help: isIns
              ? `Add an INSERT policy with \`WITH CHECK (${ownerCol} = auth.uid())\` on \`public.${t}\`.`
              : `Restrict DELETE \`USING (...)\` policy on \`public.${t}\` to the owning user/tenant.`,
          });
        }
      }
    }

    return {
      elapsedMs: Math.round(performance.now() - t0),
      migrationsLoaded: sqlFiles.length,
      tablesChecked: allTables.length,
      probesRun,
      warnings: Array.from(new Set(warnings)),
      findings,
    };
  } finally {
    await db.close();
  }
}
