import type { PGlite } from "@electric-sql/pglite";

/**
 * Closed-loop counterfactual patch verifier.
 * Applies a candidate SQL patch inside a SAVEPOINT on the live PGlite instance,
 * re-runs the adversarial exploit check AND (where applicable) a positive own-row check,
 * then rolls back cleanly. Emits the SQL patch ONLY when both hold.
 */
export async function verifyPatchInSavepoint(
  db: PGlite,
  patchSql: string,
  verifyFn: () => Promise<boolean>
): Promise<string | undefined> {
  await db.exec("BEGIN; SET statement_timeout = '3000ms';");
  try {
    await db.exec(patchSql);
    const ok = await verifyFn();
    await db.exec("ROLLBACK;");
    return ok ? patchSql : undefined;
  } catch {
    try {
      await db.exec("ROLLBACK;");
    } catch {
      // ignore rollback errors
    }
    return undefined;
  }
}

export async function verifyRoleCheckAfterPatch(
  db: PGlite,
  patchSql: string,
  role: "anon" | "authenticated",
  claims: Record<string, unknown> | null,
  checkFn: () => Promise<boolean>
): Promise<string | undefined> {
  await db.exec("BEGIN; SET statement_timeout = '3000ms';");
  try {
    await db.exec(patchSql);
    await db.exec(`SET LOCAL ROLE ${role};`);
    if (claims) {
      await db.query(`SELECT set_config('request.jwt.claims', $1, true);`, [JSON.stringify(claims)]);
    } else {
      await db.query(`SELECT set_config('request.jwt.claims', '', true);`);
    }
    const ok = await checkFn();
    await db.exec("ROLLBACK;");
    return ok ? patchSql : undefined;
  } catch {
    try {
      await db.exec("ROLLBACK;");
    } catch {
      // ignore rollback errors
    }
    return undefined;
  }
}
