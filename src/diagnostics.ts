import type { ContractDrift } from "./contract.js";
import type { ProbeReport } from "./prober.js";

function escapeMd(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/`/g, "\\`")
    .replace(/\|/g, "\\|")
    .replace(/\r?\n/g, " ");
}

const SEV_RANK: Record<string, number> = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
};

function isPerfFinding(f: { ruleId: string; category?: string }): boolean {
  return f.category === "performance" || f.ruleId === "RLS-012";
}

export function sortFindingsBySeverity<T extends { severity: string; ruleId: string; table: string }>(
  findings: T[]
): T[] {
  return [...findings].sort(
    (a, b) =>
      (SEV_RANK[a.severity] ?? 9) - (SEV_RANK[b.severity] ?? 9) ||
      a.ruleId.localeCompare(b.ruleId) ||
      a.table.localeCompare(b.table)
  );
}

export function formatTextReport(report: ProbeReport, drifts: ContractDrift[] = []): string {
  const lines: string[] = [];

  if (report.replayStatus === "partial") {
    lines.push(
      `WARN: Partial replay (${report.failedMigrations?.length || 0} migration(s) failed). Downstream results may be marked unprobed.`
    );
    for (const fm of report.failedMigrations || []) {
      lines.push(`  - ${fm.file}: ${fm.error}`);
    }
    lines.push("");
  }

  if (report.warnings.length > 0) {
    for (const w of report.warnings) {
      lines.push(`WARN: ${w}`);
    }
    lines.push("");
  }

  if (drifts.length > 0) {
    lines.push("Contract diff:");
    for (const d of drifts) {
      const tag = d.kind === "widening" ? "WIDENING" : d.kind === "tightening" ? "TIGHTENING" : "INFO";
      lines.push(`  [${tag}] ${d.message}`);
    }
    lines.push("");
  }

  const securityFindings = report.findings.filter((f) => !isPerfFinding(f));
  const perfFindings = report.findings.filter((f) => isPerfFinding(f));

  if (securityFindings.length === 0 && perfFindings.length === 0) {
    if (report.replayStatus === "partial" && report.tablesChecked === 0) {
      lines.push(
        `RLS Check Incomplete: all migrations failed to replay (0 table(s), ${report.probesRun} probe(s) in ${report.elapsedMs}ms)`
      );
      return lines.join("\n");
    }
    lines.push(
      `RLS Matrix Passed (${report.tablesChecked} table(s), ${report.probesRun} adversarial probe(s) in ${report.elapsedMs}ms)`
    );
    return lines.join("\n");
  }

  for (const f of sortFindingsBySeverity(securityFindings)) {
    const tag = f.severity === "CRITICAL" || f.severity === "HIGH" ? "ERROR" : f.severity === "MEDIUM" ? "WARN" : "INFO";
    lines.push(`${tag}[${f.ruleId}] ${f.title}`);
    lines.push(`  --> ${f.file}:${f.line}`);
    lines.push(`  | Counterexample: ${f.counterexample}`);
    lines.push(`  = help: ${f.help}`);
    if (f.verifiedPatch) {
      lines.push(`  = verified fix (tested against your schema):`);
      for (const pl of f.verifiedPatch.split("\n")) {
        lines.push(`      ${pl}`);
      }
    }
    lines.push("");
  }

  if (perfFindings.length > 0) {
    const perfTables = new Set(perfFindings.map((f) => f.table));
    lines.push(
      `PERF[RLS-012] ${perfFindings.length} policy(ies) across ${perfTables.size} table(s) evaluate auth.uid()/auth.jwt()/auth.role() per row.`
    );
    lines.push(`  = help: Wrap as (select auth.uid()) so Postgres caches caller identity in a query initPlan.`);
    lines.push("");
  }

  if (securityFindings.length === 0) {
    lines.push(
      `RLS Matrix Passed (${report.tablesChecked} table(s), ${report.probesRun} adversarial probe(s) in ${report.elapsedMs}ms; ${perfFindings.length} perf advisory(ies)).`
    );
  } else {
    lines.push(
      `Found ${securityFindings.length} RLS security issue(s)${perfFindings.length > 0 ? ` (+ ${perfFindings.length} perf advisory(ies))` : ""} across ${report.tablesChecked} table(s) (${report.probesRun} probes in ${report.elapsedMs}ms).`
    );
  }
  return lines.join("\n");
}

export function formatMarkdownReport(report: ProbeReport, drifts: ContractDrift[] = []): string {
  const lines: string[] = [];
  const widenings = drifts.filter((d) => d.kind === "widening");

  const securityFindings = report.findings.filter((f) => !isPerfFinding(f));
  const perfFindings = report.findings.filter((f) => isPerfFinding(f));

  if (securityFindings.length === 0 && widenings.length === 0) {
    lines.push(
      `### rls-check passed (${report.tablesChecked} table(s), ${report.probesRun} probes in ${report.elapsedMs}ms)`
    );
    if (perfFindings.length > 0) {
      const perfTables = new Set(perfFindings.map((f) => f.table));
      lines.push("");
      lines.push(
        `> **Performance advisory (\`RLS-012\`):** ${perfFindings.length} policy(ies) across ${perfTables.size} table(s) call \`auth.uid()\`/\`auth.jwt()\`/\`auth.role()\` per row. Wrap as \`(select auth.uid())\` for initPlan caching.`
      );
    }
    if (drifts.length > 0) {
      lines.push("");
      lines.push("Contract updates:");
      for (const d of drifts) {
        lines.push(`- **${escapeMd(d.kind.toUpperCase())}** ${escapeMd(d.message)}`);
      }
    }
    return lines.join("\n");
  }

  lines.push(
    `### rls-check found ${securityFindings.length} security issue(s) and ${widenings.length} contract widening(s)`
  );
  lines.push("");

  if (widenings.length > 0) {
    lines.push("#### Contract widenings");
    for (const d of widenings) {
      lines.push(`- **WIDENING** ${escapeMd(d.message)}`);
    }
    lines.push("");
  }

  if (report.replayStatus === "partial") {
    lines.push(
      `> **Partial replay:** ${report.failedMigrations?.length || 0} migration(s) failed to apply cleanly. Results should not be treated as complete coverage.`
    );
    lines.push("");
  }

  if (securityFindings.length > 0) {
    const ordered = sortFindingsBySeverity(securityFindings);
    lines.push("| Severity | Rule | Target | Location | Fix |");
    lines.push("| :--- | :--- | :--- | :--- | :--- |");
    for (const f of ordered) {
      const fixText = f.verifiedPatch ? `${escapeMd(f.help)} *(verified SQL patch available)*` : escapeMd(f.help);
      lines.push(
        `| ${escapeMd(f.severity)} | \`${escapeMd(f.ruleId)}\` | \`${escapeMd(f.table)}\` | \`${escapeMd(f.file)}:${f.line}\` | ${fixText} |`
      );
    }
    const verified = ordered.filter((f) => f.verifiedPatch);
    if (verified.length > 0) {
      lines.push("");
      lines.push("#### Verified SQL fixes (tested against your schema)");
      for (const f of verified) {
        lines.push(`- \`${escapeMd(f.ruleId)}\` on \`${escapeMd(f.table)}\`:`);
        lines.push("```sql");
        lines.push(f.verifiedPatch!);
        lines.push("```");
      }
    }
  }

  if (perfFindings.length > 0) {
    const perfTables = new Set(perfFindings.map((f) => f.table));
    lines.push("");
    lines.push(
      `> **Performance advisory (\`RLS-012\`):** ${perfFindings.length} policy(ies) across ${perfTables.size} table(s) evaluate \`auth.uid()\`/\`auth.jwt()\`/\`auth.role()\` per row. Wrap as \`(select auth.uid())\` for initPlan caching.`
    );
  }

  return lines.join("\n");
}

export function formatSarifReport(report: ProbeReport): string {
  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "rls-check",
            version: "0.4.3",
            informationUri: "https://github.com/gaussian-labs/rls-check",
          },
        },
        results: report.findings.map((f) => ({
          ruleId: f.ruleId,
          level: isPerfFinding(f) || f.severity === "LOW" ? "note" : f.severity === "MEDIUM" ? "warning" : "error",
          message: {
            text: `${f.title}. Counterexample: ${f.counterexample} Fix: ${f.help}`,
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: { startLine: f.line },
              },
            },
          ],
        })),
      },
    ],
  };
  return JSON.stringify(sarif, null, 2);
}
