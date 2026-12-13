import type { ProbeReport } from "./prober.js";

export function formatTextReport(report: ProbeReport): string {
  const lines: string[] = [];

  if (report.warnings.length > 0) {
    for (const w of report.warnings) {
      lines.push(`WARN: ${w}`);
    }
    lines.push("");
  }

  if (report.findings.length === 0) {
    lines.push(
      `RLS Matrix Passed (${report.tablesChecked} table(s), ${report.probesRun} adversarial probe(s) in ${report.elapsedMs}ms)`
    );
    return lines.join("\n");
  }

  for (const f of report.findings) {
    lines.push(`${f.severity === "CRITICAL" || f.severity === "HIGH" ? "ERROR" : "WARN"}[${f.ruleId}] ${f.title}`);
    lines.push(`  --> ${f.file}:${f.line}`);
    lines.push(`  | Counterexample: ${f.counterexample}`);
    lines.push(`  = help: ${f.help}`);
    lines.push("");
  }

  lines.push(
    `Found ${report.findings.length} RLS issue(s) across ${report.tablesChecked} table(s) (${report.probesRun} probes in ${report.elapsedMs}ms).`
  );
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
            version: "0.1.0",
            informationUri: "https://github.com/gaussian-labs/rls-check",
          },
        },
        results: report.findings.map((f) => ({
          ruleId: f.ruleId,
          level: f.severity === "MEDIUM" ? "warning" : "error",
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
