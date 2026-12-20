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

export function formatTextReport(report: ProbeReport, drifts: ContractDrift[] = []): string {
  const lines: string[] = [];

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

export function formatMarkdownReport(report: ProbeReport, drifts: ContractDrift[] = []): string {
  const lines: string[] = [];
  const widenings = drifts.filter((d) => d.kind === "widening");

  if (report.findings.length === 0 && widenings.length === 0) {
    lines.push(
      `### rls-check passed (${report.tablesChecked} table(s), ${report.probesRun} probes in ${report.elapsedMs}ms)`
    );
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
    `### rls-check found ${report.findings.length} issue(s) and ${widenings.length} contract widening(s)`
  );
  lines.push("");

  if (widenings.length > 0) {
    lines.push("#### Contract widenings");
    for (const d of widenings) {
      lines.push(`- **WIDENING** ${escapeMd(d.message)}`);
    }
    lines.push("");
  }

  if (report.findings.length > 0) {
    lines.push("| Severity | Rule | Target | Location | Fix |");
    lines.push("| :--- | :--- | :--- | :--- | :--- |");
    for (const f of report.findings) {
      lines.push(
        `| ${escapeMd(f.severity)} | \`${escapeMd(f.ruleId)}\` | \`${escapeMd(f.table)}\` | \`${escapeMd(f.file)}:${f.line}\` | ${escapeMd(f.help)} |`
      );
    }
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
            version: "0.3.0",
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
