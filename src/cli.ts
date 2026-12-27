#!/usr/bin/env node
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { loadRlsConfig } from "./config.js";
import { diffContracts, readContract, writeContract } from "./contract.js";
import { formatMarkdownReport, formatSarifReport, formatTextReport } from "./diagnostics.js";
import { runMcpStdioServer } from "./mcp.js";
import { runRlsCheck, runRlsCheckFromFiles } from "./prober.js";
import { SNAPSHOT_EXPORT_SQL, snapshotToMigrationSql, type SnapshotSchema } from "./snapshot.js";

function findMigrationsDir(explicitDir?: string): string {
  if (explicitDir) return explicitDir;
  for (const cand of ["supabase/migrations", "migrations"]) {
    if (existsSync(cand)) return cand;
  }
  throw new Error("Could not find `supabase/migrations` or `migrations`. Pass a directory path explicitly.");
}

function installClaudeHook(projectDir: string) {
  const claudeDir = path.join(projectDir, ".claude");
  const settingsPath = path.join(claudeDir, "settings.json");
  mkdirSync(claudeDir, { recursive: true });

  let settings: Record<string, unknown> = {};
  if (existsSync(settingsPath)) {
    try {
      settings = JSON.parse(readFileSync(settingsPath, "utf8")) as Record<string, unknown>;
    } catch {
      settings = {};
    }
  }

  const hooks = (settings.hooks as Record<string, unknown[]>) || {};
  const postToolUse = Array.isArray(hooks.PostToolUse) ? hooks.PostToolUse : [];

  const hookEntry = {
    matcher: "Edit|Write",
    hooks: [
      {
        type: "command",
        command: "npx rls-check",
      },
    ],
  };

  if (!JSON.stringify(postToolUse).includes("rls-check")) {
    postToolUse.push(hookEntry);
  }
  hooks.PostToolUse = postToolUse;
  settings.hooks = hooks;
  writeFileSync(settingsPath, JSON.stringify(settings, null, 2) + "\n", "utf8");
  console.log(`Installed Claude Code PostToolUse hook in ${settingsPath}`);
}

function blockingSeveritySet(failOn: string): Set<string> {
  return failOn === "critical"
    ? new Set(["CRITICAL"])
    : failOn === "medium"
      ? new Set(["CRITICAL", "HIGH", "MEDIUM"])
      : new Set(["CRITICAL", "HIGH"]);
}

async function main() {
  const args = process.argv.slice(2);
  if (args[0] === "-h" || args[0] === "--help") {
    console.log(
      [
        "Usage:",
        "  rls-check [migrations-dir] [--snapshot schema.json] [--format text|json|sarif|markdown] [--config rls.toml]",
        "  rls-check contract [migrations-dir] [--snapshot schema.json] [--write [rls.contract.json]] [--accept-existing] [--config rls.toml]",
        "  rls-check diff [migrations-dir] [--snapshot schema.json] [--base rls.contract.json] [--format text|json|markdown] [--config rls.toml]",
        "  rls-check snapshot-sql",
        "  rls-check mcp",
        "  rls-check init [--dir .]",
      ].join("\n")
    );
    process.exit(0);
  }

  if (args[0] === "snapshot-sql") {
    console.log(SNAPSHOT_EXPORT_SQL);
    process.exit(0);
  }

  if (args[0] === "mcp") {
    await runMcpStdioServer();
    process.exit(0);
  }

  if (args[0] === "init") {
    const dirIdx = args.indexOf("--dir");
    const targetDir = dirIdx >= 0 && args[dirIdx + 1] ? args[dirIdx + 1] : ".";
    installClaudeHook(path.resolve(targetDir));
    process.exit(0);
  }

  const subcommand = args[0] === "contract" || args[0] === "diff" ? args[0] : "check";
  const rest = subcommand === "check" ? args : args.slice(1);

  let format = "text";
  let configPath: string | undefined;
  let dirArg: string | undefined;
  let basePath = "rls.contract.json";
  let writeFlag = false;
  let writePath = "rls.contract.json";
  let acceptExisting = false;
  let snapshotPath: string | undefined;

  for (let i = 0; i < rest.length; i++) {
    const a = rest[i];
    if (a === "--format" && rest[i + 1]) {
      format = rest[++i];
    } else if (a === "--config" && rest[i + 1]) {
      configPath = rest[++i];
    } else if (a === "--base" && rest[i + 1]) {
      basePath = rest[++i];
    } else if (a === "--snapshot" && rest[i + 1]) {
      snapshotPath = rest[++i];
    } else if (a === "--write") {
      writeFlag = true;
      if (rest[i + 1] && !rest[i + 1].startsWith("-")) {
        writePath = rest[++i];
      }
    } else if (a === "--accept-existing") {
      acceptExisting = true;
    } else if (!a.startsWith("-")) {
      dirArg = a;
    }
  }

  const cfg = snapshotPath ? loadRlsConfig(".", configPath) : loadRlsConfig(findMigrationsDir(dirArg), configPath);
  const report = snapshotPath
    ? await runRlsCheckFromFiles(
        [
          {
            rel: "snapshot/schema.sql",
            content: snapshotToMigrationSql(JSON.parse(readFileSync(path.resolve(snapshotPath), "utf8")) as SnapshotSchema),
          },
        ],
        { anonAllowedTables: cfg.anonAllowed, ignoreTables: cfg.ignoreTables }
      )
    : await runRlsCheck(findMigrationsDir(dirArg), {
        anonAllowedTables: cfg.anonAllowed,
        ignoreTables: cfg.ignoreTables,
      });

  if (subcommand === "contract") {
    const blocking = report.findings.filter((f) => f.severity === "CRITICAL" || f.severity === "HIGH");
    if (writeFlag) {
      if (blocking.length > 0 && !acceptExisting) {
        console.error(
          `Refusing to write ${writePath}: found ${blocking.length} active CRITICAL/HIGH issue(s). Fix them first or pass --accept-existing to record them explicitly in acceptedFindings.`
        );
        console.error(formatTextReport(report));
        process.exit(1);
      }
      const contractToWrite = { ...report.contract };
      if (blocking.length > 0 && acceptExisting) {
        contractToWrite.acceptedFindings = Array.from(
          new Set(blocking.map((f) => `${f.ruleId}:${f.table}`))
        ).sort();
      }
      writeContract(path.resolve(writePath), contractToWrite);
      console.log(
        `Wrote ${writePath}${
          contractToWrite.acceptedFindings?.length
            ? ` (acceptedFindings: ${contractToWrite.acceptedFindings.length})`
            : ""
        }`
      );
      process.exit(0);
    }
    console.log(JSON.stringify(report.contract, null, 2));
    process.exit(0);
  }

  if (subcommand === "diff") {
    const absBase = path.resolve(basePath);
    if (!existsSync(absBase)) {
      throw new Error(`Base contract not found: ${absBase}. Generate one with \`rls-check contract --write\`.`);
    }
    const baseContract = readContract(absBase);
    const drifts = diffContracts(baseContract, report.contract);
    const accepted = new Set(baseContract.acceptedFindings || []);
    const blockingSeverities = blockingSeveritySet(cfg.failOn);
    const unacceptedFindings = report.findings.filter(
      (f) =>
        f.category !== "performance" &&
        f.ruleId !== "RLS-012" &&
        blockingSeverities.has(f.severity) &&
        !accepted.has(`${f.ruleId}:${f.table}`)
    );
    const hasWidening = drifts.some((d) => d.kind === "widening");

    if (format === "json") {
      console.log(JSON.stringify({ ...report, drifts, unacceptedFindings }, null, 2));
    } else if (format === "markdown") {
      console.log(formatMarkdownReport({ ...report, findings: unacceptedFindings }, drifts));
    } else {
      console.log(formatTextReport({ ...report, findings: unacceptedFindings }, drifts));
    }
    process.exit(hasWidening || unacceptedFindings.length > 0 ? 1 : 0);
  }

  if (format === "json") {
    console.log(JSON.stringify(report, null, 2));
  } else if (format === "sarif") {
    console.log(formatSarifReport(report));
  } else if (format === "markdown") {
    console.log(formatMarkdownReport(report));
  } else {
    console.log(formatTextReport(report));
  }

  const blockingSeverities = blockingSeveritySet(cfg.failOn);
  const hasBlocking = report.findings.some(
    (f) => f.category !== "performance" && f.ruleId !== "RLS-012" && blockingSeverities.has(f.severity)
  );
  const emptyPartialFailure = report.replayStatus === "partial" && report.tablesChecked === 0;
  process.exit(hasBlocking || emptyPartialFailure ? 1 : 0);
}

main().catch((err) => {
  console.error(`rls-check error: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(2);
});
