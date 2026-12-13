#!/usr/bin/env node
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { loadRlsConfig } from "./config.js";
import { formatSarifReport, formatTextReport } from "./diagnostics.js";
import { runRlsCheck } from "./prober.js";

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

async function main() {
  const args = process.argv.slice(2);
  if (args[0] === "-h" || args[0] === "--help") {
    console.log(
      "Usage:\n  rls-check [migrations-dir] [--format text|json|sarif] [--config rls.toml]\n  rls-check init [--dir .]"
    );
    process.exit(0);
  }

  if (args[0] === "init") {
    const dirIdx = args.indexOf("--dir");
    const targetDir = dirIdx >= 0 && args[dirIdx + 1] ? args[dirIdx + 1] : ".";
    installClaudeHook(path.resolve(targetDir));
    process.exit(0);
  }

  let format = "text";
  let configPath: string | undefined;
  let dirArg: string | undefined;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--format" && args[i + 1]) {
      format = args[i + 1];
      i++;
    } else if (args[i] === "--config" && args[i + 1]) {
      configPath = args[i + 1];
      i++;
    } else if (!args[i].startsWith("-")) {
      dirArg = args[i];
    }
  }

  const migDir = findMigrationsDir(dirArg);
  const cfg = loadRlsConfig(migDir, configPath);
  const report = await runRlsCheck(migDir, {
    anonAllowedTables: cfg.anonAllowed,
    ignoreTables: cfg.ignoreTables,
  });

  if (format === "json") {
    console.log(JSON.stringify(report, null, 2));
  } else if (format === "sarif") {
    console.log(formatSarifReport(report));
  } else {
    console.log(formatTextReport(report));
  }

  const blockingSeverities =
    cfg.failOn === "critical"
      ? new Set(["CRITICAL"])
      : cfg.failOn === "medium"
        ? new Set(["CRITICAL", "HIGH", "MEDIUM"])
        : new Set(["CRITICAL", "HIGH"]);
  const hasBlocking = report.findings.some((f) => blockingSeverities.has(f.severity));
  process.exit(hasBlocking ? 1 : 0);
}

main().catch((err) => {
  console.error(`rls-check error: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(2);
});
