#!/usr/bin/env node
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { scanAppAuthz } from "./app_authz.js";
import { loadRlsConfig } from "./config.js";
import { diffContracts, readContract, writeContract } from "./contract.js";
import { formatMarkdownReport, formatSarifReport, formatTextReport } from "./diagnostics.js";
import { runMcpStdioServer } from "./mcp.js";
import { runRlsCheck, runRlsCheckFromFiles } from "./prober.js";
import {
  buildProofPayload,
  canonicalJson,
  generateProofKeypair,
  hashReceipt,
  sha256Hex,
  signProof,
  verifyProof,
  type ProofKeypair,
  type ProofReceipt,
  type ProofTrustTier,
} from "./proof.js";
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
        "  rls-check [migrations-dir] [--app-dir dir] [--snapshot schema.json] [--format text|json|sarif|markdown] [--config rls.toml]",
        "  rls-check app [dir] [--format text|json|sarif|markdown]",
        "  rls-check contract [migrations-dir] [--snapshot schema.json] [--write [rls.contract.json]] [--accept-existing] [--config rls.toml]",
        "  rls-check diff [migrations-dir] [--snapshot schema.json] [--base rls.contract.json] [--format text|json|markdown] [--config rls.toml]",
        "  rls-check prove [migrations-dir] [--base rls.contract.json] [--key proof-key.json] [--write rls.proof.json] [--repo owner/name] [--base-sha SHA] [--head-sha SHA] [--prev prev.proof.json] [--config rls.toml]",
        "  rls-check verify <rls.proof.json> [--pubkey <spki-b64>] [--require-tier local-self-signed|ci-attested|independent-witness] [--require-pass] [--prev prev.proof.json]",
        "  rls-check keygen [--out proof-key.json] [--key-id ID]",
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

  if (args[0] === "keygen") {
    let outPath: string | undefined;
    let keyId: string | undefined;
    for (let i = 1; i < args.length; i++) {
      if (args[i] === "--out" && args[i + 1]) outPath = args[++i];
      else if (args[i] === "--key-id" && args[i + 1]) keyId = args[++i];
    }
    const kp = generateProofKeypair(keyId);
    if (outPath) {
      writeFileSync(path.resolve(outPath), JSON.stringify(kp, null, 2) + "\n", { encoding: "utf8", mode: 0o600 });
      console.log(`Wrote Ed25519 keypair (${kp.keyId}) to ${outPath}`);
      console.log(`Public key (SPKI b64): ${kp.publicKeySpkiB64}`);
    } else {
      console.log(JSON.stringify(kp, null, 2));
    }
    process.exit(0);
  }

  if (args[0] === "verify") {
    const receiptArg = args[1];
    if (!receiptArg || receiptArg.startsWith("-")) {
      throw new Error("Usage: rls-check verify <rls.proof.json> [--pubkey B64] [--require-tier TIER] [--require-pass] [--prev PREV.json]");
    }
    let pubkey: string | undefined;
    let requireTier: ProofTrustTier | undefined;
    let requirePass = false;
    let prevPath: string | undefined;
    for (let i = 2; i < args.length; i++) {
      if (args[i] === "--pubkey" && args[i + 1]) pubkey = args[++i];
      else if (args[i] === "--require-tier" && args[i + 1]) requireTier = args[++i] as ProofTrustTier;
      else if (args[i] === "--require-pass") requirePass = true;
      else if (args[i] === "--prev" && args[i + 1]) prevPath = args[++i];
    }
    const receipt = JSON.parse(readFileSync(path.resolve(receiptArg), "utf8"));
    let expectedPrevReceiptHash: string | undefined;
    if (prevPath) {
      const prevReceipt = JSON.parse(readFileSync(path.resolve(prevPath), "utf8")) as ProofReceipt;
      expectedPrevReceiptHash = hashReceipt(prevReceipt);
    }
    const res = verifyProof(receipt, {
      pinnedPublicKeySpkiB64: pubkey,
      requireTier,
      requirePass,
      expectedPrevReceiptHash,
    });
    if (res.valid) {
      console.log(`VALID gl-proof/v1 receipt (verdict=${res.verdict}, tier=${res.trustTier}, key=${res.keyId})`);
      process.exit(0);
    }
    console.error(`INVALID gl-proof/v1 receipt:`);
    for (const e of res.errors) console.error(`  - ${e}`);
    process.exit(1);
  }

  if (args[0] === "app") {
    let appDir = ".";
    let appFormat = "text";
    for (let i = 1; i < args.length; i++) {
      if (args[i] === "--format" && args[i + 1]) appFormat = args[++i];
      else if (!args[i].startsWith("-")) appDir = args[i];
    }
    const res = scanAppAuthz(path.resolve(appDir));
    const syntheticReport = {
      elapsedMs: 0,
      migrationsLoaded: 0,
      replayStatus: "complete" as const,
      failedMigrations: [],
      tablesChecked: res.filesScanned,
      probesRun: res.filesScanned,
      warnings: [],
      findings: res.findings,
      contract: { version: 1 as const, tables: {}, views: {}, rpcs: {} },
    };
    if (appFormat === "json") console.log(JSON.stringify(res, null, 2));
    else if (appFormat === "sarif") console.log(formatSarifReport(syntheticReport));
    else if (appFormat === "markdown") console.log(formatMarkdownReport(syntheticReport));
    else console.log(formatTextReport(syntheticReport));
    const hasBlocking = res.findings.some((f) => f.severity === "CRITICAL" || f.severity === "HIGH");
    process.exit(hasBlocking ? 1 : 0);
  }

  const subcommand = args[0] === "contract" || args[0] === "diff" || args[0] === "prove" ? args[0] : "check";
  const rest = subcommand === "check" ? args : args.slice(1);

  let format = "text";
  let configPath: string | undefined;
  let dirArg: string | undefined;
  let basePath = "rls.contract.json";
  let writeFlag = false;
  let writePath = subcommand === "prove" ? "rls.proof.json" : "rls.contract.json";
  let acceptExisting = false;
  let snapshotPath: string | undefined;
  let keyPath: string | undefined;
  let repoArg: string | null = null;
  let baseSha: string | null = null;
  let headSha: string | null = null;
  let prevProofPath: string | undefined;
  let appDirArg: string | undefined;
  let tierArg: ProofTrustTier = "local-self-signed";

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
    } else if (a === "--key" && rest[i + 1]) {
      keyPath = rest[++i];
    } else if (a === "--repo" && rest[i + 1]) {
      repoArg = rest[++i];
    } else if (a === "--base-sha" && rest[i + 1]) {
      baseSha = rest[++i];
    } else if (a === "--head-sha" && rest[i + 1]) {
      headSha = rest[++i];
    } else if (a === "--prev" && rest[i + 1]) {
      prevProofPath = rest[++i];
    } else if (a === "--tier" && rest[i + 1]) {
      tierArg = rest[++i] as ProofTrustTier;
    } else if (a === "--app-dir" && rest[i + 1]) {
      appDirArg = rest[++i];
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

  const issuedAt = new Date().toISOString();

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

  if (appDirArg) {
    const appRes = scanAppAuthz(path.resolve(appDirArg));
    report.findings.push(...appRes.findings);
  }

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

  if (subcommand === "prove") {
    const completedAt = new Date().toISOString();
    const absBase = path.resolve(basePath);
    const hasBase = existsSync(absBase);
    const baseContract = hasBase ? readContract(absBase) : null;
    const drifts = baseContract ? diffContracts(baseContract, report.contract) : [];
    const kp: ProofKeypair = keyPath
      ? (JSON.parse(readFileSync(path.resolve(keyPath), "utf8")) as ProofKeypair)
      : generateProofKeypair();
    const prevReceiptHash =
      prevProofPath && existsSync(path.resolve(prevProofPath))
        ? hashReceipt(JSON.parse(readFileSync(path.resolve(prevProofPath), "utf8")) as ProofReceipt)
        : null;
    const diffHash = sha256Hex(canonicalJson({ contract: report.contract, failed: report.failedMigrations }));
    const policyVersion = sha256Hex(
      canonicalJson({
        anonAllowed: cfg.anonAllowed,
        ignoreTables: cfg.ignoreTables,
        failOn: cfg.failOn,
        acceptedFindings: baseContract?.acceptedFindings || [],
      })
    );
    const payload = buildProofPayload(report, {
      adapterVersion: "0.5.2",
      trustTier: tierArg,
      subject: { repo: repoArg, base_sha: baseSha, head_sha: headSha },
      preStateContract: baseContract,
      diffHash,
      policyVersion,
      failOn: cfg.failOn,
      acceptedFindings: baseContract?.acceptedFindings || [],
      drifts,
      blockingSeverities: blockingSeveritySet(cfg.failOn),
      issuedAt,
      completedAt,
      prevReceiptHash,
    });
    const receipt = signProof(payload, kp);
    if (writeFlag) {
      writeFileSync(path.resolve(writePath), JSON.stringify(receipt, null, 2) + "\n", "utf8");
      console.log(`Wrote gl-proof/v1 receipt (${receipt.verdict}, ${receipt.trust_tier}) to ${writePath}`);
    } else {
      console.log(JSON.stringify(receipt, null, 2));
    }
    process.exit(receipt.verdict === "PASS" ? 0 : 1);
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
