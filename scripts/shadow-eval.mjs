#!/usr/bin/env node
/**
 * Reusable shadow-eval runner for rls-check.
 * Runs the built dist/src/prober.js across a cached corpus JSON directory
 * ({ rel, content }[] per file) and reports replay status, rule counts,
 * SAVEPOINT-verified patch coverage, and median latency.
 *
 * Usage:
 *   node scripts/shadow-eval.mjs <corpus-dir>
 */
import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { runRlsCheckFromFiles } from "../dist/src/prober.js";

const corpusDir = process.argv[2];
if (!corpusDir) {
  console.error("Usage: node scripts/shadow-eval.mjs <corpus-dir>");
  process.exit(2);
}

const files = readdirSync(corpusDir).filter((f) => f.endsWith(".json")).sort();
const times = [];
const ruleCounts = {};
let complete = 0;
let partial = 0;
let totalFindings = 0;
let verifiedPatches = 0;

for (const f of files) {
  const migs = JSON.parse(readFileSync(path.join(corpusDir, f), "utf8"));
  const r = await runRlsCheckFromFiles(migs);
  if (r.replayStatus === "complete") complete++;
  else partial++;
  times.push(r.elapsedMs);
  totalFindings += r.findings.length;
  for (const x of r.findings) {
    ruleCounts[x.ruleId] = (ruleCounts[x.ruleId] || 0) + 1;
    if (x.verifiedPatch) verifiedPatches++;
  }
  console.log(
    `${r.replayStatus.toUpperCase().padEnd(8)} ${f.replace(/\.json$/, "").replace(/__/g, "/")} — ${r.tablesChecked} tbls, ${r.findings.length} findings, ${r.findings.filter((x) => x.verifiedPatch).length} patches (${r.elapsedMs}ms)`
  );
}

times.sort((a, b) => a - b);
const medianMs = times.length ? times[Math.floor(times.length / 2)] : 0;
console.log("\n=== SUMMARY ===");
console.log(
  JSON.stringify(
    {
      repos: files.length,
      complete,
      partial,
      medianMs,
      totalFindings,
      verifiedPatches,
      patchCoveragePct: totalFindings ? Math.round((verifiedPatches / totalFindings) * 1000) / 10 : 0,
      ruleCounts,
    },
    null,
    2
  )
);
