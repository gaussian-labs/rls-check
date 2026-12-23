import { existsSync } from "node:fs";
import path from "node:path";
import { createInterface } from "node:readline";
import { loadRlsConfig } from "./config.js";
import { diffContracts, readContract } from "./contract.js";
import { runRlsCheck, runRlsCheckFromFiles, type MigrationFile } from "./prober.js";
import { SNAPSHOT_EXPORT_SQL } from "./snapshot.js";

interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

const TOOLS = [
  {
    name: "check_rls",
    description:
      "Replay Postgres/Supabase SQL migrations ephemerally inside PGlite WASM (no Docker, no DB credentials) to detect RLS leaks, storage exposure, self-row escalation, unguarded SECURITY DEFINER RPCs, initPlan perf traps, and return SAVEPOINT-verified SQL patches.",
    inputSchema: {
      type: "object",
      properties: {
        migrationsDir: {
          type: "string",
          description: "Path to migrations directory (defaults to supabase/migrations or migrations).",
        },
        sqlFiles: {
          type: "array",
          description: "Optional inline migration files [{ rel, content }] to check without reading from disk.",
          items: {
            type: "object",
            properties: {
              rel: { type: "string" },
              content: { type: "string" },
            },
            required: ["rel", "content"],
          },
        },
      },
    },
  },
  {
    name: "diff_rls_contract",
    description:
      "Compare current Supabase migrations against a committed rls.contract.json baseline and report any permission widenings or unaccepted findings.",
    inputSchema: {
      type: "object",
      properties: {
        migrationsDir: { type: "string", description: "Path to migrations directory." },
        baseContractPath: { type: "string", description: "Path to rls.contract.json (defaults to ./rls.contract.json)." },
      },
    },
  },
  {
    name: "get_snapshot_sql",
    description:
      "Return the audited metadata-only, zero-row-data SQL query users can run in their own CI/DBA boundary to export a schema snapshot for `rls-check --snapshot`.",
    inputSchema: {
      type: "object",
      properties: {},
    },
  },
];

function resolveMigDir(explicit?: string): string {
  if (explicit) return path.resolve(explicit);
  for (const cand of ["supabase/migrations", "migrations"]) {
    if (existsSync(cand)) return path.resolve(cand);
  }
  throw new Error("Could not find `supabase/migrations` or `migrations`. Pass `migrationsDir` or `sqlFiles`.");
}

function send(msg: Record<string, unknown>) {
  process.stdout.write(JSON.stringify(msg) + "\n");
}

async function handleToolCall(name: string, args: Record<string, unknown>) {
  if (name === "get_snapshot_sql") {
    return { content: [{ type: "text", text: SNAPSHOT_EXPORT_SQL }] };
  }

  if (name === "check_rls") {
    const inlineFiles = Array.isArray(args.sqlFiles) ? (args.sqlFiles as MigrationFile[]) : undefined;
    const report = inlineFiles
      ? await runRlsCheckFromFiles(inlineFiles)
      : await (() => {
          const dir = resolveMigDir(typeof args.migrationsDir === "string" ? args.migrationsDir : undefined);
          const cfg = loadRlsConfig(dir);
          return runRlsCheck(dir, { anonAllowedTables: cfg.anonAllowed, ignoreTables: cfg.ignoreTables });
        })();
    return {
      content: [
        {
          type: "text",
          text: JSON.stringify(
            {
              replayStatus: report.replayStatus,
              failedMigrations: report.failedMigrations,
              tablesChecked: report.tablesChecked,
              probesRun: report.probesRun,
              elapsedMs: report.elapsedMs,
              findings: report.findings,
            },
            null,
            2
          ),
        },
      ],
    };
  }

  if (name === "diff_rls_contract") {
    const dir = resolveMigDir(typeof args.migrationsDir === "string" ? args.migrationsDir : undefined);
    const basePath = path.resolve(
      typeof args.baseContractPath === "string" ? args.baseContractPath : "rls.contract.json"
    );
    if (!existsSync(basePath)) {
      throw new Error(`Base contract not found: ${basePath}`);
    }
    const cfg = loadRlsConfig(dir);
    const baseContract = readContract(basePath);
    const report = await runRlsCheck(dir, { anonAllowedTables: cfg.anonAllowed, ignoreTables: cfg.ignoreTables });
    const drifts = diffContracts(baseContract, report.contract);
    const accepted = new Set(baseContract.acceptedFindings || []);
    const unacceptedFindings = report.findings.filter((f) => !accepted.has(`${f.ruleId}:${f.table}`));
    return {
      content: [
        {
          type: "text",
          text: JSON.stringify({ replayStatus: report.replayStatus, drifts, unacceptedFindings }, null, 2),
        },
      ],
    };
  }

  throw new Error(`Unknown tool: ${name}`);
}

export async function runMcpStdioServer(): Promise<void> {
  const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });

  for await (const line of rl) {
    const trimmed = line.trim();
    if (!trimmed) continue;

    let req: JsonRpcRequest;
    try {
      req = JSON.parse(trimmed) as JsonRpcRequest;
    } catch {
      send({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } });
      continue;
    }

    if (req.id === undefined || req.method.startsWith("notifications/")) {
      continue;
    }

    try {
      if (req.method === "initialize") {
        send({
          jsonrpc: "2.0",
          id: req.id,
          result: {
            protocolVersion: "2024-11-05",
            capabilities: { tools: {} },
            serverInfo: { name: "rls-check-cli", version: "0.4.3" },
          },
        });
      } else if (req.method === "tools/list") {
        send({ jsonrpc: "2.0", id: req.id, result: { tools: TOOLS } });
      } else if (req.method === "tools/call") {
        const params = req.params || {};
        const name = String(params.name || "");
        const args = (params.arguments && typeof params.arguments === "object"
          ? params.arguments
          : {}) as Record<string, unknown>;
        const result = await handleToolCall(name, args);
        send({ jsonrpc: "2.0", id: req.id, result });
      } else {
        send({ jsonrpc: "2.0", id: req.id, error: { code: -32601, message: `Method not found: ${req.method}` } });
      }
    } catch (err) {
      send({
        jsonrpc: "2.0",
        id: req.id,
        result: {
          isError: true,
          content: [{ type: "text", text: err instanceof Error ? err.message : String(err) }],
        },
      });
    }
  }
}
