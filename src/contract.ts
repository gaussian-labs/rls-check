import { readFileSync, writeFileSync } from "node:fs";

export type AccessLevel = "deny" | "own_row" | "allow" | "unprobed";
export type TriBool = boolean | "unprobed";

export interface TableContract {
  rlsEnabled: boolean;
  state: "probed" | "unprobed";
  anon: {
    select: AccessLevel;
  };
  authenticated: {
    select: AccessLevel;
    insert: AccessLevel;
    update: AccessLevel;
    delete: AccessLevel;
    userMetadataEscalation: TriBool;
    selfEscalationCols?: string[];
  };
}

export interface StorageBucketContract {
  public: boolean;
  anonSelect: AccessLevel;
  authSelect: AccessLevel;
  authInsert: AccessLevel;
  authDelete: AccessLevel;
}

export interface ViewContract {
  kind: "view" | "materialized_view";
  securityInvoker: boolean;
  anonSelectable: boolean;
  authSelectable: boolean;
}

export interface RpcContract {
  securityDefiner: boolean;
  hasSearchPath: boolean;
  anonExecutable: boolean;
  authenticatedExecutable: boolean;
  checksAuthUid: boolean;
}

export interface AccessContract {
  version: 1;
  replayStatus?: "complete" | "partial";
  failedMigrations?: string[];
  acceptedFindings?: string[];
  tables: Record<string, TableContract>;
  views: Record<string, ViewContract>;
  rpcs: Record<string, RpcContract>;
  storage?: Record<string, StorageBucketContract>;
}

export interface ContractDrift {
  kind: "widening" | "tightening" | "info";
  subject: string;
  field: string;
  from: string;
  to: string;
  message: string;
}

const ACCESS_RANK: Record<AccessLevel, number> = {
  deny: 0,
  own_row: 1,
  allow: 2,
  unprobed: -1,
};

function sortRecord<T>(rec: Record<string, T>): Record<string, T> {
  const out: Record<string, T> = {};
  for (const k of Object.keys(rec).sort()) {
    out[k] = rec[k];
  }
  return out;
}

export function normalizeContract(c: AccessContract): AccessContract {
  const out: AccessContract = {
    version: 1,
    tables: sortRecord(c.tables),
    views: sortRecord(c.views),
    rpcs: sortRecord(c.rpcs),
  };
  if (c.replayStatus) {
    out.replayStatus = c.replayStatus;
  }
  if (c.failedMigrations && c.failedMigrations.length > 0) {
    out.failedMigrations = Array.from(new Set(c.failedMigrations)).sort();
  }
  if (c.storage && Object.keys(c.storage).length > 0) {
    out.storage = sortRecord(c.storage);
  }
  if (c.acceptedFindings && c.acceptedFindings.length > 0) {
    out.acceptedFindings = Array.from(new Set(c.acceptedFindings)).sort();
  }
  return out;
}

export function readContract(filePath: string): AccessContract {
  const raw = JSON.parse(readFileSync(filePath, "utf8")) as AccessContract;
  if (!raw || raw.version !== 1) {
    throw new Error(`Unsupported contract version in ${filePath}`);
  }
  return normalizeContract({
    version: 1,
    replayStatus: raw.replayStatus,
    failedMigrations: raw.failedMigrations,
    acceptedFindings: raw.acceptedFindings,
    tables: raw.tables || {},
    views: raw.views || {},
    rpcs: raw.rpcs || {},
    storage: raw.storage,
  });
}

export function writeContract(filePath: string, contract: AccessContract): void {
  writeFileSync(filePath, JSON.stringify(normalizeContract(contract), null, 2) + "\n", "utf8");
}

function compareAccess(
  drifts: ContractDrift[],
  subject: string,
  field: string,
  from: AccessLevel,
  to: AccessLevel
) {
  if (from === to) return;
  if (from === "unprobed" || to === "unprobed") {
    drifts.push({
      kind: "info",
      subject,
      field,
      from,
      to,
      message: `${subject} ${field} changed ${from} -> ${to} (probeability changed)`,
    });
    return;
  }
  const kind = ACCESS_RANK[to] > ACCESS_RANK[from] ? "widening" : "tightening";
  drifts.push({
    kind,
    subject,
    field,
    from,
    to,
    message: `${subject} ${field}: ${from} -> ${to}`,
  });
}

export function diffContracts(base: AccessContract, current: AccessContract): ContractDrift[] {
  const drifts: ContractDrift[] = [];

  // Tables
  for (const [name, cur] of Object.entries(current.tables)) {
    const prev = base.tables[name];
    if (!prev) {
      if (!cur.rlsEnabled) {
        drifts.push({
          kind: "widening",
          subject: name,
          field: "rlsEnabled",
          from: "missing",
          to: "false",
          message: `New table ${name} created with RLS DISABLED`,
        });
      } else {
        if (cur.anon.select === "allow") {
          drifts.push({
            kind: "widening",
            subject: name,
            field: "anon.select",
            from: "missing",
            to: "allow",
            message: `New table ${name} grants anon SELECT`,
          });
        }
        for (const op of ["select", "insert", "update", "delete"] as const) {
          if (cur.authenticated[op] === "allow") {
            drifts.push({
              kind: "widening",
              subject: name,
              field: `authenticated.${op}`,
              from: "missing",
              to: "allow",
              message: `New table ${name} allows cross-tenant authenticated ${op.toUpperCase()}`,
            });
          }
        }
        if (cur.authenticated.userMetadataEscalation === true) {
          drifts.push({
            kind: "widening",
            subject: name,
            field: "authenticated.userMetadataEscalation",
            from: "missing",
            to: "true",
            message: `New table ${name} trusts self-editable user_metadata`,
          });
        }
        if (!drifts.some((d) => d.subject === name)) {
          drifts.push({
            kind: "info",
            subject: name,
            field: "table",
            from: "missing",
            to: cur.state,
            message: `New table ${name} added (${cur.state})`,
          });
        }
      }
      continue;
    }

    if (prev.rlsEnabled && !cur.rlsEnabled) {
      drifts.push({
        kind: "widening",
        subject: name,
        field: "rlsEnabled",
        from: "true",
        to: "false",
        message: `${name}: RLS was disabled`,
      });
    } else if (!prev.rlsEnabled && cur.rlsEnabled) {
      drifts.push({
        kind: "tightening",
        subject: name,
        field: "rlsEnabled",
        from: "false",
        to: "true",
        message: `${name}: RLS was enabled`,
      });
    }

    compareAccess(drifts, name, "anon.select", prev.anon.select, cur.anon.select);
    compareAccess(drifts, name, "authenticated.select", prev.authenticated.select, cur.authenticated.select);
    compareAccess(drifts, name, "authenticated.insert", prev.authenticated.insert, cur.authenticated.insert);
    compareAccess(drifts, name, "authenticated.update", prev.authenticated.update, cur.authenticated.update);
    compareAccess(drifts, name, "authenticated.delete", prev.authenticated.delete, cur.authenticated.delete);

    if (prev.authenticated.userMetadataEscalation !== cur.authenticated.userMetadataEscalation) {
      if (
        (prev.authenticated.userMetadataEscalation === false || prev.authenticated.userMetadataEscalation === "unprobed") &&
        cur.authenticated.userMetadataEscalation === true
      ) {
        drifts.push({
          kind: "widening",
          subject: name,
          field: "authenticated.userMetadataEscalation",
          from: String(prev.authenticated.userMetadataEscalation),
          to: "true",
          message: `${name}: user_metadata JWT escalation became reachable`,
        });
      } else if (prev.authenticated.userMetadataEscalation === true && cur.authenticated.userMetadataEscalation === false) {
        drifts.push({
          kind: "tightening",
          subject: name,
          field: "authenticated.userMetadataEscalation",
          from: "true",
          to: "false",
          message: `${name}: user_metadata JWT escalation closed`,
        });
      }
    }
  }

  // Views
  for (const [name, cur] of Object.entries(current.views)) {
    const prev = base.views[name];
    if (!prev) {
      if (cur.kind === "materialized_view" && (cur.anonSelectable || cur.authSelectable)) {
        drifts.push({
          kind: "widening",
          subject: name,
          field: "kind",
          from: "missing",
          to: "materialized_view",
          message: `New materialized view ${name} exposed to anon/authenticated`,
        });
      } else if (cur.kind === "view" && !cur.securityInvoker && (cur.anonSelectable || cur.authSelectable)) {
        drifts.push({
          kind: "widening",
          subject: name,
          field: "securityInvoker",
          from: "missing",
          to: "false",
          message: `New view ${name} lacks security_invoker = true`,
        });
      } else {
        drifts.push({
          kind: "info",
          subject: name,
          field: "view",
          from: "missing",
          to: cur.kind,
          message: `New ${cur.kind} ${name} added`,
        });
      }
      continue;
    }

    if (prev.securityInvoker && !cur.securityInvoker) {
      drifts.push({
        kind: "widening",
        subject: name,
        field: "securityInvoker",
        from: "true",
        to: "false",
        message: `${name}: security_invoker dropped`,
      });
    } else if (!prev.securityInvoker && cur.securityInvoker) {
      drifts.push({
        kind: "tightening",
        subject: name,
        field: "securityInvoker",
        from: "false",
        to: "true",
        message: `${name}: security_invoker enabled`,
      });
    }
    if (!prev.anonSelectable && cur.anonSelectable) {
      drifts.push({ kind: "widening", subject: name, field: "anonSelectable", from: "false", to: "true", message: `${name}: anon SELECT granted` });
    } else if (prev.anonSelectable && !cur.anonSelectable) {
      drifts.push({ kind: "tightening", subject: name, field: "anonSelectable", from: "true", to: "false", message: `${name}: anon SELECT revoked` });
    }
    if (!prev.authSelectable && cur.authSelectable) {
      drifts.push({ kind: "widening", subject: name, field: "authSelectable", from: "false", to: "true", message: `${name}: authenticated SELECT granted` });
    } else if (prev.authSelectable && !cur.authSelectable) {
      drifts.push({ kind: "tightening", subject: name, field: "authSelectable", from: "true", to: "false", message: `${name}: authenticated SELECT revoked` });
    }
  }

  // RPCs
  for (const [name, cur] of Object.entries(current.rpcs)) {
    const prev = base.rpcs[name];
    if (!prev) {
      if (cur.securityDefiner && (cur.anonExecutable || cur.authenticatedExecutable) && !cur.checksAuthUid) {
        drifts.push({
          kind: "widening",
          subject: name,
          field: "securityDefiner",
          from: "missing",
          to: "unguarded",
          message: `New SECURITY DEFINER RPC ${name} is callable without an auth.uid() guard`,
        });
      }
      if (cur.securityDefiner && !cur.hasSearchPath) {
        drifts.push({
          kind: "widening",
          subject: name,
          field: "hasSearchPath",
          from: "missing",
          to: "false",
          message: `New SECURITY DEFINER RPC ${name} lacks SET search_path`,
        });
      }
      continue;
    }

    if (!prev.anonExecutable && cur.anonExecutable) {
      drifts.push({ kind: "widening", subject: name, field: "anonExecutable", from: "false", to: "true", message: `${name}: anon EXECUTE granted` });
    } else if (prev.anonExecutable && !cur.anonExecutable) {
      drifts.push({ kind: "tightening", subject: name, field: "anonExecutable", from: "true", to: "false", message: `${name}: anon EXECUTE revoked` });
    }
    if (!prev.authenticatedExecutable && cur.authenticatedExecutable) {
      drifts.push({ kind: "widening", subject: name, field: "authenticatedExecutable", from: "false", to: "true", message: `${name}: authenticated EXECUTE granted` });
    } else if (prev.authenticatedExecutable && !cur.authenticatedExecutable) {
      drifts.push({ kind: "tightening", subject: name, field: "authenticatedExecutable", from: "true", to: "false", message: `${name}: authenticated EXECUTE revoked` });
    }
    if (prev.hasSearchPath && !cur.hasSearchPath) {
      drifts.push({ kind: "widening", subject: name, field: "hasSearchPath", from: "true", to: "false", message: `${name}: SET search_path removed` });
    } else if (!prev.hasSearchPath && cur.hasSearchPath) {
      drifts.push({ kind: "tightening", subject: name, field: "hasSearchPath", from: "false", to: "true", message: `${name}: SET search_path added` });
    }
    if (prev.checksAuthUid && !cur.checksAuthUid) {
      drifts.push({ kind: "widening", subject: name, field: "checksAuthUid", from: "true", to: "false", message: `${name}: auth.uid() guard removed` });
    } else if (!prev.checksAuthUid && cur.checksAuthUid) {
      drifts.push({ kind: "tightening", subject: name, field: "checksAuthUid", from: "false", to: "true", message: `${name}: auth.uid() guard added` });
    }
  }

  // Self-row escalation columns (RLS-011)
  for (const [name, cur] of Object.entries(current.tables)) {
    const prevCols = new Set(base.tables[name]?.authenticated.selfEscalationCols || []);
    const curCols = new Set(cur.authenticated.selfEscalationCols || []);
    for (const col of curCols) {
      if (!prevCols.has(col)) {
        drifts.push({
          kind: "widening",
          subject: name,
          field: `authenticated.selfEscalationCols.${col}`,
          from: "protected",
          to: "mutable",
          message: `${name}: auth-bearing column '${col}' became self-mutable`,
        });
      }
    }
  }

  // Storage buckets (RLS-009)
  const baseStorage = base.storage || {};
  const curStorage = current.storage || {};
  for (const [name, cur] of Object.entries(curStorage)) {
    const prev = baseStorage[name];
    if (!prev) {
      if (cur.public) {
        drifts.push({ kind: "widening", subject: `storage:${name}`, field: "public", from: "missing", to: "true", message: `New storage bucket '${name}' is public` });
      }
      if (cur.anonSelect === "allow") {
        drifts.push({ kind: "widening", subject: `storage:${name}`, field: "anonSelect", from: "missing", to: "allow", message: `New storage bucket '${name}' allows anon SELECT` });
      }
      continue;
    }
    if (!prev.public && cur.public) {
      drifts.push({ kind: "widening", subject: `storage:${name}`, field: "public", from: "false", to: "true", message: `storage:${name}: bucket became public` });
    } else if (prev.public && !cur.public) {
      drifts.push({ kind: "tightening", subject: `storage:${name}`, field: "public", from: "true", to: "false", message: `storage:${name}: bucket became private` });
    }
    compareAccess(drifts, `storage:${name}`, "anonSelect", prev.anonSelect, cur.anonSelect);
    compareAccess(drifts, `storage:${name}`, "authSelect", prev.authSelect, cur.authSelect);
    compareAccess(drifts, `storage:${name}`, "authInsert", prev.authInsert, cur.authInsert);
    compareAccess(drifts, `storage:${name}`, "authDelete", prev.authDelete, cur.authDelete);
  }

  return drifts;
}
