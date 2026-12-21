import { existsSync, readFileSync } from "node:fs";
import path from "node:path";

export type FailOnLevel = "critical" | "high" | "medium";

export interface RlsConfig {
  anonAllowed: string[];
  ignoreTables: string[];
  failOn: FailOnLevel;
}

const DEFAULT_CONFIG: RlsConfig = {
  anonAllowed: [],
  ignoreTables: ["schema_migrations", "spatial_ref_sys"],
  failOn: "high",
};

/**
 * Strip `#` comments only when outside single- or double-quoted strings.
 */
function stripTomlComment(line: string): string {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === "\\" && inDouble) {
      i++;
      continue;
    }
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle) inDouble = !inDouble;
    else if (ch === "#" && !inSingle && !inDouble) return line.slice(0, i);
  }
  return line;
}

function parseStringArray(raw: string): string[] {
  const inner = raw.trim().replace(/^\[/, "").replace(/\]$/, "");
  if (!inner.trim()) return [];
  const items: string[] = [];
  let cur = "";
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i];
    if (ch === "\\" && inDouble) {
      cur += inner[++i] || "";
      continue;
    }
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle) inDouble = !inDouble;
    else if (ch === "," && !inSingle && !inDouble) {
      const cleaned = cur.trim().replace(/^["']|["']$/g, "");
      if (cleaned) items.push(cleaned);
      cur = "";
      continue;
    }
    cur += ch;
  }
  const tail = cur.trim().replace(/^["']|["']$/g, "");
  if (tail) items.push(tail);
  return items;
}

export function parseRlsToml(content: string): RlsConfig {
  const cfg: RlsConfig = {
    anonAllowed: [...DEFAULT_CONFIG.anonAllowed],
    ignoreTables: [...DEFAULT_CONFIG.ignoreTables],
    failOn: DEFAULT_CONFIG.failOn,
  };

  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    let line = stripTomlComment(lines[i]).trim();
    if (!line || line.startsWith("[")) continue;
    const eq = line.indexOf("=");
    if (eq < 0) continue;
    const key = line.slice(0, eq).trim().toLowerCase();
    let val = line.slice(eq + 1).trim();

    // Support multi-line TOML arrays
    if (val.startsWith("[") && !val.includes("]")) {
      while (i + 1 < lines.length && !val.includes("]")) {
        i++;
        const nextLine = stripTomlComment(lines[i]).trim();
        if (nextLine) val += " " + nextLine;
      }
    }

    if (key === "anon_allowed") {
      cfg.anonAllowed = parseStringArray(val);
    } else if (key === "ignore_tables") {
      cfg.ignoreTables = Array.from(new Set([...DEFAULT_CONFIG.ignoreTables, ...parseStringArray(val)]));
    } else if (key === "fail_on") {
      const cleaned = val.replace(/^["']|["']$/g, "").toLowerCase();
      if (cleaned === "critical" || cleaned === "high" || cleaned === "medium") {
        cfg.failOn = cleaned;
      }
    }
  }
  return cfg;
}

export function loadRlsConfig(migrationsDir: string, explicitConfigPath?: string): RlsConfig {
  if (explicitConfigPath) {
    const abs = path.resolve(explicitConfigPath);
    if (!existsSync(abs)) {
      throw new Error(`Config file not found: ${abs}`);
    }
    return parseRlsToml(readFileSync(abs, "utf8"));
  }

  const candidates = [
    path.resolve("rls.toml"),
    path.resolve(migrationsDir, "..", "rls.toml"),
    path.resolve(migrationsDir, "..", "..", "rls.toml"),
  ];
  for (const c of candidates) {
    if (existsSync(c)) {
      return parseRlsToml(readFileSync(c, "utf8"));
    }
  }
  return { ...DEFAULT_CONFIG };
}
