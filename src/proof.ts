import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from "node:crypto";
import type { AccessContract, ContractDrift } from "./contract.js";
import type { ProbeReport } from "./prober.js";

export type ProofTrustTier = "local-self-signed" | "ci-attested" | "independent-witness";
export type ProofVerdict = "PASS" | "FAIL" | "INCONCLUSIVE";

const TRUST_TIER_RANK: Record<ProofTrustTier, number> = {
  "local-self-signed": 0,
  "ci-attested": 1,
  "independent-witness": 2,
};

export interface ProofSubject {
  repo: string | null;
  base_sha: string | null;
  head_sha: string | null;
}

export interface ProofSignature {
  alg: "Ed25519";
  key_id: string;
  public_key_spki_b64: string;
  sig_b64: string;
}

export interface ProofPayload {
  spec: "gl-proof/v1";
  adapter: "rls-check";
  adapter_version: string;
  trust_tier: ProofTrustTier;
  subject: ProofSubject;
  state: {
    pre_state_hash: string | null;
    diff_hash: string;
    post_state_hash: string;
    replay_status: "complete" | "partial";
    failed_migrations: string[];
  };
  policy: {
    policy_version: string;
    fail_on: string;
    accepted_findings_count: number;
  };
  invariants: {
    tables_checked: number;
    probes_run: number;
    security_critical: number;
    security_high: number;
    security_medium: number;
    security_low: number;
    perf_advisories: number;
    contract_widenings: number;
    contract_tightenings: number;
  };
  timing: {
    issued_at: string;
    completed_at: string;
  };
  approver_id: string | null;
  prev_receipt_hash: string | null;
  verdict: ProofVerdict;
}

export interface ProofReceipt extends ProofPayload {
  signature: ProofSignature;
}

export interface ProofKeypair {
  keyId: string;
  publicKeySpkiB64: string;
  privateKeyPkcs8Pem: string;
}

/**
 * Deterministic canonical JSON (sorted object keys, normalized finite numbers,
 * UTF-8, zero whitespace) aligned with Python/Go canonicalization rules.
 */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value === "boolean") {
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) return "null";
    return Object.is(value, -0) ? "0" : JSON.stringify(value);
  }
  if (typeof value === "string") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalJson(v === undefined ? null : v)).join(",")}]`;
  }
  if (typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj)
      .filter((k) => obj[k] !== undefined)
      .sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(",")}}`;
  }
  return "null";
}

export function sha256Hex(input: string | Buffer): string {
  return `sha256:${createHash("sha256").update(input).digest("hex")}`;
}

export function hashContract(contract: AccessContract): string {
  return sha256Hex(canonicalJson(contract));
}

export function hashReceipt(receipt: ProofReceipt): string {
  return sha256Hex(canonicalJson(receipt));
}

export function generateProofKeypair(keyId?: string): ProofKeypair {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const publicDer = publicKey.export({ format: "der", type: "spki" });
  const publicKeySpkiB64 = Buffer.from(publicDer).toString("base64");
  const privateKeyPkcs8Pem = privateKey.export({ format: "pem", type: "pkcs8" }).toString();
  const id = keyId || `gl-local-${createHash("sha256").update(publicDer).digest("hex").slice(0, 12)}`;
  return { keyId: id, publicKeySpkiB64, privateKeyPkcs8Pem };
}

export function computeVerdict(
  report: ProbeReport,
  drifts: ContractDrift[],
  blockingSeverities: Set<string>,
  accepted: Set<string>
): ProofVerdict {
  const unacceptedBlocking = report.findings.filter(
    (f) =>
      f.category !== "performance" &&
      f.ruleId !== "RLS-012" &&
      blockingSeverities.has(f.severity) &&
      !accepted.has(`${f.ruleId}:${f.table}`)
  );
  const widenings = drifts.filter((d) => d.kind === "widening");
  if (unacceptedBlocking.length > 0 || widenings.length > 0) {
    return "FAIL";
  }
  if (report.replayStatus !== "complete") {
    return "INCONCLUSIVE";
  }
  return "PASS";
}

export interface BuildProofOptions {
  adapterVersion: string;
  trustTier: ProofTrustTier;
  subject: ProofSubject;
  preStateContract?: AccessContract | null;
  diffHash: string;
  policyVersion: string;
  failOn: string;
  acceptedFindings?: string[];
  drifts?: ContractDrift[];
  blockingSeverities: Set<string>;
  issuedAt: string;
  completedAt: string;
  approverId?: string | null;
  prevReceiptHash?: string | null;
}

export function buildProofPayload(report: ProbeReport, opts: BuildProofOptions): ProofPayload {
  const drifts = opts.drifts || [];
  const accepted = new Set(opts.acceptedFindings || []);
  const secFindings = report.findings.filter((f) => f.category !== "performance" && f.ruleId !== "RLS-012");
  const perfCount = report.findings.length - secFindings.length;
  const countSev = (sev: string) => secFindings.filter((f) => f.severity === sev).length;

  return {
    spec: "gl-proof/v1",
    adapter: "rls-check",
    adapter_version: opts.adapterVersion,
    trust_tier: opts.trustTier,
    subject: {
      repo: opts.subject.repo ?? null,
      base_sha: opts.subject.base_sha ?? null,
      head_sha: opts.subject.head_sha ?? null,
    },
    state: {
      pre_state_hash: opts.preStateContract ? hashContract(opts.preStateContract) : null,
      diff_hash: opts.diffHash,
      post_state_hash: hashContract(report.contract),
      replay_status: report.replayStatus,
      failed_migrations: (report.failedMigrations || []).map((fm) => fm.file).sort(),
    },
    policy: {
      policy_version: opts.policyVersion,
      fail_on: opts.failOn,
      accepted_findings_count: accepted.size,
    },
    invariants: {
      tables_checked: report.tablesChecked,
      probes_run: report.probesRun,
      security_critical: countSev("CRITICAL"),
      security_high: countSev("HIGH"),
      security_medium: countSev("MEDIUM"),
      security_low: countSev("LOW"),
      perf_advisories: perfCount,
      contract_widenings: drifts.filter((d) => d.kind === "widening").length,
      contract_tightenings: drifts.filter((d) => d.kind === "tightening").length,
    },
    timing: {
      issued_at: opts.issuedAt,
      completed_at: opts.completedAt,
    },
    approver_id: opts.approverId ?? null,
    prev_receipt_hash: opts.prevReceiptHash ?? null,
    verdict: computeVerdict(report, drifts, opts.blockingSeverities, accepted),
  };
}

export function signProof(payload: ProofPayload, keypair: ProofKeypair): ProofReceipt {
  const priv = createPrivateKey({ key: keypair.privateKeyPkcs8Pem, format: "pem", type: "pkcs8" });
  const msg = Buffer.from(canonicalJson(payload), "utf8");
  const sig = sign(null, msg, priv);
  return {
    ...payload,
    signature: {
      alg: "Ed25519",
      key_id: keypair.keyId,
      public_key_spki_b64: keypair.publicKeySpkiB64,
      sig_b64: sig.toString("base64"),
    },
  };
}

export interface VerifyProofOptions {
  requireTier?: ProofTrustTier;
  requirePass?: boolean;
  pinnedPublicKeySpkiB64?: string;
  expectedPrevReceiptHash?: string;
}

export interface VerifyProofResult {
  valid: boolean;
  errors: string[];
  trustTier?: ProofTrustTier;
  verdict?: ProofVerdict;
  keyId?: string;
}

export function verifyProof(receipt: unknown, opts: VerifyProofOptions = {}): VerifyProofResult {
  const errors: string[] = [];
  if (!receipt || typeof receipt !== "object") {
    return { valid: false, errors: ["Receipt must be a JSON object."] };
  }
  const r = receipt as Partial<ProofReceipt>;
  if (r.spec !== "gl-proof/v1") errors.push(`Unsupported spec: ${String(r.spec)}`);
  if (r.adapter !== "rls-check") errors.push(`Unexpected adapter: ${String(r.adapter)}`);
  if (!r.signature || r.signature.alg !== "Ed25519" || !r.signature.public_key_spki_b64 || !r.signature.sig_b64) {
    return { valid: false, errors: [...errors, "Missing or invalid Ed25519 signature block."] };
  }

  const { signature, ...payload } = r;
  try {
    const pubDer = Buffer.from(signature.public_key_spki_b64, "base64");
    const pub = createPublicKey({ key: pubDer, format: "der", type: "spki" });
    if (opts.pinnedPublicKeySpkiB64 && signature.public_key_spki_b64 !== opts.pinnedPublicKeySpkiB64) {
      errors.push("Signer public key does not match pinned key.");
    }
    const msg = Buffer.from(canonicalJson(payload), "utf8");
    const sig = Buffer.from(signature.sig_b64, "base64");
    if (!verify(null, msg, pub, sig)) {
      errors.push("Ed25519 signature verification failed (payload modified or wrong key).");
    }
  } catch (err) {
    errors.push(`Invalid Ed25519 key or signature encoding: ${err instanceof Error ? err.message : String(err)}`);
  }

  if (payload.state?.replay_status !== "complete" && payload.verdict === "PASS") {
    errors.push("Invalid receipt: partial replay cannot carry verdict PASS.");
  }
  if (opts.requireTier && payload.trust_tier) {
    const actual = TRUST_TIER_RANK[payload.trust_tier] ?? -1;
    const needed = TRUST_TIER_RANK[opts.requireTier];
    if (actual < needed) {
      errors.push(`Trust tier '${payload.trust_tier}' is below required '${opts.requireTier}'.`);
    }
  }
  if (opts.requirePass && payload.verdict !== "PASS") {
    errors.push(`Verdict is '${String(payload.verdict)}', expected 'PASS'.`);
  }
  if (opts.expectedPrevReceiptHash !== undefined && payload.prev_receipt_hash !== opts.expectedPrevReceiptHash) {
    errors.push(`Chain mismatch: prev_receipt_hash does not match expected hash.`);
  }

  return {
    valid: errors.length === 0,
    errors,
    trustTier: payload.trust_tier,
    verdict: payload.verdict,
    keyId: signature.key_id,
  };
}
