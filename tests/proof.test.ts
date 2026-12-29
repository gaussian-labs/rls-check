import assert from "node:assert/strict";
import test from "node:test";
import { diffContracts } from "../src/contract.js";
import { runRlsCheckFromFiles } from "../src/prober.js";
import {
  buildProofPayload,
  canonicalJson,
  generateProofKeypair,
  hashReceipt,
  sha256Hex,
  signProof,
  verifyProof,
} from "../src/proof.js";

test("canonicalJson sorts keys and normalizes -0 deterministically", () => {
  assert.equal(canonicalJson({ b: 1, a: [2, -0, { z: true, y: null }] }), '{"a":[2,0,{"y":null,"z":true}],"b":1}');
});

test("gl-proof/v1 signs, verifies, rejects tampering, enforces trust tier and chain links", async () => {
  const safeSql = `
    CREATE TABLE public.notes (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      user_id uuid NOT NULL,
      body text NOT NULL
    );
    ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;
    CREATE POLICY notes_sel ON public.notes FOR SELECT TO authenticated USING (user_id = (select auth.uid()));
    CREATE POLICY notes_ins ON public.notes FOR INSERT TO authenticated WITH CHECK (user_id = (select auth.uid()));
    CREATE POLICY notes_upd ON public.notes FOR UPDATE TO authenticated USING (user_id = (select auth.uid())) WITH CHECK (user_id = (select auth.uid()));
    CREATE POLICY notes_del ON public.notes FOR DELETE TO authenticated USING (user_id = (select auth.uid()));
  `;
  const report = await runRlsCheckFromFiles([{ rel: "001_notes.sql", content: safeSql }]);
  const kp = generateProofKeypair("gl-test-key");
  const blocking = new Set(["CRITICAL", "HIGH"]);

  const payload1 = buildProofPayload(report, {
    adapterVersion: "0.5.0",
    trustTier: "local-self-signed",
    subject: { repo: "gaussian-labs/demo", base_sha: "aaa111", head_sha: "bbb222" },
    preStateContract: report.contract,
    diffHash: sha256Hex(safeSql),
    policyVersion: sha256Hex("default-policy"),
    failOn: "high",
    drifts: diffContracts(report.contract, report.contract),
    blockingSeverities: blocking,
    issuedAt: "2026-12-29T10:00:00.000Z",
    completedAt: "2026-12-29T10:00:01.000Z",
  });
  const receipt1 = signProof(payload1, kp);
  assert.equal(receipt1.verdict, "PASS");
  assert.ok(receipt1.state.pre_state_hash?.startsWith("sha256:"));
  assert.ok(receipt1.state.post_state_hash.startsWith("sha256:"));
  assert.equal(receipt1.state.pre_state_hash, receipt1.state.post_state_hash);

  // Valid signature & pinned key pass
  const ok = verifyProof(receipt1, {
    pinnedPublicKeySpkiB64: kp.publicKeySpkiB64,
    requirePass: true,
    requireTier: "local-self-signed",
  });
  assert.equal(ok.valid, true, `Expected valid receipt, got: ${JSON.stringify(ok.errors)}`);

  // Tier upgrade check fails closed
  const tierFail = verifyProof(receipt1, { requireTier: "ci-attested" });
  assert.equal(tierFail.valid, false);
  assert.match(tierFail.errors.join(" "), /below required/);

  // Tampering any signed field fails signature verification
  const tampered = structuredClone(receipt1);
  tampered.invariants.security_critical = 99;
  const tamperRes = verifyProof(tampered);
  assert.equal(tamperRes.valid, false);
  assert.match(tamperRes.errors.join(" "), /signature verification failed/i);

  // Chained receipt verifies against hashReceipt(receipt1)
  const payload2 = buildProofPayload(report, {
    adapterVersion: "0.5.0",
    trustTier: "ci-attested",
    subject: { repo: "gaussian-labs/demo", base_sha: "bbb222", head_sha: "ccc333" },
    preStateContract: report.contract,
    diffHash: sha256Hex("noop"),
    policyVersion: sha256Hex("default-policy"),
    failOn: "high",
    drifts: [],
    blockingSeverities: blocking,
    issuedAt: "2026-12-29T10:05:00.000Z",
    completedAt: "2026-12-29T10:05:01.000Z",
    prevReceiptHash: hashReceipt(receipt1),
  });
  const receipt2 = signProof(payload2, kp);
  assert.equal(
    verifyProof(receipt2, { requireTier: "ci-attested", expectedPrevReceiptHash: hashReceipt(receipt1) }).valid,
    true
  );
  assert.equal(
    verifyProof(receipt2, { expectedPrevReceiptHash: "sha256:deadbeef" }).valid,
    false
  );
});

test("gl-proof/v1 refuses to emit PASS verdict on partial replay", async () => {
  const brokenReport = await runRlsCheckFromFiles([
    { rel: "001_bad.sql", content: "SELECT * FROM does_not_exist_123;" },
    {
      rel: "002_ok.sql",
      content: `
        CREATE TABLE public.ok (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), user_id uuid NOT NULL);
        ALTER TABLE public.ok ENABLE ROW LEVEL SECURITY;
        CREATE POLICY ok_sel ON public.ok FOR SELECT TO authenticated USING (user_id = (select auth.uid()));
        CREATE POLICY ok_ins ON public.ok FOR INSERT TO authenticated WITH CHECK (user_id = (select auth.uid()));
        CREATE POLICY ok_upd ON public.ok FOR UPDATE TO authenticated USING (user_id = (select auth.uid())) WITH CHECK (user_id = (select auth.uid()));
        CREATE POLICY ok_del ON public.ok FOR DELETE TO authenticated USING (user_id = (select auth.uid()));
      `,
    },
  ]);
  assert.equal(brokenReport.replayStatus, "partial");
  const kp = generateProofKeypair();
  const payload = buildProofPayload(brokenReport, {
    adapterVersion: "0.5.0",
    trustTier: "ci-attested",
    subject: { repo: "o/r", base_sha: "a", head_sha: "b" },
    diffHash: sha256Hex("x"),
    policyVersion: sha256Hex("p"),
    failOn: "high",
    blockingSeverities: new Set(["CRITICAL", "HIGH"]),
    issuedAt: "2026-12-29T10:00:00.000Z",
    completedAt: "2026-12-29T10:00:01.000Z",
  });
  assert.equal(payload.verdict, "INCONCLUSIVE");
  const receipt = signProof(payload, kp);
  assert.equal(verifyProof(receipt, { requirePass: true }).valid, false);
});
