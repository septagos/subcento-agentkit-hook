// Offline verifier for Subcento signed verdicts.
// Mirrors doc/verification-kit/verify_fixtures.py of septagos/subcento (v2 doctrine):
// the verify key must be supplied out of band, never read from the JSON it checks.

import { createHash, verify as cryptoVerify, createPublicKey } from "node:crypto";

export const SIGNED_FIELDS = [
  "verdict", "to", "function", "value", "calldata_sha256", "reasons",
  "timestamp", "chain_id", "binding", "evaluation_status", "checks_failed", "limits",
] as const;

const HEX64 = /^(0x)?[0-9a-fA-F]{64}$/;
const BINDING_KINDS = new Set(["shape-bound", "nonce-bound"]);
const STATUSES = new Set(["measured", "not-measured"]);

function normalizeHex(k: string): string {
  return k.toLowerCase().replace(/^0x/, "");
}

export function canonicalBytes(verdict: Record<string, unknown>): Uint8Array {
  const picked: Record<string, unknown> = {};
  for (const k of SIGNED_FIELDS) {
    if (!(k in verdict)) throw new Error(`missing signed field: ${k}`);
    picked[k] = verdict[k];
  }
  // JSON.stringify with sorted keys reproduces python json.dumps(sort_keys=True, separators=(",",":"))
  return new TextEncoder().encode(stableStringify(picked));
}

function stableStringify(v: unknown): string {
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map(stableStringify).join(",") + "]";
  const keys = Object.keys(v).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + stableStringify((v as Record<string, unknown>)[k])).join(",") + "}";
}

function ed25519PublicKeyFromHex(hex: string) {
  // SPKI DER prefix for ed25519 raw keys
  const der = Buffer.from("302a300506032b6570032100", "hex");
  return createPublicKey({
    key: Buffer.concat([der, Buffer.from(normalizeHex(hex), "hex")]),
    format: "der",
    type: "spki",
  });
}

export function checkStructure(verdict: Record<string, any>): void {
  const cd = verdict.calldata_sha256;
  if (!(typeof cd === "string" && HEX64.test(cd))) throw new Error(`calldata_sha256 not bytes32: ${cd}`);
  const binding = verdict.binding;
  if (!binding || typeof binding !== "object" || !BINDING_KINDS.has(binding.kind))
    throw new Error(`unknown binding.kind: ${JSON.stringify(binding)}`);
  if (binding.kind === "nonce-bound") {
    if (!(typeof binding.nonce === "string" && /^0x[0-9a-f]{64}$/.test(binding.nonce)))
      throw new Error(`nonce-bound without valid bytes32 nonce: ${binding.nonce}`);
  }
  if (!STATUSES.has(verdict.evaluation_status))
    throw new Error(`unknown evaluation_status: ${verdict.evaluation_status}`);
  const cf = verdict.checks_failed;
  if (!Array.isArray(cf) || cf.join() !== [...cf].sort().join())
    throw new Error(`checks_failed not sorted: ${JSON.stringify(cf)}`);
}

export function verifyVerdict(verdict: Record<string, any>, expectedVerifyKeyHex: string): void {
  checkStructure(verdict);
  const embedded = normalizeHex(String(verdict.verify_key));
  const expected = normalizeHex(expectedVerifyKeyHex);
  if (embedded !== expected)
    throw new Error("embedded verify_key differs from expected key: possible re-signature by a foreign key");
  const digest = createHash("sha256").update(canonicalBytes(verdict)).digest();
  const sig = Buffer.from(String(verdict.signature), "hex");
  const ok = cryptoVerify(null, digest, ed25519PublicKeyFromHex(expected), sig);
  if (!ok) throw new Error("ed25519 signature invalid over canonical payload");
}
