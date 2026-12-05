import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createSubcentoBeforePaymentHook } from "../src/hook.ts";
import { verifyVerdict } from "../src/verify.ts";

// Real production-signed fixtures from https://github.com/septagos/subcento (fixtures/)
// verify_key 99d59000... published at https://subcento.alterfield.com/health
const PROD_KEY = "99d59000e66922a9076d3910d23857574f5670561d978f57144ba278d3d50256";

const caution = JSON.parse(readFileSync(new URL("./fixtures/caution_transfer.json", import.meta.url), "utf8"));
const block = JSON.parse(readFileSync(new URL("./fixtures/block_sanctioned.json", import.meta.url), "utf8"));

const CTX = { selectedRequirements: { payTo: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", network: "eip155:8453", maxAmountRequired: "1000" } };

test("real signed fixtures verify offline against the pinned key", () => {
  verifyVerdict(caution, PROD_KEY);
  verifyVerdict(block, PROD_KEY);
});

test("CAUTION passes by default, aborts when configured strict", async () => {
  const hook = createSubcentoBeforePaymentHook({
    expectedVerifyKey: PROD_KEY, fetchVerdict: async () => caution,
    maxAgeSeconds: 31536000,
  });
  assert.equal(await hook(CTX), undefined);
  const strict = createSubcentoBeforePaymentHook({
    expectedVerifyKey: PROD_KEY, fetchVerdict: async () => caution,
    maxAgeSeconds: 31536000, abortOnCaution: true,
  });
  assert.equal((await strict(CTX))?.abort, true);
});

test("BLOCK aborts before signing", async () => {
  const hook = createSubcentoBeforePaymentHook({
    expectedVerifyKey: PROD_KEY, fetchVerdict: async () => block, maxAgeSeconds: 31536000,
  });
  const res = await hook(CTX);
  assert.equal(res?.abort, true);
  assert.match(res?.reason ?? "", /BLOCK/);
});

test("tampered signature aborts", async () => {
  const evil = { ...caution, signature: "00".repeat(64) };
  const hook = createSubcentoBeforePaymentHook({
    expectedVerifyKey: PROD_KEY, fetchVerdict: async () => evil, maxAgeSeconds: 31536000,
  });
  assert.equal((await hook(CTX))?.abort, true);
});

test("verdict re-signed under a foreign key aborts", async () => {
  const evil = { ...caution, verify_key: "11".repeat(32) };
  const hook = createSubcentoBeforePaymentHook({
    expectedVerifyKey: PROD_KEY, fetchVerdict: async () => evil, maxAgeSeconds: 31536000,
  });
  const res = await hook(CTX);
  assert.equal(res?.abort, true);
  assert.match(res?.reason ?? "", /not verifiable/);
});

test("unreachable verdict service aborts (fail-closed)", async () => {
  const hook = createSubcentoBeforePaymentHook({
    expectedVerifyKey: PROD_KEY,
    fetchVerdict: async () => { throw new Error("timeout"); },
  });
  assert.equal((await hook(CTX))?.abort, true);
});

test("stale verdict aborts", async () => {
  const fresh = { ...caution, timestamp: Math.floor(Date.now() / 1000) - 7200 };
  const hook = createSubcentoBeforePaymentHook({
    expectedVerifyKey: PROD_KEY, fetchVerdict: async () => fresh, maxAgeSeconds: 600,
  });
  assert.equal((await hook(CTX))?.abort, true);
});

test("missing payTo aborts", async () => {
  const hook = createSubcentoBeforePaymentHook({
    expectedVerifyKey: PROD_KEY, fetchVerdict: async () => caution,
  });
  assert.equal((await hook({ selectedRequirements: {} }))?.abort, true);
});
