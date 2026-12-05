# subcento-agentkit-hook

A `beforePayment` reference hook for x402 payments in AgentKit-style clients. It asks one question before your agent signs a payment: does a fresh, verifiable, independently signed verdict say this payment is safe to make?

This exists because of [coinbase/agentkit#1576](https://github.com/coinbase/agentkit/issues/1576): the provider builds its x402 client internally, so the SDK's existing `onBeforePaymentCreation` hook is unreachable without forking. We wrote the other half: a concrete hook implementation that works the moment that seam lands (or today, against any x402 client that exposes the hook directly).

We build [Subcento](https://github.com/septagos/subcento), a pre-flight verification API on x402. This package is MIT and framework-neutral: nothing here is required to use the service, and nothing here endorses any particular guard.

## What it does

```ts
import { createSubcentoBeforePaymentHook } from "subcento-agentkit-hook/src/hook.ts";

const beforePayment = createSubcentoBeforePaymentHook({
  expectedVerifyKey: "99d59000e66922a9076d3910d23857574f5670561d978f57144ba278d3d50256", // pin it, see below
  fetchVerdict: async ({ to, chainId }) => myPaidX402Fetch("/check", { to, chain_id: chainId }),
  maxAgeSeconds: 600,
});

x402ActionProvider({ maxPaymentUsdc: 1, beforePayment });
```

Before any payment is signed the hook:

1. extracts `payTo`, network and amount from the 402 challenge;
2. obtains a signed verdict for that payment intent (per-call x402, USDC on Base, 0.002 flat, paid by the caller);
3. verifies the Ed25519 signature offline against the pinned key, over the canonical 12-field payload;
4. aborts on BLOCK, on any verification failure, on a verdict older than `maxAgeSeconds`, and on unreachable verdict service (fail-closed).

SAFE passes. CAUTION passes by default and aborts if you set `abortOnCaution` (it is a warning state, not a stop: the verdict says what it found, the policy is yours).

## What is demonstrated and what is not

Demonstrated by the test suite (`node --test test/hook.test.ts`): offline verification of the two real production-signed fixtures published in [septagos/subcento](https://github.com/septagos/subcento/tree/main/fixtures) against the pinned key, and the abort behavior for BLOCK, tampered signature, foreign signing key, stale verdict, unreachable service and unparseable challenges. 8 tests, zero dependencies, no network in tests.

Not demonstrated here: live end-to-end runs from inside a wallet signing loop (needs an x402-capable fetch wired into `fetchVerdict`), and any claim that a passing verdict means a payment is profitable or the seller honest. A verdict evidences transaction-shape risk at a timestamp. Read `limits[]` in the response; it states its own scope.

## Key pinning

`expectedVerifyKey` must come out of band, not from the JSON it checks. The current published key is served at `https://subcento.alterfield.com/health`. Verifying a verdict with its own embedded key re-opens the re-signature flaw called out in erc-8004#99; this package refuses embedded-key verification by design.

## Relation to other guards

Listing checks, DNS payout proofs and payee screens answer "is this seller who they claim". Subcento answers "is this payment, to this contract, with this calldata, safe to sign right now". They compose: a `beforePayment` hook can call several evidence sources and abort on the first refusal; this one only adds a verdict whose signature you can check offline.

Licensed MIT.
