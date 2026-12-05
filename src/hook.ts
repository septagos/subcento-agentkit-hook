// beforePayment reference hook for AgentKit x402 (coinbase/agentkit#1576 / #1577 shape).
// Fail-closed: aborts when the verdict is BLOCK, when its signature does not verify
// against the pinned key, when the fetch fails or times out.

import { verifyVerdict } from "./verify.ts";

export type HookContext = {
  paymentRequired?: Record<string, unknown>;
  selectedRequirements?: Record<string, any>;
};

export type HookResult = { abort?: boolean; reason?: string } | undefined;

export type SubcentoHookOptions = {
  expectedVerifyKey: string;             // pinned out of band, e.g. from /health
  fetchVerdict: (intent: { to: string; chainId: number; value?: string; calldata?: string }) => Promise<Record<string, any>>;
  maxAgeSeconds?: number;                // verdict freshness ceiling (default 600)
  now?: () => number;                    // injectable clock for tests
  abortOnCaution?: boolean;              // default false: CAUTION passes, agent decides
};

export function createSubcentoBeforePaymentHook(opts: SubcentoHookOptions) {
  const maxAge = opts.maxAgeSeconds ?? 600;
  const now = opts.now ?? (() => Date.now() / 1000);

  return async function beforePayment(ctx: HookContext): Promise<HookResult> {
    const req = ctx.selectedRequirements ?? ctx.paymentRequired ?? {};
    const to = String((req as any).payTo ?? (req as any).to ?? "");
    const network = String((req as any).network ?? "eip155:8453");
    const chainId = Number(network.startsWith("eip155:") ? network.slice(7) : network);
    if (!to || !Number.isFinite(chainId))
      return { abort: true, reason: "subcento: cannot identify payTo/chain from the 402 challenge" };

    let verdict: Record<string, any>;
    try {
      verdict = await opts.fetchVerdict({ to, chainId, value: String((req as any).maxAmountRequired ?? "0") });
    } catch (e) {
      return { abort: true, reason: `subcento: pre-flight unreachable (${(e as Error).message})` };
    }

    try {
      verifyVerdict(verdict, opts.expectedVerifyKey);
    } catch (e) {
      return { abort: true, reason: `subcento: verdict not verifiable, refusing to sign (${(e as Error).message})` };
    }

    const age = now() - Number(verdict.timestamp ?? 0);
    if (!(age >= 0 && age <= maxAge))
      return { abort: true, reason: `subcento: verdict age ${age.toFixed(0)}s outside ceiling ${maxAge}s` };

    if (verdict.verdict === "BLOCK")
      return { abort: true, reason: `subcento: BLOCK ${(verdict.reasons ?? []).join(",")}` };
    if (verdict.verdict === "CAUTION" && opts.abortOnCaution)
      return { abort: true, reason: `subcento: CAUTION ${(verdict.reasons ?? []).join(",")}` };
    return undefined; // SAFE (or CAUTION passing by policy): the payment may be signed
  };
}
