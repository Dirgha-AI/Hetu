/**
 * Spine stage 4 — Dirgha Pay (abundance) spend-cap run.
 *
 * Boots the real in-memory AbundanceBankEngine (no PostgreSQL, no chain, no
 * network), creates a payer with a 30 tUSD8 per-transaction cap and a 50 tUSD8
 * daily cap, publishes two x402 listings (25 and 40 tUSD8), and walks five
 * spend intents through settleX402Payment:
 *
 *   pay-1        25 tUSD8  -> settled        (daily spent 25 / 50)
 *   pay-2        25 tUSD8  -> settled        (daily spent 50 / 50)
 *   pay-3        25 tUSD8  -> blocked        (Daily Spend Cap: 75 / 50)
 *   pay-3-replay 25 tUSD8  -> blocked        (same paymentId as pay-1; the cap stops it)
 *   pay-4        40 tUSD8  -> blocked        (Per-Transaction Cap: 40 > 30)
 *
 * Every decision is appended to journal.jsonl. A hard crash (SIGKILL) after
 * SPINE_CRASH_AFTER decisions leaves the journal behind; the next run replays
 * the whole plan on a fresh engine and refuses to continue unless every
 * decision matches the journal (settled flag, reason, amount).
 *
 * The final spend receipt is signed with abundance's own canonical Ed25519
 * helper (src/orders/canonical.ts: signCanonical over RFC 8785 bytes) and
 * binds the witness receipt digest and the guard action digest.
 *
 * Run from the abundance repo:
 *   ABUNDANCE_REPO=... SPINE_OUT=... SPINE_PAY_KEY_PEM=... \
 *     ./node_modules/.bin/tsx --tsconfig tsconfig.runtime.json <this file>
 */
import { createPublicKey } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const ABUNDANCE_REPO = process.env.ABUNDANCE_REPO || "";
const OUT = process.env.SPINE_OUT || "";
const WITNESS_RECEIPT_DIGEST = process.env.SPINE_WITNESS_RECEIPT_DIGEST || "";
const GUARD_ACTION_DIGEST = process.env.SPINE_GUARD_ACTION_DIGEST || "";
const APPROVED_AMOUNT_TUSD8 = Number(process.env.SPINE_APPROVED_AMOUNT_TUSD8 || "25");
const PAY_KEY_PEM = process.env.SPINE_PAY_KEY_PEM || "";
const CRASH_AFTER = Number(process.env.SPINE_CRASH_AFTER || "0");

const PER_TX_CAP_TUSD8 = 30;
const DAILY_CAP_TUSD8 = 50;
const INITIAL_CAPITAL_TUSD8 = 100;

interface Intent {
  id: string;
  listing: "standard" | "premium";
  amountTusd8: number;
  replayOf?: string;
}

const PLAN: Intent[] = [
  { id: "pay-1", listing: "standard", amountTusd8: 25 },
  { id: "pay-2", listing: "standard", amountTusd8: 25 },
  { id: "pay-3", listing: "standard", amountTusd8: 25 },
  { id: "pay-3-replay", listing: "standard", amountTusd8: 25, replayOf: "pay-1" },
  { id: "pay-4", listing: "premium", amountTusd8: 40 },
];

function requireEnv(name: string, value: string): string {
  if (!value) throw new Error(`${name} is required`);
  return value;
}

async function main(): Promise<void> {
  requireEnv("ABUNDANCE_REPO", ABUNDANCE_REPO);
  requireEnv("SPINE_OUT", OUT);
  requireEnv("SPINE_PAY_KEY_PEM", PAY_KEY_PEM);
  requireEnv("SPINE_WITNESS_RECEIPT_DIGEST", WITNESS_RECEIPT_DIGEST);
  requireEnv("SPINE_GUARD_ACTION_DIGEST", GUARD_ACTION_DIGEST);

  const engineMod = await import(pathToFileURL(join(ABUNDANCE_REPO, "src/bank/engine.ts")).href);
  const canon = await import(pathToFileURL(join(ABUNDANCE_REPO, "src/orders/canonical.ts")).href);
  const { AbundanceBankEngine } = engineMod;
  const { signCanonical, verifyCanonicalSignature, canonicalDigestHex } = canon;

  mkdirSync(OUT, { recursive: true });
  const journalPath = join(OUT, "journal.jsonl");
  const prior: Array<Record<string, unknown>> = existsSync(journalPath)
    ? readFileSync(journalPath, "utf8")
        .trim()
        .split("\n")
        .filter(Boolean)
        .map((line) => JSON.parse(line))
    : [];
  const priorById = new Map(prior.map((entry) => [String(entry.intent), entry]));
  const resumed = prior.length > 0;

  const bank = new AbundanceBankEngine();
  const payer = await bank.incorporateEntity({
    legalName: "Spine Demo Payer",
    sponsoringMember: "Spine Sponsor",
    windDownBeneficiary: "Spine Beneficiary",
    managerAgentName: "Spine Agent",
    initialCapitalTusd8: INITIAL_CAPITAL_TUSD8,
    perTxLimitTusd8: PER_TX_CAP_TUSD8,
    dailySpendLimitTusd8: DAILY_CAP_TUSD8,
  });
  const seller = await bank.incorporateEntity({
    legalName: "Spine Demo Seller",
    sponsoringMember: "Seller Sponsor",
    windDownBeneficiary: "Seller Beneficiary",
    managerAgentName: "Seller Agent",
    initialCapitalTusd8: 0,
    perTxLimitTusd8: 10,
    dailySpendLimitTusd8: 100,
  });
  const standard = bank.publishListing({
    entityId: seller.entity.id,
    agentId: seller.managerAgent.agentId,
    title: "Depth frame",
    description: "One calibrated depth frame",
    category: "robotics",
    priceTusd8: 25,
    unit: "per frame",
  });
  const premium = bank.publishListing({
    entityId: seller.entity.id,
    agentId: seller.managerAgent.agentId,
    title: "Premium depth frame",
    description: "One calibrated depth frame, priority",
    category: "robotics",
    priceTusd8: 40,
    unit: "per frame",
  });
  await bank.updateEntityPolicy(payer.entity.id, {
    addAllowlistPayee: seller.managerAgent.walletAddress,
  });

  const decisions: Array<Record<string, unknown>> = [];
  const paymentIds = new Map<string, string>();
  let executedThisProcess = 0;

  for (const intent of PLAN) {
    const listing = intent.listing === "premium" ? premium : standard;
    const challenge = bank.createX402Challenge(listing.id);
    const paymentId = intent.replayOf ? (paymentIds.get(intent.replayOf) as string) : challenge.paymentId;
    if (!paymentId) throw new Error(`no paymentId to replay for ${intent.id}`);
    const result = await bank.settleX402Payment({
      resourceId: listing.id,
      entityId: payer.entity.id,
      agentId: payer.managerAgent.agentId,
      paymentId,
      settlementMode: "sandbox",
    });
    if (!intent.replayOf) paymentIds.set(intent.id, paymentId);
    const audit = bank.getSnapshot().auditLog[0];
    const decision = {
      intent: intent.id,
      amountMicro: result.transaction.amountMicro,
      paymentId,
      replayOf: intent.replayOf ?? null,
      settled: result.settled,
      reason: result.reason ?? null,
      status: result.transaction.status,
      txId: result.transaction.id,
      txHash: result.transaction.txHash,
      policyChecks: result.transaction.policyChecks ?? [],
      audit: { action: audit.action, outcome: audit.outcome, detail: audit.detail },
    };

    const expected = priorById.get(intent.id);
    if (expected) {
      const same =
        expected.settled === decision.settled &&
        (expected.reason ?? null) === (decision.reason ?? null) &&
        expected.amountMicro === decision.amountMicro;
      if (!same) {
        throw new Error(
          `resume mismatch on ${intent.id}: journal settled=${String(expected.settled)} reason=${String(expected.reason)} ` +
            `vs replay settled=${String(decision.settled)} reason=${String(decision.reason)}`
        );
      }
    }

    decisions.push(decision);
    executedThisProcess += 1;
    console.log(
      `${intent.id.padEnd(13)} ${result.settled ? "SETTLED" : "BLOCKED"} ` +
        `${(decision.amountMicro / 1e6).toFixed(2)} tUSD8` +
        (decision.reason ? ` — ${decision.reason}` : ` — tx ${decision.txId}`)
    );

    if (CRASH_AFTER > 0 && executedThisProcess === CRASH_AFTER) {
      writeFileSync(journalPath, decisions.map((entry) => JSON.stringify(entry)).join("\n") + "\n");
      console.log(`[chaos] SIGKILL after ${executedThisProcess} pay decision(s)`);
      process.kill(process.pid, "SIGKILL");
    }
  }
  writeFileSync(journalPath, decisions.map((entry) => JSON.stringify(entry)).join("\n") + "\n");

  const snapshot = bank.getSnapshot();
  const entity = snapshot.entities.find((candidate: { id: string }) => candidate.id === payer.entity.id);
  if (!entity) throw new Error("payer entity missing from snapshot");
  const settled = decisions.filter((decision) => decision.settled === true);
  const settledTotal = settled.reduce((sum, decision) => sum + Number(decision.amountMicro), 0);

  const payload = {
    schema: "spine.spend-receipt/1",
    witness_receipt_digest: WITNESS_RECEIPT_DIGEST,
    guard_action_digest: GUARD_ACTION_DIGEST,
    approved_amount_tusd8: APPROVED_AMOUNT_TUSD8,
    entity: {
      id: entity.id,
      legalName: entity.legalName,
      perTxLimitMicro: entity.perTxLimitMicro,
      dailySpendLimitMicro: entity.dailySpendLimitMicro,
      dailySpentMicro: entity.dailySpentMicro,
      balanceMicro: entity.tusd8BalanceMicro,
      initialBalanceMicro: INITIAL_CAPITAL_TUSD8 * 1_000_000,
    },
    payee: {
      address: seller.managerAgent.walletAddress,
      entityId: seller.entity.id,
      name: seller.managerAgent.name,
    },
    intents: decisions,
    audit: decisions.map((decision) => ({ intent: decision.intent, ...(decision.audit as object) })),
  };

  const privateKeyPem = readFileSync(PAY_KEY_PEM, "utf8");
  const publicKeyPem = createPublicKey(privateKeyPem)
    .export({ type: "spki", format: "pem" })
    .toString();
  const signature = signCanonical(payload, privateKeyPem);
  if (!verifyCanonicalSignature(payload, signature, publicKeyPem)) {
    throw new Error("spend receipt signature did not verify with its own public key");
  }

  const receipt = {
    schema: "spine.signed-spend-receipt/1",
    payload,
    signature,
    signature_alg: "ed25519",
    canonicalisation: "RFC8785",
    canonical_digest_sha256: canonicalDigestHex(payload),
    public_key_pem: publicKeyPem,
  };
  writeFileSync(join(OUT, "spend-receipt.json"), JSON.stringify(receipt, null, 2) + "\n");
  writeFileSync(
    join(OUT, "spend-decisions.json"),
    JSON.stringify(
      {
        schema: "spine.spend-decisions/1",
        resumed,
        intents: decisions.map((decision) => ({
          intent: decision.intent,
          amountMicro: decision.amountMicro,
          settled: decision.settled,
          reason: decision.reason,
          status: decision.status,
          txId: decision.txId,
        })),
        settled_count: settled.length,
        blocked_count: decisions.length - settled.length,
        settled_total_micro: settledTotal,
        daily_spent_micro: entity.dailySpentMicro,
        balance_micro: entity.tusd8BalanceMicro,
      },
      null,
      2
    ) + "\n"
  );
  writeFileSync(join(OUT, "audit-log.json"), JSON.stringify(payload.audit, null, 2) + "\n");

  console.log(
    `spend receipt signed: ${settled.length} settled (${(settledTotal / 1e6).toFixed(2)} tUSD8), ` +
      `${decisions.length - settled.length} blocked; daily spent ${(entity.dailySpentMicro / 1e6).toFixed(2)} / ` +
      `${(entity.dailySpendLimitMicro / 1e6).toFixed(2)} tUSD8; balance ${(entity.tusd8BalanceMicro / 1e6).toFixed(2)} tUSD8` +
      (resumed ? " (resumed from journal)" : "")
  );
}

main().catch((error) => {
  console.error(error instanceof Error ? error.stack || error.message : String(error));
  process.exit(1);
});
