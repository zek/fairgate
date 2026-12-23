// The same checks run on every runtime, against the packed package. They import
// `fairgate` by name, use no runtime's own API, and get their data from outside.
import {
  admit,
  anchoredWindow,
  type D1Like,
  d1KeyStore,
  d1QuotaStore,
  d1ReplayStore,
  googleAccessToken,
  issueChallenge,
  issueKeyTicket,
  type KeyStore,
  memoryKeyStore,
  memoryQuotaStore,
  memoryReplayStore,
  openKeyTicket,
  PLAY_INTEGRITY_SCOPE,
  type QuotaStore,
  quotaKey,
  type ReplayStore,
  sanitizeProviderError,
  verifyAppTransaction,
  verifyAssertion,
  verifyAttestation,
  verifyChallenge,
  verifyPlayIntegrity,
} from "fairgate";
import { bindRequest } from "fairgate/attest";
import { safetyIdentifier } from "fairgate/identity";
import { usdToMicro, WEEK_MS } from "fairgate/quota";
import { aiAccess } from "fairgate/safety";
import type { Vectors } from "./vectors.js";

export interface Stores {
  keys: KeyStore;
  replays: ReplayStore;
  quota: QuotaStore;
}

export const memoryStores = (): Stores => ({
  keys: memoryKeyStore(),
  replays: memoryReplayStore(),
  quota: memoryQuotaStore(),
});

export const d1Stores = (db: D1Like): Stores => ({
  keys: d1KeyStore(db),
  replays: d1ReplayStore(db),
  quota: d1QuotaStore(db),
});

const secret = "runtime-check-secret-".padEnd(40, "x");

function equal(what: string, actual: unknown, expected: unknown): void {
  const [a, b] = [JSON.stringify(actual), JSON.stringify(expected)];
  if (a !== b) throw new Error(`${what}: got ${a}, not ${b}`);
}

const wins = (results: unknown[]) => results.filter(Boolean).length;

async function attestChecks(
  vectors: Vectors,
  { keys, replays }: Stores,
): Promise<void> {
  const { appId } = vectors;
  const attested = await verifyAttestation({
    ...vectors.attestation,
    appId,
    now: vectors.attestedAt,
  });
  if (!attested.ok) throw new Error(`attestation: ${attested.reason}`);
  equal("environment", attested.environment, "production");
  const expired = await verifyAttestation({ ...vectors.attestation, appId });
  equal("expired chain", !expired.ok && expired.reason, "untrusted_chain");

  const { keyId, publicKey } = attested;
  await keys.insert({ keyId, publicKey, counter: 0 });
  equal("stored key", await keys.get(keyId), { keyId, publicKey, counter: 0 });

  const signed = { ...vectors.assertion, appId };
  equal("assertion", await verifyAssertion({ ...signed, counter: 0 }), {
    ok: true,
    counter: 1,
  });
  equal("old counter", await verifyAssertion({ ...signed, counter: 1 }), {
    ok: false,
    reason: "counter_replay",
  });
  const advances = Array.from({ length: 8 }, () => keys.advance(keyId, 1));
  equal("one advance wins", wins(await Promise.all(advances)), 1);
  await keys.insert({ keyId, publicKey, counter: 0 });
  equal("counter stays", (await keys.get(keyId))?.counter, 1);
  await keys.delete(keyId);
  equal("deleted key", await keys.get(keyId), null);

  const binding = { secret, purpose: "assert", subject: keyId };
  const { challenge, expiresAt } = await issueChallenge(binding);
  equal("challenge", await verifyChallenge(challenge, binding), {
    ok: true,
    expiresAt,
  });
  const redeems = Array.from({ length: 8 }, () =>
    replays.redeem(challenge, expiresAt),
  );
  equal("one redeem wins", wins(await Promise.all(redeems)), 1);
  await replays.purge(expiresAt);
  equal("purged", await replays.redeem(challenge, expiresAt), true);

  const ticket = await issueKeyTicket({
    secret,
    appId,
    publicKey,
    ttlMs: 60_000,
  });
  const opened = await openKeyTicket(ticket, { secret, appId });
  equal("ticket", opened.ok && opened.publicKey, publicKey);
}

async function playChecks(vectors: Vectors): Promise<void> {
  const packageName = "com.example.app";
  const clientData = await bindRequest("challenge", {
    method: "POST",
    path: "/v1/chat",
    body: new Uint8Array([1, 2, 3]),
  });
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(clientData),
  );
  const requestHash = Array.from(new Uint8Array(digest), (byte) =>
    byte.toString(16).padStart(2, "0"),
  ).join("");
  // Google's two answers. The RS256 signature of the token request is real.
  const fetch = async (url: string) => {
    const body = url.includes("oauth2")
      ? { access_token: "token", expires_in: 3600 }
      : {
          tokenPayloadExternal: {
            requestDetails: {
              requestPackageName: packageName,
              requestHash,
              timestampMillis: String(Date.now()),
            },
            appIntegrity: { appRecognitionVerdict: "PLAY_RECOGNIZED" },
            deviceIntegrity: {
              deviceRecognitionVerdict: ["MEETS_DEVICE_INTEGRITY"],
            },
          },
        };
    return Response.json(body);
  };
  const account = {
    clientEmail: "robot@example.com",
    privateKey: vectors.googleKey,
  };
  const result = await verifyPlayIntegrity({
    token: "token",
    clientData,
    packageName,
    accessToken: googleAccessToken(account, PLAY_INTEGRITY_SCOPE, fetch),
    fetch,
  });
  equal("play", result, {
    ok: true,
    deviceVerdicts: ["MEETS_DEVICE_INTEGRITY"],
  });
}

async function quotaChecks(vectors: Vectors, { quota }: Stores): Promise<void> {
  const receipt = await verifyAppTransaction({
    ...vectors.appTransaction,
    bundleId: "com.example.app",
    appAppleId: 42,
  });
  if (!receipt.ok) throw new Error(`receipt: ${receipt.reason}`);
  const window = anchoredWindow(receipt.originalPurchaseDate, WEEK_MS);
  const key = await quotaKey(
    [{ secret, activeFrom: 0 }],
    { app: "example", scope: "app_transaction", id: receipt.appTransactionId },
    window.startsAt,
  );
  const ask = (capMicro = usdToMicro(1)) =>
    admit(quota, {
      quotaKey: key,
      window: { ...window, allowanceMicro: usdToMicro(0.1) },
      maxMicro: usdToMicro(0.04),
      dailyPool: { name: "free", capMicro },
    });

  const held = await Promise.all(Array.from({ length: 10 }, () => ask()));
  equal("two of ten fit", wins(held), 2);
  equal("held", await quota.used(key), 80_000);
  for (const reservation of held) await reservation?.settle(usdToMicro(0.01));
  equal("settled", await quota.used(key), 20_000);
  equal("full pool", await ask(1), null);
  equal("refused adds nothing", await quota.used(key), 20_000);
  await quota.purge(window.endsAt + WEEK_MS);
  equal("purged", await quota.used(key), 0);
}

async function safetyChecks(): Promise<void> {
  equal("no restriction", aiAccess({}), "active");
  equal(
    "account error",
    sanitizeProviderError(429, "billing_not_active").kind,
    "account",
  );
  const id = await safetyIdentifier({
    secret,
    provider: "openai",
    userId: "user",
  });
  equal("safety identifier", /^[0-9a-f]{32}$/.test(id), true);
}

/** Throws on the first check that fails. */
export async function runChecks(
  vectors: Vectors,
  stores: Stores,
): Promise<string> {
  await attestChecks(vectors, stores);
  await playChecks(vectors);
  await quotaChecks(vectors, stores);
  await safetyChecks();
  return "ok";
}
