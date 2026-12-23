# fairgate

Check that a request comes from your real app on a real phone, cap what each person can spend on AI, and stop abuse, without building a profile of anyone.

- **One package for the whole path**: Apple App Attest, Google Play Integrity, StoreKit 2 receipts, AI budgets and AI access limits.
- **Runs where your server runs**: Cloudflare Workers (without `nodejs_compat`), Node.js 20+, Bun and Deno. Only Web Crypto. CI runs the packed package on all four, with a real D1.
- **Results, not exceptions**: bad client input returns `{ ok: false, reason }`. Only a mistake in your own code or settings throws.

## Why

An AI feature in a mobile app has a public endpoint and a real bill. Anyone can copy the request from a proxy and run it in a loop. The usual answers are to force a login or to track devices.

There is a third way. Apple and Google can vouch for the app and the phone. The App Store already gives each customer a stable id for your app. fairgate checks those proofs, turns the id into a key that changes with every window, and holds the worst-case cost before the model runs. Your database keeps a key, an amount and an end date.

## Install

```sh
npm install fairgate   # or: bun add fairgate
```

| Import              | What it does                                                                  |
| ------------------- | ----------------------------------------------------------------------------- |
| `fairgate/attest`   | App Attest, Play Integrity, signed challenges, request binding, key stores    |
| `fairgate/identity` | StoreKit 2 `AppTransaction`, quota keys, safety identifiers for AI providers  |
| `fairgate/quota`    | Money as whole numbers, usage windows, `admit` → `settle` / `release`, stores |
| `fairgate/safety`   | AI access restrictions, provider errors that are safe to log                  |

`fairgate` exports all of it.

### Create the tables

With Cloudflare D1, put this in a migration. The same SQL is in `ATTEST_SCHEMA` and `QUOTA_SCHEMA`, for example for `env.DB.exec(ATTEST_SCHEMA)` in a test.

```sql
CREATE TABLE IF NOT EXISTS fairgate_keys (key_id TEXT PRIMARY KEY, public_key TEXT NOT NULL, counter INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS fairgate_challenges (challenge TEXT PRIMARY KEY, expires_at INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS fairgate_quota (quota_key TEXT PRIMARY KEY, used_micro INTEGER NOT NULL, ends_at INTEGER NOT NULL) WITHOUT ROWID;
```

`memoryKeyStore()`, `memoryReplayStore()` and `memoryQuotaStore()` do the same in memory, for tests and for a server with one process. For another database, implement `KeyStore`, `ReplayStore` or `QuotaStore`; the atomic steps are described on each method.

### Create the secrets

Each secret needs at least 32 characters. Use another one for each job.

```sh
openssl rand -base64 48 | wrangler secret put ATTEST_SECRET
openssl rand -base64 48 | wrangler secret put QUOTA_SECRET
openssl rand -base64 48 | wrangler secret put SAFETY_SECRET
```

## What the phone signs

Server and phone build the same text, the **client data**. It is four lines joined with `\n`, with no line end after the last one:

```text
<challenge>
<METHOD>
<path>
<SHA-256 of the body, in lower-case hex>
```

`bindRequest(challenge, { method, path, body })` builds it on the server. A field you leave out is an empty line, and no body is hashed as an empty body. Give it the bytes as they arrived, before any JSON parsing.

- **iOS** signs the SHA-256 of the client data.
- **Android** sends the SHA-256 of the client data, in lower-case hex, as `requestHash`.

## iOS: App Attest

A complete Worker. The phone registers a key once, then signs each request with it.

```ts
import {
  bindRequest,
  d1KeyStore,
  d1ReplayStore,
  issueChallenge,
  verifyAssertion,
  verifyAttestation,
  verifyChallenge,
} from "fairgate/attest";

interface Env {
  DB: D1Database;
  ATTEST_SECRET: string;
}

const APP_ID = "TEAM123456.com.example.app"; // <team id>.<bundle id>

const refuse = (reason: string, status = 401) =>
  Response.json({ error: reason }, { status });

/** POST /attest/challenge { purpose, keyId }. Nothing is stored. */
async function challenge(request: Request, env: Env): Promise<Response> {
  const { purpose, keyId } = await request.json<Record<string, unknown>>();
  const known = purpose === "register" || purpose === "assert";
  if (!known || typeof keyId !== "string") return refuse("bad_request", 400);
  const secret = env.ATTEST_SECRET;
  return Response.json(
    await issueChallenge({ secret, purpose, subject: keyId }),
  );
}

/** POST /attest/register { keyId, challenge, attestation } */
async function register(request: Request, env: Env): Promise<Response> {
  const { keyId, challenge, attestation } =
    await request.json<Record<"keyId" | "challenge" | "attestation", string>>();

  const live = await verifyChallenge(challenge, {
    secret: env.ATTEST_SECRET,
    purpose: "register",
    subject: keyId,
  });
  if (!live.ok) return refuse(live.reason);

  const key = await verifyAttestation({
    attestation,
    keyId,
    clientData: await bindRequest(challenge),
    appId: APP_ID,
  });
  if (!key.ok) {
    console.warn("attestation refused", key.reason, key.cause);
    return refuse(key.reason);
  }

  if (!(await d1ReplayStore(env.DB).redeem(challenge, live.expiresAt))) {
    return refuse("challenge_used");
  }
  await d1KeyStore(env.DB).insert({
    keyId: key.keyId,
    publicKey: key.publicKey,
    counter: 0,
  });
  return Response.json({ keyId: key.keyId });
}

type Checked = { ok: true; body: Uint8Array } | { ok: false; reason: string };

/** Checks a request that carries the headers x-key-id, x-challenge and x-assertion. */
async function authenticate(request: Request, env: Env): Promise<Checked> {
  const keyId = request.headers.get("x-key-id") ?? "";
  const challenge = request.headers.get("x-challenge") ?? "";
  const { pathname, search } = new URL(request.url);
  const body = new Uint8Array(await request.arrayBuffer());

  const live = await verifyChallenge(challenge, {
    secret: env.ATTEST_SECRET,
    purpose: "assert",
    subject: keyId,
  });
  if (!live.ok) return live;

  const keys = d1KeyStore(env.DB);
  const key = await keys.get(keyId);
  if (!key) return { ok: false, reason: "unknown_key" }; // The app registers a new one.

  const proof = await verifyAssertion({
    assertion: request.headers.get("x-assertion") ?? "",
    clientData: await bindRequest(challenge, {
      method: request.method,
      path: pathname + search,
      body,
    }),
    appId: APP_ID,
    publicKey: key.publicKey,
    counter: key.counter,
  });
  if (!proof.ok) return proof;

  // Both steps are atomic, so of two equal requests only one passes.
  if (!(await d1ReplayStore(env.DB).redeem(challenge, live.expiresAt))) {
    return { ok: false, reason: "challenge_used" };
  }
  if (!(await keys.advance(keyId, proof.counter))) {
    return { ok: false, reason: "counter_replay" };
  }
  return { ok: true, body };
}

export default {
  async fetch(request, env) {
    const { pathname } = new URL(request.url);
    if (pathname === "/attest/challenge") return challenge(request, env);
    if (pathname === "/attest/register") return register(request, env);

    const checked = await authenticate(request, env);
    if (!checked.ok) return refuse(checked.reason);
    return Response.json({ received: checked.body.length });
  },
  /** Run it every hour with a cron trigger. */
  async scheduled(_event, env) {
    await d1ReplayStore(env.DB).purge(Date.now());
  },
} satisfies ExportedHandler<Env>;
```

Debug builds make development keys. Accept them on your test server only, with `allowDevelopment: true`.

### Swift

```swift
import CryptoKit
import DeviceCheck

/// The same text as `bindRequest` on the server.
func clientDataHash(
  challenge: String, method: String = "", path: String = "", body: Data = Data()
) -> Data {
  let bodyHash = SHA256.hash(data: body).map { String(format: "%02x", $0) }.joined()
  let text = [challenge, method, path, bodyHash].joined(separator: "\n")
  return Data(SHA256.hash(data: Data(text.utf8)))
}

let service = DCAppAttestService.shared
guard service.isSupported else { return } // The simulator, for example.

// Once. Keep keyId in the Keychain.
let keyId = try await service.generateKey()
let attestation = try await service.attestKey(
  keyId, clientDataHash: clientDataHash(challenge: registerChallenge))
// Send keyId, registerChallenge and attestation.base64EncodedString().

// For each request, one at a time. Hash the exact bytes you send.
let assertion = try await service.generateAssertion(
  keyId,
  clientDataHash: clientDataHash(
    challenge: assertChallenge, method: "POST", path: "/v1/chat", body: body))
request.setValue(keyId, forHTTPHeaderField: "x-key-id")
request.setValue(assertChallenge, forHTTPHeaderField: "x-challenge")
request.setValue(assertion.base64EncodedString(), forHTTPHeaderField: "x-assertion")
```

## Android: Play Integrity

Link a Google Cloud project to the app in Play Console, turn on the Play Integrity API, and make a service account for the server.

```ts
import {
  type AccessTokenSource,
  bindRequest,
  d1ReplayStore,
  googleAccessToken,
  PLAY_INTEGRITY_SCOPE,
  verifyChallenge,
  verifyPlayIntegrity,
} from "fairgate/attest";

interface Env {
  DB: D1Database;
  ATTEST_SECRET: string;
  GOOGLE_CLIENT_EMAIL: string;
  GOOGLE_PRIVATE_KEY: string;
}

// One per isolate or process: it caches Google's token.
let accessToken: AccessTokenSource | undefined;

/** Issue the challenge with purpose "play" and the same subject, such as an install id. */
export async function checkAndroid(
  request: Request,
  subject: string,
  env: Env,
): Promise<{ ok: true; body: Uint8Array } | { ok: false; reason: string }> {
  const challenge = request.headers.get("x-challenge") ?? "";
  const { pathname, search } = new URL(request.url);
  const body = new Uint8Array(await request.arrayBuffer());

  const live = await verifyChallenge(challenge, {
    secret: env.ATTEST_SECRET,
    purpose: "play",
    subject,
  });
  if (!live.ok) return live;

  accessToken ??= googleAccessToken(
    {
      clientEmail: env.GOOGLE_CLIENT_EMAIL,
      privateKey: env.GOOGLE_PRIVATE_KEY,
    },
    PLAY_INTEGRITY_SCOPE,
  );
  const result = await verifyPlayIntegrity({
    token: request.headers.get("x-integrity-token") ?? "",
    clientData: await bindRequest(challenge, {
      method: request.method,
      path: pathname + search,
      body,
    }),
    packageName: "com.example.app",
    accessToken,
  });
  if (!result.ok) {
    // Google or your own credentials failed, not the phone. You decide if it passes.
    if (result.reason === "unavailable") console.error(result.cause);
    return result;
  }
  if (!(await d1ReplayStore(env.DB).redeem(challenge, live.expiresAt))) {
    return { ok: false, reason: "challenge_used" };
  }
  return { ok: true, body };
}
```

The phone needs the label `MEETS_DEVICE_INTEGRITY`. Change that with `requiredDeviceVerdict`. `allowUnrecognizedApp: true` accepts builds that Google Play did not deliver.

### Kotlin

```kotlin
import com.google.android.play.core.integrity.IntegrityManagerFactory
import com.google.android.play.core.integrity.StandardIntegrityManager.PrepareIntegrityTokenRequest
import com.google.android.play.core.integrity.StandardIntegrityManager.StandardIntegrityTokenRequest
import java.security.MessageDigest
import kotlinx.coroutines.tasks.await

fun sha256Hex(bytes: ByteArray) =
  MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

/** The same text as `bindRequest` on the server, then its hash. */
fun requestHash(challenge: String, method: String, path: String, body: ByteArray) =
  sha256Hex(listOf(challenge, method, path, sha256Hex(body)).joinToString("\n").toByteArray())

// Once, when the app starts.
val provider = IntegrityManagerFactory.createStandard(context)
  .prepareIntegrityToken(
    PrepareIntegrityTokenRequest.builder().setCloudProjectNumber(CLOUD_PROJECT_NUMBER).build()
  ).await()

// For each request. Send it as x-integrity-token, and the challenge as x-challenge.
val token = provider.request(
  StandardIntegrityTokenRequest.builder()
    .setRequestHash(requestHash(challenge, "POST", "/v1/chat", body))
    .build()
).await().token()
```

### Expo

`@expo/app-integrity` hashes the client data itself on iOS, but sends `requestHash` as it is on Android.

```js
import * as AppIntegrity from "@expo/app-integrity";
import { CryptoDigestAlgorithm, digestStringAsync } from "expo-crypto";

const sha256Hex = (text) =>
  digestStringAsync(CryptoDigestAlgorithm.SHA256, text);

const clientData = async (challenge, method = "", path = "", body = "") =>
  [challenge, method, path, await sha256Hex(body)].join("\n");

// iOS
const keyId = await AppIntegrity.generateKeyAsync();
const attestation = await AppIntegrity.attestKeyAsync(
  keyId,
  await clientData(registerChallenge),
);
const assertion = await AppIntegrity.generateAssertionAsync(
  keyId,
  await clientData(assertChallenge, "POST", "/v1/chat", body),
);

// Android
await AppIntegrity.prepareIntegrityTokenProviderAsync(CLOUD_PROJECT_NUMBER);
const token = await AppIntegrity.requestIntegrityCheckAsync(
  await sha256Hex(await clientData(challenge, "POST", "/v1/chat", body)),
);
```

## Stateless mode

For an app that wants no device key in its database. After the attestation, the phone keeps its own public key in a ticket that the server signed. It sends the ticket with each request.

```ts
import {
  issueKeyTicket,
  openKeyTicket,
  verifyAssertion,
  verifyAttestation,
} from "fairgate/attest";

const APP_ID = "TEAM123456.com.example.app";
const WEEK_MS = 7 * 86_400_000;

/** Check the challenge first, as in the App Attest example. */
export async function register(
  secret: string,
  proof: { attestation: string; keyId: string; clientData: string },
): Promise<string | null> {
  const key = await verifyAttestation({ ...proof, appId: APP_ID });
  if (!key.ok) return null;
  const { publicKey } = key;
  return issueKeyTicket({ secret, appId: APP_ID, publicKey, ttlMs: WEEK_MS });
}

/** Check the challenge first. Give it a short `ttlMs`, such as 60 seconds. */
export async function check(
  secret: string,
  proof: { ticket: string; assertion: string; clientData: string },
): Promise<{ ok: true } | { ok: false; reason: string }> {
  const ticket = await openKeyTicket(proof.ticket, { secret, appId: APP_ID });
  if (!ticket.ok) return ticket; // "expired": the app registers again.
  const result = await verifyAssertion({
    assertion: proof.assertion,
    clientData: proof.clientData,
    appId: APP_ID,
    publicKey: ticket.publicKey,
    counter: 0,
  });
  return result.ok ? { ok: true } : result;
}
```

**The limit:** with nothing stored, a copied request can be sent again until its challenge expires.

## AI budgets

### Free users, without a login

StoreKit 2 gives the app a receipt that Apple signed. It holds an id that is the same after a reinstall and on every device of that Apple Account. This example gives each one 10 cents a week, and all free users together 50 dollars a day.

```ts
import { quotaKey, verifyAppTransaction } from "fairgate/identity";
import {
  admit,
  anchoredWindow,
  d1QuotaStore,
  usdToMicro,
  WEEK_MS,
} from "fairgate/quota";

interface Env {
  DB: D1Database;
  QUOTA_SECRET: string;
}

declare function callModel(
  prompt: string,
): Promise<{ text: string; costUsd: number }>;

/** Call it after App Attest has passed for a body that holds `jws`. */
export async function answer(
  env: Env,
  { jws, prompt }: { jws: string; prompt: string },
): Promise<Response> {
  const receipt = await verifyAppTransaction({
    jws,
    bundleId: "com.example.app",
    appAppleId: 1234567890,
  });
  if (!receipt.ok) {
    return Response.json({ error: receipt.reason }, { status: 401 });
  }

  const window = anchoredWindow(receipt.originalPurchaseDate, WEEK_MS);
  const held = await admit(d1QuotaStore(env.DB), {
    quotaKey: await quotaKey(
      [{ secret: env.QUOTA_SECRET, activeFrom: 0 }],
      {
        app: "example",
        scope: "app_transaction",
        id: receipt.appTransactionId,
      },
      window.startsAt,
    ),
    window: { ...window, allowanceMicro: usdToMicro(0.1) },
    maxMicro: usdToMicro(0.02), // The most this one call can cost.
    dailyPool: { name: "free", capMicro: usdToMicro(50) },
  });
  if (!held) return Response.json({ error: "no_budget" }, { status: 429 });

  let result: { text: string; costUsd: number };
  try {
    result = await callModel(prompt);
  } catch (error) {
    // Only when the provider did not charge. Else settle the real cost.
    await held.release();
    throw error;
  }
  // Outside the try: a settle that fails must not become a release.
  await held.settle(usdToMicro(result.costUsd));
  return Response.json({ text: result.text });
}

/** Run it once a day with a cron trigger. */
export const purge = (env: Env) => d1QuotaStore(env.DB).purge(Date.now());
```

- `admit` returns `null` when the window or the pool has no room. Nothing is added then.
- `settle` and `release` count once. If one throws, call it again: the reservation stays open until the database has answered.
- A request that dies keeps its hold until the window ends. A crash never gives free use.
- TestFlight, App Review and development send sandbox receipts, which are refused as `wrong_environment`. To accept them, set `allowSandbox: true` and give `environment: "sandbox"` its own small `dailyPool`.

In the app:

```swift
import StoreKit

let jws = try await AppTransaction.shared.jwsRepresentation
```

### Subscribers

`windowAt` cuts a billing period into windows with your own rules. Get the dates from the App Store, Google Play or your billing service, never from the phone.

```ts
import {
  type BillingPeriod,
  usdToMicro,
  WEEK_MS,
  windowAt,
} from "fairgate/quota";

const policy = {
  windowMs: WEEK_MS,
  allowanceMicro: usdToMicro(1), // Each full week. A shorter last week gets its share.
  trialMicro: usdToMicro(0.3), // The whole trial.
  sandboxMicro: usdToMicro(0.5), // The whole sandbox period.
};

export function subscriberWindow(period: BillingPeriod) {
  // Null: the period has not started, or it is over. Else give it to `admit`,
  // and its `startsAt` to `quotaKey`.
  return windowAt(period, policy);
}
```

### Change the quota secret

1. Add `{ secret, activeFrom }` with a time in the future. Open windows keep their old key.
2. When the last window of the old secret has ended, delete the old secret. Nobody can link its keys to a person after that.

## AI safety

Count refusals per person and day, slow down people who collect them, and give the provider a pseudonym in place of your user id.

```ts
import { safetyIdentifier } from "fairgate/identity";
import {
  afterRefusal,
  aiAccess,
  type RestrictionState,
  sanitizeProviderError,
} from "fairgate/safety";

const policy = { alertAt: 3, throttleAt: 5, throttleMs: 24 * 3_600_000 };

/** The pseudonym differs per provider, so two providers cannot match users. */
export const pseudonym = (secret: string, userId: string) =>
  safetyIdentifier({ secret, provider: "openai", userId });

/** Before the call. The rest of the app keeps working in every case. */
export const mayUseAi = (state: RestrictionState) =>
  aiAccess(state) === "active";

/** After a failed call. Save the state that comes back. */
export function onProviderError(
  state: RestrictionState,
  error: { status: number; code: unknown },
  refusalsToday: number,
): RestrictionState {
  // Known codes only. The provider's message can quote the user, so never log it.
  const safe = sanitizeProviderError(error.status, error.code);
  console.warn("provider error", safe);
  if (safe.kind === "account") {
    console.error("Check the provider's key, billing and quota");
  }
  if (safe.kind !== "policy_block") return state;
  const next = afterRefusal({ state, refusalsToday, policy });
  if (next.alert) console.error("Several refusals for one person today");
  return next.state;
}
```

`restrict` and `lift` are for provider notices and your own decisions. An automatic restriction never shortens or replaces a manual one.

## Reasons

A failed check returns `{ ok: false, reason, cause? }`. The reason is safe to log and to send to the app. `cause` is for your own log only.

| Reason                        | From                                     | Meaning, and what to do                                                           |
| ----------------------------- | ---------------------------------------- | --------------------------------------------------------------------------------- |
| `malformed`                   | all but Play Integrity                   | The input cannot be read. A bug in the app, or an attack.                         |
| `expired`                     | challenge, ticket                        | Get a new challenge. For a ticket, register again.                                |
| `bad_signature`               | challenge, ticket, assertion             | Another secret, purpose, subject, app, key or client data.                        |
| `untrusted_chain`             | attestation                              | The certificates do not lead to Apple's root, or are not valid today.             |
| `nonce_mismatch`              | attestation                              | Made for other client data. Compare the four lines on both sides.                 |
| `key_mismatch`                | attestation                              | The key id is not the id of the attested key.                                     |
| `app_mismatch`                | attestation, assertion, `AppTransaction` | For another app. Check your team id, bundle id and App Store id.                  |
| `wrong_environment`           | attestation, `AppTransaction`            | A development key or a sandbox receipt that you did not allow.                    |
| `counter_replay`              | attestation, assertion                   | An old assertion, or two that arrived in the wrong order. Sign again.             |
| `invalid_validation_category` | attestation, assertion                   | iOS reports a launch that is not a normal app's.                                  |
| `untrusted_signature`         | `AppTransaction`                         | Apple's App Store did not sign it.                                                |
| `unavailable`                 | Play Integrity                           | Google or your credentials failed. See `cause`, and decide if the request passes. |
| `invalid_token`               | Play Integrity                           | Google cannot read the token.                                                     |
| `wrong_package`               | Play Integrity                           | The token is from another app.                                                    |
| `hash_mismatch`               | Play Integrity                           | Made for other client data. Send lower-case hex.                                  |
| `stale_token`                 | Play Integrity                           | Older than `maxAgeMs`, 5 minutes by default.                                      |
| `unrecognized_app`            | Play Integrity                           | Google Play did not deliver this build.                                           |
| `untrusted_device`            | Play Integrity                           | The phone does not have the label you require.                                    |

A `RangeError` means that the server's own values are wrong: a short secret, a bad app id, package name or stored key, a time or cost that is `NaN`, a negative cost, or a repeated `quotaKey`. Let it reach your error tracker.

## Privacy

What is stored, and nothing more:

- **Key**: key id, public key, counter. The key id is a stable id of one install. Link it to a user only if you need to, and call `KeyStore.delete` when the user leaves.
- **Used challenge**: the challenge and its expiry, until `purge`.
- **Quota**: key, amount, end. No history, prompt, model or time of use. The end is rounded up to a UTC midnight, but it still shows the day a window ends.

A quota key is an HMAC, so it is a pseudonym and not anonymous: whoever has the secret and the store id can compute it again. This ends when you delete the secret.

These choices can make privacy forms shorter. They do not fill them in. fairgate gives no legal guarantee, for the App Store, Google Play, GDPR or any other rule. Check your own case.

## Limits

- **Assertions must arrive in order.** The counter only goes up. If a phone sends two requests at once and the second one arrives first, the first is refused with `counter_replay`. Send signed requests one at a time, or sign again after this reason.
- **`verifyChallenge` alone does not stop a replay.** Only `ReplayStore.redeem` makes a challenge single-use. Stateless mode has neither, so its replay window is the life of the challenge.
- **A proof is about an app and a phone, not a person.** App Attest and Play Integrity make abuse more expensive. A real phone under an attacker's control can still pass.
- **A StoreKit receipt can be copied.** It is not bound to a phone. Always send it inside a body that App Attest covers.
- **A lost database answer can count twice.** If D1 applied a `settle` but the answer was lost, a retry applies the difference again.
- **Certificates are checked against pinned roots and dates, not revocation lists.** Apple's fraud receipt for App Attest is not used.
- **No independent audit yet.** See [SECURITY.md](SECURITY.md) to report a problem.

## Work on it

```sh
bun install
bun run fmt
bun run check
bun test
bun run verify   # needs node and deno: the packed package on Node, Bun, Deno, workerd and D1
```

The tests use real App Attest data from Apple (see [NOTICE](NOTICE)) and a synthetic certificate chain. `bun run verify` also type-checks every TypeScript example on this page.

## License

[MIT](LICENSE)
