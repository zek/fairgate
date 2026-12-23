import { z } from "zod";
import { utf8 } from "../internal/bytes.js";
import { sha256Hex } from "../internal/crypto.js";
import { type FetchLike, post } from "../internal/http.js";
import { type Failure, Refusal, toResult } from "../internal/result.js";
import { assertDuration, assertTime } from "../internal/validate.js";
import type { AccessTokenSource } from "./google-auth.js";

export const PLAY_INTEGRITY_SCOPE =
  "https://www.googleapis.com/auth/playintegrity";
const API_URL = "https://playintegrity.googleapis.com/v1";
const MAX_TOKEN_LENGTH = 20_000;
const DEFAULT_MAX_AGE_MS = 5 * 60_000;
/** Google's clock may run a little ahead of ours. */
const MAX_CLOCK_SKEW_MS = 60_000;
const PACKAGE_NAME = /^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/;

const payloadSchema = z.object({
  tokenPayloadExternal: z.object({
    requestDetails: z.object({
      requestPackageName: z.string(),
      requestHash: z.string(),
      // Google's JSON writes an int64 as a string.
      timestampMillis: z
        .union([z.string().regex(/^\d{1,16}$/), z.number().int()])
        .transform(Number),
    }),
    appIntegrity: z.object({ appRecognitionVerdict: z.string() }),
    deviceIntegrity: z.object({
      deviceRecognitionVerdict: z.array(z.string()).default([]),
    }),
  }),
});
type Payload = z.infer<typeof payloadSchema>["tokenPayloadExternal"];

/** Google's labels, from weak to strong. A strong phone gets the weaker labels too. */
export type PlayDeviceVerdict =
  "MEETS_BASIC_INTEGRITY" | "MEETS_DEVICE_INTEGRITY" | "MEETS_STRONG_INTEGRITY";

export type PlayIntegrityFailureReason =
  /** Google did not answer or refused the server's own credentials: not the phone's fault. */
  | "unavailable"
  | "invalid_token"
  | "wrong_package"
  /** The token is for other client data. */
  | "hash_mismatch"
  /** Older than `maxAgeMs`, or from the future. */
  | "stale_token"
  | "unrecognized_app"
  | "untrusted_device";

export type PlayIntegrityResult =
  | {
      ok: true;
      /** Every label Google gave the phone. */
      deviceVerdicts: string[];
    }
  | Failure<PlayIntegrityFailureReason>;

export interface PlayIntegrityInput {
  /** From the standard Play Integrity API. */
  token: string;
  /** The text whose SHA-256, in lower-case hex, the app sent as `requestHash`. See `bindRequest`. */
  clientData: string;
  packageName: string;
  /** From `googleAccessToken(account, PLAY_INTEGRITY_SCOPE)`. */
  accessToken: AccessTokenSource;
  /** The label the phone must have. Default: `MEETS_DEVICE_INTEGRITY`. */
  requiredDeviceVerdict?: PlayDeviceVerdict | undefined;
  /** Accept a build that Google Play did not deliver, such as a debug build. Default: false. */
  allowUnrecognizedApp?: boolean | undefined;
  /** The oldest token to accept. Default: 5 minutes. */
  maxAgeMs?: number | undefined;
  /** Epoch milliseconds. Default: the current time. */
  now?: number | undefined;
  fetch?: FetchLike | undefined;
}

const refusal = (reason: PlayIntegrityFailureReason, cause?: unknown) =>
  new Refusal(reason, cause);

/** Asks Google if the token is from the store's app, on a certified phone, for this request. */
export function verifyPlayIntegrity(
  input: PlayIntegrityInput,
): Promise<PlayIntegrityResult> {
  return toResult(async () => {
    const { now = Date.now(), maxAgeMs = DEFAULT_MAX_AGE_MS } = input;
    assertTime("now", now);
    assertDuration("maxAgeMs", maxAgeMs);
    if (!PACKAGE_NAME.test(input.packageName)) {
      throw new RangeError("invalid package name");
    }
    const { token } = input;
    if (
      typeof token !== "string" ||
      !token ||
      token.length > MAX_TOKEN_LENGTH
    ) {
      throw refusal("invalid_token");
    }

    const payload = await decodeToken(input, now);
    await assertForRequest(payload, input);
    const age = now - payload.requestDetails.timestampMillis;
    if (age > maxAgeMs || age < -MAX_CLOCK_SKEW_MS) {
      throw refusal("stale_token");
    }
    return { ok: true, deviceVerdicts: assertVerdicts(payload, input) };
  });
}

/** Only Google can decrypt the token, so its answer needs no signature check here. */
async function decodeToken(
  input: PlayIntegrityInput,
  now: number,
): Promise<Payload> {
  const { packageName, token } = input;
  let body: unknown;
  try {
    const response = await post(
      input.fetch,
      `${API_URL}/${packageName}:decodeIntegrityToken`,
      {
        authorization: `Bearer ${await input.accessToken(now)}`,
        "content-type": "application/json",
      },
      JSON.stringify({ integrity_token: token }),
    );
    if (response.status === 400) throw refusal("invalid_token");
    if (!response.ok) throw new Error(`Play Integrity: ${response.status}`);
    body = await response.json();
  } catch (error) {
    // A refusal is an answer; a RangeError is a bad private key.
    if (error instanceof Refusal || error instanceof RangeError) throw error;
    throw refusal("unavailable", error);
  }
  const parsed = payloadSchema.safeParse(body);
  if (!parsed.success) throw refusal("invalid_token");
  return parsed.data.tokenPayloadExternal;
}

async function assertForRequest(
  { requestDetails }: Payload,
  { packageName, clientData }: PlayIntegrityInput,
): Promise<void> {
  if (requestDetails.requestPackageName !== packageName) {
    throw refusal("wrong_package");
  }
  if (requestDetails.requestHash !== (await sha256Hex(utf8(clientData)))) {
    throw refusal("hash_mismatch");
  }
}

function assertVerdicts(
  { appIntegrity, deviceIntegrity }: Payload,
  {
    allowUnrecognizedApp = false,
    requiredDeviceVerdict = "MEETS_DEVICE_INTEGRITY",
  }: PlayIntegrityInput,
): string[] {
  const recognized = appIntegrity.appRecognitionVerdict === "PLAY_RECOGNIZED";
  if (!recognized && !allowUnrecognizedApp) throw refusal("unrecognized_app");
  const verdicts = deviceIntegrity.deviceRecognitionVerdict;
  if (!verdicts.includes(requiredDeviceVerdict)) {
    throw refusal("untrusted_device");
  }
  return verdicts;
}
