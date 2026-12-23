import { toBase64Url } from "../internal/bytes.js";
import { type Failure, toResult } from "../internal/result.js";
import {
  openToken,
  type SignedTokenFailure,
  signToken,
  type TokenKey,
} from "../internal/signed-token.js";
import { assertDuration, assertTime } from "../internal/validate.js";

const LABEL = "fairgate.challenge.v1";
const DEFAULT_TTL_MS = 5 * 60_000;
const NONCE_LENGTH = 16;
const PURPOSE = /^[a-z0-9._-]{1,32}$/;

export interface ChallengeBinding {
  /** At least 32 characters. */
  secret: string;
  /** What the proof is for, such as `register` or `assert`. */
  purpose: string;
  /** Who may use it: a key id, a user id, or `""` when nothing is known yet. */
  subject: string;
  /** Epoch milliseconds. Default: the current time. */
  now?: number | undefined;
}

export interface IssueChallengeInput extends ChallengeBinding {
  /** Default: 5 minutes. */
  ttlMs?: number | undefined;
}

export interface Challenge {
  challenge: string;
  /** Epoch milliseconds. */
  expiresAt: number;
}

export type ChallengeFailureReason = SignedTokenFailure;
export type ChallengeResult =
  { ok: true; expiresAt: number } | Failure<ChallengeFailureReason>;

function tokenKey({ secret, purpose, subject }: ChallengeBinding): TokenKey {
  if (!PURPOSE.test(purpose)) throw new RangeError("invalid purpose");
  return { secret, label: LABEL, context: [purpose, subject] };
}

/** Signs a challenge. The server stores nothing until the challenge is redeemed. */
export async function issueChallenge(
  input: IssueChallengeInput,
): Promise<Challenge> {
  const { now = Date.now(), ttlMs = DEFAULT_TTL_MS } = input;
  assertTime("now", now);
  assertDuration("ttlMs", ttlMs);
  const expiresAt = Math.floor(now + ttlMs);
  const nonce = crypto.getRandomValues(new Uint8Array(NONCE_LENGTH));
  const challenge = await signToken(
    tokenKey(input),
    toBase64Url(nonce),
    expiresAt,
  );
  return { challenge, expiresAt };
}

/**
 * Checks that this server signed the challenge for this binding, and that it is
 * still live. It can pass more than once: a `ReplayStore` makes it single-use.
 */
export function verifyChallenge(
  challenge: string,
  binding: ChallengeBinding,
): Promise<ChallengeResult> {
  return toResult(async () => {
    const { now = Date.now() } = binding;
    const { expiresAt } = await openToken(tokenKey(binding), challenge, now);
    return { ok: true, expiresAt };
  });
}
