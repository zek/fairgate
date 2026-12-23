import { fromBase64, toBase64Url } from "./bytes.js";
import { hmacSha256, verifyHmacSha256 } from "./crypto.js";
import { Refusal } from "./result.js";
import { assertSecret, assertTime } from "./validate.js";

export type SignedTokenFailure = "malformed" | "bad_signature" | "expired";

/** `<expiry in base 36>.<value in base64url>.<HMAC in base64url>` */
const TOKEN = /^([0-9a-z]{1,10})\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]{43})$/;
const MAX_LENGTH = 512;
const MAX_EXPIRY = 36 ** 10 - 1;

export interface TokenKey {
  secret: string;
  /** Names the kind of token, so one kind never passes as another. */
  label: string;
  /** What the token is for. Only the last part may contain `|`, so no two contexts collide. */
  context: readonly string[];
}

const message = ({ label, context }: TokenKey, expiry: string, value: string) =>
  [label, expiry, value, ...context].join("|");

export async function signToken(
  key: TokenKey,
  value: string,
  expiresAt: number,
): Promise<string> {
  if (!Number.isSafeInteger(expiresAt) || expiresAt > MAX_EXPIRY) {
    throw new RangeError("invalid expiry");
  }
  const expiry = expiresAt.toString(36);
  const mac = await hmacSha256(key.secret, message(key, expiry, value));
  return `${expiry}.${value}.${toBase64Url(mac)}`;
}

/** Throws a `Refusal` with a `SignedTokenFailure`. */
export async function openToken(
  key: TokenKey,
  token: string,
  now: number,
): Promise<{ value: string; expiresAt: number }> {
  assertSecret(key.secret);
  assertTime("now", now);
  const refusal = (reason: SignedTokenFailure) => new Refusal(reason);

  if (typeof token !== "string" || token.length > MAX_LENGTH) {
    throw refusal("malformed");
  }
  const [, expiry, value, sentMac] = TOKEN.exec(token) ?? [];
  const mac = sentMac && fromBase64(sentMac);
  if (!expiry || !value || !mac) throw refusal("malformed");
  // Base64 has spare bits: a second spelling of one MAC would be a second token
  // for a replay store.
  if (toBase64Url(mac) !== sentMac) throw refusal("malformed");

  if (!(await verifyHmacSha256(key.secret, message(key, expiry, value), mac))) {
    throw refusal("bad_signature");
  }
  const expiresAt = Number.parseInt(expiry, 36);
  if (expiresAt <= now) throw refusal("expired");
  return { value, expiresAt };
}
