import { toHex } from "../internal/bytes.js";
import { hmacSha256 } from "../internal/crypto.js";

const LABEL = "fairgate.safety-id.v1";
const PROVIDER = /^[a-z0-9._-]{1,32}$/;
const PREFIX = /^[a-z0-9]{1,8}$/;
const HEX_LENGTH = 32;

export interface SafetyIdentifierInput {
  /** At least 32 characters. */
  secret: string;
  /** Such as `openai`. */
  provider: string;
  userId: string;
  /** A short tag to tell apps apart, put before the id with `_`. */
  prefix?: string | undefined;
}

/**
 * The stable pseudonym an AI provider gets for one user: 32 hex characters.
 * Each provider gets a different one, so two providers cannot match users.
 */
export async function safetyIdentifier(
  input: SafetyIdentifierInput,
): Promise<string> {
  const { secret, provider, userId, prefix } = input;
  if (!PROVIDER.test(provider)) throw new RangeError("invalid provider");
  if (!userId) throw new RangeError("invalid user id");
  if (prefix !== undefined && !PREFIX.test(prefix)) {
    throw new RangeError("invalid prefix");
  }
  const mac = await hmacSha256(secret, `${LABEL}|${provider}|${userId}`);
  const id = toHex(mac).slice(0, HEX_LENGTH);
  return prefix === undefined ? id : `${prefix}_${id}`;
}
