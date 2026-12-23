import { fromBase64, toBase64, toBase64Url } from "../internal/bytes.js";
import { type Failure, Refusal, toResult } from "../internal/result.js";
import {
  openToken,
  type SignedTokenFailure,
  signToken,
  type TokenKey,
} from "../internal/signed-token.js";
import {
  assertAppId,
  assertDuration,
  assertTime,
} from "../internal/validate.js";

const LABEL = "fairgate.key-ticket.v1";

export interface KeyTicketBinding {
  /** At least 32 characters. */
  secret: string;
  /** `<team id>.<bundle id>` */
  appId: string;
  /** Epoch milliseconds. Default: the current time. */
  now?: number | undefined;
}

export interface IssueKeyTicketInput extends KeyTicketBinding {
  /** SPKI DER, base64, as `verifyAttestation` returns it. */
  publicKey: string;
  /** After this the phone must attest a new key. */
  ttlMs: number;
}

export type KeyTicketFailureReason = SignedTokenFailure;
export type KeyTicketResult =
  | { ok: true; publicKey: string; expiresAt: number }
  | Failure<KeyTicketFailureReason>;

function tokenKey({ secret, appId }: KeyTicketBinding): TokenKey {
  assertAppId(appId);
  return { secret, label: LABEL, context: [appId] };
}

/**
 * Stateless mode: the phone keeps its own attested public key, signed by the
 * server, and sends it with each assertion. The server stores no key and no
 * counter, so an assertion can be replayed until its challenge expires.
 */
export async function issueKeyTicket(
  input: IssueKeyTicketInput,
): Promise<string> {
  const { now = Date.now(), ttlMs } = input;
  assertTime("now", now);
  assertDuration("ttlMs", ttlMs);
  const spki = fromBase64(input.publicKey);
  if (!spki) throw new RangeError("invalid public key");
  return signToken(tokenKey(input), toBase64Url(spki), Math.floor(now + ttlMs));
}

/** Returns the public key of a live ticket that this server signed for the app. */
export function openKeyTicket(
  ticket: string,
  binding: KeyTicketBinding,
): Promise<KeyTicketResult> {
  return toResult(async () => {
    const { now = Date.now() } = binding;
    const { value, expiresAt } = await openToken(
      tokenKey(binding),
      ticket,
      now,
    );
    const spki = fromBase64(value);
    if (!spki) throw new Refusal<KeyTicketFailureReason>("malformed");
    return { ok: true, publicKey: toBase64(spki), expiresAt };
  });
}
