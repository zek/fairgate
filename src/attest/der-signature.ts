import type { Bytes } from "../internal/bytes.js";

const DER_SEQUENCE = 0x30;
const DER_INTEGER = 0x02;
const SIGN_BIT = 0x80;
const P256_INTEGER_LENGTH = 32;
/** Two integers of 32 bytes, each with a sign byte and a two-byte header, in a sequence. */
const MAX_DER_LENGTH = 72;

/**
 * Apple signs in DER; Web Crypto takes `r || s`. Only the one canonical encoding
 * of a signature is accepted. Null for anything else.
 */
export function derSignatureToP1363(der: Uint8Array): Bytes | null {
  if (
    der.length > MAX_DER_LENGTH ||
    der[0] !== DER_SEQUENCE ||
    der[1] !== der.length - 2
  ) {
    return null;
  }
  const out = new Uint8Array(2 * P256_INTEGER_LENGTH);
  let offset = 2;
  for (const end of [P256_INTEGER_LENGTH, out.length]) {
    const integer = readInteger(der, offset);
    if (!integer) return null;
    out.set(integer.magnitude, end - integer.magnitude.length);
    offset = integer.end;
  }
  return offset === der.length ? out : null;
}

/** Reads one positive, minimal INTEGER of at most 32 bytes, without its sign byte. */
function readInteger(
  der: Uint8Array,
  offset: number,
): { magnitude: Uint8Array; end: number } | null {
  const length = der[offset + 1];
  if (der[offset] !== DER_INTEGER || !length) return null;
  const start = offset + 2;
  const end = start + length;
  if (end > der.length) return null;

  const content = der.subarray(start, end);
  const [first = 0, second = 0] = content;
  const negative = first >= SIGN_BIT;
  const padded = first === 0 && length > 1;
  if (negative || (padded && second < SIGN_BIT)) return null;

  const magnitude = first === 0 ? content.subarray(1) : content;
  return magnitude.length > P256_INTEGER_LENGTH ? null : { magnitude, end };
}
