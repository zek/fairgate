import { decodeFirst } from "cborg";
import { type Bytes, bytesEqual, utf8 } from "../internal/bytes.js";
import { sha256 } from "../internal/crypto.js";
import { CBOR_OPTIONS } from "./cbor.js";

// The WebAuthn layout, which App Attest uses:
//   app id hash (32) | flags (1) | counter (4)
// and for a new key also:
//   AAGUID (16) | credential id length (2) | credential id | COSE public key
// iOS 27 and later append a CBOR map of extensions at the end.
const APP_ID_HASH_LENGTH = 32;
const FLAGS_OFFSET = 32;
const COUNTER_OFFSET = 33;
const AAGUID_OFFSET = 37;
const CREDENTIAL_LENGTH_OFFSET = 53;
const CREDENTIAL_OFFSET = 55;

const EXTENSION_DATA_FLAG = 0x80;
const VALIDATION_CATEGORY = "apple_validation_category_01";
/** Apple: 0 is invalid; 7, 8 and 9 are binaries that the system generates, never an app. */
const INVALID_CATEGORIES: readonly number[] = [0, 7, 8, 9];

export interface Credential {
  aaguid: string;
  id: Bytes;
  /** The COSE public key, then the extensions if there are any. */
  tail: Bytes;
}

export const hasHeader = (data: Bytes): boolean => data.length >= AAGUID_OFFSET;

export async function isForApp(data: Bytes, appId: string): Promise<boolean> {
  const hash = data.subarray(0, APP_ID_HASH_LENGTH);
  return bytesEqual(hash, await sha256(utf8(appId)));
}

export function readCounter(data: Bytes): number {
  return new DataView(data.buffer, data.byteOffset).getUint32(COUNTER_OFFSET);
}

/** What follows the header in an assertion: extensions, or nothing. */
export const afterHeader = (data: Bytes): Bytes => data.subarray(AAGUID_OFFSET);

/** Null when the data is too short. */
export function readCredential(data: Bytes): Credential | null {
  if (data.length < CREDENTIAL_OFFSET) return null;
  const length = new DataView(data.buffer, data.byteOffset).getUint16(
    CREDENTIAL_LENGTH_OFFSET,
  );
  const end = CREDENTIAL_OFFSET + length;
  if (data.length < end) return null;
  return {
    aaguid: String.fromCharCode(
      ...data.subarray(AAGUID_OFFSET, CREDENTIAL_LENGTH_OFFSET),
    ),
    id: data.subarray(CREDENTIAL_OFFSET, end),
    tail: data.subarray(end),
  };
}

export type ExtensionCheck = "ok" | "malformed" | "invalid_validation_category";

/**
 * Refuses a launch category that no app can have. The extensions follow
 * `itemsBefore` other CBOR items; older iOS versions send none. They are found
 * by their bytes, as Apple's own sample leaves the flag clear.
 */
export function checkExtensions(
  data: Bytes,
  tail: Bytes,
  itemsBefore: number,
): ExtensionCheck {
  const items = decodeSequence(tail);
  if (!items) return "malformed";
  const announced = ((data[FLAGS_OFFSET] ?? 0) & EXTENSION_DATA_FLAG) !== 0;
  if (items.length === itemsBefore && !announced) return "ok";

  const extensions = items[itemsBefore];
  if (items.length !== itemsBefore + 1 || !(extensions instanceof Map)) {
    return "malformed";
  }
  if (!extensions.has(VALIDATION_CATEGORY)) return "ok";
  const category = readUint32(extensions.get(VALIDATION_CATEGORY));
  if (category === null) return "malformed";
  return INVALID_CATEGORIES.includes(category)
    ? "invalid_validation_category"
    : "ok";
}

/** Decodes CBOR items that follow each other, or null when one is not valid. */
function decodeSequence(bytes: Uint8Array): unknown[] | null {
  const items: unknown[] = [];
  try {
    for (let rest = bytes; rest.length > 0;) {
      const [item, after] = decodeFirst(rest, CBOR_OPTIONS);
      items.push(item);
      rest = after;
    }
    return items;
  } catch {
    return null;
  }
}

/** Apple documents a UInt32 and sends its four little-endian bytes. */
function readUint32(value: unknown): number | null {
  if (value instanceof Uint8Array && value.length === 4) {
    return new DataView(value.buffer, value.byteOffset).getUint32(0, true);
  }
  const isUint32 =
    typeof value === "number" &&
    Number.isInteger(value) &&
    value >= 0 &&
    value <= 0xffffffff;
  return isUint32 ? value : null;
}
