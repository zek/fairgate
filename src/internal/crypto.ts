import { type Bytes, toHex, utf8 } from "./bytes.js";
import { assertSecret } from "./validate.js";

export async function sha256(data: Bytes): Promise<Bytes> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", data));
}

export async function sha256Hex(data: Bytes): Promise<string> {
  return toHex(await sha256(data));
}

function hmacKey(secret: string, usage: "sign" | "verify"): Promise<CryptoKey> {
  assertSecret(secret);
  return crypto.subtle.importKey(
    "raw",
    utf8(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    [usage],
  );
}

export async function hmacSha256(
  secret: string,
  message: string,
): Promise<Bytes> {
  const key = await hmacKey(secret, "sign");
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, utf8(message)));
}

/** Web Crypto compares the MACs itself, in constant time. */
export async function verifyHmacSha256(
  secret: string,
  message: string,
  mac: Bytes,
): Promise<boolean> {
  const key = await hmacKey(secret, "verify");
  return crypto.subtle.verify("HMAC", key, mac, utf8(message));
}

export function importP256PublicKey(spki: Bytes): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "spki",
    spki,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"],
  );
}
