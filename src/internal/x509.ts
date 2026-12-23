// @peculiar/x509 loads tsyringe, which needs the Reflect polyfill first.
import "reflect-metadata";
import {
  BasicConstraintsExtension,
  KeyUsageFlags,
  KeyUsagesExtension,
  X509Certificate,
} from "@peculiar/x509";
import { type Bytes, bytesEqual } from "./bytes.js";

export type Certificate = X509Certificate;

export class ChainError extends Error {}

/**
 * Critical extensions that any certificate here may carry. Name constraints,
 * policy constraints and extended key usage are not in the list, because this
 * file does not enforce them.
 */
const STANDARD_OIDS = [
  "2.5.29.14", // subject key identifier
  "2.5.29.15", // key usage
  "2.5.29.17", // subject alternative name
  "2.5.29.19", // basic constraints
  "2.5.29.32", // certificate policies
  "2.5.29.35", // authority key identifier
];

const DER_SEQUENCE = 0x30;
/** From this value on, the first length byte tells how many length bytes follow. */
const DER_LONG_FORM = 0x80;

/** The decoder can read a signature past the outer SEQUENCE, so the DER length must be exact. */
function hasExactDerLength(der: Uint8Array): boolean {
  const first = der[1];
  if (der[0] !== DER_SEQUENCE || first === undefined) return false;
  if (first < DER_LONG_FORM) return der.length === 2 + first;
  const lengthBytes = first - DER_LONG_FORM;
  if (lengthBytes === 0 || lengthBytes > 4 || der.length < 2 + lengthBytes) {
    return false;
  }
  let length = 0;
  for (const byte of der.subarray(2, 2 + lengthBytes)) {
    length = length * 256 + byte;
  }
  const minimal = der[2] !== 0 && length >= DER_LONG_FORM;
  return minimal && der.length === 2 + lengthBytes + length;
}

/** Throws `ChainError`. */
export function parseCertificate(der: Bytes): Certificate {
  if (!hasExactDerLength(der)) throw new ChainError("certificate DER length");
  try {
    const certificate = new X509Certificate(der);
    // The library decodes extensions on first read: a bad one must fail here.
    void certificate.extensions;
    return certificate;
  } catch (error) {
    throw new ChainError("certificate DER", { cause: error });
  }
}

/** A root comes from the server's own code, so a bad one throws `RangeError`. */
export function parseRoot(pem: string): Certificate {
  try {
    if (!pem.includes("-----BEGIN CERTIFICATE-----")) throw new Error("no PEM");
    return new X509Certificate(pem);
  } catch (error) {
    throw new RangeError("trustedRootPem is not a PEM certificate", {
      cause: error,
    });
  }
}

/** The certificate's public key as SPKI DER. */
export function publicKeyOf(certificate: Certificate): Bytes {
  return new Uint8Array(certificate.publicKey.rawData);
}

/** Compares encoded names, as RFC 5280 CAs copy the bytes. */
function assertIssuedBy(child: Certificate, parent: Certificate): void {
  const issuer = new Uint8Array(child.issuerName.toArrayBuffer());
  const subject = new Uint8Array(parent.subjectName.toArrayBuffer());
  if (!bytesEqual(issuer, subject)) throw new ChainError("issuer mismatch");
}

function isCa(certificate: Certificate): boolean {
  return certificate.getExtension(BasicConstraintsExtension)?.ca === true;
}

/** A certificate without the key usage extension may use its key for anything. */
function allowsUsage(certificate: Certificate, flag: KeyUsageFlags): boolean {
  const usage = certificate.getExtension(KeyUsagesExtension);
  return !usage || (usage.usages & flag) !== 0;
}

/** RFC 5280 4.2: a critical extension that is not understood refuses the certificate. */
function assertKnownCriticalExtensions(
  certificate: Certificate,
  known: readonly string[],
): void {
  for (const { critical, type } of certificate.extensions) {
    if (critical && !known.includes(type)) {
      throw new ChainError("unknown critical extension");
    }
  }
}

/** RFC 5280 4.1.2.5: both ends are inclusive; the library's own check leaves them out. */
function assertValidAt(certificate: Certificate, time: number): void {
  const valid =
    certificate.notBefore.getTime() <= time &&
    time <= certificate.notAfter.getTime();
  if (!valid) throw new ChainError("certificate dates");
}

async function assertSignedBy(
  child: Certificate,
  parent: Certificate,
): Promise<void> {
  let valid: boolean;
  try {
    valid = await child.verify({
      publicKey: parent.publicKey,
      signatureOnly: true,
    });
  } catch (error) {
    throw new ChainError("chain signature", { cause: error });
  }
  if (!valid) throw new ChainError("chain signature");
}

/**
 * Checks leaf <- intermediate <- pinned root at `time`. The library only checks
 * signatures; who may sign, who did, and when, is checked here. `vendorOids`
 * are the issuer's own extensions, which may be critical too. Throws `ChainError`.
 */
export async function verifyChain(input: {
  leaf: Certificate;
  intermediate: Certificate;
  root: Certificate;
  time: number;
  vendorOids: readonly string[];
}): Promise<void> {
  const { leaf, intermediate, root, time } = input;
  assertIssuedBy(leaf, intermediate);
  assertIssuedBy(intermediate, root);
  if (
    !isCa(intermediate) ||
    !allowsUsage(intermediate, KeyUsageFlags.keyCertSign)
  ) {
    throw new ChainError("intermediate is not a CA");
  }
  if (isCa(leaf)) throw new ChainError("leaf is a CA");
  if (!allowsUsage(leaf, KeyUsageFlags.digitalSignature)) {
    throw new ChainError("leaf may not sign data");
  }
  const known = [...STANDARD_OIDS, ...input.vendorOids];
  for (const certificate of [leaf, intermediate]) {
    assertKnownCriticalExtensions(certificate, known);
    assertValidAt(certificate, time);
  }
  await assertSignedBy(leaf, intermediate);
  await assertSignedBy(intermediate, root);
}
