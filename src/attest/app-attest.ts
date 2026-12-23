import { decode } from "cborg";
import {
  type Bytes,
  bytesEqual,
  concat,
  fromBase64,
  toBase64,
  utf8,
} from "../internal/bytes.js";
import { importP256PublicKey, sha256 } from "../internal/crypto.js";
import { type Failure, Refusal, toResult } from "../internal/result.js";
import { assertAppId, assertTime } from "../internal/validate.js";
import {
  type Certificate,
  ChainError,
  parseCertificate,
  parseRoot,
  publicKeyOf,
  verifyChain,
} from "../internal/x509.js";
import {
  afterHeader,
  checkExtensions,
  hasHeader,
  isForApp,
  readCounter,
  readCredential,
} from "./authenticator-data.js";
import { CBOR_OPTIONS } from "./cbor.js";
import { derSignatureToP1363 } from "./der-signature.js";

/** https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem */
const APPLE_ROOT_PEM = `-----BEGIN CERTIFICATE-----
MIICITCCAaegAwIBAgIQC/O+DvHN0uD7jG5yH2IXmDAKBggqhkjOPQQDAzBSMSYw
JAYDVQQDDB1BcHBsZSBBcHAgQXR0ZXN0YXRpb24gUm9vdCBDQTETMBEGA1UECgwK
QXBwbGUgSW5jLjETMBEGA1UECAwKQ2FsaWZvcm5pYTAeFw0yMDAzMTgxODMyNTNa
Fw00NTAzMTUwMDAwMDBaMFIxJjAkBgNVBAMMHUFwcGxlIEFwcCBBdHRlc3RhdGlv
biBSb290IENBMRMwEQYDVQQKDApBcHBsZSBJbmMuMRMwEQYDVQQIDApDYWxpZm9y
bmlhMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAERTHhmLW07ATaFQIEVwTtT4dyctdh
NbJhFs/Ii2FdCgAHGbpphY3+d8qjuDngIN3WVhQUBHAoMeQ/cLiP1sOUtgjqK9au
Yen1mMEvRq9Sk3Jm5X8U62H+xTD3FE9TgS41o0IwQDAPBgNVHRMBAf8EBTADAQH/
MB0GA1UdDgQWBBSskRBTM72+aEH/pwyp5frq5eWKoTAOBgNVHQ8BAf8EBAMCAQYw
CgYIKoZIzj0EAwMDaAAwZQIwQgFGnByvsiVbpTKwSga0kP0e8EeDS4+sQmTvb7vn
53O5+FRXgeLhpJ06ysC5PrOyAjEAp5U4xDgEgllF7En3VcE3iexZZtKeYnpqtijV
oyFraWVIyd/dganmrduC1bmTBGwD
-----END CERTIFICATE-----`;

const FORMAT = "apple-appattest";
const NONCE_OID = "1.2.840.113635.100.8.2";
/** The extensions that Apple puts in App Attest leaf certificates. */
const APPLE_OIDS = [
  NONCE_OID,
  "1.2.840.113635.100.8.5",
  "1.2.840.113635.100.8.6",
  "1.2.840.113635.100.8.7",
];
/** SEQUENCE { [1] { OCTET STRING (32 bytes) } } */
const NONCE_PREFIX = Uint8Array.of(0x30, 0x24, 0xa1, 0x22, 0x04, 0x20);
const ENVIRONMENTS = new Map<string, AttestEnvironment>([
  ["appattest\0\0\0\0\0\0\0", "production"],
  ["appattestdevelop", "development"],
]);

const MAX_BASE64_LENGTH = 20_000;
const MAX_COUNTER = 0xffffffff;
/** An uncompressed P-256 point, at the end of its SPKI. */
const POINT_LENGTH = 65;
const UNCOMPRESSED_POINT = 0x04;
const PEM_PUBLIC_KEY =
  /^\s*-----BEGIN PUBLIC KEY-----([A-Za-z0-9+/=\s]+)-----END PUBLIC KEY-----\s*$/;

export type AttestEnvironment = "production" | "development";

type SharedFailureReason =
  | "malformed"
  /** The proof is for another app id. */
  | "app_mismatch"
  /** iOS reports a launch that is not valid, or that is not an app's. */
  | "invalid_validation_category"
  /** The counter did not go up, or is not 0 for a new key. */
  | "counter_replay";

export type AttestationFailureReason =
  | SharedFailureReason
  | "untrusted_chain"
  /** The attestation is for other client data. */
  | "nonce_mismatch"
  | "key_mismatch"
  /** A development key without `allowDevelopment`, or an unknown environment. */
  | "wrong_environment";

export type AssertionFailureReason = SharedFailureReason | "bad_signature";

export interface AttestationInput {
  /** The CBOR object from `DCAppAttestService.attestKey`, base64. */
  attestation: string;
  keyId: string;
  /** The exact text whose SHA-256 the app gave to `attestKey`. See `bindRequest`. */
  clientData: string;
  /** `<team id>.<bundle id>` */
  appId: string;
  /** Development keys come from debug builds. Default: false. */
  allowDevelopment?: boolean | undefined;
  /** Replaces Apple's App Attest root, for tests. */
  trustedRootPem?: string | undefined;
  /** Epoch milliseconds. Default: the current time. */
  now?: number | undefined;
}

export type AttestationResult =
  | {
      ok: true;
      /** Always standard base64, whatever form the client sent. */
      keyId: string;
      /** SPKI DER, base64. */
      publicKey: string;
      environment: AttestEnvironment;
    }
  | Failure<AttestationFailureReason>;

export interface AssertionInput {
  /** The CBOR object from `DCAppAttestService.generateAssertion`, base64. */
  assertion: string;
  /** The exact text whose SHA-256 the app gave to `generateAssertion`. See `bindRequest`. */
  clientData: string;
  /** `<team id>.<bundle id>` */
  appId: string;
  /** The server's own copy: SPKI, as base64 DER or as PEM. */
  publicKey: string;
  /** The stored counter; the assertion's own must be higher. */
  counter: number;
}

export type AssertionResult =
  | {
      ok: true;
      /** Save it with `KeyStore.advance`, which refuses it when another request was faster. */
      counter: number;
    }
  | Failure<AssertionFailureReason>;

const refusal = (
  reason: AttestationFailureReason | AssertionFailureReason,
  cause?: unknown,
) => new Refusal(reason, cause);

/** Verifies the attestation of a new key, with the steps of Apple's guide. */
export function verifyAttestation(
  input: AttestationInput,
): Promise<AttestationResult> {
  return toResult(async () => {
    const { now = Date.now() } = input;
    assertTime("now", now);
    assertAppId(input.appId);
    const root = parseRoot(input.trustedRootPem ?? APPLE_ROOT_PEM);

    const { authData, chain } = readAttestation(input.attestation);
    const leaf = await verifyLeaf(chain, root, now);
    await assertNonce(leaf, authData, input.clientData);

    const publicKey = publicKeyOf(leaf);
    const keyId = decodeBase64(input.keyId);
    await assertKeyId(publicKey, keyId);

    const environment = await verifyNewCredential(authData, keyId, input);
    return {
      ok: true,
      keyId: toBase64(keyId),
      publicKey: toBase64(publicKey),
      environment,
    };
  });
}

/** Verifies one signed request. Throws `RangeError` when the stored key or counter is not valid. */
export function verifyAssertion(
  input: AssertionInput,
): Promise<AssertionResult> {
  return toResult(async () => {
    assertAppId(input.appId);
    assertStoredCounter(input.counter);
    const key = await importStoredKey(input.publicKey);

    const object = decodeMap(input.assertion);
    const signature = readBytes(object.get("signature"));
    const authData = readBytes(object.get("authenticatorData"));
    const rawSignature = derSignatureToP1363(signature);
    if (!rawSignature || !hasHeader(authData)) throw refusal("malformed");

    const valid = await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      key,
      rawSignature,
      await nonceOf(authData, input.clientData),
    );
    if (!valid) throw refusal("bad_signature");
    if (!(await isForApp(authData, input.appId))) throw refusal("app_mismatch");

    const counter = readCounter(authData);
    if (counter <= input.counter) throw refusal("counter_replay");
    assertExtensions(authData, afterHeader(authData), 0);
    return { ok: true, counter };
  });
}

// Reading

function decodeBase64(text: string): Bytes {
  const usable = typeof text === "string" && text.length <= MAX_BASE64_LENGTH;
  const bytes = usable ? fromBase64(text) : null;
  if (!bytes) throw refusal("malformed");
  return bytes;
}

function decodeMap(text: string): Map<unknown, unknown> {
  const bytes = decodeBase64(text);
  let value: unknown;
  try {
    value = decode(bytes, CBOR_OPTIONS);
  } catch (error) {
    throw refusal("malformed", error);
  }
  if (!(value instanceof Map)) throw refusal("malformed");
  return value;
}

function readBytes(value: unknown): Bytes {
  if (!(value instanceof Uint8Array)) throw refusal("malformed");
  return new Uint8Array(value);
}

function readAttestation(text: string): { authData: Bytes; chain: Bytes[] } {
  const object = decodeMap(text);
  const statement = object.get("attStmt");
  const x5c = statement instanceof Map ? statement.get("x5c") : null;
  // Exactly leaf and intermediate: a longer list lets the sender pick the CA.
  if (object.get("fmt") !== FORMAT || !Array.isArray(x5c) || x5c.length !== 2) {
    throw refusal("malformed");
  }
  return {
    authData: readBytes(object.get("authData")),
    chain: x5c.map(readBytes),
  };
}

// Attestation steps

async function verifyLeaf(
  chain: Bytes[],
  root: Certificate,
  time: number,
): Promise<Certificate> {
  try {
    const [leaf, intermediate] = chain.map(parseCertificate);
    if (!leaf || !intermediate) throw new ChainError("missing certificate");
    await verifyChain({
      leaf,
      intermediate,
      root,
      time,
      vendorOids: APPLE_OIDS,
    });
    return leaf;
  } catch (error) {
    if (error instanceof ChainError) throw refusal("untrusted_chain", error);
    throw error;
  }
}

/** Both kinds of proof cover SHA-256(authenticator data || SHA-256(client data)). */
async function nonceOf(authData: Bytes, clientData: string): Promise<Bytes> {
  return sha256(concat(authData, await sha256(utf8(clientData))));
}

async function assertNonce(
  leaf: Certificate,
  authData: Bytes,
  clientData: string,
): Promise<void> {
  const expected = concat(NONCE_PREFIX, await nonceOf(authData, clientData));
  const extension = leaf.getExtension(NONCE_OID);
  if (!extension || !bytesEqual(new Uint8Array(extension.value), expected)) {
    throw refusal("nonce_mismatch");
  }
}

/** The key id is the SHA-256 of the public point. */
async function assertKeyId(publicKey: Bytes, keyId: Bytes): Promise<void> {
  const point = publicKey.subarray(-POINT_LENGTH);
  if (
    point[0] !== UNCOMPRESSED_POINT ||
    !bytesEqual(await sha256(point), keyId)
  ) {
    throw refusal("key_mismatch");
  }
}

async function verifyNewCredential(
  authData: Bytes,
  keyId: Bytes,
  { appId, allowDevelopment = false }: AttestationInput,
): Promise<AttestEnvironment> {
  if (!hasHeader(authData)) throw refusal("malformed");
  if (!(await isForApp(authData, appId))) throw refusal("app_mismatch");
  if (readCounter(authData) !== 0) throw refusal("counter_replay");

  const credential = readCredential(authData);
  if (!credential) throw refusal("malformed");
  if (!bytesEqual(credential.id, keyId)) throw refusal("key_mismatch");

  const environment = ENVIRONMENTS.get(credential.aaguid);
  if (!environment || (environment === "development" && !allowDevelopment)) {
    throw refusal("wrong_environment");
  }
  // One CBOR item, the public key, comes before the extensions.
  assertExtensions(authData, credential.tail, 1);
  return environment;
}

function assertExtensions(
  authData: Bytes,
  tail: Bytes,
  itemsBefore: number,
): void {
  const check = checkExtensions(authData, tail, itemsBefore);
  if (check !== "ok") throw refusal(check);
}

// The server's own values

/** With a `NaN` counter every assertion would look new. */
function assertStoredCounter(counter: number): void {
  if (!Number.isInteger(counter) || counter < 0 || counter > MAX_COUNTER) {
    throw new RangeError("counter must be a whole number from 0 to 2^32 - 1");
  }
}

async function importStoredKey(publicKey: string): Promise<CryptoKey> {
  const pemBody = PEM_PUBLIC_KEY.exec(publicKey)?.[1];
  const spki = fromBase64(pemBody?.replace(/\s+/g, "") ?? publicKey);
  try {
    if (!spki) throw new Error("not base64");
    return await importP256PublicKey(spki);
  } catch (error) {
    throw new RangeError("publicKey is not a P-256 public key", {
      cause: error,
    });
  }
}
