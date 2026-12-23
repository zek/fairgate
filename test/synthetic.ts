import "reflect-metadata";
import {
  BasicConstraintsExtension,
  Extension,
  KeyUsageFlags,
  KeyUsagesExtension,
  type X509Certificate,
  X509CertificateGenerator,
} from "@peculiar/x509";
import { encode as encodeCbor } from "cborg";
import {
  type Bytes,
  concat,
  fromBase64,
  toBase64,
  utf8,
} from "../src/internal/bytes.js";
import { sha256 } from "../src/internal/crypto.js";

const signingAlgorithm = { name: "ECDSA", hash: "SHA-256" };
const DAY = 86_400_000;

export interface Authority {
  certificate: X509Certificate;
  keys: CryptoKeyPair;
}

export const encode = (value: unknown): string => toBase64(encodeCbor(value));

export function bytes(text: string): Bytes {
  const out = fromBase64(text);
  if (!out) throw new Error("bad test base64");
  return out;
}

export function flip(data: Uint8Array, offset: number): Bytes {
  const out = new Uint8Array(data);
  out[offset] = (out[offset] ?? 0) ^ 1;
  return out;
}

const generateKeys = () =>
  crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, [
    "sign",
    "verify",
  ]) as Promise<CryptoKeyPair>;

const dates = () => ({
  notBefore: new Date(Date.now() - DAY),
  notAfter: new Date(Date.now() + DAY),
});

const caExtensions = (ca: boolean, usage: KeyUsageFlags) => [
  new BasicConstraintsExtension(ca, undefined, true),
  new KeyUsagesExtension(usage, true),
];

export async function createRoot(name = "CN=Test Root"): Promise<Authority> {
  const keys = await generateKeys();
  const certificate = await X509CertificateGenerator.createSelfSigned({
    name,
    keys,
    signingAlgorithm,
    ...dates(),
    extensions: caExtensions(true, KeyUsageFlags.keyCertSign),
  });
  return { certificate, keys };
}

export async function issue(
  issuer: Authority,
  options: {
    keys?: CryptoKeyPair;
    ca?: boolean;
    usage?: KeyUsageFlags;
    issuerName?: string;
    extensions?: Extension[];
    dates?: { notBefore: Date; notAfter: Date };
  } = {},
): Promise<Authority> {
  const keys = options.keys ?? (await generateKeys());
  const ca = options.ca ?? true;
  const certificate = await X509CertificateGenerator.create({
    subject: ca ? "CN=Test Intermediate" : "CN=Test Leaf",
    issuer: options.issuerName ?? issuer.certificate.subjectName,
    publicKey: keys.publicKey,
    signingKey: issuer.keys.privateKey,
    signingAlgorithm,
    ...(options.dates ?? dates()),
    extensions: [
      ...caExtensions(
        ca,
        options.usage ??
          (ca ? KeyUsageFlags.keyCertSign : KeyUsageFlags.digitalSignature),
      ),
      ...(options.extensions ?? []),
    ],
  });
  return { certificate, keys };
}

export async function createDevice() {
  const keys = await generateKeys();
  const point = new Uint8Array(
    await crypto.subtle.exportKey("raw", keys.publicKey),
  );
  const spki = new Uint8Array(
    await crypto.subtle.exportKey("spki", keys.publicKey),
  );
  return {
    keys,
    keyId: toBase64(await sha256(point)),
    publicKey: toBase64(spki),
  };
}
export type Device = Awaited<ReturnType<typeof createDevice>>;

/** Apple sets 0x40 in every kind of authenticator data; 0x80 announces extensions. */
async function authData(appId: string, counter: number, flags = 0x40) {
  const tail = new Uint8Array(5);
  tail[0] = flags;
  new DataView(tail.buffer).setUint32(1, counter);
  return concat(await sha256(utf8(appId)), tail);
}

async function coseKey(device: Device): Promise<Uint8Array> {
  const point = new Uint8Array(
    await crypto.subtle.exportKey("raw", device.keys.publicKey),
  );
  return encodeCbor(
    new Map<number, unknown>([
      [1, 2],
      [3, -7],
      [-1, 1],
      [-2, point.slice(1, 33)],
      [-3, point.slice(33)],
    ]),
  );
}

export async function createAttestation(
  device: Device,
  issuer: Authority,
  input: {
    clientData: string;
    appId: string;
    aaguid?: string;
    counter?: number;
    credentialId?: Uint8Array;
    flags?: number;
    /** The bytes after the public key. */
    extensions?: Uint8Array;
    leaf?: Parameters<typeof issue>[1];
    nonceExtension?: (nonce: Uint8Array) => Bytes;
  },
) {
  const credential = input.credentialId ?? bytes(device.keyId);
  const data = concat(
    await authData(input.appId, input.counter ?? 0, input.flags),
    utf8(input.aaguid ?? "appattest\0\0\0\0\0\0\0"),
    Uint8Array.of(0, credential.length),
    credential,
    await coseKey(device),
    input.extensions ?? new Uint8Array(),
  );
  const nonce = await sha256(
    concat(data, await sha256(utf8(input.clientData))),
  );
  const wrap =
    input.nonceExtension ??
    ((value) =>
      concat(Uint8Array.of(0x30, 0x24, 0xa1, 0x22, 0x04, 0x20), value));
  const leaf = await issue(issuer, {
    ca: false,
    keys: device.keys,
    ...input.leaf,
    extensions: [
      new Extension("1.2.840.113635.100.8.2", false, wrap(nonce)),
      ...(input.leaf?.extensions ?? []),
    ],
  });
  return {
    fmt: "apple-appattest",
    attStmt: {
      x5c: [leaf, issuer].map(
        ({ certificate }) => new Uint8Array(certificate.rawData),
      ),
    },
    authData: data,
  };
}

export function derSignature(raw: Uint8Array): Uint8Array {
  const integer = (value: Uint8Array) => {
    let start = 0;
    while (start < value.length - 1 && value[start] === 0) start++;
    const magnitude = value.slice(start);
    const body =
      (magnitude[0] ?? 0) >= 0x80
        ? concat(Uint8Array.of(0), magnitude)
        : magnitude;
    return concat(Uint8Array.of(0x02, body.length), body);
  };
  const body = concat(integer(raw.slice(0, 32)), integer(raw.slice(32)));
  return concat(Uint8Array.of(0x30, body.length), body);
}

export async function createAssertion(
  device: Device,
  clientData: string,
  appId: string,
  counter: number,
  extra: { flags?: number; extensions?: Uint8Array } = {},
) {
  const authenticatorData = concat(
    await authData(appId, counter, extra.flags),
    extra.extensions ?? new Uint8Array(),
  );
  const nonce = await sha256(
    concat(authenticatorData, await sha256(utf8(clientData))),
  );
  const raw = await crypto.subtle.sign(
    signingAlgorithm,
    device.keys.privateKey,
    nonce,
  );
  return {
    signature: derSignature(new Uint8Array(raw)),
    authenticatorData,
  };
}
