// Before @peculiar/x509, which cannot load without it.
import "reflect-metadata";
import { beforeAll, describe, expect, test } from "bun:test";
import {
  ExtendedKeyUsageExtension,
  Extension,
  KeyUsageFlags,
} from "@peculiar/x509";
import {
  type AssertionFailureReason,
  type AttestationFailureReason,
  verifyAssertion,
  verifyAttestation,
} from "../src/attest/index.js";
import { derSignatureToP1363 } from "../src/attest/der-signature.js";
import { concat, toBase64 } from "../src/internal/bytes.js";
import {
  ASSERTION,
  ATTESTATIONS,
  EXAMPLE_APP,
  GUIDE_EXTENSIONS,
} from "./fixtures/app-attest.js";
import {
  type Authority,
  bytes,
  createAssertion,
  createAttestation,
  createDevice,
  createRoot,
  type Device,
  encode,
  flip,
  issue,
} from "./synthetic.js";

const APP_ID = "TEAM123456.com.example.app";
const CLIENT_DATA = "challenge-é-🌍";
const DAY = 86_400_000;
type Reason = AttestationFailureReason | AssertionFailureReason;
type Result = Awaited<
  ReturnType<typeof verifyAttestation> | ReturnType<typeof verifyAssertion>
>;
let root: Authority;
let intermediate: Authority;
let device: Device;

beforeAll(async () => {
  root = await createRoot();
  intermediate = await issue(root);
  device = await createDevice();
});

type Attested = Awaited<ReturnType<typeof createAttestation>>;
type Overrides = Partial<Parameters<typeof createAttestation>[2]>;

const attest = (overrides: Overrides = {}, issuer = intermediate) =>
  createAttestation(device, issuer, {
    clientData: CLIENT_DATA,
    appId: APP_ID,
    ...overrides,
  });

const check = (
  object: Attested | string,
  overrides: Partial<Parameters<typeof verifyAttestation>[0]> = {},
) =>
  verifyAttestation({
    attestation: typeof object === "string" ? object : encode(object),
    keyId: device.keyId,
    clientData: CLIENT_DATA,
    appId: APP_ID,
    trustedRootPem: root.certificate.toString("pem"),
    ...overrides,
  });

const critical = (oid: string, isCritical = true) =>
  new Extension(oid, isCritical, Uint8Array.of(5, 0));

/** The purpose in Apple's own leaf certificates, where it is not critical. */
const keyPurpose = (isCritical: boolean) =>
  new ExtendedKeyUsageExtension(["1.2.840.113635.100.4.24"], isCritical);

const category = (value: unknown) =>
  bytes(
    encode({
      apple_bundle_version_01: "1",
      apple_validation_category_01: value,
    }),
  );
/** Extensions that must be refused, with and without the flag that announces them. */
const BAD_EXTENSIONS: [string, Uint8Array, Reason][] = [
  [
    "category 0 as bytes",
    category(new Uint8Array(4)),
    "invalid_validation_category",
  ],
  ["category 0 as a number", category(0), "invalid_validation_category"],
  ...[7, 8, 9].flatMap((value): typeof BAD_EXTENSIONS => [
    [
      `category ${value} as bytes`,
      category(Uint8Array.of(value, 0, 0, 0)),
      "invalid_validation_category",
    ],
    [
      `category ${value} as a number`,
      category(value),
      "invalid_validation_category",
    ],
  ]),
  ["a category of 3 bytes", category(new Uint8Array(3)), "malformed"],
  ["a category as text", category("4"), "malformed"],
  ["a negative category", category(-1), "malformed"],
  ["a list", bytes(encode([0])), "malformed"],
  ["a cut map", category(4).slice(0, -1), "malformed"],
  ["two maps", concat(category(4), category(4)), "malformed"],
];

async function refuses(run: Promise<Result>, reason: Reason) {
  expect(await run).toMatchObject({ ok: false, reason });
}

describe("real data from Apple", () => {
  const appId = `${EXAMPLE_APP.teamIdentifier}.${EXAMPLE_APP.bundleIdentifier}`;
  const real = (
    kind: keyof typeof ATTESTATIONS,
    extra: { allowDevelopment?: boolean; now?: number } = {},
  ) => {
    const { attestation, keyId, challenge } = ATTESTATIONS[kind];
    return verifyAttestation({
      attestation,
      keyId,
      clientData: challenge,
      appId,
      now: Date.parse("2024-02-08"),
      ...extra,
    });
  };

  test("the pinned root accepts a production key", async () => {
    expect(await real("production")).toMatchObject({
      environment: "production",
      keyId: ATTESTATIONS.production.keyId,
    });
  });

  test("a development key needs the flag", async () => {
    await refuses(real("development"), "wrong_environment");
    expect(await real("development", { allowDevelopment: true })).toMatchObject(
      { environment: "development" },
    );
  });

  test("an expired chain is refused", async () => {
    await refuses(
      real("production", { now: Date.parse("2026-12-01") }),
      "untrusted_chain",
    );
  });

  test("a Secure Enclave assertion, with the key as PEM or base64", async () => {
    const input = {
      assertion: ASSERTION.assertion,
      clientData: ASSERTION.challenge,
      publicKey: ASSERTION.publicKey.replace(/-----[A-Z ]+-----|\n/g, ""),
      appId,
    };
    for (const publicKey of [
      input.publicKey,
      ASSERTION.publicKey,
      ASSERTION.publicKey.trim(),
      ASSERTION.publicKey.replaceAll("\n", "\r\n"),
    ]) {
      expect(
        await verifyAssertion({ ...input, publicKey, counter: 0 }),
      ).toEqual({ ok: true, counter: 1 });
    }
    await refuses(verifyAssertion({ ...input, counter: 1 }), "counter_replay");
  });
});

describe("attestation", () => {
  test("accepts a valid key and returns its canonical id", async () => {
    const base64url = device.keyId.replaceAll("+", "-").replaceAll("/", "_");
    expect(await check(await attest(), { keyId: base64url })).toEqual({
      ok: true,
      keyId: device.keyId,
      publicKey: device.publicKey,
      environment: "production",
    });
  });

  test("a chain from another root is refused, by default too", async () => {
    const object = await attest();
    const stranger = await createRoot();
    await refuses(
      check(object, { trustedRootPem: stranger.certificate.toString("pem") }),
      "untrusted_chain",
    );
    await refuses(
      verifyAttestation({
        attestation: encode(object),
        keyId: device.keyId,
        clientData: CLIENT_DATA,
        appId: APP_ID,
      }),
      "untrusted_chain",
    );
  });

  test("the chain has exactly two certificates", async () => {
    const object = await attest();
    const [leaf, ca] = object.attStmt.x5c as [Uint8Array, Uint8Array];
    for (const x5c of [[], [leaf], [leaf, ca, ca], [leaf, "ca"]]) {
      await refuses(
        check(encode({ ...object, attStmt: { x5c } })),
        "malformed",
      );
    }
  });

  test("an intermediate must be a CA that may sign certificates", async () => {
    const notCa = await issue(root, { ca: false });
    await refuses(check(await attest({}, notCa)), "untrusted_chain");
    const noSign = await issue(root, { usage: KeyUsageFlags.cRLSign });
    await refuses(check(await attest({}, noSign)), "untrusted_chain");
  });

  test("a leaf that is a CA, has another issuer name or expired is refused", async () => {
    const day = (n: number) => new Date(Date.now() + n * DAY);
    for (const leaf of [
      { ca: true },
      { issuerName: "CN=Someone Else" },
      { dates: { notBefore: day(-3), notAfter: day(-2) } },
    ]) {
      await refuses(check(await attest({ leaf })), "untrusted_chain");
    }
  });

  test("a leaf that may not sign data is refused", async () => {
    const leaf = { usage: KeyUsageFlags.keyAgreement };
    await refuses(check(await attest({ leaf })), "untrusted_chain");
  });

  test("an unknown critical extension is refused, in the leaf and in the CA", async () => {
    for (const extension of [
      critical("1.2.3.4"),
      // Name constraints and extended key usage: standard, but not enforced here.
      critical("2.5.29.30"),
      keyPurpose(true),
    ]) {
      const extensions = [extension];
      await refuses(
        check(await attest({ leaf: { extensions } })),
        "untrusted_chain",
      );
      const ca = await issue(root, { extensions });
      await refuses(check(await attest({}, ca)), "untrusted_chain");
    }
    const extensions = [
      critical("1.2.3.4", false),
      keyPurpose(false),
      critical("1.2.840.113635.100.8.5"),
    ];
    expect(await check(await attest({ leaf: { extensions } }))).toMatchObject({
      environment: "production",
    });
  });

  test("a standard extension that cannot be read is refused", async () => {
    for (const isCritical of [true, false]) {
      const extensions = [critical("2.5.29.37", isCritical)];
      await refuses(
        check(await attest({ leaf: { extensions } })),
        "untrusted_chain",
      );
      const ca = await issue(root, { extensions });
      await refuses(check(await attest({}, ca)), "untrusted_chain");
    }
  });

  test("a certificate is valid on both of its end dates", async () => {
    const notBefore = new Date(Math.floor(Date.now() / 1000) * 1000);
    const notAfter = new Date(notBefore.getTime() + 60_000);
    const object = await attest({ leaf: { dates: { notBefore, notAfter } } });
    for (const now of [notBefore.getTime(), notAfter.getTime()]) {
      expect(await check(object, { now })).toMatchObject({
        environment: "production",
      });
    }
    for (const now of [notBefore.getTime() - 1, notAfter.getTime() + 1]) {
      await refuses(check(object, { now }), "untrusted_chain");
    }
  });

  test("the extensions of iOS 27 are read, with and without their flag", async () => {
    const guide = bytes(GUIDE_EXTENSIONS);
    for (const extensions of [
      guide,
      category(Uint8Array.of(4, 0, 0, 0)),
      ...[1, 2, 3, 5, 6, 10].map(category),
      bytes(encode({ other: 0 })),
    ]) {
      for (const flags of [0x40, 0xc0]) {
        expect(await check(await attest({ extensions, flags }))).toMatchObject({
          environment: "production",
        });
      }
    }
    const invalid = flip(guide, guide.length - 4);
    await refuses(
      check(await attest({ extensions: invalid })),
      "invalid_validation_category",
    );
    await refuses(check(await attest({ flags: 0xc0 })), "malformed");
  });

  test.each(BAD_EXTENSIONS)("refuses %s", async (_, extensions, code) => {
    for (const flags of [0x40, 0xc0]) {
      await refuses(check(await attest({ extensions, flags })), code);
    }
  });

  test("bytes after or inside a certificate are refused", async () => {
    const object = await attest();
    const [leaf, ca] = object.attStmt.x5c as [Uint8Array, Uint8Array];
    for (const x5c of [
      [concat(leaf, Uint8Array.of(0)), ca],
      [leaf, concat(ca, Uint8Array.of(0))],
      [leaf.slice(0, -1), ca],
      [flip(leaf, leaf.length - 1), ca],
      [new Uint8Array(), ca],
    ]) {
      await refuses(
        check(encode({ ...object, attStmt: { x5c } })),
        "untrusted_chain",
      );
    }
  });

  test("the nonce binds the client data and the authenticator data", async () => {
    const object = await attest();
    await refuses(check(object, { clientData: "other" }), "nonce_mismatch");
    await refuses(
      check({ ...object, authData: flip(object.authData, 36) }),
      "nonce_mismatch",
    );
  });

  test("a right nonce in another place of the extension is refused", async () => {
    const nonceExtension = (nonce: Uint8Array) =>
      concat(
        Uint8Array.of(0x30, 0x46, 0x04, 0x20),
        new Uint8Array(32),
        Uint8Array.of(0x04, 0x20),
        nonce,
      );
    await refuses(check(await attest({ nonceExtension })), "nonce_mismatch");
  });

  test("the key id, app, counter and environment must match", async () => {
    const other = await createDevice();
    const valid = await attest();
    await refuses(check(valid, { keyId: other.keyId }), "key_mismatch");
    await refuses(check(valid, { appId: `${APP_ID}.x` }), "app_mismatch");
    await refuses(
      check(await attest({ credentialId: bytes(other.keyId) })),
      "key_mismatch",
    );
    await refuses(check(await attest({ counter: 1 })), "counter_replay");
    await refuses(
      check(await attest({ aaguid: "appattest-other!" }), {
        allowDevelopment: true,
      }),
      "wrong_environment",
    );
  });

  test.each([
    "",
    "not base64!",
    "AAAA AAAA",
    encode(null),
    encode("text"),
    encode({ fmt: "packed" }),
    encode({ fmt: "apple-appattest", attStmt: null, authData: null }),
    toBase64(Uint8Array.of(0xbf, 0x61)),
    "A".repeat(20_004),
  ])("malformed input %#", async (attestation) => {
    await refuses(check(attestation), "malformed");
  });

  test("a value that is not text is malformed too", async () => {
    for (const bad of [undefined, null, 1, {}] as never[]) {
      await refuses(check(bad), "malformed");
      await refuses(check(await attest(), { keyId: bad }), "malformed");
    }
  });

  test("a repeated CBOR key and deep nesting are refused", async () => {
    const twice = Uint8Array.of(0xa2, 0x61, 0x61, 1, 0x61, 0x61, 2);
    await refuses(check(toBase64(twice)), "malformed");
    const deep = new Uint8Array(15_000).fill(0x81);
    await refuses(check(toBase64(deep)), "malformed");
  });

  test("the server's own mistakes throw", async () => {
    const object = await attest();
    for (const change of [
      { appId: "com.example.app" },
      { appId: "" },
      { now: Number.NaN },
      { trustedRootPem: "not a certificate" },
    ]) {
      await expect(check(object, change)).rejects.toThrow(RangeError);
    }
  });

  test("a refusal keeps its cause for the log", async () => {
    const result = await check(await attest(), { now: 0 });
    expect(result).toMatchObject({ ok: false, cause: expect.any(Error) });
  });

  test("extra CBOR after the object is refused", async () => {
    const extra = concat(bytes(encode(await attest())), Uint8Array.of(0));
    await refuses(check(toBase64(extra)), "malformed");
  });
});

describe("assertion", () => {
  const verify = async (
    counter: number,
    stored: number,
    extra: Partial<Parameters<typeof verifyAssertion>[0]> = {},
  ) =>
    verifyAssertion({
      assertion: encode(
        await createAssertion(device, CLIENT_DATA, APP_ID, counter),
      ),
      clientData: CLIENT_DATA,
      appId: APP_ID,
      publicKey: device.publicKey,
      counter: stored,
      ...extra,
    });

  test("the counter must go up, over the whole uint32 range", async () => {
    expect(await verify(1, 0)).toEqual({ ok: true, counter: 1 });
    expect(await verify(0xffffffff, 0x7fffffff)).toEqual({
      ok: true,
      counter: 0xffffffff,
    });
    await refuses(verify(5, 5), "counter_replay");
    await refuses(verify(4, 5), "counter_replay");
  });

  test("another key, text or app is refused", async () => {
    const other = await createDevice();
    await refuses(
      verify(1, 0, { publicKey: other.publicKey }),
      "bad_signature",
    );
    await refuses(verify(1, 0, { clientData: "x" }), "bad_signature");
    await refuses(verify(1, 0, { appId: `${APP_ID}.x` }), "app_mismatch");
    for (const publicKey of [
      "AAAA",
      "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----",
      `-----BEGIN EC KEY-----\n${device.publicKey}\n-----END EC KEY-----`,
      `-----BEGIN PUBLIC KEY-----\n${device.publicKey}`,
      `${device.publicKey}\n`,
    ]) {
      await expect(verify(1, 0, { publicKey })).rejects.toThrow(RangeError);
    }
  });

  test("a stored counter that is not a uint32 throws, as NaN would let all pass", async () => {
    for (const stored of [Number.NaN, -1, 0.5, 2 ** 32, undefined as never]) {
      await expect(verify(1, stored)).rejects.toThrow(RangeError);
    }
  });

  test("malformed input", async () => {
    const good = await createAssertion(device, CLIENT_DATA, APP_ID, 1);
    for (const assertion of [
      "",
      undefined as never,
      encode([]),
      encode({}),
      encode({ ...good, signature: "text" }),
      encode({ ...good, signature: good.signature.slice(1) }),
      encode({
        ...good,
        authenticatorData: good.authenticatorData.slice(0, 36),
      }),
    ]) {
      await refuses(verify(1, 0, { assertion }), "malformed");
    }
  });

  test("changed authenticator data is refused", async () => {
    const object = await createAssertion(device, CLIENT_DATA, APP_ID, 1);
    const authenticatorData = flip(object.authenticatorData, 33);
    await refuses(
      verify(1, 0, { assertion: encode({ ...object, authenticatorData }) }),
      "bad_signature",
    );
  });
});

describe("assertion extensions", () => {
  const verify = async (
    extra: NonNullable<Parameters<typeof createAssertion>[4]>,
  ) =>
    verifyAssertion({
      assertion: encode(
        await createAssertion(device, CLIENT_DATA, APP_ID, 1, extra),
      ),
      clientData: CLIENT_DATA,
      appId: APP_ID,
      publicKey: device.publicKey,
      counter: 0,
    });

  test("a valid category passes, with and without the flag", async () => {
    for (const flags of [0x40, 0xc0]) {
      const extensions = bytes(GUIDE_EXTENSIONS);
      expect(await verify({ extensions, flags })).toEqual({
        ok: true,
        counter: 1,
      });
    }
    await refuses(verify({ flags: 0xc0 }), "malformed");
  });

  test.each(BAD_EXTENSIONS)("refuses %s", async (_, extensions, code) => {
    for (const flags of [0x40, 0xc0]) {
      await refuses(verify({ extensions, flags }), code);
    }
  });
});

describe("DER signatures", () => {
  const good = [0x30, 6, 2, 1, 1, 2, 1, 2];

  test("pads short integers and drops the sign byte", () => {
    const out = derSignatureToP1363(
      Uint8Array.of(0x30, 7, 2, 2, 0, 0x80, 2, 1, 2),
    );
    expect(out?.length).toBe(64);
    expect([out?.[31], out?.[63]]).toEqual([0x80, 2]);
  });

  test.each([
    [[]],
    [[0x31, ...good.slice(1)]],
    [[0x30, 5, ...good.slice(2)]],
    [[...good, 0]],
    [[0x30, 7, ...good.slice(2), 0]],
    [[0x30, 7, 2, 2, 0, 1, 2, 1, 2]], // not minimal
    [[0x30, 6, 2, 1, 0x80, 2, 1, 2]], // negative
    [[0x30, 5, 2, 0, 2, 1, 2]], // empty
    [[0x30, 6, 2, 1, 1, 3, 1, 2]], // wrong tag
    [[0x30, 6, 2, 1, 1, 2, 9, 2]], // past the end
    [[0x30, 38, 2, 33, 1, ...Array(32).fill(1), 2, 1, 2]], // too long
  ])("refuses %j", (der) => {
    expect(derSignatureToP1363(Uint8Array.from(der))).toBeNull();
  });
});
