// Before @peculiar/x509, which cannot load without it.
import "reflect-metadata";
import { beforeAll, describe, expect, test } from "bun:test";
import { Extension } from "@peculiar/x509";
import { CompactSign } from "jose";
import {
  type AppTransactionFailureReason,
  type AppTransactionInput,
  type AppTransactionResult,
  quotaKey,
  type RootSecret,
  safetyIdentifier,
  verifyAppTransaction,
} from "../src/identity/index.js";
import { toBase64 } from "../src/internal/bytes.js";
import { type Authority, createRoot, issue } from "./synthetic.js";

const DAY = 86_400_000;
const oid = (id: string, critical = false) =>
  new Extension(id, critical, Uint8Array.of(5, 0));
const LEAF = oid("1.2.840.113635.100.6.11.1");
const INTERMEDIATE = oid("1.2.840.113635.100.6.2.1");

describe("AppTransaction", () => {
  let root: Authority;
  let intermediate: Authority;
  let leaf: Authority;
  const receipt = {
    bundleId: "com.example.app",
    appAppleId: 42,
    receiptType: "Production",
    appTransactionId: "704289572311513293",
    receiptCreationDate: Date.now(),
    originalPurchaseDate: 1_700_000_000_000,
    deviceVerification: "never returned",
  };

  beforeAll(async () => {
    root = await createRoot();
    intermediate = await issue(root, { extensions: [INTERMEDIATE] });
    leaf = await issue(intermediate, { ca: false, extensions: [LEAF] });
  });

  const sign = (
    payload: object = receipt,
    chain: Authority[] = [leaf, intermediate, root],
    signer = chain[0] ?? leaf,
  ) =>
    new CompactSign(new TextEncoder().encode(JSON.stringify(payload)))
      .setProtectedHeader({
        alg: "ES256",
        x5c: chain.map(({ certificate }) =>
          toBase64(new Uint8Array(certificate.rawData)),
        ),
      })
      .sign(signer.keys.privateKey);

  const verify = (jws: string, extra: Partial<AppTransactionInput> = {}) =>
    verifyAppTransaction({
      jws,
      bundleId: "com.example.app",
      appAppleId: 42,
      trustedRootPem: root.certificate.toString("pem"),
      ...extra,
    });

  async function refuses(
    run: Promise<AppTransactionResult>,
    reason: AppTransactionFailureReason,
  ) {
    expect(await run).toMatchObject({ ok: false, reason });
  }

  test("returns only the id, the environment and the first date", async () => {
    expect(await verify(await sign())).toEqual({
      ok: true,
      appTransactionId: receipt.appTransactionId,
      environment: "production",
      originalPurchaseDate: receipt.originalPurchaseDate,
    });
  });

  test("a sandbox receipt needs the flag, and no app id", async () => {
    const { appAppleId: _, ...rest } = receipt;
    const jws = await sign({ ...rest, receiptType: "Sandbox" });
    await refuses(verify(jws), "wrong_environment");
    await refuses(verify(jws, { allowSandbox: false }), "wrong_environment");
    expect(await verify(jws, { allowSandbox: true })).toMatchObject({
      ok: true,
      environment: "sandbox",
    });
    await refuses(verify(await sign(rest)), "app_mismatch");
  });

  test("the server's own mistakes throw", async () => {
    const jws = await sign();
    for (const change of [
      { bundleId: "" },
      { appAppleId: Number.NaN },
      { trustedRootPem: "" },
    ]) {
      await expect(verify(jws, change)).rejects.toThrow(RangeError);
    }
  });

  test("another app is refused", async () => {
    await refuses(
      verify(await sign({ ...receipt, bundleId: "com.other" })),
      "app_mismatch",
    );
    await refuses(
      verify(await sign({ ...receipt, appAppleId: 43 })),
      "app_mismatch",
    );
  });

  test("an old receipt is judged on its signing date", async () => {
    const dates = {
      notBefore: new Date(Date.now() - 20 * DAY),
      notAfter: new Date(Date.now() - 10 * DAY),
    };
    const oldRoot = root;
    const oldCa = await issue(oldRoot, { dates, extensions: [INTERMEDIATE] });
    const oldLeaf = await issue(oldCa, {
      dates,
      ca: false,
      extensions: [LEAF],
    });
    const at = (days: number) =>
      sign({ ...receipt, receiptCreationDate: Date.now() - days * DAY }, [
        oldLeaf,
        oldCa,
        oldRoot,
      ]);
    expect(await verify(await at(15))).toMatchObject({
      environment: "production",
    });
    await refuses(verify(await at(5)), "untrusted_signature");
  });

  test("Apple's own marks may be critical, unknown extensions may not", async () => {
    const ca = await issue(root, {
      extensions: [oid(INTERMEDIATE.type, true)],
    });
    const marked = await issue(ca, {
      ca: false,
      extensions: [oid(LEAF.type, true)],
    });
    expect(await verify(await sign(receipt, [marked, ca, root]))).toMatchObject(
      { environment: "production" },
    );
    const unknown = await issue(intermediate, {
      ca: false,
      extensions: [LEAF, oid("1.2.3.4", true)],
    });
    await refuses(
      verify(await sign(receipt, [unknown, intermediate, root])),
      "untrusted_signature",
    );
  });

  test("a chain that is not Apple's receipt chain is refused", async () => {
    const stranger = await createRoot();
    const strangerCa = await issue(stranger, { extensions: [INTERMEDIATE] });
    const strangerLeaf = await issue(strangerCa, {
      ca: false,
      extensions: [LEAF],
    });
    const plainLeaf = await issue(intermediate, { ca: false });
    const plainCa = await issue(root);
    const underPlainCa = await issue(plainCa, {
      ca: false,
      extensions: [LEAF],
    });
    for (const chain of [
      [strangerLeaf, strangerCa, stranger],
      [strangerLeaf, strangerCa, root],
      [strangerLeaf, intermediate, root],
      [plainLeaf, intermediate, root],
      [underPlainCa, plainCa, root],
    ]) {
      await refuses(verify(await sign(receipt, chain)), "untrusted_signature");
    }
    await refuses(
      verify(await sign(), { trustedRootPem: undefined }),
      "untrusted_signature",
    );
  });

  test("the signature must be ES256 by the leaf", async () => {
    const other = await issue(intermediate, { ca: false, extensions: [LEAF] });
    await refuses(
      verify(await sign(receipt, [leaf, intermediate, root], other)),
      "untrusted_signature",
    );
    const [header = "", , signature = ""] = (await sign()).split(".");
    const body = btoa(JSON.stringify({ ...receipt, appTransactionId: "9" }));
    await refuses(
      verify(`${header}.${body.replace(/=+$/, "")}.${signature}`),
      "untrusted_signature",
    );
    const none = btoa(
      JSON.stringify({ ...JSON.parse(atob(header)), alg: "none" }),
    );
    await refuses(
      verify(`${none.replace(/=+$/, "")}.${body.replace(/=+$/, "")}.`),
      "untrusted_signature",
    );
  });

  test("malformed input", async () => {
    await refuses(verify(""), "malformed");
    await refuses(verify(undefined as never), "malformed");
    await refuses(verify("a.b.c"), "malformed");
    await refuses(verify("x".repeat(20_001)), "malformed");
    await refuses(
      verify(await sign(receipt, [leaf, intermediate])),
      "malformed",
    );
    await refuses(
      verify(await sign({ ...receipt, receiptType: "Xcode" })),
      "malformed",
    );
  });
});

describe("quota key", () => {
  const roots: RootSecret[] = [
    { secret: "a".repeat(32), activeFrom: 0 },
    { secret: "b".repeat(32), activeFrom: 1000 },
  ];
  const subject = {
    app: "example",
    scope: "app_transaction",
    id: "704289572311513293",
  } as const;

  test("is stable in a window and hides the id", async () => {
    const key = await quotaKey(roots, subject, 500);
    expect(key).toMatch(/^q1_[A-Za-z0-9_-]{43}$/);
    expect(await quotaKey(roots, { ...subject }, 500)).toBe(key);
    expect(key).not.toContain(subject.id);
  });

  test("every other window, app, scope and id gives another key", async () => {
    const keys = await Promise.all([
      quotaKey(roots, subject, 500),
      quotaKey(roots, subject, 501),
      quotaKey(roots, { ...subject, app: "other" }, 500),
      quotaKey(roots, { ...subject, scope: "user" }, 500),
      quotaKey(roots, { ...subject, id: "1" }, 500),
    ]);
    expect(new Set(keys).size).toBe(keys.length);
  });

  test("a new root leaves open windows alone, in any list order", async () => {
    const [first, second] = roots as [RootSecret, RootSecret];
    const both = [second, first];
    expect(await quotaKey(both, subject, 999)).toBe(
      await quotaKey([first], subject, 999),
    );
    expect(await quotaKey(both, subject, 1000)).toBe(
      await quotaKey([second], subject, 1000),
    );
    await expect(quotaKey([second], subject, 999)).rejects.toThrow(RangeError);
  });

  test("bad input throws", async () => {
    for (const change of [
      { app: "a|b" },
      { app: "" },
      { scope: "a|b" },
      { id: "" },
    ]) {
      await expect(
        quotaKey(roots, { ...subject, ...change }, 500),
      ).rejects.toThrow(RangeError);
    }
    await expect(quotaKey(roots, subject, Number.NaN)).rejects.toThrow(
      RangeError,
    );
    const [first] = roots as [RootSecret];
    for (const bad of [
      [],
      [{ secret: "weak", activeFrom: 0 }],
      [first, { ...first, activeFrom: Number.NaN }],
      [first, { ...first, secret: "c".repeat(32) }],
    ]) {
      await expect(quotaKey(bad, subject, 1)).rejects.toThrow(RangeError);
    }
  });
});

describe("safety identifier", () => {
  const input = {
    secret: "s".repeat(32),
    provider: "openai",
    userId: "user-1",
    prefix: "app",
  };

  test("is stable and differs per provider, user and secret", async () => {
    const id = await safetyIdentifier(input);
    expect(id).toMatch(/^app_[0-9a-f]{32}$/);
    expect(await safetyIdentifier(input)).toBe(id);
    expect(await safetyIdentifier({ ...input, prefix: undefined })).toBe(
      id.slice(4),
    );
    for (const change of [
      { provider: "openrouter" },
      { userId: "user-2" },
      { secret: "t".repeat(32) },
    ]) {
      expect(await safetyIdentifier({ ...input, ...change })).not.toBe(id);
    }
  });

  test("bad input throws", async () => {
    for (const change of [
      { provider: "a|b" },
      { userId: "" },
      { prefix: "_" },
      { secret: "" },
    ]) {
      await expect(safetyIdentifier({ ...input, ...change })).rejects.toThrow(
        RangeError,
      );
    }
  });
});
