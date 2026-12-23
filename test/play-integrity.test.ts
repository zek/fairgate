import { beforeAll, describe, expect, test } from "bun:test";
import { exportPKCS8, generateKeyPair, jwtVerify } from "jose";
import {
  type FetchLike,
  GoogleAuthError,
  googleAccessToken,
  PLAY_INTEGRITY_SCOPE,
  verifyPlayIntegrity,
} from "../src/attest/index.js";
import { utf8 } from "../src/internal/bytes.js";
import { sha256Hex } from "../src/internal/crypto.js";

const packageName = "com.example.app";
const clientData = "challenge";
const now = Date.now();

const json = (body: unknown, status = 200): Awaited<ReturnType<FetchLike>> =>
  new Response(JSON.stringify(body), { status });

async function payload(change: {
  hash?: string;
  package?: string;
  app?: string;
  device?: string[];
  timestamp?: unknown;
}) {
  return {
    tokenPayloadExternal: {
      requestDetails: {
        requestPackageName: change.package ?? packageName,
        requestHash: change.hash ?? (await sha256Hex(utf8(clientData))),
        timestampMillis: "timestamp" in change ? change.timestamp : String(now),
      },
      appIntegrity: { appRecognitionVerdict: change.app ?? "PLAY_RECOGNIZED" },
      deviceIntegrity: {
        deviceRecognitionVerdict: change.device ?? ["MEETS_DEVICE_INTEGRITY"],
      },
    },
  };
}

const verify = (
  fetch: FetchLike,
  extra: Partial<Parameters<typeof verifyPlayIntegrity>[0]> = {},
) =>
  verifyPlayIntegrity({
    token: "integrity-token",
    clientData,
    packageName,
    accessToken: async () => "access",
    now,
    fetch,
    ...extra,
  });

describe("Play Integrity", () => {
  test("accepts the store's app on a certified phone", async () => {
    let sent: { url: string; init: Parameters<FetchLike>[1] } | undefined;
    const result = await verify(async (url, init) => {
      sent = { url, init };
      return json(await payload({}));
    });
    expect(result).toEqual({
      ok: true,
      deviceVerdicts: ["MEETS_DEVICE_INTEGRITY"],
    });
    expect(sent?.url).toBe(
      "https://playintegrity.googleapis.com/v1/com.example.app:decodeIntegrityToken",
    );
    expect(sent?.init.headers).toMatchObject({
      authorization: "Bearer access",
    });
    expect(sent?.init.body).toBe('{"integrity_token":"integrity-token"}');
  });

  test.each([
    [{ hash: "0".repeat(64) }, "hash_mismatch"],
    [{ hash: clientData }, "hash_mismatch"],
    [{ hash: "" }, "hash_mismatch"],
    [{ package: "com.example.other" }, "wrong_package"],
    [{ app: "UNRECOGNIZED_VERSION" }, "unrecognized_app"],
    [{ device: [] }, "untrusted_device"],
    [{ device: ["MEETS_BASIC_INTEGRITY"] }, "untrusted_device"],
  ])("refuses %j", async (change, reason) => {
    expect(await verify(async () => json(await payload(change)))).toEqual({
      ok: false,
      reason,
    } as never);
  });

  test("the token must be fresh", async () => {
    const at = async (timestamp: unknown, extra = {}) => {
      const result = await verify(
        async () => json(await payload({ timestamp })),
        extra,
      );
      return result.ok ? "ok" : result.reason;
    };
    const minute = 60_000;
    expect(await at(String(now - 5 * minute))).toBe("ok");
    expect(await at(String(now - 5 * minute - 1))).toBe("stale_token");
    expect(await at(now + minute)).toBe("ok");
    expect(await at(now + minute + 1)).toBe("stale_token");
    expect(await at(now - minute, { maxAgeMs: 1000 })).toBe("stale_token");
    for (const bad of [{ maxAgeMs: Number.NaN }, { now: Number.NaN }]) {
      await expect(at(now, bad)).rejects.toThrow(RangeError);
    }
    for (const bad of [undefined, null, "", "soon", "-1", 1.5]) {
      expect(await at(bad)).toBe("invalid_token");
    }
  });

  test("the app chooses the device label and if debug builds pass", async () => {
    const answer = (change: Parameters<typeof payload>[0]) => async () =>
      json(await payload(change));
    const basic = answer({ device: ["MEETS_BASIC_INTEGRITY"] });
    expect(
      await verify(basic, { requiredDeviceVerdict: "MEETS_BASIC_INTEGRITY" }),
    ).toMatchObject({ ok: true });
    expect(
      await verify(answer({}), {
        requiredDeviceVerdict: "MEETS_STRONG_INTEGRITY",
      }),
    ).toMatchObject({ reason: "untrusted_device" });
    expect(
      await verify(answer({ app: "UNEVALUATED" }), {
        allowUnrecognizedApp: true,
      }),
    ).toMatchObject({ ok: true });
  });

  test("Google's fault and the phone's fault stay apart", async () => {
    const reason = async (fetch: FetchLike, extra = {}) => {
      const result = await verify(fetch, extra);
      return result.ok ? null : result.reason;
    };
    expect(await reason(async () => json({}, 400))).toBe("invalid_token");
    expect(await reason(async () => json({}))).toBe("invalid_token");
    expect(await reason(async () => json({}), { token: "" })).toBe(
      "invalid_token",
    );
    expect(await verify(async () => json({}, 403))).toMatchObject({
      reason: "unavailable",
      cause: expect.any(Error),
    });
    expect(await reason(async () => json({}, 503))).toBe("unavailable");
    expect(await reason(() => Promise.reject(new Error("down")))).toBe(
      "unavailable",
    );
  });

  test("a package name cannot change the URL", async () => {
    await expect(
      verify(async () => json({}), { packageName: "a.b/../x" }),
    ).rejects.toThrow(RangeError);
  });
});

test("a bad private key throws, as Google is not the one at fault", async () => {
  const accessToken = googleAccessToken(
    { clientEmail: "robot@example.com", privateKey: "nonsense" },
    PLAY_INTEGRITY_SCOPE,
  );
  await expect(verify(async () => json({}), { accessToken })).rejects.toThrow(
    RangeError,
  );
});

describe("Google access token", () => {
  let publicKey: CryptoKey;
  let account: { clientEmail: string; privateKey: string };
  beforeAll(async () => {
    const pair = await generateKeyPair("RS256", { extractable: true });
    publicKey = pair.publicKey;
    account = {
      clientEmail: "robot@example.iam.gserviceaccount.com",
      privateKey: await exportPKCS8(pair.privateKey),
    };
  });

  test("signs one assertion and keeps the token until near its end", async () => {
    const bodies: string[] = [];
    const source = googleAccessToken(
      account,
      PLAY_INTEGRITY_SCOPE,
      async (_, init) => {
        bodies.push(String(init.body));
        return json({ access_token: `t${bodies.length}`, expires_in: 3600 });
      },
    );
    expect(await source(now)).toBe("t1");
    expect(await source(now + 54 * 60_000)).toBe("t1");
    expect(await source(now + 56 * 60_000)).toBe("t2");
    const assertion = new URLSearchParams(bodies[0]).get("assertion") ?? "";
    const { payload: claims, protectedHeader } = await jwtVerify(
      assertion,
      publicKey,
      {
        issuer: account.clientEmail,
        audience: "https://oauth2.googleapis.com/token",
      },
    );
    expect(protectedHeader.alg).toBe("RS256");
    expect(claims.scope).toBe(PLAY_INTEGRITY_SCOPE);
  });

  test("a refusal throws the status only and is not kept", async () => {
    let calls = 0;
    const source = googleAccessToken(account, "scope", async () =>
      ++calls === 1
        ? json({ error: "private detail" }, 401)
        : json({ access_token: "t" }),
    );
    const error = await source(now).catch((reason: unknown) => reason);
    expect(error).toBeInstanceOf(GoogleAuthError);
    expect(String(error)).not.toContain("private detail");
    expect(await source(now)).toBe("t");
  });
});
