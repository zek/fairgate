import { describe, expect, test } from "bun:test";
import {
  bindRequest,
  issueChallenge,
  issueKeyTicket,
  openKeyTicket,
  verifyAssertion,
  verifyChallenge,
} from "../src/attest/index.js";
import { createAssertion, createDevice, encode } from "./synthetic.js";

const secret = "s".repeat(32);
const now = 1_800_000_000_000;
const binding = { secret, purpose: "assert", subject: "key-1", now };
const EMPTY_HASH =
  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const refused = (reason: string) => ({ ok: false, reason }) as never;

describe("challenge", () => {
  test("is good until its expiry", async () => {
    const { challenge, expiresAt } = await issueChallenge(binding);
    expect(expiresAt).toBe(now + 300_000);
    const at = (time: number) =>
      verifyChallenge(challenge, { ...binding, now: time });
    expect(await at(expiresAt - 1)).toEqual({ ok: true, expiresAt });
    expect(await at(expiresAt)).toEqual(refused("expired"));
  });

  test("uses the current time by default", async () => {
    const live = { ...binding, now: undefined };
    const { challenge } = await issueChallenge(live);
    expect(await verifyChallenge(challenge, live)).toMatchObject({ ok: true });
  });

  test("is bound to its secret, purpose and subject", async () => {
    const { challenge } = await issueChallenge(binding);
    for (const change of [
      { secret: "t".repeat(32) },
      { purpose: "register" },
      { subject: "key-2" },
      { subject: "" },
    ]) {
      expect(
        await verifyChallenge(challenge, { ...binding, ...change }),
      ).toEqual(refused("bad_signature"));
    }
  });

  test("no part can change", async () => {
    const { challenge } = await issueChallenge(binding);
    const [expiry = "", nonce = "", mac = ""] = challenge.split(".");
    const later = (Number.parseInt(expiry, 36) + 1).toString(36);
    for (const forged of [
      `${later}.${nonce}.${mac}`,
      `0${expiry}.${nonce}.${mac}`,
      `${expiry}.${nonce}x.${mac}`,
      `${expiry}.${nonce}.${"A".repeat(43)}`,
    ]) {
      expect(await verifyChallenge(forged, binding)).toEqual(
        refused("bad_signature"),
      );
    }
    for (const bad of [
      "",
      undefined as never,
      `${expiry.toUpperCase()}.${nonce}.${mac}`,
      `${expiry}.${nonce}.${mac}x`,
      `${expiry}.${nonce}.${mac}=`,
      `${expiry}.${nonce}.`,
      `${challenge}.x`,
      `${challenge}\n`,
      "x".repeat(10_000),
    ]) {
      expect(await verifyChallenge(bad, binding)).toEqual(refused("malformed"));
    }
  });

  test("one challenge has one spelling, so a replay store sees every reuse", async () => {
    const { challenge } = await issueChallenge(binding);
    const alphabet =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const passing = [];
    for (const last of alphabet) {
      const spelling = challenge.slice(0, -1) + last;
      const result = await verifyChallenge(spelling, binding);
      if (result.ok) passing.push(spelling);
    }
    expect(passing).toEqual([challenge]);
  });

  test("each one is new, and the server's own mistakes throw", async () => {
    const a = await issueChallenge(binding);
    const b = await issueChallenge(binding);
    expect(a.challenge).not.toBe(b.challenge);
    for (const change of [
      { secret: "" },
      { secret: "s".repeat(31) },
      { secret: undefined as never },
      { purpose: "a|b" },
      { now: Number.NaN },
    ]) {
      const bad = { ...binding, ...change };
      await expect(issueChallenge(bad)).rejects.toThrow(RangeError);
      await expect(verifyChallenge("", bad)).rejects.toThrow(RangeError);
    }
    for (const ttlMs of [0, -1, Number.NaN, Number.POSITIVE_INFINITY]) {
      await expect(issueChallenge({ ...binding, ttlMs })).rejects.toThrow(
        RangeError,
      );
    }
  });
});

describe("request binding", () => {
  test("is four lines, with the hash of the exact body", async () => {
    expect(await bindRequest("c")).toBe(`c\n\n\n${EMPTY_HASH}`);
    expect(await bindRequest("c", { method: "get", path: "/me?a=1" })).toBe(
      `c\nGET\n/me?a=1\n${EMPTY_HASH}`,
    );
  });

  test("text and its bytes are the same body, shared memory too", async () => {
    const text = '{"q":"é🌍"}';
    const bytes = new TextEncoder().encode(text);
    const shared = new Uint8Array(new SharedArrayBuffer(bytes.length));
    shared.set(bytes);
    const expected = await bindRequest("c", { body: text });
    expect(await bindRequest("c", { body: bytes })).toBe(expected);
    expect(await bindRequest("c", { body: shared })).toBe(expected);
    const inside = new Uint8Array([0, ...bytes, 0]).subarray(1, -1);
    expect(await bindRequest("c", { body: inside })).toBe(expected);
  });

  test("every field changes the text, and none can pass as another", async () => {
    const texts = await Promise.all([
      bindRequest("c"),
      bindRequest("c", { body: "b" }),
      bindRequest("c", { method: "POST" }),
      bindRequest("c", { path: "POST" }),
      bindRequest("c", { method: "POST", path: "/a" }),
    ]);
    expect(new Set(texts).size).toBe(texts.length);
    expect(await bindRequest("c", { method: "m-search" })).toStartWith(
      "c\nM-SEARCH\n",
    );
    for (const bad of [{ path: "/a\n/b" }, { method: "GET\n" }]) {
      await expect(bindRequest("c", bad)).rejects.toThrow(RangeError);
    }
  });
});

describe("key ticket", () => {
  const appId = "TEAM123456.com.example.app";
  const open = (ticket: string, change = {}) =>
    openKeyTicket(ticket, { secret, appId, now, ...change });
  const issueFor = (publicKey: string, change = {}) =>
    issueKeyTicket({ secret, appId, publicKey, now, ttlMs: 1000, ...change });

  test("verifies an assertion with nothing stored", async () => {
    const device = await createDevice();
    const opened = await open(await issueFor(device.publicKey));
    expect(opened).toEqual({
      ok: true,
      publicKey: device.publicKey,
      expiresAt: now + 1000,
    });
    if (!opened.ok) return;
    expect(
      await verifyAssertion({
        assertion: encode(await createAssertion(device, "c", appId, 7)),
        clientData: "c",
        appId,
        publicKey: opened.publicKey,
        counter: 0,
      }),
    ).toEqual({ ok: true, counter: 7 });
  });

  test("a changed, foreign or expired ticket is refused", async () => {
    const [mine, other] = [await createDevice(), await createDevice()];
    const ticket = await issueFor(mine.publicKey);
    const [expiry, , mac] = ticket.split(".");
    const otherKey = (await issueFor(other.publicKey)).split(".")[1];
    expect(await open(`${expiry}.${otherKey}.${mac}`)).toEqual(
      refused("bad_signature"),
    );
    expect(await open(ticket, { now: now + 1000 })).toEqual(refused("expired"));
    for (const change of [
      { appId: "TEAM123456.com.example.other" },
      { secret: "t".repeat(32) },
    ]) {
      expect(await open(ticket, change)).toEqual(refused("bad_signature"));
    }
    expect(await open("")).toEqual(refused("malformed"));
  });

  test("a challenge is never a ticket", async () => {
    const { challenge } = await issueChallenge(binding);
    expect(await open(challenge)).toEqual(refused("bad_signature"));
  });

  test("the server's own mistakes throw", async () => {
    const { publicKey } = await createDevice();
    for (const change of [
      { secret: "short" },
      { appId: "app" },
      { publicKey: "not base64!" },
      { ttlMs: Number.NaN },
      { now: Number.NaN },
    ]) {
      await expect(issueFor(publicKey, change)).rejects.toThrow(RangeError);
    }
    await expect(open("", { secret: "short" })).rejects.toThrow(RangeError);
  });
});
