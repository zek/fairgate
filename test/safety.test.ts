import { describe, expect, test } from "bun:test";
import {
  afterRefusal,
  aiAccess,
  lift,
  type Restriction,
  type RestrictionState,
  restrict,
  sanitizeProviderError,
} from "../src/safety/index.js";
import { sanitizeCode } from "../src/safety/provider-error.js";

const now = 1000;
const auto = (until: number | null): Restriction => ({
  until,
  source: "provider",
});
const manual = (until: number | null): Restriction => ({
  until,
  source: "manual",
});

describe("restriction", () => {
  test("the strongest live level counts, and each ends on time", () => {
    const state: RestrictionState = {
      throttled: auto(3000),
      suspended: auto(2000),
    };
    expect(aiAccess({}, now)).toBe("active");
    expect(aiAccess(state, 1999)).toBe("suspended");
    expect(aiAccess(state, 2000)).toBe("throttled");
    expect(aiAccess(state, 3000)).toBe("active");
    expect(aiAccess({ suspended: auto(null) }, 1e15)).toBe("suspended");
  });

  test("an automatic one lengthens, never shortens", () => {
    const put = (current: Restriction, next: Restriction) =>
      restrict({ throttled: current }, "throttled", next, now).throttled;
    expect(put(auto(2000), auto(3000))).toEqual(auto(3000));
    expect(put(auto(2000), auto(null))).toEqual(auto(null));
    expect(put(auto(3000), auto(2000))).toEqual(auto(3000));
    expect(put(auto(null), auto(2000))).toEqual(auto(null));
    expect(put(auto(500), auto(2000))).toEqual(auto(2000));
  });

  test("a manual one wins until it ends", () => {
    const put = (current: Restriction, next: Restriction) =>
      restrict({ suspended: current }, "suspended", next, now).suspended;
    expect(put(manual(2000), auto(null))).toEqual(manual(2000));
    expect(put(manual(500), auto(2000))).toEqual(auto(2000));
    expect(put(auto(null), manual(2000))).toEqual(manual(2000));
  });

  test("a short suspension keeps the throttle under it", () => {
    const state = restrict(
      { throttled: manual(null) },
      "suspended",
      auto(2000),
      now,
    );
    expect(aiAccess(state, 2000)).toBe("throttled");
    expect(lift(state, "throttled")).toEqual({ suspended: auto(2000) });
  });
});

const policy = { alertAt: 3, throttleAt: 5, throttleMs: 24 * 3_600_000 };

test("refusals alert once, then throttle, and never suspend", () => {
  const results = [1, 2, 3, 4, 5, 50].map((count) =>
    afterRefusal({ state: {}, refusalsToday: count, policy, now }),
  );
  expect(results.map(({ alert }) => alert)).toEqual([
    false,
    false,
    true,
    false,
    false,
    false,
  ]);
  expect(results.map(({ state }) => aiAccess(state, now))).toEqual([
    "active",
    "active",
    "active",
    "active",
    "throttled",
    "throttled",
  ]);
  expect(results[4]?.state.throttled?.until).toBe(now + policy.throttleMs);
});

test("a NaN time or count throws, as it would restrict nobody", () => {
  const nan = Number.NaN;
  expect(() => aiAccess({}, nan)).toThrow(RangeError);
  expect(() => restrict({}, "throttled", auto(nan), now)).toThrow(RangeError);
  const input = { state: {}, refusalsToday: 1, policy, now };
  for (const change of [
    { refusalsToday: nan },
    { now: nan },
    { policy: { ...policy, throttleAt: nan } },
    { policy: { ...policy, throttleMs: nan } },
  ]) {
    expect(() => afterRefusal({ ...input, ...change })).toThrow(RangeError);
  }
});

describe("provider errors", () => {
  test("free text and ids never pass", () => {
    expect(sanitizeCode(" Content_Filter ")).toBe("content_filter");
    expect(sanitizeCode("rate_limit_exceeded")).toBe("rate_limit_exceeded");
    expect(sanitizeCode("overloaded_error")).toBe("overloaded_error");
    for (const raw of [
      "the user wrote this",
      "a@b.c",
      "line\nbreak",
      "é",
      "x".repeat(65),
      "42",
      "704289572311513293",
      "user_704289572311513293",
      "user_1234",
      "req_abcdefghijklmnop",
      "jane.doe",
      "constructor",
      "call_555-123-4567",
      "req_011cshoeeqs5c35k2uuqr7fy",
      "123e4567-e89b-12d3-a456-426614174000",
      "123e4567e89b12d3a456426614174000",
      "deadbeef-dead-beef-dead-beefdeadbeef",
      "id:deadbeef-dead-beef-dead-beefdeadbeef",
      "id_deadbeef-dead-beef-dead-beefdeadbeef",
      "",
      null,
      { code: "x" },
    ]) {
      expect(sanitizeCode(raw)).toBeNull();
    }
  });

  test.each([
    [400, "bio_policy", "policy_block"],
    [400, "content_filter", "policy_block"],
    [400, "image_content_policy_violation", "policy_block"],
    [400, "misalignment_policy_violation", "policy_block"],
    [403, "cyber_policy", "policy_block"],
    [401, undefined, "account"],
    [403, undefined, "account"],
    [429, "insufficient_quota", "account"],
    [429, "billing_not_active", "account"],
    [400, "billing_hard_limit_reached", "account"],
    [400, "billing_error", "account"],
    [401, "authentication_error", "account"],
    [403, null, "account"],
    [403, " ", "account"],
    [403, "invalid_api_key", "account"],
    [403, "unsupported_country_region_territory", "other"],
    [403, "some_new_code", "other"],
    [403, "user_1234", "other"],
    [403, "Your message said hello", "other"],
    [403, 42, "other"],
    [429, "rate_limit_exceeded", "rate_limited"],
    [503, undefined, "unavailable"],
    [0, undefined, "unavailable"],
    [400, "Your message said hello", "other"],
  ])("%d %s is %s", (status, code, kind) => {
    const error = sanitizeProviderError(status, code);
    expect(error.kind).toBe(kind as typeof error.kind);
    expect(JSON.stringify(error)).not.toContain("hello");
  });
});
