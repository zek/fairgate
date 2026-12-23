import { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import { poolRow } from "../src/quota/admit.js";
import {
  type AdmitInput,
  admit,
  anchoredWindow,
  type BillingPeriod,
  DAY_MS,
  d1QuotaStore,
  MICRO,
  memoryQuotaStore,
  microToUsd,
  percentUsed,
  QUOTA_SCHEMA,
  type QuotaStore,
  usdToMicro,
  WEEK_MS,
  windowAt,
} from "../src/quota/index.js";
import { utcDayEnd } from "../src/quota/window.js";
import { sqliteD1 } from "./sqlite-d1.js";

const NOT_AMOUNTS = [-1, Number.NaN, Number.POSITIVE_INFINITY];

describe("money", () => {
  test("rounds a cost up, without float noise", () => {
    expect(usdToMicro(0)).toBe(0);
    expect(usdToMicro(0.0000001)).toBe(1);
    expect(usdToMicro(1e-15)).toBe(1);
    expect(usdToMicro(1.5)).toBe(1_500_000);
    expect(usdToMicro(0.07, 0.01)).toBe(7 * MICRO);
    expect(microToUsd(7 * MICRO, 0.01)).toBeCloseTo(0.07);
  });

  test("a broken price throws, as counting it as 0 would be free use", () => {
    for (const bad of [...NOT_AMOUNTS, 1e300]) {
      expect(() => usdToMicro(bad)).toThrow(RangeError);
    }
    for (const unit of [0, ...NOT_AMOUNTS]) {
      expect(() => usdToMicro(1, unit)).toThrow(RangeError);
      expect(() => microToUsd(1, unit)).toThrow(RangeError);
    }
    expect(() => microToUsd(Number.NaN)).toThrow(RangeError);
  });

  test("percent stays in 0 to 100", () => {
    expect(percentUsed(3, 1)).toBe(33.3);
    expect(percentUsed(10, 20)).toBe(100);
    expect(percentUsed(10, -1)).toBe(0);
    expect(percentUsed(0, 0)).toBe(100);
    expect(() => percentUsed(10, Number.NaN)).toThrow(RangeError);
  });
});

describe("windows", () => {
  const start = Date.UTC(2026, 0, 1, 9);
  const policy = {
    windowMs: WEEK_MS,
    allowanceMicro: 7000,
    trialMicro: 500,
    sandboxMicro: 30_000,
  };
  const month: BillingPeriod = {
    startsAt: start,
    expiresAt: start + 31 * DAY_MS,
    isTrial: false,
    isSandbox: false,
    graceEndsAt: null,
    endedAt: null,
  };
  const at = (period: BillingPeriod, now: number) =>
    windowAt(period, policy, now);
  const all = (period: BillingPeriod, windowPolicy = policy) => {
    const windows = [];
    let window = windowAt(period, windowPolicy, start);
    while (window) {
      windows.push(window);
      window = windowAt(period, windowPolicy, window.endsAt);
    }
    return windows;
  };

  test("a 31-day month is four weeks and a 3-day tail", () => {
    const windows = all(month);
    expect(windows.map((w) => [w.kind, w.allowanceMicro])).toEqual([
      ["full", 7000],
      ["full", 7000],
      ["full", 7000],
      ["full", 7000],
      ["tail", 3000],
    ]);
    expect(windows.at(-1)?.endsAt).toBe(month.expiresAt);
  });

  test("the app chooses the window length", () => {
    const daily = { ...policy, windowMs: DAY_MS, allowanceMicro: 10 };
    const windows = all(month, daily);
    expect(windows).toHaveLength(31);
    expect(windows.every((w) => w.allowanceMicro === 10)).toBe(true);
  });

  test("the edges belong to one window only", () => {
    expect(at(month, start - 1)).toBeNull();
    expect(at(month, start + WEEK_MS - 1)?.startsAt).toBe(start);
    expect(at(month, start + WEEK_MS)?.startsAt).toBe(start + WEEK_MS);
    expect(at(month, month.expiresAt)).toBeNull();
  });

  test("a refund ends the window and keeps its allowance", () => {
    const refunded = { ...month, endedAt: start + 2 * DAY_MS };
    expect(at(refunded, start + DAY_MS)).toEqual({
      kind: "full",
      startsAt: start,
      endsAt: start + 2 * DAY_MS,
      allowanceMicro: 7000,
    });
    expect(at(refunded, start + 2 * DAY_MS)).toBeNull();
  });

  test("a trial is one window", () => {
    const trial = {
      ...month,
      isTrial: true,
      expiresAt: start + 3 * DAY_MS,
    };
    expect(at(trial, start + 2 * DAY_MS)).toEqual({
      kind: "trial",
      startsAt: start,
      endsAt: trial.expiresAt,
      allowanceMicro: 500,
    });
    expect(at(trial, trial.expiresAt)).toBeNull();
  });

  test("grace is one prorated window after the expiry", () => {
    const late = { ...month, graceEndsAt: month.expiresAt + 6 * DAY_MS };
    expect(at(late, month.expiresAt)).toEqual({
      kind: "grace",
      startsAt: month.expiresAt,
      endsAt: late.graceEndsAt,
      allowanceMicro: 6000,
    });
    expect(at(late, late.graceEndsAt)).toBeNull();
  });

  test("a five-minute sandbox month is one window", () => {
    const sandbox = { ...month, isSandbox: true, expiresAt: start + 300_000 };
    expect(at(sandbox, start + 1)).toMatchObject({
      kind: "sandbox",
      endsAt: sandbox.expiresAt,
      allowanceMicro: 30_000,
    });
  });

  test("anchored windows repeat, before the anchor too", () => {
    expect(anchoredWindow(100, 10, 125)).toEqual({
      startsAt: 120,
      endsAt: 130,
    });
    expect(anchoredWindow(100, 10, 95)).toEqual({ startsAt: 90, endsAt: 100 });
  });

  test("bad dates and policies throw", () => {
    const nan = Number.NaN;
    for (const change of [
      { startsAt: nan },
      { expiresAt: nan },
      { graceEndsAt: nan },
      { endedAt: nan },
    ]) {
      expect(() => at({ ...month, ...change }, start)).toThrow(RangeError);
    }
    expect(() => at(month, nan)).toThrow(RangeError);
    for (const change of [{ windowMs: 0 }, { allowanceMicro: nan }]) {
      expect(() => windowAt(month, { ...policy, ...change }, start)).toThrow(
        RangeError,
      );
    }
    expect(() => anchoredWindow(nan, 10, 1)).toThrow(RangeError);
    expect(() => anchoredWindow(1, 0, 1)).toThrow(RangeError);
  });
});

function database() {
  const db = new Database(":memory:");
  db.run(QUOTA_SCHEMA);
  return db;
}

describe.each([
  ["memory", memoryQuotaStore],
  ["D1", () => d1QuotaStore(sqliteD1(database()))],
])("admit, settle, release: %s", (_, create) => {
  const now = Date.UTC(2026, 0, 1, 23, 59);
  const window = { endsAt: now + WEEK_MS, allowanceMicro: 100 };
  // The window ends at 23:59, so its row ends one minute later.
  const rowEnd = now + WEEK_MS + 60_000;
  const poolKey = poolRow("free", now).quotaKey;

  const setup = (store: QuotaStore = create()) => ({
    store,
    ask: (change: Partial<AdmitInput> = {}) =>
      admit(store, {
        quotaKey: "q1_a",
        window,
        maxMicro: 40,
        dailyPool: { name: "free", capMicro: 1000 },
        now,
        ...change,
      }),
    totals: async () => [await store.used("q1_a"), await store.used(poolKey)],
  });

  test("holds the worst case, then keeps the real cost", async () => {
    const { ask, totals } = setup();
    const held = await ask();
    expect(await totals()).toEqual([40, 40]);
    await held?.settle(15);
    expect(await totals()).toEqual([15, 15]);
  });

  test("release gives all back, and only the first end counts", async () => {
    const { ask, totals, store } = setup();
    const first = await ask();
    await first?.release();
    await first?.settle(40);
    expect(await totals()).toEqual([0, 0]);
    const second = await ask();
    await second?.settle(40);
    await second?.release();
    expect(await store.used("q1_a")).toBe(40);
  });

  test("a settle that failed can be tried again", async () => {
    const real = create();
    let failures = 2;
    const { ask, totals } = setup({
      ...real,
      adjust: async (keys, delta) => {
        if (failures-- > 0) throw new Error("D1 is down");
        await real.adjust(keys, delta);
      },
    });
    const held = await ask();
    await expect(held?.settle(15)).rejects.toThrow("D1 is down");
    await expect(held?.settle(15)).rejects.toThrow("D1 is down");
    expect(await totals()).toEqual([40, 40]);
    await held?.settle(15);
    await held?.settle(15);
    expect(await totals()).toEqual([15, 15]);
  });

  test("two ends at the same time count once", async () => {
    const { ask, totals } = setup();
    const held = await ask();
    await Promise.all([held?.settle(15), held?.release(), held?.settle(15)]);
    expect(await totals()).toEqual([15, 15]);
  });

  test("requests at the same time cannot pass the allowance", async () => {
    const { ask, store } = setup();
    const results = await Promise.all(Array.from({ length: 10 }, () => ask()));
    expect(results.filter(Boolean)).toHaveLength(2);
    expect(await store.used("q1_a")).toBe(80);
    expect(await ask({ maxMicro: 20 })).not.toBeNull();
    expect(await ask({ maxMicro: 1 })).toBeNull();
  });

  test("a full pool refuses and leaves the window untouched", async () => {
    const { ask, store } = setup();
    const dailyPool = { name: "free", capMicro: 50 };
    await ask({ dailyPool });
    expect(await ask({ quotaKey: "q1_b", dailyPool })).toBeNull();
    expect(await store.used("q1_b")).toBe(0);
    expect(await store.used(poolKey)).toBe(40);
    // Another pool has its own total, and paid use needs none.
    const other = { ...dailyPool, name: "sandbox" };
    expect(await ask({ quotaKey: "q1_b", dailyPool: other })).not.toBeNull();
    expect(await ask({ quotaKey: "q1_c", dailyPool: undefined })).toBeTruthy();
    expect(await store.used(poolKey)).toBe(40);
  });

  test("a cost past the hold is kept, and stops the next request", async () => {
    const { ask, store } = setup();
    const held = await ask();
    await held?.settle(130);
    expect(await store.used("q1_a")).toBe(130);
    expect(await ask({ maxMicro: 1 })).toBeNull();
  });

  test("a pool is for one UTC day", async () => {
    expect(poolRow("free", now)).toEqual({
      quotaKey: "pool:free:2026-01-01",
      endsAt: Date.UTC(2026, 0, 2),
    });
    expect(poolRow("free", now + 60_000).quotaKey).toBe("pool:free:2026-01-02");
  });

  test("purge takes ended rows, and a late settle does not bring them back", async () => {
    const { ask, store, totals } = setup();
    const held = await ask();
    await store.purge(rowEnd - 1);
    expect(await totals()).toEqual([40, 0]);
    await store.purge(rowEnd);
    await held?.settle(99);
    expect(await totals()).toEqual([0, 0]);
  });

  test("a row lives until its latest end, also when a claim is refused", async () => {
    const { ask, store } = setup();
    const until = (days: number, maxMicro: number) =>
      ask({
        window: { endsAt: now + days * DAY_MS, allowanceMicro: 100 },
        dailyPool: undefined,
        maxMicro,
      });
    await until(1, 60);
    await until(3, 40);
    await until(2, 1);
    await store.purge(now + 2 * DAY_MS + 60_000);
    expect(await store.used("q1_a")).toBe(100);
    expect(await until(7, 1)).toBeNull();
    await store.purge(rowEnd - 1);
    expect(await store.used("q1_a")).toBe(100);
    await store.purge(rowEnd);
    expect(await store.used("q1_a")).toBe(0);
  });

  test("an ended window is refused", async () => {
    const { ask } = setup();
    expect(await ask({ now: window.endsAt - 1 })).not.toBeNull();
    expect(await ask({ now: window.endsAt })).toBeNull();
  });

  test("a repeated key throws before it is stored", async () => {
    const { ask, store } = setup();
    await expect(ask({ quotaKey: poolKey })).rejects.toThrow(RangeError);
    const claim = { quotaKey: "a", addMicro: 1, capMicro: 9, endsAt: rowEnd };
    await expect(store.claim([claim, claim])).rejects.toThrow(RangeError);
    await expect(store.claim([])).rejects.toThrow(RangeError);
    expect(await store.used("a")).toBe(0);
  });

  test("bad amounts and times throw", async () => {
    const { ask, store } = setup();
    for (const bad of [...NOT_AMOUNTS, 0.5]) {
      await expect(ask({ maxMicro: bad })).rejects.toThrow(RangeError);
      const dailyPool = { name: "free", capMicro: bad };
      await expect(ask({ dailyPool })).rejects.toThrow(RangeError);
    }
    for (const change of [
      { maxMicro: 0 },
      { quotaKey: "" },
      { now: Number.NaN },
      { window: { ...window, endsAt: Number.NaN } },
      { dailyPool: { name: "a:b", capMicro: 1 } },
    ]) {
      await expect(ask(change)).rejects.toThrow(RangeError);
    }
    const held = await ask();
    for (const bad of [...NOT_AMOUNTS, 0.5]) {
      await expect(held?.settle(bad)).rejects.toThrow(RangeError);
    }
    await expect(store.adjust(["q1_a"], Number.NaN)).rejects.toThrow(
      RangeError,
    );
    await held?.settle(1);
    expect(await store.used("q1_a")).toBe(1);
  });
});

test("a row has a key, an amount and a day, never the time of the purchase", async () => {
  const db = database();
  const store = d1QuotaStore(sqliteD1(db));
  const midnight = Date.UTC(2026, 0, 9);
  for (const endsAt of [midnight - DAY_MS + 1, midnight - 1, midnight]) {
    expect(utcDayEnd(endsAt)).toBe(midnight);
    await admit(store, {
      quotaKey: `q1_${endsAt}`,
      window: { endsAt, allowanceMicro: 100 },
      maxMicro: 40,
      now: 0,
    });
  }
  const rows = db.query("SELECT * FROM fairgate_quota").all();
  expect(rows).toHaveLength(3);
  for (const row of rows) {
    expect(row).toEqual({
      quota_key: expect.any(String),
      used_micro: 40,
      ends_at: midnight,
    });
  }
});
