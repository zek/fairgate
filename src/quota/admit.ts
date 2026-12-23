import { assertMicro, assertTime } from "../internal/validate.js";
import type { QuotaClaim, QuotaStore } from "./stores.js";
import { DAY_MS, utcDayEnd } from "./window.js";

const POOL_NAME = /^[a-z0-9._-]{1,64}$/;

/** A cap that many people share, for one UTC day. */
export interface DailyPool {
  /** Such as `free` or `sandbox`. Each name has its own total. */
  name: string;
  capMicro: number;
}

export interface AdmitInput {
  /** From `quotaKey`. */
  quotaKey: string;
  /** From `windowAt`, or `anchoredWindow` with your allowance. */
  window: { endsAt: number; allowanceMicro: number };
  /** The most this request can cost. Held until it settles. */
  maxMicro: number;
  /** Also counts the request against a shared daily cap: for use that nobody paid for. */
  dailyPool?: DailyPool | undefined;
  /** Epoch milliseconds. Default: the current time. */
  now?: number | undefined;
}

/**
 * Ends once: after the first `settle` or `release` that succeeds, further calls
 * do nothing. One that throws changed nothing here, so call it again.
 */
export interface Reservation {
  /** Replaces the held amount with the real cost, which may be higher. */
  settle(actualMicro: number): Promise<void>;
  /** Gives the whole held amount back. */
  release(): Promise<void>;
}

/** The pool's row for one UTC day. The colon keeps it apart from every `quotaKey`. */
export function poolRow(
  name: string,
  now: number,
): { quotaKey: string; endsAt: number } {
  const day = new Date(now).toISOString().slice(0, 10);
  return {
    quotaKey: `pool:${name}:${day}`,
    endsAt: (Math.floor(now / DAY_MS) + 1) * DAY_MS,
  };
}

/**
 * Holds the worst case before the AI call, or returns null when the window or
 * the pool has no room for it. A request that dies without an end keeps its
 * hold until the window ends, so a crash never gives free use.
 */
export async function admit(
  store: QuotaStore,
  input: AdmitInput,
): Promise<Reservation | null> {
  const { quotaKey, window, maxMicro, dailyPool, now = Date.now() } = input;
  assertTime("now", now);
  assertTime("window.endsAt", window.endsAt);
  assertMicro("window.allowanceMicro", window.allowanceMicro);
  assertMicro("maxMicro", maxMicro);
  if (maxMicro === 0) throw new RangeError("a request must hold something");
  if (!quotaKey) throw new RangeError("invalid quotaKey");

  const claims: QuotaClaim[] = [
    {
      quotaKey,
      addMicro: maxMicro,
      capMicro: window.allowanceMicro,
      // The exact end would repeat each week and link the rows of one purchase.
      endsAt: utcDayEnd(window.endsAt),
    },
  ];
  if (dailyPool) {
    if (!POOL_NAME.test(dailyPool.name)) {
      throw new RangeError("invalid pool name");
    }
    assertMicro("dailyPool.capMicro", dailyPool.capMicro);
    claims.push({
      ...poolRow(dailyPool.name, now),
      addMicro: maxMicro,
      capMicro: dailyPool.capMicro,
    });
  }
  if (now >= window.endsAt || !(await store.claim(claims))) return null;
  return reservation(
    store,
    claims.map((claim) => claim.quotaKey),
    maxMicro,
  );
}

function reservation(
  store: QuotaStore,
  quotaKeys: readonly string[],
  heldMicro: number,
): Reservation {
  let closed = false;
  let last: Promise<unknown> = Promise.resolve();

  const close = async (actualMicro: number) => {
    if (closed) return;
    if (actualMicro !== heldMicro) {
      await store.adjust(quotaKeys, actualMicro - heldMicro);
    }
    closed = true;
  };
  // One at a time: a second call waits, then sees if the first one succeeded.
  const finish = async (actualMicro: number) => {
    assertMicro("actualMicro", actualMicro);
    const current = last.then(() => close(actualMicro));
    last = current.catch(() => undefined);
    await current;
  };
  return { settle: finish, release: () => finish(0) };
}
