import {
  assertDuration,
  assertMicro,
  assertTime,
} from "../internal/validate.js";
import { prorate } from "./money.js";

export const DAY_MS = 86_400_000;
export const WEEK_MS = 7 * DAY_MS;

/** One billing period, with the store's own dates in epoch milliseconds. */
export interface BillingPeriod {
  startsAt: number;
  expiresAt: number;
  isTrial: boolean;
  isSandbox: boolean;
  /** End of the billing grace that the app honours, or null for no grace. */
  graceEndsAt: number | null;
  /** When a refund or a replacing period cut it short, or null. */
  endedAt: number | null;
}

/** The app's own choices. */
export interface WindowPolicy {
  /** Length of one window, such as `WEEK_MS`. */
  windowMs: number;
  /** Allowance of one full window. A shorter last window, and grace, get their share of it. */
  allowanceMicro: number;
  /** Allowance of a whole trial. */
  trialMicro: number;
  /** Allowance of a whole sandbox period. Sandbox time runs fast, so it is one window. */
  sandboxMicro: number;
}

export type WindowKind = "full" | "tail" | "trial" | "grace" | "sandbox";

export interface UsageWindow {
  kind: WindowKind;
  /** Also the window's id for `quotaKey`. */
  startsAt: number;
  /** End of use: the window's own end, or an earlier cut. */
  endsAt: number;
  allowanceMicro: number;
}

/**
 * The window that holds `now`, or null outside the period. Windows run from the
 * purchase, and the last one is prorated: with weeks, a 31-day month is four
 * weeks and a 3-day tail. The allowance follows the store's dates, never a cut.
 */
export function windowAt(
  period: BillingPeriod,
  policy: WindowPolicy,
  now: number = Date.now(),
): UsageWindow | null {
  assertPeriod(period);
  assertPolicy(policy);
  assertTime("now", now);

  const { startsAt, expiresAt, graceEndsAt } = period;
  const { windowMs, allowanceMicro } = policy;
  const cut = period.endedAt ?? Number.POSITIVE_INFINITY;
  if (now < startsAt || now >= cut) return null;
  const open = (
    kind: WindowKind,
    from: number,
    to: number,
    allowance: number,
  ): UsageWindow => ({
    kind,
    startsAt: from,
    endsAt: Math.min(to, cut),
    allowanceMicro: allowance,
  });

  if (now >= expiresAt) {
    if (graceEndsAt === null || now >= graceEndsAt) return null;
    const worth = prorate(allowanceMicro, graceEndsAt - expiresAt, windowMs);
    return open("grace", expiresAt, graceEndsAt, worth);
  }
  if (period.isTrial) {
    return open("trial", startsAt, expiresAt, policy.trialMicro);
  }
  if (period.isSandbox) {
    return open("sandbox", startsAt, expiresAt, policy.sandboxMicro);
  }
  const window = anchoredWindow(startsAt, windowMs, now);
  if (window.endsAt <= expiresAt) {
    return open("full", window.startsAt, window.endsAt, allowanceMicro);
  }
  const worth = prorate(allowanceMicro, expiresAt - window.startsAt, windowMs);
  return open("tail", window.startsAt, expiresAt, worth);
}

/** Repeating windows from an anchor, such as a free user's `originalPurchaseDate`. */
export function anchoredWindow(
  anchor: number,
  lengthMs: number,
  now: number = Date.now(),
): { startsAt: number; endsAt: number } {
  assertTime("anchor", anchor);
  assertDuration("lengthMs", lengthMs);
  assertTime("now", now);
  const startsAt = anchor + Math.floor((now - anchor) / lengthMs) * lengthMs;
  return { startsAt, endsAt: startsAt + lengthMs };
}

/** The first UTC midnight at or after `time`. */
export function utcDayEnd(time: number): number {
  return Math.ceil(time / DAY_MS) * DAY_MS;
}

function assertPeriod(period: BillingPeriod): void {
  assertTime("startsAt", period.startsAt);
  assertTime("expiresAt", period.expiresAt);
  if (period.graceEndsAt !== null) {
    assertTime("graceEndsAt", period.graceEndsAt);
  }
  if (period.endedAt !== null) assertTime("endedAt", period.endedAt);
}

function assertPolicy(policy: WindowPolicy): void {
  assertDuration("windowMs", policy.windowMs);
  assertMicro("allowanceMicro", policy.allowanceMicro);
  assertMicro("trialMicro", policy.trialMicro);
  assertMicro("sandboxMicro", policy.sandboxMicro);
}
