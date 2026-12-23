import { assertDuration, assertTime } from "../internal/validate.js";

export type AiAccess = "active" | "throttled" | "suspended";
export type RestrictionLevel = Exclude<AiAccess, "active">;
export type RestrictionSource = "refusals" | "provider" | "manual";

export interface Restriction {
  /** Epoch milliseconds, or null for no end. */
  until: number | null;
  source: RestrictionSource;
}

/**
 * AI access only: the rest of the app keeps working. Each level has its own
 * end, so a short suspension never erases a longer throttle under it.
 */
export type RestrictionState = Partial<Record<RestrictionLevel, Restriction>>;

const isLive = (
  restriction: Restriction | undefined,
  now: number,
): restriction is Restriction =>
  restriction !== undefined &&
  (restriction.until === null || restriction.until > now);

export function aiAccess(
  state: RestrictionState,
  now: number = Date.now(),
): AiAccess {
  assertTime("now", now);
  if (isLive(state.suspended, now)) return "suspended";
  return isLive(state.throttled, now) ? "throttled" : "active";
}

/**
 * A manual choice always wins. An automatic one can start or lengthen a
 * restriction, never shorten it or replace a manual one.
 */
export function restrict(
  state: RestrictionState,
  level: RestrictionLevel,
  next: Restriction,
  now: number = Date.now(),
): RestrictionState {
  assertTime("now", now);
  if (next.until !== null) assertTime("until", next.until);
  const current = state[level];
  if (next.source !== "manual" && isLive(current, now)) {
    const longer =
      current.until !== null &&
      (next.until === null || next.until > current.until);
    if (current.source === "manual" || !longer) return state;
  }
  return { ...state, [level]: next };
}

/** A person lifts a restriction. */
export function lift(
  state: RestrictionState,
  level: RestrictionLevel,
): RestrictionState {
  const { [level]: _, ...rest } = state;
  return rest;
}

/** The app's own choices. The counts are refusals per person and day. */
export interface RefusalPolicy {
  /** Tell the owner when the count reaches this. */
  alertAt: number;
  /** Throttle from this count on. */
  throttleAt: number;
  throttleMs: number;
}

export interface RefusalInput {
  state: RestrictionState;
  /** The day's count, with this refusal included. It is all the app stores. */
  refusalsToday: number;
  policy: RefusalPolicy;
  /** Epoch milliseconds. Default: the current time. */
  now?: number | undefined;
}

/** What a provider refusal does. Refusals throttle; only a provider notice or a person suspends. */
export function afterRefusal(input: RefusalInput): {
  state: RestrictionState;
  alert: boolean;
} {
  const { state, refusalsToday, policy, now = Date.now() } = input;
  assertTime("now", now);
  assertDuration("throttleMs", policy.throttleMs);
  assertCount("refusalsToday", refusalsToday);
  assertCount("alertAt", policy.alertAt);
  assertCount("throttleAt", policy.throttleAt);

  const alert = refusalsToday === policy.alertAt;
  if (refusalsToday < policy.throttleAt) return { state, alert };
  const next: Restriction = {
    until: now + policy.throttleMs,
    source: "refusals",
  };
  return { state: restrict(state, "throttled", next, now), alert };
}

function assertCount(name: string, value: number): void {
  if (!Number.isSafeInteger(value) || value < 1) {
    throw new RangeError(`${name} must be a whole number, one or more`);
  }
}
