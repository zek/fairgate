export const MICRO = 1_000_000;
/** Float noise below this is not a cost: 0.07 / 0.01 * 1e6 is 7000000.000000001. */
const FLOAT_NOISE = 1e-6;

function assertUnit(unitUsd: number): void {
  if (!Number.isFinite(unitUsd) || unitUsd <= 0) {
    throw new RangeError("unitUsd must be a positive number");
  }
}

/**
 * US dollars as whole micro-units, rounded up. `unitUsd` is the price of one
 * unit: 1 gives micro-USD, a credit's price gives micro-credits. Throws
 * `RangeError` for a cost that is negative or not a number: counted as 0, a
 * broken price would be free use.
 */
export function usdToMicro(usd: number, unitUsd = 1): number {
  assertUnit(unitUsd);
  if (!Number.isFinite(usd) || usd < 0) {
    throw new RangeError("usd must be a number, zero or more");
  }
  if (usd === 0) return 0;
  const micro = Math.max(1, Math.ceil((usd / unitUsd) * MICRO - FLOAT_NOISE));
  if (!Number.isSafeInteger(micro)) throw new RangeError("usd is too large");
  return micro;
}

export function microToUsd(micro: number, unitUsd = 1): number {
  assertUnit(unitUsd);
  if (!Number.isFinite(micro)) throw new RangeError("micro must be a number");
  return (micro / MICRO) * unitUsd;
}

/** The part of an allowance that `lengthMs` of `fullMs` is worth, rounded down. */
export function prorate(
  allowanceMicro: number,
  lengthMs: number,
  fullMs: number,
): number {
  return Math.floor((allowanceMicro * lengthMs) / fullMs + FLOAT_NOISE);
}

/** Share used, 0 to 100 with one decimal. An empty allowance is fully used. */
export function percentUsed(allowanceMicro: number, usedMicro: number): number {
  if (!Number.isFinite(allowanceMicro) || !Number.isFinite(usedMicro)) {
    throw new RangeError("amounts must be numbers");
  }
  if (allowanceMicro <= 0) return 100;
  const share = Math.min(1, Math.max(0, usedMicro / allowanceMicro));
  return Math.round(share * 1000) / 10;
}
