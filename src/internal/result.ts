/** The reason comes from a fixed list and never holds input data, so it is safe to log and to send. */
export interface Failure<Reason extends string> {
  ok: false;
  reason: Reason;
  /** The error under the refusal, when there is one. For the server's own log only. */
  cause?: unknown;
}

/** Leaves the steps of a check early. `toResult` turns it into a `Failure`. */
export class Refusal<Reason extends string> extends Error {
  readonly reason: Reason;

  constructor(reason: Reason, cause?: unknown) {
    super(reason, cause === undefined ? undefined : { cause });
    this.reason = reason;
  }
}

/** Runs a check. A `Refusal` becomes a result; every other error is a bug and stays an error. */
export async function toResult<Success, Reason extends string>(
  check: () => Promise<Success>,
): Promise<Success | Failure<Reason>> {
  try {
    return await check();
  } catch (error) {
    if (!(error instanceof Refusal)) throw error;
    const { reason, cause } = error as Refusal<Reason>;
    return cause === undefined
      ? { ok: false, reason }
      : { ok: false, reason, cause };
  }
}
