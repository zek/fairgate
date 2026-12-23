// Checks on what the server's own code passes in. A failure is a bug or a bad
// deployment, so it throws `RangeError`. Client input never reaches these.

const MIN_SECRET_LENGTH = 32;
const APP_ID = /^[A-Z0-9]{10}\.[A-Za-z0-9.-]+$/;

export function assertSecret(secret: string): void {
  if (typeof secret !== "string" || secret.length < MIN_SECRET_LENGTH) {
    throw new RangeError(
      `secret must have at least ${MIN_SECRET_LENGTH} characters`,
    );
  }
}

/** A `NaN` date makes every "is it over?" comparison false, so it must never pass. */
export function assertTime(name: string, value: number): void {
  if (!Number.isFinite(value)) {
    throw new RangeError(`${name} must be a time in milliseconds`);
  }
}

export function assertDuration(name: string, value: number): void {
  if (!Number.isFinite(value) || value <= 0) {
    throw new RangeError(`${name} must be a positive number of milliseconds`);
  }
}

export function assertMicro(name: string, value: number): void {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new RangeError(`${name} must be a whole number, zero or more`);
  }
}

export function assertAppId(appId: string): void {
  if (!APP_ID.test(appId)) {
    throw new RangeError("appId must be <10-character team id>.<bundle id>");
  }
}
