import { toBase64Url } from "../internal/bytes.js";
import { hmacSha256 } from "../internal/crypto.js";
import { assertSecret } from "../internal/validate.js";

const PERIOD_LABEL = "fairgate.period.v1";
const NAME = /^[a-z0-9._-]{1,64}$/;
const MAX_ID_LENGTH = 4096;

/**
 * One root secret of a rotation. A root signs the windows that start at or
 * after `activeFrom`, up to the next root. Once its last window has ended,
 * delete the root: its remaining keys can then never be linked to anyone.
 */
export interface RootSecret {
  /** At least 32 characters. */
  secret: string;
  /** Epoch milliseconds. */
  activeFrom: number;
}

export interface QuotaSubject {
  /** Your own name for the app. */
  app: string;
  /** The kind of id, such as `app_transaction`, `purchase_token` or `user`. */
  scope: string;
  /** An id that the server verified. One straight from a phone can be invented. */
  id: string;
}

function rootAt(roots: readonly RootSecret[], time: number): RootSecret {
  for (const { secret, activeFrom } of roots) {
    assertSecret(secret);
    if (!Number.isSafeInteger(activeFrom)) {
      throw new RangeError("activeFrom must be a whole number of milliseconds");
    }
  }
  if (new Set(roots.map((root) => root.activeFrom)).size !== roots.length) {
    throw new RangeError("two root secrets start at the same time");
  }
  const [latest] = roots
    .filter((root) => root.activeFrom <= time)
    .sort((a, b) => b.activeFrom - a.activeFrom);
  if (!latest) throw new RangeError("no root secret for this window");
  return latest;
}

/**
 * The row name for one subject in one window: `HMAC(periodSecret, app|scope|id)`.
 * The period secret comes from the root and the window's start, so two windows
 * of one person have unrelated keys and the raw id is never stored.
 */
export async function quotaKey(
  roots: readonly RootSecret[],
  subject: QuotaSubject,
  windowStartsAt: number,
): Promise<string> {
  const { app, scope, id } = subject;
  if (!NAME.test(app)) throw new RangeError("invalid app");
  if (!NAME.test(scope)) throw new RangeError("invalid scope");
  if (!id || id.length > MAX_ID_LENGTH) throw new RangeError("invalid id");
  if (!Number.isSafeInteger(windowStartsAt)) {
    throw new RangeError("invalid window start");
  }
  const root = rootAt(roots, windowStartsAt);
  const periodSecret = toBase64Url(
    await hmacSha256(root.secret, `${PERIOD_LABEL}|${windowStartsAt}`),
  );
  const mac = await hmacSha256(periodSecret, `${app}|${scope}|${id}`);
  return `q1_${toBase64Url(mac)}`;
}
