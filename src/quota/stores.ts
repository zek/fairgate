import type { D1Like } from "../internal/d1.js";
import { assertMicro, assertTime } from "../internal/validate.js";

export interface QuotaClaim {
  quotaKey: string;
  addMicro: number;
  /** `usedMicro` may not pass this. */
  capMicro: number;
  /** The row can be deleted from this time on. `admit` always gives a UTC midnight. */
  endsAt: number;
}

/** All that is stored about use is a key, an amount and an end: no history, no feature names. */
export interface QuotaStore {
  /**
   * In one atomic step, adds every claim to its row (a missing row counts as 0),
   * or adds none and returns false when any row would pass its cap. Each key may
   * appear once; a repeated key throws `RangeError`. A row keeps its latest end,
   * also when the claim is refused: a full row must live as long as its window.
   */
  claim(claims: readonly QuotaClaim[]): Promise<boolean>;
  /** Moves existing rows by a signed amount, never below 0. A purged row stays gone. */
  adjust(quotaKeys: readonly string[], deltaMicro: number): Promise<void>;
  used(quotaKey: string): Promise<number>;
  /** Deletes the rows that ended at or before `now`. Run it on a schedule. */
  purge(now: number): Promise<void>;
}

/** The SQL compares each claim with the stored total only, not with its siblings. */
function assertClaims(claims: readonly QuotaClaim[]): void {
  if (claims.length === 0) throw new RangeError("a claim needs a row");
  if (new Set(claims.map((claim) => claim.quotaKey)).size !== claims.length) {
    throw new RangeError("duplicate quotaKey in one claim");
  }
  for (const { addMicro, capMicro, endsAt } of claims) {
    assertMicro("addMicro", addMicro);
    assertMicro("capMicro", capMicro);
    assertTime("endsAt", endsAt);
  }
}

function assertDelta(deltaMicro: number): void {
  if (!Number.isSafeInteger(deltaMicro)) {
    throw new RangeError("deltaMicro must be a whole number");
  }
}

/** On one line, because `D1Database.exec` splits on line ends. */
export const QUOTA_SCHEMA =
  "CREATE TABLE IF NOT EXISTS fairgate_quota (quota_key TEXT PRIMARY KEY, used_micro INTEGER NOT NULL, ends_at INTEGER NOT NULL) WITHOUT ROWID;";

// One statement, so concurrent requests cannot pass on the same stale total.
const CLAIM = `INSERT INTO fairgate_quota (quota_key, used_micro, ends_at)
SELECT value ->> 'quotaKey', value ->> 'addMicro', value ->> 'endsAt'
FROM json_each(?1)
WHERE NOT EXISTS (
  SELECT 1 FROM json_each(?1) AS c
  LEFT JOIN fairgate_quota AS q ON q.quota_key = c.value ->> 'quotaKey'
  WHERE COALESCE(q.used_micro, 0) + (c.value ->> 'addMicro') > (c.value ->> 'capMicro')
)
ON CONFLICT (quota_key) DO UPDATE SET
  used_micro = used_micro + excluded.used_micro,
  ends_at = MAX(ends_at, excluded.ends_at)`;

// Apart from CLAIM, whose count of changed rows is the answer. An end only moves
// later, so the order of concurrent requests does not matter.
const EXTEND = `UPDATE fairgate_quota SET ends_at = MAX(ends_at, c.value ->> 'endsAt')
FROM json_each(?1) AS c
WHERE quota_key = c.value ->> 'quotaKey' AND ends_at < (c.value ->> 'endsAt')`;

const ADJUST = `UPDATE fairgate_quota SET used_micro = MAX(0, used_micro + ?2)
WHERE quota_key IN (SELECT value FROM json_each(?1))`;

/** Keeps use in Cloudflare D1. Create the table with `QUOTA_SCHEMA`. */
export function d1QuotaStore(db: D1Like): QuotaStore {
  return {
    async claim(claims) {
      assertClaims(claims);
      const json = JSON.stringify(claims);
      const { meta } = await db.prepare(CLAIM).bind(json).run();
      if (meta.changes > 0) return true;
      await db.prepare(EXTEND).bind(json).run();
      return false;
    },
    async adjust(quotaKeys, deltaMicro) {
      assertDelta(deltaMicro);
      await db
        .prepare(ADJUST)
        .bind(JSON.stringify(quotaKeys), deltaMicro)
        .run();
    },
    async used(quotaKey) {
      const row = await db
        .prepare("SELECT used_micro FROM fairgate_quota WHERE quota_key = ?1")
        .bind(quotaKey)
        .first<{ used_micro: number }>();
      return row?.used_micro ?? 0;
    },
    async purge(now) {
      await db
        .prepare("DELETE FROM fairgate_quota WHERE ends_at <= ?1")
        .bind(now)
        .run();
    },
  };
}

/** For tests and a single long-lived process. Workers isolates do not share memory. */
export function memoryQuotaStore(): QuotaStore {
  const rows = new Map<string, { usedMicro: number; endsAt: number }>();
  return {
    async claim(claims) {
      assertClaims(claims);
      for (const { quotaKey, endsAt } of claims) {
        const row = rows.get(quotaKey);
        if (row) row.endsAt = Math.max(row.endsAt, endsAt);
      }
      const fits = claims.every(
        ({ quotaKey, addMicro, capMicro }) =>
          (rows.get(quotaKey)?.usedMicro ?? 0) + addMicro <= capMicro,
      );
      if (!fits) return false;
      for (const { quotaKey, addMicro, endsAt } of claims) {
        const row = rows.get(quotaKey);
        if (row) row.usedMicro += addMicro;
        else rows.set(quotaKey, { usedMicro: addMicro, endsAt });
      }
      return true;
    },
    async adjust(quotaKeys, deltaMicro) {
      assertDelta(deltaMicro);
      for (const quotaKey of new Set(quotaKeys)) {
        const row = rows.get(quotaKey);
        if (row) row.usedMicro = Math.max(0, row.usedMicro + deltaMicro);
      }
    },
    async used(quotaKey) {
      return rows.get(quotaKey)?.usedMicro ?? 0;
    },
    async purge(now) {
      for (const [quotaKey, { endsAt }] of rows) {
        if (endsAt <= now) rows.delete(quotaKey);
      }
    },
  };
}
