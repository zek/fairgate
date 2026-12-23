import type { D1Like } from "../internal/d1.js";

/** An attested key. It has no user id, no date and no device model. */
export interface AttestedKey {
  keyId: string;
  /** SPKI DER, base64. */
  publicKey: string;
  /** The last counter that passed. 0 for a new key. */
  counter: number;
}

export interface KeyStore {
  get(keyId: string): Promise<AttestedKey | null>;
  /** Keeps the existing row when the key id is known, so its counter never goes back. */
  insert(key: AttestedKey): Promise<void>;
  /** In one atomic step, saves a counter that is higher than the stored one. False for every other. */
  advance(keyId: string, counter: number): Promise<boolean>;
  delete(keyId: string): Promise<void>;
}

export interface ReplayStore {
  /** In one atomic step, marks a challenge as used. True for the first caller only. */
  redeem(challenge: string, expiresAt: number): Promise<boolean>;
  /** Deletes the challenges that expired at or before `now`. Run it on a schedule. */
  purge(now: number): Promise<void>;
}

/** One statement per line, because `D1Database.exec` splits on line ends. */
export const ATTEST_SCHEMA = [
  "CREATE TABLE IF NOT EXISTS fairgate_keys (key_id TEXT PRIMARY KEY, public_key TEXT NOT NULL, counter INTEGER NOT NULL) WITHOUT ROWID;",
  "CREATE TABLE IF NOT EXISTS fairgate_challenges (challenge TEXT PRIMARY KEY, expires_at INTEGER NOT NULL) WITHOUT ROWID;",
].join("\n");

const INSERT_KEY = `INSERT INTO fairgate_keys (key_id, public_key, counter)
VALUES (?1, ?2, ?3) ON CONFLICT (key_id) DO NOTHING`;
const ADVANCE_KEY = `UPDATE fairgate_keys SET counter = ?2
WHERE key_id = ?1 AND counter < ?2`;
const REDEEM = `INSERT INTO fairgate_challenges (challenge, expires_at)
VALUES (?1, ?2) ON CONFLICT (challenge) DO NOTHING`;

/** Keeps keys in Cloudflare D1. Create the table with `ATTEST_SCHEMA`. */
export function d1KeyStore(db: D1Like): KeyStore {
  return {
    async get(keyId) {
      const row = await db
        .prepare(
          "SELECT public_key, counter FROM fairgate_keys WHERE key_id = ?1",
        )
        .bind(keyId)
        .first<{ public_key: string; counter: number }>();
      return row && { keyId, publicKey: row.public_key, counter: row.counter };
    },
    async insert({ keyId, publicKey, counter }) {
      await db.prepare(INSERT_KEY).bind(keyId, publicKey, counter).run();
    },
    async advance(keyId, counter) {
      const { meta } = await db.prepare(ADVANCE_KEY).bind(keyId, counter).run();
      return meta.changes > 0;
    },
    async delete(keyId) {
      await db
        .prepare("DELETE FROM fairgate_keys WHERE key_id = ?1")
        .bind(keyId)
        .run();
    },
  };
}

/** Keeps used challenges in Cloudflare D1. Create the table with `ATTEST_SCHEMA`. */
export function d1ReplayStore(db: D1Like): ReplayStore {
  return {
    async redeem(challenge, expiresAt) {
      const { meta } = await db
        .prepare(REDEEM)
        .bind(challenge, expiresAt)
        .run();
      return meta.changes > 0;
    },
    async purge(now) {
      await db
        .prepare("DELETE FROM fairgate_challenges WHERE expires_at <= ?1")
        .bind(now)
        .run();
    },
  };
}

/** For tests and a single long-lived process. Workers isolates do not share memory. */
export function memoryKeyStore(): KeyStore {
  const keys = new Map<string, AttestedKey>();
  return {
    async get(keyId) {
      const key = keys.get(keyId);
      return key ? { ...key } : null;
    },
    async insert(key) {
      if (!keys.has(key.keyId)) keys.set(key.keyId, { ...key });
    },
    async advance(keyId, counter) {
      const key = keys.get(keyId);
      if (!key || counter <= key.counter) return false;
      key.counter = counter;
      return true;
    },
    async delete(keyId) {
      keys.delete(keyId);
    },
  };
}

/** For tests and a single long-lived process. Workers isolates do not share memory. */
export function memoryReplayStore(): ReplayStore {
  const used = new Map<string, number>();
  return {
    async redeem(challenge, expiresAt) {
      if (used.has(challenge)) return false;
      used.set(challenge, expiresAt);
      return true;
    },
    async purge(now) {
      for (const [challenge, expiresAt] of used) {
        if (expiresAt <= now) used.delete(challenge);
      }
    },
  };
}
