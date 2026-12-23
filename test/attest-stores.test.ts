import { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import {
  ATTEST_SCHEMA,
  d1KeyStore,
  d1ReplayStore,
  memoryKeyStore,
  memoryReplayStore,
} from "../src/attest/index.js";
import { sqliteD1 } from "./sqlite-d1.js";

function database() {
  const db = new Database(":memory:");
  db.run(ATTEST_SCHEMA);
  return sqliteD1(db);
}

test("each line of the schema is a whole statement, as D1's exec needs", () => {
  const db = new Database(":memory:");
  for (const line of ATTEST_SCHEMA.split("\n")) db.run(line);
});

describe.each([
  ["memory", memoryKeyStore],
  ["D1", () => d1KeyStore(database())],
])("key store: %s", (_, create) => {
  const key = { keyId: "key", publicKey: "public", counter: 0 };

  test("a known key keeps its counter", async () => {
    const keys = create();
    expect(await keys.get("key")).toBeNull();
    await keys.insert(key);
    expect(await keys.advance("key", 5)).toBe(true);
    await keys.insert({ ...key, publicKey: "other" });
    expect(await keys.get("key")).toEqual({ ...key, counter: 5 });
  });

  test("the counter only goes up, and one of two equal requests wins", async () => {
    const keys = create();
    await keys.insert(key);
    const wins = await Promise.all([
      keys.advance("key", 3),
      keys.advance("key", 3),
    ]);
    expect(wins.filter(Boolean)).toHaveLength(1);
    expect(await keys.advance("key", 2)).toBe(false);
    expect(await keys.advance("unknown", 9)).toBe(false);
    expect((await keys.get("key"))?.counter).toBe(3);
  });

  test("delete", async () => {
    const keys = create();
    await keys.insert(key);
    await keys.delete("key");
    expect(await keys.get("key")).toBeNull();
  });
});

describe.each([
  ["memory", memoryReplayStore],
  ["D1", () => d1ReplayStore(database())],
])("replay store: %s", (_, create) => {
  test("a challenge passes once, until it is purged", async () => {
    const replays = create();
    const first = await Promise.all([
      replays.redeem("a", 100),
      replays.redeem("a", 100),
    ]);
    expect(first.filter(Boolean)).toHaveLength(1);
    expect(await replays.redeem("b", 200)).toBe(true);
    await replays.purge(100);
    expect(await replays.redeem("a", 100)).toBe(true);
    expect(await replays.redeem("b", 200)).toBe(false);
  });
});
