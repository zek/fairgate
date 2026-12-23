import { expect, test } from "bun:test";
import * as attest from "../src/attest/index.js";
import * as identity from "../src/identity/index.js";
import * as root from "../src/index.js";
import * as quota from "../src/quota/index.js";
import * as safety from "../src/safety/index.js";

// The public API. A change here is a change for every app that uses the package.
const API = {
  attest: [
    "ATTEST_SCHEMA",
    "GoogleAuthError",
    "PLAY_INTEGRITY_SCOPE",
    "bindRequest",
    "d1KeyStore",
    "d1ReplayStore",
    "googleAccessToken",
    "issueChallenge",
    "issueKeyTicket",
    "memoryKeyStore",
    "memoryReplayStore",
    "openKeyTicket",
    "verifyAssertion",
    "verifyAttestation",
    "verifyChallenge",
    "verifyPlayIntegrity",
  ],
  identity: ["quotaKey", "safetyIdentifier", "verifyAppTransaction"],
  quota: [
    "DAY_MS",
    "MICRO",
    "QUOTA_SCHEMA",
    "WEEK_MS",
    "admit",
    "anchoredWindow",
    "d1QuotaStore",
    "memoryQuotaStore",
    "microToUsd",
    "percentUsed",
    "usdToMicro",
    "windowAt",
  ],
  safety: [
    "afterRefusal",
    "aiAccess",
    "lift",
    "restrict",
    "sanitizeProviderError",
  ],
};

test("each entry point exports its own names, and the root exports all", () => {
  expect(Object.keys(attest).sort()).toEqual(API.attest);
  expect(Object.keys(identity).sort()).toEqual(API.identity);
  expect(Object.keys(quota).sort()).toEqual(API.quota);
  expect(Object.keys(safety).sort()).toEqual(API.safety);
  expect(Object.keys(root).sort()).toEqual(Object.values(API).flat().sort());
});

test("the README shows the real schema", async () => {
  const readme = await Bun.file(`${import.meta.dir}/../README.md`).text();
  expect(readme).toContain(`${attest.ATTEST_SCHEMA}\n${quota.QUOTA_SCHEMA}\n`);
});
