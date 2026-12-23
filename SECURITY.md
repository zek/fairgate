# Security policy

## Report a vulnerability

Report it in private: open the repository's **Security** tab and choose **Report a vulnerability**, or go to <https://github.com/zek/fairgate/security/advisories/new>. Do not open a public issue.

Include the version, the function, and the smallest input that shows the problem. Remove real user data, keys and tokens first.

You get a first answer within 7 days. A fix is released before the details are made public, and you are named in the release notes if you want to be.

## Supported versions

Only the latest release gets security fixes.

## In scope

- An attestation, assertion, Play Integrity token, challenge, key ticket or `AppTransaction` that passes and should not.
- A way to spend more than `admit` allows, or to end one reservation twice.
- A result, an error or a stored row that shows more about a person than the README says.
- An input from a client that throws instead of returning `{ ok: false }`.

## Out of scope

The limits that the README lists, and weaknesses of App Attest, Play Integrity or StoreKit themselves. Report those to Apple or Google.
