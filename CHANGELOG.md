# Changelog

This project follows [Semantic Versioning](https://semver.org). Before 1.0.0, a minor version can change the API.

## 0.1.1 (2026-12-22)

- Declare `@peculiar/asn1-schema` and `asn1js` as direct dependencies so `@peculiar/x509` resolves cleanly in strict workspace and monorepo installs.

## 0.1.0 (2026-12-22)

First version.

- `fairgate/attest`: Apple App Attest, Google Play Integrity, signed challenges, request binding, key tickets, and key and replay stores for D1 and memory.
- `fairgate/identity`: StoreKit 2 `AppTransaction`, rotating quota keys, and safety identifiers for AI providers.
- `fairgate/quota`: micro-unit money, usage windows, `admit` with `settle` and `release`, and quota stores for D1 and memory.
- `fairgate/safety`: AI access restrictions and provider errors that are safe to log.
