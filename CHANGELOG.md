# Changelog

## 0.1.0 (unreleased)

First release.

- 56 catalogued checks (`docs/PROTOCOL-COVERAGE.md`): HTTP transport, header encoding, schema, option
  list, facilitator `/supported`, CORS, cache, option matching probe, payment lifecycle probe, Kite
  profile.
- Commands: `inspect`, `resource`, `facilitator`, `probe`, `self-test`.
- Kite profiles for `eip155:2368` (pieUSD, 18 decimals) and `eip155:2366` (USDC.e, 6 decimals), with
  read-only RPC checks. Values unverified on chain.
- Mock facilitator, reference resource server with 16 injectable faults, and a 26-case self-test.
- JSON report `schema_version` 1; text and Markdown views; exit codes 0/1/2/3.

Known limits: see "Verified and not verified" in the README.
