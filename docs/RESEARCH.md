# Research notes (Phase 0)

Baseline for every statement below. Nothing here is claimed beyond what was
actually read; anything not read is listed under "Not reviewed".

| Source | Revision read | Date of revision |
| --- | --- | --- |
| x402-foundation/x402 (spec, TS reference server) | `911709c32e62641f7bd4df345b2029ebe84968c8` (HEAD when read) | 2026-11-18 |
| atsp-protocol/x402-conformance | `46f52f8b412ba7992d934fd9a30b0a43f974907c` | 2026-11-04 |
| tianzeshi-study/kite-x402-axum | `32b096377b9418b2cfb2f0ec45f5e5bff1bbbe2b` | 2026-11-18 |
| BrKDDD/kite-x402-hono | `5e2adeb97ffb0d3a2d5b1c3f70f84831a316fff4` | 2026-11-16 |
| gokite-ai/kite-x402-services (Kite constants only) | `893a27509648b660bbba626b0da59619a94f04ab` | 2026-09-11 |

## 1. What the x402 V2 specification fixes (and what it leaves open)

Read in full: `specs/x402-specification-v2.md`, `specs/transports-v2/http.md`;
read in part: `specs/schemes/exact/scheme_exact_evm.md` (the `extra` rules).

Fixed by the spec (this project tests these as normative):

- HTTP transport: `402` + base64 JSON in `PAYMENT-REQUIRED`; client sends
  `PAYMENT-SIGNATURE`; server returns `PAYMENT-RESPONSE`.
- `PaymentRequired`: `x402Version` (2), `resource.url`, non-empty `accepts`.
- `PaymentRequirements`: `scheme`, `network` (CAIP-2), `amount` (atomic units,
  string), `asset`, `payTo`, `maxTimeoutSeconds`, optional `extra`.
- `extra.paymentFlow` / `extra.assetTransferMethod` are reserved keys;
  flows are `authorization` (verify -> resource -> settle), `upfront`
  (settle -> resource), `escrow` (settle -> resource -> settle); at least one
  check must run before the resource executes (section 6.1).
- Facilitator: `POST /verify` is read-only, `POST /settle`, `GET /supported`
  (`kinds`, `extensions`, `signers` all required).
- HTTP error mapping: payment required / payment failed = 402, invalid
  payment = 400, server error = 500.
- HTTP "Browser clients": none of the three headers is CORS-safelisted; a
  browser-reachable server SHOULD expose/allow them (all SHOULD, not MUST).

Left open by the spec (so this tool must not invent a normative rule):

- **How the server matches `PaymentPayload.accepted` to its own `accepts`.**
  The spec only says `accepted` "indicat[es] the payment method chosen". The
  TS reference server (`x402ResourceServer.ts`, `findMatchingRequirements`)
  does this: the first advertised option whose core fields (`scheme`,
  `network`, `amount`, `asset`, `payTo`, `maxTimeoutSeconds`) deep-equal the
  accepted ones, and whose server-declared `extra` keys are a *subset* of
  `accepted.extra` (clients may add keys; scheme-declared dynamic keys are
  ignored). This project encodes exactly that as its oracle and labels the
  resulting checks "reference behaviour", not "spec MUST".
- Header size limits, the meaning of `maxTimeoutSeconds` bounds, and how a
  server should treat duplicate or ambiguous `accepts` entries.

## 2. Existing tools

### x402-conformance (atsp-protocol), Apache-2.0

Mature: 84 catalogued checks (41 normative / 28 security / 15 resilience),
Python and Node CLIs, GitHub Action, doubles for facilitator and scheme, fault
injection, evidence from 15 public facilitators. Read: README, `docs/COVERAGE.md`,
`docs/SPEC.md` index. Not read: its source code line by line.

Already covered there, so **not re-implemented here**: `GET /supported` shape
(S0-S4), 402 shape (P1-P7), settle/verify faults and `settlement_pending`
(F*, R3-R9, R18), replay / duplicate settlement (R2, R12, R13, R20*), HEAD
paywall (R16a), paid-response cache leak (R17), malformed header -> 400
(R24), upfront/escrow flow gating (R19), `accepted` bound to the route's own
requirements and recipient/asset/network mismatch (R11a, R11b), upto and
batch-settlement, MCP and A2A.

Searched and **found nothing** in its docs and sources at the revision above
(`grep -i cors`, `grep -i kite` over py/ts/md; the only `kite` hit is the word
"Buildkite"):

- CORS / browser-client checks from the HTTP transport spec.
- Anything Kite-specific (networks `eip155:2366` / `eip155:2368`, their
  assets, EIP-712 domain, decimals).
- Static analysis of the `accepts` *list itself* (duplicates, ambiguous
  options, unknown flow values). Its matching checks cover a single mismatch
  against one route, not the per-field matrix against a multi-option route.
- A Rust-native library (it ships Python, TypeScript and Lean models).

"Found nothing" means nothing in what was searched, not proof of absence in
code paths not read. `docs/PROTOCOL-COVERAGE.md` keeps this per feature.

### Official repository

Contains SDKs, examples and E2E tests. Only the spec files and the TS
`x402ResourceServer.ts` were read. SDK test suites and `e2e/` were **not
reviewed**; nothing here claims anything about their coverage.

## 3. Kite ecosystem facts used by the Kite profile

The values trace back to `gokite-ai/kite-x402-services` (revision
`893a27509648b660bbba626b0da59619a94f04ab`, 2026-09-11): its README section
"Kite network reference" and `services/open-meteo-weather/src/kite.ts`. The
`kite-x402-hono` source says its constants "follow gokite-ai/kite-x402-services",
and `kite-x402-axum` says its `kite.rs` mirrors `kite.ts` / `kite.go`. All three
agree field for field.

| | Mainnet | Testnet |
| --- | --- | --- |
| Network (CAIP-2) | `eip155:2366` | `eip155:2368` |
| RPC | `https://rpc.gokite.ai` | `https://rpc-testnet.gokite.ai` |
| Asset | Bridged USDC (USDC.e) `0x7aB6f3ed87C42eF0aDb67Ed95090f8bF5240149e` | pieUSD `0x38129cf4CE5E183eFF248F42A7D345Bb1B47621A` |
| Decimals | 6 | **18** |
| EIP-712 domain name / version | `Bridged USDC (Kite AI)` / `2` | `pieUSD` / `1` |
| Facilitator | `https://facilitator.pieverse.io/v2` | same |

What is and is not established:

- Established: the three sources agree, and the README names two traps this tool
  turns into checks: the facilitator base URL must keep `/v2` (otherwise 404s
  surface as "settlement failed"), and the EIP-712 name/version must match the
  token exactly or every signature is rejected.
- Not established: anything on chain. (That `gokite-ai` is Kite's GitHub organisation is
  confirmed, see 3.1.) The profile files therefore say
  `verified_on_chain = false`. `--check-rpc` checks the chain id, the asset's contract
  code and `decimals()` (read-only), and compares `name()` / `version()` with the EIP-712 domain, which is
  not conclusive; `DOMAIN_SEPARATOR()` is not computed.

### 3.1 What Kite's own documentation says (read 2026-11-22)

Read in full: `https://docs.gokite.ai/passport/seller` (the Passport "Service Provider Guide").
Seen only as search-result text, not fetched: `docs.gokite.ai/kite-chain/1-getting-started/network-information`
and `.../3-developing/setup-environment`, an older snapshot of the service provider guide, the PyPI page
of `kite-x402-wrapper`, and a third-party aggregator file (`api-evangelist/kite`, `sandbox/kite-sandbox.yml`,
generated 2026-07-19, which says it quotes the Kite docs verbatim). Not read at all: the official
`kite-chain/9-gasless-integration` page.

Confirmed by Kite's Network Information page: testnet chain id `2368`, RPC `https://rpc-testnet.gokite.ai/`;
mainnet chain id `2366`, RPC `https://rpc.gokite.ai/`. These match the profiles.

Corroborated, second hand (aggregator quoting the docs): mainnet USDC.e `0x7aB6f3ed...149e`, name
`Bridged USDC (Kite AI)`, 6 decimals, EIP-712 name `Bridged USDC (Kite AI)`, version `2`. Matches the profile.

`gokite-ai` is Kite's own GitHub organisation: confirmed by the project author (2026-11-22), and an older
snapshot of Kite's service provider guide links `https://github.com/gokite-ai/x402` as its reference
facilitator implementation. So `kite-x402-services` is Kite's own repository, which makes its constants a
first-party source (still not read from the chain).

**Open conflict, testnet asset.** `kite-x402-services`, `kite-x402-axum`, `kite-x402-hono` and the README of
the PyPI package `kite-x402-wrapper` say the x402 testnet token is pieUSD `0x38129cf4...621A` (18 decimals).
The older snapshot of Kite's own guide (as quoted by the aggregator) lists a different "x402 test payment
token" for `kite-testnet`, `0x0fF5393387ad2f9f691FD6Fd28e07E3969e27e63` ("Test USDT"). Nothing read here
says which one a given service should use, or that one replaced the other. It cannot be settled without
asking the chain (`docs/LIVE-CHECKS.md` has the calls). Until then `profiles/kite-testnet.toml` follows the
x402 service repository, and a service on the other token will FAIL KITE-003: use a custom profile file.

**Scope facts that change what "Kite compatible" can mean:**

- The current Passport guide documents **x402 V1** (`x402Version: 1`, `network: "base"`,
  `maxAmountRequired`, `X-PAYMENT` header). This tool checks **V2** only. A V1 service gets SCH-001 FAIL
  ("unsupported protocol version 1") and, if it sends the requirements in the body, an HTTP-002 FAIL that
  says it looks like V1. That is accurate, but it is not a statement that a V1 service is broken.
- That guide lists the chains Passport settles on as Base, Polygon, Avalanche, Tempo, Solana, Robinhood
  and Arc. Kite chain (`eip155:2366` / `eip155:2368`) is not in that list, and the current page does not
  mention the Pieverse facilitator. The profile's `facilitator_url` comes from `kite-x402-services`
  (2026-09-11); whether it is still the recommended one was not established.

The 6 vs 18 decimal difference is why the Kite profile includes an amount
plausibility check: a price written for 6 decimals is dust on an 18-decimal
asset.

## 4. Consequences for scope

1. Do not rebuild what x402-conformance covers; link to it as the baseline and
   document the overlap in `PROTOCOL-COVERAGE.md`.
2. Differentiators: `accepts`-list analysis, a per-field option-matching
   probe with the reference-implementation oracle, CORS checks, the Kite
   profile, an offline `inspect` command, a Rust library others can embed.
3. Independence: the tool talks HTTP only; it never imports `kite-x402-axum`.
   The Kite profile values are *configuration data with provenance*, not
   copied logic.

## 5. Not reviewed (explicitly)

kite-x402-explorer, kite-agent-zk-attestation, kite_counter_dapp; the official
repo's `e2e/` and SDK tests; the `upto`, `batch-settlement` and extension
specs; x402-conformance source code. If any of these changes the scope, this
file must be updated first.
