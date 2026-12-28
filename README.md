# kite-x402-compat

A black-box compatibility test kit for **x402 V2** services, with a **Kite** network profile.

You point it at an x402 resource server or facilitator (any language, any framework) and it tells
you, check by check, where the service departs from the protocol or from what Kite's networks
expect. It talks HTTP only and never imports the code under test.

```
$ kite-x402-compat inspect fixtures/valid/payment-required.spec-example.b64
[Schema validation]
  PASS  SCH-001   x402Version is 2
  PASS  SCH-005   network is CAIP-2
  PASS  SCH-006   amount is an atomic-unit digit string
  ...
15 checks: 14 passed, 0 failed, 0 warnings, 1 skipped, 0 errors
```

58 checks, each with a stable ID, a level (`normative`, `reference`, `recommended`, `profile`) and a
spec reference: [`docs/PROTOCOL-COVERAGE.md`](docs/PROTOCOL-COVERAGE.md).

## What it is for

- **Server authors**: is my 402 challenge well-formed, do I match the client's chosen option
  correctly, do I verify before serving and fail closed, can a browser use me?
- **Kite builders**: is the asset the right token on `eip155:2366` / `eip155:2368`, is the EIP-712
  domain in `extra` exact (a mismatch makes every signature fail), did I write a 6-decimal price for
  the 18-decimal testnet token?
- **CI**: JSON reports with stable exit codes; `self-test` proves the active checks can fail.

It is complementary to, not a replacement for,
[`x402-conformance`](https://github.com/atsp-protocol/x402-conformance) (84 checks: replay, settlement
faults, HEAD, cache leaks, MCP, ...). Overlap and gaps are mapped per check in
[`docs/RESEARCH.md`](docs/RESEARCH.md); nothing from its code is used.

## Relation to KiteAI

| Where | What it does for Kite | How to verify |
| --- | --- | --- |
| `profiles/kite-testnet.toml`, `profiles/kite-mainnet.toml` | Network `eip155:2368` (pieUSD, **18 decimals**) and `eip155:2366` (USDC.e, 6 decimals): asset, EIP-712 domain, RPC, facilitator | `kite-x402-compat resource <url> --profile kite-testnet` |
| `crates/x402-core/src/kite.rs` | KITE-002..007: right network, token, scheme, EIP-712 domain, amount plausibility, facilitator support | `cargo test -p kite-x402-compat-core kite` |
| `crates/x402-http/src/kite.rs` | KITE-001, 008..011: profile loaded; read-only `eth_chainId`, `eth_getCode` and `eth_call` (`decimals()`, `name()`, `version()`) against Kite's RPC | `... --profile kite-testnet --check-rpc` |
| `crates/x402-cli/tests/kite.rs` | Runs the real binary against Kite-shaped challenges, facilitators and a JSON-RPC node | `cargo test -p kite-x402-compat --test kite` |

The profile values come from `gokite-ai/kite-x402-services` (rev `893a275`, Apache-2.0), which
`kite-x402-axum` and `kite-x402-hono` mirror; all three agree field for field. See
[Verified and not verified](#verified-and-not-verified) for what that does and does not establish.

## Install

Rust 1.85 or newer.

```
cargo build --release          # target/release/kite-x402-compat
cargo install --path crates/x402-cli
```

## Commands

```
kite-x402-compat inspect <FILE|->            # offline: a saved header value or JSON object
kite-x402-compat resource <URL>              # one unpaid request; nothing is signed or paid
kite-x402-compat facilitator [URL]           # GET <URL>/supported (read-only)
kite-x402-compat probe <URL> --yes-run-active-probes --allow-local [--start CMD]
kite-x402-compat self-test                   # proves the active checks can fail
```

Common flags: `--format text|json|markdown`, `--output FILE`, `--strict` (warnings fail),
`--timeout SECS`, `--allow-local` (loopback/private targets, development only).

```sh
# the challenge of a service, and the browser-access checks (opt-in)
kite-x402-compat resource https://api.example.com/paid --cors --origin https://app.example.com

# against Kite: asset, EIP-712 domain, decimals; plus chain id and contract code from the RPC
kite-x402-compat resource https://api.example.com/paid --profile kite-testnet --check-rpc

# a facilitator; with a profile the URL defaults to the profile's (https://facilitator.pieverse.io/v2)
kite-x402-compat facilitator --profile kite-testnet

# active probes on a server YOU run, with a mock facilitator (see below)
kite-x402-compat probe http://127.0.0.1:3000/paid --yes-run-active-probes --allow-local \
    --start "npm start"
```

### Active probes (`probe`)

`resource` and `facilitator` are passive. `probe` also checks behaviour that needs a payment:

1. it starts a **mock facilitator** on `--listen` (loopback only, default `127.0.0.1:4021`);
2. your server must use it. `--start CMD` launches your server with the URL in
   `X402_FACILITATOR_URL` and `FACILITATOR_URL` and stops its whole process group afterwards;
3. it sends **synthetic** payments (nothing is signed, no key exists in this tool) and scripts the
   mock to succeed, refuse, fail after the resource, error and hang.

It checks option matching (OPT-010..018: each advertised option is accepted; changing the network,
asset, scheme, amount or `payTo` is refused) and the lifecycle (PAY-001..008: facilitator call order
per flow, a refusal blocks the resource, a failed settle is not served as success, fail closed,
`PAYMENT-RESPONSE`, verifying against the server's own requirements). It sees the HTTP answer and
the facilitator calls, **not** whether your handler ran.

If no check could reach a verdict (for example the challenge cannot be read) the exit code is 3,
never 0.

## Exit codes and reports

| Code | Meaning |
| --- | --- |
| 0 | no check failed (warnings allowed unless `--strict`) |
| 1 | a check failed, or warned with `--strict` |
| 2 | usage or input error (bad URL, unreadable file, invalid profile) |
| 3 | the tool could not complete checks (target unreachable, nothing could run) |

`--format json` is the stable interface (`schema_version` 1). Reports never contain payment
signatures: `signature`, `authorization`, `privateKey` and similar keys are redacted.

## Safety

- `resource`, `facilitator` and `inspect` are read-only. `--cors` adds one `OPTIONS`; `--check-rpc`
  sends `eth_chainId`, `eth_getCode` and `eth_call` of `decimals()`, `name()`, `version()` only.
- Targets that resolve to loopback, private, link-local (cloud metadata), CGNAT or reserved ranges
  are refused unless `--allow-local`. The connection is pinned to the addresses that were checked,
  redirects are re-validated on every hop, proxy environment variables are ignored.
- Response bodies and header sizes are capped; timeouts apply to every hop.
- `probe` needs `--yes-run-active-probes`, binds the mock to loopback only, and sends synthetic
  payloads only.

## Verified and not verified

Verified here (see [`docs/TESTING.md`](docs/TESTING.md)):

- Every commit builds, passes `cargo fmt --check`, `cargo clippy -D warnings` and the whole test
  suite on Rust 1.85. The spec's own example headers decode and validate with no findings.
- `self-test`: a conforming reference server passes every active check; each of 22 injected faults
  makes exactly the checks it targets fail, and every active check has at least one such fault.

**Not** verified, stated plainly:

- **Nothing was run against a live Kite endpoint.** The RPC checks (KITE-008/009) and the
  facilitator checks were exercised against loopback doubles only. Real Kite RPC and facilitator
  behaviour (rate limits, response quirks) is unobserved. There are **no real testnet payments**.
- **The Kite profile values are unverified on chain** (`verified_on_chain = false`). They come from
  `gokite-ai/kite-x402-services`. `gokite-ai` is Kite's GitHub organisation (confirmed by the project author), so
  these constants are first-party. Kite's Network Information page confirms the chain ids and RPC URLs.
- **The testnet asset is an open question.** Other sources name a different x402 testnet token
  (`0x0fF5393387ad2f9f691FD6Fd28e07E3969e27e63`, "Test USDT") than the profile's pieUSD. A service on that
  token fails KITE-003 against the built-in profile; use a custom profile file. See
  [`docs/RESEARCH.md`](docs/RESEARCH.md) 3.1 and [`docs/LIVE-CHECKS.md`](docs/LIVE-CHECKS.md).
- **This tool checks x402 V2 only.** Kite's current Passport service provider guide documents V1
  (`X-PAYMENT` header, `maxAmountRequired`) and settlement on chains other than Kite chain. A V1 service
  is reported as "unsupported protocol version 1", which is accurate but not a verdict that it is broken.
  `--check-rpc` checks the chain id, the asset's contract code and `decimals()`, and compares `name()` /
  `version()` with the profile's EIP-712 domain; that last comparison is not conclusive (a token can sign
  with a domain name other than `name()`), and `DOMAIN_SEPARATOR()` is not computed.
- The option-matching rule is the **official TS reference server's**, not text from the spec (the
  spec leaves it open); those checks are labelled `reference` and only warn where the spec is
  silent. The reference server in `x402-testkit` implements the same rule, so its controls show
  consistency with it, not that every real server must behave this way.
- Only `GET /supported` is called on a real facilitator; `/verify` and `/settle` need signed
  payloads and are covered through the mock only.
- `x402-conformance`'s source, the official SDK tests and `e2e/` were not read.
- Active probes cannot see whether the resource handler ran, and a TCP reset or truncated facilitator
  body is not simulated.
- CI (`.github/workflows/ci.yml`) has not run on a real GitHub runner.

## Layout

```
crates/x402-core      wire types, header codec, validators, option analysis, matching oracle,
                      check catalogue, profiles, Kite checks   (no I/O)
crates/x402-report    results, JSON/text/Markdown reports, redaction, exit codes
crates/x402-http      guarded HTTP client, resource/facilitator/CORS/Kite inspectors, offline inspect
crates/x402-testkit   mock facilitator, reference server with faults, probes, self-test matrix
crates/x402-cli       the command line
profiles/             kite-testnet.toml, kite-mainnet.toml
docs/                 RESEARCH, PROTOCOL-COVERAGE, ARCHITECTURE, TESTING
fixtures/             the spec's own example headers
```

## Development

```
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo run -- self-test
```

Adding a check: add its row to `docs/PROTOCOL-COVERAGE.md` and `crates/x402-core/src/catalog.rs` (a
test fails if they differ), implement the validator or probe, and for an active check add a fault to
`x402-testkit` and a case to the self-test matrix (a guard test fails if an active check has no
fault that makes it fail).

## License

Apache-2.0. Attribution for the material this project builds on is in [`NOTICE`](NOTICE).
