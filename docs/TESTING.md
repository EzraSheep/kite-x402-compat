# Testing

```
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo run -- self-test
```

## What the tests are

| Layer | Where | What it proves |
| --- | --- | --- |
| Unit | each crate's `src` | validators, codec, matching oracle, profiles, report model, address policy |
| Spec vectors | `fixtures/valid`, `x402-core` tests | the spec's own example headers decode and validate with no findings |
| Loopback integration | `x402-http`, `x402-testkit` | the client, inspectors and probes against real HTTP servers (axum) on 127.0.0.1 |
| End to end | `x402-cli/tests` | the real binary: exit codes, output formats, flags, `--start` process handling |
| Self-test | `x402-testkit/src/selftest.rs` | controls pass; each injected fault fails exactly the checks it targets |

## The self-test and why it exists

A check that can never fail proves nothing. The reference server (`x402-testkit/src/refserver.rs`)
implements the three payment flows correctly, and each `Fault` breaks exactly one behaviour (ignore
the amount when matching, skip verify, serve after a failed settle, forward the client's
requirements, ...). `run_self_test` starts one server per case and compares the non-PASS results with
what the case promises. A guard test requires every active check (OPT-010..018, PAY-001..008) to have
at least one case that makes it FAIL or WARN.

Limit: the reference server uses the same matching rule as `x402_core::matching` (the official TS
reference server's behaviour), so its controls demonstrate consistency with that rule, not that the
rule fits every real server.

## Per-commit gate

Each commit of this repository is meant to pass the three commands above on its own. Checking only
the last tree hides a broken intermediate commit; an earlier version of the author's own check did
exactly that (its clippy step could not fail) and was fixed, then every commit was re-checked.

## Not covered by tests

Nothing runs against live Kite services (RPC, facilitator) or the public internet. The CI workflow has
not been run on a GitHub runner. See the README section "Verified and not verified".
