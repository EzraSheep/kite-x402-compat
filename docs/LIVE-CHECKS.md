# Checking against live Kite services

**Status of this file.** The environment this tool was written in has no route to `rpc.gokite.ai`,
`rpc-testnet.gokite.ai` or `facilitator.pieverse.io`, so nothing below was run against Kite. What was
checked locally: the Python decoder (against hand-built ABI data), and the four-byte selectors (computed
with a keccak-256 implementation that reproduces the known hash of the empty string). Treat the rest as
a runbook to run yourself, and record what actually comes back.

Why it matters: the Kite profiles were never read from the chain, and one question is open: which token
is the x402 testnet asset (`docs/RESEARCH.md` 3.1).

## 1. Is the endpoint what the profile says?

```sh
RPC=https://rpc-testnet.gokite.ai/          # mainnet: https://rpc.gokite.ai/
curl -sS -m 20 "$RPC" -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}'
```

Expect `"result":"0x940"` for the testnet (2368) and `"0x93e"` for the mainnet (2366). The tool does the
same with `--check-rpc` (KITE-008).

## 2. Ask the chain which token is which

Candidates for the testnet asset: pieUSD `0x38129cf4CE5E183eFF248F42A7D345Bb1B47621A` (the profile) and
`0x0fF5393387ad2f9f691FD6Fd28e07E3969e27e63` ("Test USDT" in an older Kite guide). Mainnet:
USDC.e `0x7aB6f3ed87C42eF0aDb67Ed95090f8bF5240149e`.

```sh
call() {  # call <rpc> <token> <selector>
  curl -sS -m 20 "$1" -H 'content-type: application/json' \
    -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_call\",\"params\":[{\"to\":\"$2\",\"data\":\"$3\"},\"latest\"]}"
}
str() { python3 -c 'import sys,json; r=json.load(sys.stdin)["result"][2:]; n=int(r[64:128],16); print(bytes.fromhex(r[128:128+2*n]).decode())'; }
num() { python3 -c 'import sys,json; print(int(json.load(sys.stdin)["result"],16))'; }

for TOKEN in 0x38129cf4CE5E183eFF248F42A7D345Bb1B47621A 0x0fF5393387ad2f9f691FD6Fd28e07E3969e27e63; do
  echo "== $TOKEN"
  curl -sS -m 20 "$RPC" -H 'content-type: application/json' \
    -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getCode\",\"params\":[\"$TOKEN\",\"latest\"]}" | head -c 80; echo
  echo -n "name:     "; call "$RPC" $TOKEN 0x06fdde03 | str
  echo -n "symbol:   "; call "$RPC" $TOKEN 0x95d89b41 | str
  echo -n "decimals: "; call "$RPC" $TOKEN 0x313ce567 | num
  echo -n "version:  "; call "$RPC" $TOKEN 0x54fd4d50 | str   # may revert: not every token has version()
done
```

Selectors: `name()` `0x06fdde03`, `symbol()` `0x95d89b41`, `decimals()` `0x313ce567`, `version()`
`0x54fd4d50`. With Foundry installed, `cast call <token> "decimals()(uint8)" --rpc-url $RPC` does the
same. A call that reverts or returns `0x` means the contract lacks that function, not that the token is
wrong.

`--check-rpc` now does the `eth_getCode`, `decimals()`, `name()` and `version()` part for the profile's
asset (KITE-009..011); the loop above is still the way to look at the *other* candidate token.

Fill in:

| Token | has code | name() | symbol() | decimals() | version() |
| --- | --- | --- | --- | --- | --- |
| `0x38129c...621A` | | | | | |
| `0x0fF539...7e63` | | | | | |

The EIP-712 domain `name` is usually `name()` but is not guaranteed to be: a token can sign with a
different domain name than the one it reports. To be sure, compare `DOMAIN_SEPARATOR()` (`0x3644e515`)
with the value you compute from `(name, version, chainId, token address)`; only then is the profile's
`eip712_name` / `eip712_version` confirmed. This tool does not compute it (KITE-011 only compares `name()` / `version()`, and says it is not conclusive).

## 3. Run the tool against the live endpoints

```sh
kite-x402-compat facilitator --profile kite-testnet --format json --output live-facilitator.json
kite-x402-compat resource https://YOUR-SERVICE/paid --profile kite-testnet --check-rpc \
    --format json --output live-resource.json
```

Reports never contain payment signatures, so they are safe to attach to an issue. Read them for
surprises the loopback doubles could not show: rate limiting (HTTP 429), a different `/supported`
shape, redirects, slow answers, an RPC that refuses `eth_getCode`.

## 4. What to do with the answers

| You see | Do |
| --- | --- |
| Chain id differs from the profile | the profile is wrong for that network: fix it and say so in `docs/RESEARCH.md` |
| Only one of the two testnet tokens has code | that is the asset; update `profiles/kite-testnet.toml` |
| Both have code | both are real; keep pieUSD as the built-in, add a second profile for the other token |
| `decimals()` differs from the profile | KITE-006 is computing on a wrong premise: fix the profile before anything else |
| `name()` / `version()` differ from `eip712_*` | confirm with `DOMAIN_SEPARATOR()`; if the domain really differs, KITE-005 rejects correct services |
| everything matches | you may set `verified_on_chain = true` for that profile, citing the date and the RPC used |

Keep real responses as fixtures (`fixtures/live/`, with the date and URL in a README) so that a regression
test can replay them through `inspect`.

## 5. What this does not cover

A real payment. That needs a funded testnet wallet (the faucet is `https://faucet.gokite.ai`) and a client
that signs an EIP-3009 authorisation; this tool has no keys by design. It is the next item in
`BACKLOG.md`, behind an explicit flag and a key supplied by you.
