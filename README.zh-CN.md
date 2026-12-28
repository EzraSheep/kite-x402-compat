# kite-x402-compat

面向 **x402 V2** 服务的**黑盒兼容性测试工具**，内置 **Kite** 网络画像。

把它指向任意语言/框架实现的 x402 资源服务器或 facilitator，它会逐项告诉你：哪里偏离了协议，
哪里和 Kite 网络的预期不一致。它只通过 HTTP 访问被测服务，不引用被测代码。

共 58 项检查，每项有稳定的 ID、等级（`normative` / `reference` / `recommended` / `profile`）和
规范出处，见 [`docs/PROTOCOL-COVERAGE.md`](docs/PROTOCOL-COVERAGE.md)。

## 适用场景

- **服务端作者**：402 挑战是否合规？是否正确匹配客户端选择的支付选项？是否先验证再放行、
  facilitator 异常时是否「失败即关闭」？浏览器能否调用？
- **Kite 开发者**：`eip155:2366` / `eip155:2368` 上的资产是否正确？`extra` 里的 EIP-712 域是否
  与代币完全一致（不一致则每个签名都会被拒）？测试网代币是 **18 位小数**，按 6 位小数写的价格会变成「尘埃」。
- **CI**：稳定的 JSON 报告与退出码；`self-test` 证明主动检查确实能失败。

它与 [`x402-conformance`](https://github.com/atsp-protocol/x402-conformance)（84 项检查）是**互补**关系，
不是替代；重叠与差异逐项记录在 [`docs/RESEARCH.md`](docs/RESEARCH.md)，未使用其任何代码。

## 与 KiteAI 的关联

| 位置 | 作用 | 验证方式 |
| --- | --- | --- |
| `profiles/kite-testnet.toml`、`profiles/kite-mainnet.toml` | `eip155:2368`（pieUSD，18 位小数）与 `eip155:2366`（USDC.e，6 位小数）的资产、EIP-712 域、RPC、facilitator | `kite-x402-compat resource <url> --profile kite-testnet` |
| `crates/x402-core/src/kite.rs` | KITE-002..007：网络、代币、scheme、EIP-712 域、金额合理性、facilitator 支持 | `cargo test -p kite-x402-compat-core kite` |
| `crates/x402-http/src/kite.rs` | KITE-001、008..011：画像加载；对 Kite RPC 只读调用 `eth_chainId`、`eth_getCode`、`eth_call`（`decimals()`、`name()`、`version()`） | `... --profile kite-testnet --check-rpc` |
| `crates/x402-cli/tests/kite.rs` | 用真实二进制对「Kite 形态」的挑战、facilitator、JSON-RPC 节点做端到端测试 | `cargo test -p kite-x402-compat --test kite` |

画像数据来自 `gokite-ai/kite-x402-services`（rev `893a275`，Apache-2.0），`kite-x402-axum` 与
`kite-x402-hono` 镜像了同一份数据，三者逐字段一致。

## 安装与使用

需要 Rust 1.85+。

```
cargo build --release        # 产物：target/release/kite-x402-compat
```

```
kite-x402-compat inspect <文件|->           # 离线检查保存下来的 header 或 JSON
kite-x402-compat resource <URL>             # 一次未付费请求，不签名、不付款
kite-x402-compat facilitator [URL]          # 只读调用 GET <URL>/supported
kite-x402-compat probe <URL> --yes-run-active-probes --allow-local [--start 命令]
kite-x402-compat self-test                  # 证明主动检查确实能失败
```

```sh
kite-x402-compat resource https://api.example.com/paid --profile kite-testnet --check-rpc
kite-x402-compat resource https://api.example.com/paid --cors --origin https://app.example.com
kite-x402-compat facilitator --profile kite-testnet     # URL 默认取画像里的 facilitator_url
```

`probe` 会在本机回环地址起一个 **mock facilitator**，你的服务必须使用它（`--start` 会用环境变量
`X402_FACILITATOR_URL` 启动你的服务，并在结束时终止整个进程组）。只发送**合成**支付，工具里没有任何私钥。

退出码：`0` 通过；`1` 有检查失败（`--strict` 时警告也算）；`2` 用法/输入错误；`3` 工具无法完成检查
（目标不可达，或没有任何检查得出结论）。

## 已验证与未验证（如实说明）

已验证：每个 commit 都单独通过 `cargo fmt --check`、`cargo clippy -D warnings` 和全部测试（Rust 1.85）；
规范里自带的示例 header 能解码且无任何问题；`self-test` 中，合规的参考服务器通过所有主动检查，
22 个注入的故障各自让且仅让对应检查失败。

**未验证：**

- **没有对任何真实的 Kite 端点运行过。** RPC 检查（KITE-008/009）和 facilitator 检查只在本机回环替身上测过；
  **没有真实测试网支付**。
- **Kite 画像的取值未在链上验证**（`verified_on_chain = false`）；`gokite-ai` 是 Kite 的 GitHub 组织（项目作者确认），这些常量属于一手来源；Kite 官方「Network Information」页确认了链 ID 与 RPC。
  `--check-rpc` 会核对链 ID、资产合约代码与 `decimals()`，并把 `name()` / `version()` 与画像的 EIP-712 域比对；最后一项不能作为结论（代币的签名域名可以不同于 `name()`），也未计算 `DOMAIN_SEPARATOR()`。
- **测试网资产存在未解决的冲突。** 其他来源给出了另一个 x402 测试网代币（`0x0fF5393387ad2f9f691FD6Fd28e07E3969e27e63`，
  "Test USDT"），与画像里的 pieUSD 不同。使用该代币的服务在内置画像下会 KITE-003 失败，请改用自定义画像文件。
  详见 [`docs/RESEARCH.md`](docs/RESEARCH.md) 3.1 与 [`docs/LIVE-CHECKS.md`](docs/LIVE-CHECKS.md)。
- **本工具只检查 x402 V2。** Kite 现行的 Passport 服务方指南描述的是 V1（`X-PAYMENT` 头、`maxAmountRequired`），
  且结算链不含 Kite 链本身。V1 服务会被报告为「不支持的协议版本 1」，这是准确的，但不代表它有错。
- 选项匹配规则取自**官方 TS 参考实现**的行为，规范本身没有规定；相关检查标为 `reference`，规范未规定处只给警告。
- 对真实 facilitator 只调用 `GET /supported`；`/verify`、`/settle` 仅通过 mock 覆盖。
- 主动探测无法得知资源处理函数是否被执行；未模拟 TCP 重置或被截断的响应体。
- CI 工作流尚未在真实 GitHub runner 上运行过。

## 目录

```
crates/x402-core     协议类型、编解码、校验器、选项匹配、检查目录、画像与 Kite 检查（无 I/O）
crates/x402-report   结果与报告、脱敏、退出码
crates/x402-http     带 SSRF 防护的 HTTP 客户端与各检查器
crates/x402-testkit  mock facilitator、可注入故障的参考服务器、主动探测、自测矩阵
crates/x402-cli      命令行
profiles/            Kite 画像
docs/                RESEARCH、PROTOCOL-COVERAGE、ARCHITECTURE、TESTING
```

## 开发

```
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo run -- self-test
```

许可证 Apache-2.0；所依据材料的署名见 [`NOTICE`](NOTICE)。
