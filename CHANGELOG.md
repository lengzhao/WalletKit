# Changelog

格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)。v1.0.0 之前，小版本之间可能有不兼容变更，会在“不兼容变更”一节逐项列出。升级和回滚步骤见 [docs/upgrade.md](docs/upgrade.md)。

## [Unreleased]

## [0.9.0] - 预发布

首个带版本号的预发布版本。内容为核心签名流程、Passkey / SPC 交易授权和 GoChainKit 账户 v3 集成。原计划的多链钱包范围留给 v1.0.0，见 [docs/limitations.md](docs/limitations.md)。

### 新增

- 核心：`Sign` 依次准备签名数据、调用签名器、本地验签，从不广播。`Account` / `Adapter` / `Signer` 都是泛型接口。错误分为 `ErrRejected`、`ErrUnauthorized`、`ErrInvalidProof` 三类。（#1）
- `passkey`：WebAuthn 交易授权。challenge 绑定签名字节、链、账户、展示文案、nonce 和过期时间；要求用户验证（UV）；检测克隆认证器。`Guard` 只放行已批准的那笔交易，而且只放行一次。支持撤销、由已有 passkey 批准新增备用 passkey，以及恢复入口 `RecoveryRevoke`。（#1）
- `passkey`：授权的一次性消费记录在 `Store` 中，跨 Guard、并发调用和多个进程都只能用一次。注册前提由 `Store.AddCredential` 原子校验。（#1）
- `passkey`：Secure Payment Confirmation（`BeginPaymentRegistration`、`BeginPaymentConfirmation`）。浏览器原生弹窗展示的收款方、金额和支付方式会与意图逐字比对，不能降级为普通断言。（#8）
- `chains/gochainkit`（独立模块）：GoChainKit 账户 v3 的显式分片签名、按执行链报价、keystore 签名器、网关提交、回执核对和 `Adapter.PaymentIntent`。签名后篡改片号、费用或 nonce 会被节点拒绝。（#6、#8）
- `chains/gochainkit`：`Display.PayeeTail` 尾号辅助；SPC 演练页在批准前展示完整地址，核对大金额精度并记录失败阶段。（#9）
- 示例：`examples/transfer`；`examples/passkey`（独立模块，WebAuthn / SPC 演练页）；godoc 示例 `ExampleSign` 和 `passkey.Example`。
- 测试与 CI：`go test -race`、HTTP 演练、macOS headless Chrome 的 SPC 回归（`scripts/spc-e2e.sh`），以及真实 GoChainKit 2 片网络的 e2e（`scripts/gochainkit-e2e.sh`）。
- 文档：API 与示例索引、架构、授权模型、兼容矩阵、SPC、GoChainKit 集成、升级与回滚、已知限制。

### 不兼容变更（相对 v0.9.0 之前的 main 伪版本）

- Go 最低版本从 1.23 升到 1.26（go-webauthn v0.18.2 的要求）。（#1）
- `Sign` 的验签失败改为包装 `ErrInvalidProof`（原为 `verify proof: …`），只匹配错误字符串的调用方需要改用 `errors.Is`。（#1）

[Unreleased]: https://github.com/lengzhao/WalletKit/compare/v0.9.0...HEAD
[0.9.0]: https://github.com/lengzhao/WalletKit/releases/tag/v0.9.0
