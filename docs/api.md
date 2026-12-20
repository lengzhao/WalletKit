# API 与示例索引

完整 API 以 godoc 为准：`go doc -all <包>`，或 pkg.go.dev 上的 [github.com/lengzhao/WalletKit](https://pkg.go.dev/github.com/lengzhao/WalletKit)。本页列出各包的职责、主要入口和稳定性，再给出可运行示例的索引。

## 模块与包

| 模块 / 包 | 职责 | 主要入口 | 稳定性（v0.9.0） |
|---|---|---|---|
| `github.com/lengzhao/WalletKit`（根模块） | 链无关的签名流程和错误分类 | `Sign`、`Account[K]`、`Adapter[T,K,P]`、`Signer[P]`、`ErrRejected` / `ErrUnauthorized` / `ErrInvalidProof` | 计划在 v1.0.0 冻结；v0.x 内仍可能有不兼容变更，会写进 CHANGELOG |
| `…/passkey` | WebAuthn / Passkey 交易授权、SPC 原生确认、凭据管理 | `New(Config, Store)`、`Service.BeginRegistration` / `FinishRegistration`、`BeginAuthorization` / `BeginPaymentConfirmation` / `FinishAuthorization`、`Guard`、`Revoke` / `RecoveryRevoke`、`Store`、`MemStore` | 同上；`Store` 接口是应用要实现的契约，变更会单列迁移说明 |
| `…/signer/ed25519mem` | 进程内临时 Ed25519 签名器 | `New`、`Signer.Sign`、`Verify` | 仅用于测试和示例，私钥不落盘 |
| `github.com/lengzhao/WalletKit/chains/gochainkit`（独立模块） | GoChainKit 账户 v3 的 Adapter、keystore 签名器、网关客户端、SPC 意图 | `Adapter`、`Sign`、`KeystoreSigner`、`Platform`、`Gateway`（`Platform` / `Submit` / `Wait`）、`CheckReceipt`、`Adapter.PaymentIntent` | 实验性：依赖 GoChainKit 未发版提交 `3e05f53`，跟随 GoChainKit 变化 |
| `internal/virtualauthn` | 测试用软件认证器 | — | 内部包，不对外 |

依赖方向：根模块只依赖标准库和 go-webauthn；`chains/gochainkit` 依赖根模块和 GoChainKit；根模块不导入任何链实现。见 [architecture.md](architecture.md)。

### 契约要点

- `Adapter.SigningBytes` 必须拒绝不支持的链和非法交易；`Verify` 必须独立重算签名数据，不能信任签名器返回的公钥。
- `Sign` 返回前一定在本地验签，验签失败包装为 `ErrInvalidProof`。它从不广播。
- 错误用 `%w` 包装，调用方用 `errors.Is` 分类：用户或外部钱包拒签是 `ErrRejected`，授权缺失、过期、已用或与交易不符是 `ErrUnauthorized`，签名或断言验不过是 `ErrInvalidProof`。
- `passkey.Store` 的实现必须满足：`TakePending` 原子删除（保证仪式和授权只完成一次）；`AddCredential` 在同一事务里检查前提（首次注册时无有效凭据，或批准者仍有效），不满足返回 `ErrConflict`；`UpdateCredential` 不降低已存的非零计数器；`User` 只返回未撤销的凭据。`MemStore` 是参考实现，只适合单进程。
- `Authorization` 只能由 `FinishAuthorization` 产生，只能用一次，有效期等于仪式 TTL（默认 2 分钟）。payload 不符时 `Guard` 拒签，但不消耗授权。

## 可运行示例

以下命令都在仓库根目录执行，需要 Go ≥ 1.26。CI 会运行全部示例和测试（见 `.github/workflows/ci.yml`）。

| 示例 | 运行 | 演示内容 | 外部依赖 |
|---|---|---|---|
| `ExampleSign`（godoc） | `go test -run ExampleSign -v .` | 用自定义 Adapter 和 `ed25519mem` 签名；换一把密钥后本地验签失败，返回 `ErrInvalidProof` | 无 |
| `passkey.Example`（godoc） | `go test -run '^Example$' -v ./passkey` | 注册 passkey、批准一笔交易、`Guard` 放行一次；篡改交易和重放都返回 `ErrUnauthorized` | 无（软件认证器） |
| [examples/transfer](../examples/transfer/main.go) | `go run ./examples/transfer` | 最小离线签名流程 | 无 |
| [examples/passkey](../examples/passkey/main.go)（独立模块） | `(cd examples/passkey && go run .)`，浏览器打开 http://localhost:8080 | 浏览器里的 Passkey 注册、授权、撤销、恢复，以及 SPC 原生确认，可与普通 WebAuthn 对比 | 支持 WebAuthn 的浏览器；SPC 需要 macOS / Windows / Android 上的 Chrome |
| HTTP 演练测试 | `(cd examples/passkey && go test -race -v ./...)` | 在 HTTP 层走完 WebAuthn 和 SPC 演练：重放、篡改、错误来源都返回 403 | 无 |
| [scripts/spc-e2e.sh](../scripts/spc-e2e.sh) | `scripts/spc-e2e.sh` | 用 headless Chrome、虚拟认证器和 SPC 自动接受 / 取消，回归演练页 | macOS 上的 Google Chrome，Node ≥ 22 |
| [chains/gochainkit](../chains/gochainkit) 单元测试 | `(cd chains/gochainkit && go test -race ./...)` | 节点引擎验签；片号、费用、nonce 篡改被拒；签名前拒绝；回执核对；可选 passkey | 无 |
| [scripts/gochainkit-e2e.sh](../scripts/gochainkit-e2e.sh) | `scripts/gochainkit-e2e.sh` | 拉起 2 片 × 1 节点的真实 GoChainKit 和网关，签名、提交并核对回执 | git、网络（克隆 GoChainKit） |

真机演练脚本：[passkey-drill.md](passkey-drill.md)（WebAuthn），[spc.md](spc.md#真机演练rock)（SPC）。
