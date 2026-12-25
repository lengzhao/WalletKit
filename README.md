# WalletKit

可扩展的 Go 钱包签名库。应用提供可信账户、链适配器和签名器，WalletKit 负责准备签名数据、请求签名并在返回前本地验签。核心包仅依赖 Go 标准库。

## 运行离线示例

使用 Go 1.26 或更高版本，在仓库根目录执行

```sh
go run ./examples/transfer
go test -race ./...
go vet ./...
(cd chains/gochainkit && go test ./...)   # GoChainKit 账户 v3（独立模块）
(cd examples/passkey && go run .)         # 浏览器打开 http://localhost:8080：Passkey / SPC 演练（独立模块）
```

示例每次生成临时 Ed25519 密钥，在虚构的 demo-1 链上为一笔给 bob 的转账签名。程序退出后不保存密钥，不连接节点或广播交易。

## 接入方式

```go
proof, err := walletkit.Sign(ctx, adapter, account, tx, signer)
```

- [Account 和 Sign](/wallet.go) 将链 ID、地址和可信验证材料组合起来。应用须从可信来源读取账户绑定，不能直接信任签名响应中的公钥。
- [Signer 示例](signer/ed25519mem/signer.go) 接收待签名字节并返回证明。私钥由签名器管理。证明类型可以是签名字节，也可以是包含认证器数据的结构体。
- [Adapter 示例](examples/transfer/main.go) 根据链规则校验账户和交易，构造唯一的签名输入，并独立重建输入验签。示例使用固定结构的 JSON，仅用于演示。真实链应采用其协议编码和域分隔规则。

新增签名方式时，实现 Signer 并为目标链提供匹配的验证逻辑。新增链时，实现 Adapter，可复用已有签名器。通过构造参数直接组合，无需全局注册。

## Passkey 交易授权

[passkey](passkey/passkey.go) 把一笔交易的规范签名字节绑定进 WebAuthn challenge，验证断言后由 `passkey.Guard` 只放行那一笔签名。篡改、重放、错误来源、未验证用户、克隆认证器和已撤销凭据都会返回 `walletkit.ErrUnauthorized`。设计说明见 [docs/authorization.md](docs/authorization.md)。需要在浏览器原生弹窗中确认交易明细时，使用 Secure Payment Confirmation（`BeginPaymentConfirmation`），见 [docs/spc.md](docs/spc.md)。

## 版本与边界

当前版本 v0.9.0（预发布），见 [CHANGELOG](CHANGELOG.md)。安装：

```sh
go get github.com/lengzhao/WalletKit@v0.9.0
```

本版本还没有 Bitcoin / EVM / Solana 适配、持久化加密密钥库和外部钱包接入，真机验收也未完成，请勿用于真实资产。这些留给 v1.0.0，详见[已知限制](docs/limitations.md)。API 与全部可运行示例见 [docs/api.md](docs/api.md)，升级与回滚见 [docs/upgrade.md](docs/upgrade.md)，其余文档见 [docs/](docs/README.md)。

## 许可证

[MIT](LICENSE)

## localhost 多分片钱包

连接真实 GoChainKit 本地网关、切换分片并用 SPC 批准测试转账，见 [启动与联调指南](docs/localhost-wallet.md)。

## 本地 C1 根片测试网

使用同一网关运行 [WebAuthn/SPC 钱包与水龙头](examples/c1/) 和 [MetaMask Flask Snap](examples/snap/)。仅使用本地测试币。
