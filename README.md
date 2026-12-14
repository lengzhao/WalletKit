# WalletKit

可扩展的 Go 钱包签名库。应用提供可信账户、链适配器和签名器，WalletKit 负责准备签名数据、请求签名并在返回前本地验签。核心包仅依赖 Go 标准库。

## 运行离线示例

使用 Go 1.26 或更高版本，在仓库根目录执行

```sh
go run ./examples/transfer
go run ./examples/passkey   # 浏览器打开 http://localhost:8080 进行 Passkey 演练
go run ./examples/phantom   # 浏览器打开 http://localhost:8081，Phantom 在 devnet 上签名，Go 侧验签并广播
go run ./examples/unisat    # 浏览器打开 http://localhost:8082，UniSat 在 signet 上签名与广播
go run ./examples/metamask -addr localhost:8083   # MetaMask 在 Sepolia 上签名与发送（默认端口 8081 与 phantom 冲突）
go test -race ./...
go vet ./...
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

[passkey](passkey/passkey.go) 把一笔交易的规范签名字节绑定进 WebAuthn challenge，验证断言后由 `passkey.Guard` 只放行那一笔签名。篡改、重放、错误来源、未验证用户、克隆认证器和已撤销凭据都会返回 `walletkit.ErrUnauthorized`。设计说明见 [docs/authorization.md](docs/authorization.md)。

## 当前边界

开发中，目标是 v1.0.0。已有 EVM（[docs/evm.md](docs/evm.md)）、Solana（[docs/solana.md](docs/solana.md)）、Bitcoin（P2WPKH / P2TR PSBT，[docs/bitcoin.md](docs/bitcoin.md)）适配与加密密钥库（[docs/keystore.md](docs/keystore.md)），尚未完成真机验收，请勿用于真实资产。工作分解与兼容范围见 [docs/](docs/README.md)。

## 许可证

[MIT](LICENSE)
