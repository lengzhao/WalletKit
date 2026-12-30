# API 与可运行示例

| 要做的事 | 入口 | 示例或说明 |
|---|---|---|
| 让签名器签署交易并本地验签 | 根包的 `Sign`、`Account`、`Adapter`、`Signer` | [普通签名与错误公钥](../example_test.go) |
| 存储密钥或接入外部签名器 | `keystore.NewEncryptedFile`、`cap/signer.Signer` | [密钥管理与替换](architecture.md) |
| 用 Passkey 批准一次链签名 | `passkey.New`、`BeginAuthorization`、`FinishAuthorization`、`Guard` | [模拟授权和重复使用拒绝](../passkey/example_test.go) |
| 使用原生 SPC 直接签署交易 | [GCK 钱包](../examples/gck/) | 只需支付凭据，无需额外的 Passkey 登录 |
| 连接 GoChainKit | 独立模块的 `Adapter`、`Sign`、`gateway.Gateway` | [源片回执、跨片到账与终局](gochainkit.md) |

在仓库根目录执行以下命令。示例使用临时密钥与软件认证器，不广播交易。

```sh
GOWORK=off go test -count=1 -v -run '^Example' . ./passkey
go doc Sign
go doc ./passkey Guard
```

签名成功后，应用仍需自行提交并检查链上回执。使用 `errors.Is` 区分用户拒签、未授权和验签失败，详见[错误分类](architecture.md)。Guard 在调用底层签名器前消费匹配的授权。如果签名器返回错误，重试需要重新授权。示例使用的内存存储只在单个实例内共享状态。
