# 升级与回滚

根模块和 GoChainKit 适配器分别发布。根模块标签为 `vX.Y.Z`，适配器标签为 `chains/gochainkit/vX.Y.Z`。在消费方模块目录操作。先保存可回滚的代码提交、`go.mod` 和 `go.sum`，记录当前解析结果。

```sh
GOWORK=off go list -m all | grep 'github.com/lengzhao/'
```

## 使用正式版本

以下示例使用已发布的 WalletKit v0.3.0。仅在应用使用适配器时执行第二条命令。

```sh
export GOWORK=off
go get github.com/lengzhao/WalletKit@v0.3.0
go get github.com/lengzhao/WalletKit/chains/gochainkit@v0.3.0 github.com/lengzhao/GoChainKit@v0.3.1
go mod tidy
go mod verify
go list -m all | grep 'github.com/lengzhao/'
go test ./...
```

检查输出中的版本和本地替换。GoChainKit v0.3.1 包含跨片槽位和相邻分片检查。WalletKit 的 `Gateway.Track` 和 `TransferOf` 在适配器 v0.3.0 发布后才合入，单独升级 GoChainKit 不会在旧适配器中增加这两个方法。需要这两个入口时可在消费方显式选择已合并提交，再重复上面的整理和验证步骤。

```sh
go get github.com/lengzhao/WalletKit/chains/gochainkit@d52959b84dfcda1a85c63391a7850dc636dfa5c0
```

## 验收和回滚

- 维护仓库时运行 `bash scripts/check.sh`，覆盖根模块、适配器和示例。安装 Staticcheck v0.8.2 后运行 `bash scripts/check.sh --static-only`。单次根目录的 `go test ./...` 不进入嵌套模块。
- 在隔离环境核对签名器公钥、密钥库重开、授权单次消费和原生 SPC 展示。链端与钱包端须使用匹配的交易协议。跨片交易分别确认源片回执和目的片到账。
- 回滚时恢复先前的应用构建和锁定的模块文件，重新验证依赖及测试。保留现有密钥库和凭据，先在副本上确认旧版本能读取。停止新授权并处理未完成的会话，不能沿用已消费的授权。已提交交易先按原分片及交易 ID 查证，避免重复提交。
