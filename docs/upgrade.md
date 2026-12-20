# 升级与回滚

## 版本规则

- 根模块 tag 为 `vX.Y.Z`，嵌套模块 `chains/gochainkit` 的 tag 为 `chains/gochainkit/vX.Y.Z`（Go 多模块仓库的约定）。`examples/passkey` 不打 tag。
- v0.x：小版本之间可能有不兼容变更，CHANGELOG 的“不兼容变更”一节会逐项给出迁移方法。v1.0.0 起遵循语义化版本。

## 从 main 伪版本升级到 v0.9.0

v0.9.0 之前没有 tag，使用方依赖的是 `v0.0.0-2026…` 形式的伪版本。

```sh
go get github.com/lengzhao/WalletKit@v0.9.0
go get github.com/lengzhao/WalletKit/chains/gochainkit@v0.9.0   # 若使用 GoChainKit 集成
go mod tidy
go test ./...
```

按你所依赖的提交，对照下面的变化检查代码：

| 你依赖的提交早于 | 变化 | 需要做的 |
|---|---|---|
| `e50b443`（PR #1 合并） | Go 最低版本从 1.23 升到 1.26；`Sign` 验签失败改为包装 `ErrInvalidProof`；新增 `passkey` 包和 `ErrRejected` / `ErrUnauthorized` | 升级工具链；用 `errors.Is` 分类错误，不要匹配错误字符串 |
| `6609ab4`（PR #6 合并） | 新增独立模块 `chains/gochainkit` | 可选采用 |
| `93a2943`（PR #8 合并） | 新增 SPC：`BeginPaymentRegistration`、`BeginPaymentConfirmation`、`Intent.Payment`、`Authorization.SPC`；`examples/passkey` 成为独立模块 | 可选采用；不使用 SPC 无需改动 |
| `bc5d634`（PR #9 合并） | `chains/gochainkit` 的 `Display.PayeeTail`；演练页按请求隔离 | 可选采用 |

自己实现 `passkey.Store` 时，按 [api.md 契约要点](api.md#契约要点) 实现，并参考 `passkey` 的并发测试（`TestGuardConcurrentSingleUse`、`TestConcurrentFirstEnrollment`）做回归。

v0.9.0 的代码与 `bc5d634` 相同，只增加了文档、godoc 示例和 go.mod 版本号。已经依赖 `bc5d634` 的应用升级后不需要改代码。

### 数据兼容

- 凭据以 go-webauthn 的 `webauthn.Credential` 存储，格式未变，已注册的 passkey 继续有效。
- `Pending` 记录（仪式和授权）有效期等于 TTL（默认 2 分钟）。滚动发布时新旧实例共享同一个 Store 没有问题；如果更改了自定义 Store 的表结构，先停止发起新仪式，等待一个 TTL 后再切换。
- SPC 凭据是带 `payment` 扩展注册的普通凭据，回滚后仍可用于普通 WebAuthn 授权。

## 回滚

1. 把依赖改回之前的版本，然后重新构建和部署：
   ```sh
   go get github.com/lengzhao/WalletKit@<之前的版本或伪版本>
   go mod tidy
   ```
2. 回滚到 `e50b443` 之前会失去 `passkey` 包，依赖它的代码需要一并回滚。在 `e50b443` 之后的版本之间回滚，`passkey.Store` 接口和凭据数据都不变，无需迁移。
3. 切换期间正在进行的仪式可能失败（返回 `ErrUnauthorized`），用户重试即可。授权仍然只能消费一次。
4. 回滚已发布的 tag：不要删除或移动已推送的 tag（Go 模块代理会缓存）。需要撤回时，在 go.mod 里加 `retract` 并发布新的补丁版本。
