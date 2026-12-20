# 已知限制（v0.9.0）

v0.9.0 是预发布版，覆盖核心签名流程、Passkey / SPC 授权和 GoChainKit 账户 v3 集成。原计划的 v1.0.0 多链钱包范围尚未交付，见 [roadmap.md](roadmap.md)。**不要在真实资产上使用。**

## 范围

| 项 | 现状 | 计划 |
|---|---|---|
| Bitcoin / UniSat、EVM / MetaMask、Solana / Phantom | 不在本版本。适配代码在 PR #4、#2、#3，暂缓未合并 | 由负责人决定何时恢复，作为 v1.0.0 范围 |
| 持久化加密密钥库、安全评审报告 | 不在本版本（PR #5，暂缓）。根模块只有用于测试的 `ed25519mem`；GoChainKit 集成使用 GoChainKit 自己的 keystore | v1.0.0 |
| 真机验收（钱包 ×3、Passkey 演练） | 未做（子任务 7/8）。Passkey 只有 macOS Chrome 的 SPC 真机记录；其他平台只有自动化测试和 headless Chrome 模拟 | v1.0.0 前完成 |
| 跨片到账与终局（G3） | `chains/gochainkit` 只核对源链回执和首跳信封，不判定目的链到账、终局或重组撤销。PR #7 为草稿，依赖 GoChainKit S6 | S6 合并后补充 |

## 模块与版本

- `chains/gochainkit` 依赖 GoChainKit 的未发版提交 `3e05f53`（GoChainKit 尚无 tag），GoChainKit 的接口或编码变化会直接影响它。按实验性模块对待，升级前先跑它的测试和 e2e 脚本。
- Go ≥ 1.26（go-webauthn v0.18.2 的要求）。`chains/gochainkit` 和 `examples/passkey` 声明 `go 1.26.1`。
- v0.x 期间小版本之间可能有不兼容变更，CHANGELOG 会逐项列出。

## Passkey 与 SPC

- Passkey 只做授权，不产生链上签名；最终签名由链签名器完成（见 [authorization.md](authorization.md)）。
- 普通 WebAuthn 模式下认证器不显示交易明细，`Summary` 只保证服务端签的就是页面展示的那笔，不能防御已被攻破的前端。
- SPC 只在 macOS / Windows / Android 的 Chrome（及 Edge）上可用；Linux、ChromeOS、Safari、Firefox 和所有 iOS 浏览器不支持。macOS 真机上原生弹窗会截断长收款地址，用户不能只凭弹窗确认完整地址；页面会在批准前展示完整地址。尾号辅助和大金额的原生显示尚待真机复核。见 [spc.md](spc.md)。
- SPC 不支持跨源 iframe，不登记、不校验浏览器绑定密钥，不做法币换算或代币精度缩放。
- 浏览器在取消和凭据缺失时都可能返回 `AbortError` 或 `NotAllowedError`，不能据此认定用户拒绝。
- `MemStore` 只适合单进程；多实例部署需要自己实现满足 `passkey.Store` 契约的事务性存储（见 [api.md](api.md#契约要点)）。
- 丢失全部 passkey 后的账户恢复（身份核验）由应用负责；`RecoveryRevoke` 不能暴露给只有普通会话的路由。

## 示例

- `examples/transfer` 使用虚构的 demo-1 链和 JSON 编码，只用于演示。
- `examples/passkey` 是单用户演练页面，没有登录和会话管理，不能直接部署。
