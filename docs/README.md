# WalletKit 文档

| 文档 | 内容 | 状态 |
|---|---|---|
| [api.md](api.md) | 各包职责、主要入口、稳定性、Store 契约，可运行示例索引 | v0.9.0 |
| [upgrade.md](upgrade.md) | 版本规则、从 main 伪版本升级、数据兼容、回滚 | v0.9.0 |
| [limitations.md](limitations.md) | v0.9.0 已知限制与 v1.0.0 待办 | v0.9.0 |
| [releases/v0.9.0.md](releases/v0.9.0.md) | v0.9.0 发布说明（GitHub Release 正文） | v0.9.0 |
| [architecture.md](architecture.md) | 分层、核心接口、错误分类、签名流程 | v1，待负责人审阅 |
| [authorization.md](authorization.md) | Passkey 授权与各链最终签名的关系（授权者 / 最终签名者 / 绑定对象）、威胁模型 | v1，待负责人审阅 |
| [compatibility.md](compatibility.md) | 钱包 / 链 / 测试网 / 平台兼容矩阵与核实证据 | 范围已确认（方案 A）；限制项均附来源或实测记录（2026-12-14）；“已验证”状态待真机验收 |
| [passkey-drill.md](passkey-drill.md) | Passkey 真机演练脚本与记录模板 | 可执行 |
| [spc.md](spc.md) | Secure Payment Confirmation 原生交易确认：校验流程、可见性分级、兼容表、模拟结果与真机演练 | 代码与模拟完成，macOS Chrome 真机通过，地址尾部截断 |
| [gochainkit.md](gochainkit.md) | GoChainKit 账户 v3 集成：复用范围、依赖方向、授权与链上签名、测试与实测记录 | 当前 |
| [roadmap.md](roadmap.md) | 当前阶段 GoChainKit 集成，暂缓的 v1.0.0 多链子任务 | 当前 |

尚未编写（随 v1.0.0 对应子任务交付）：钱包验收脚本、安全评审报告。变更记录见仓库根目录 [CHANGELOG.md](../CHANGELOG.md)。
