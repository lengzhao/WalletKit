# WalletKit 文档

| 文档 | 内容 | 状态 |
|---|---|---|
| [architecture.md](architecture.md) | 分层、核心接口、错误分类、签名流程 | v1，待负责人审阅 |
| [authorization.md](authorization.md) | Passkey 授权与各链最终签名的关系（授权者 / 最终签名者 / 绑定对象）、威胁模型 | v1，待负责人审阅 |
| [compatibility.md](compatibility.md) | 钱包 / 链 / 测试网 / 平台兼容矩阵与核实证据 | 范围已确认（方案 A）；限制项均附来源或实测记录（2026-12-14）；“已验证”状态待真机验收 |
| [evm.md](evm.md) | EVM 签名字节、广播回执、MetaMask 接入、测试清单与真机演练步骤 | 代码完成，待真机 |
| [solana.md](solana.md) | `chains/solana` 用法、devnet 集成测试、Phantom 示例与验收步骤 | v1 |
| [bitcoin.md](bitcoin.md) | `chains/bitcoin` 范围、签名字节、UniSat 接入、测试与真机演练脚本 | v1 |
| [keystore.md](keystore.md) | 加密密钥库：文件格式、KDF/AEAD 参数、内存明文策略与局限、测试 | v1 |
| [security-review.md](security-review.md) | 安全评审报告：全部发现与严重度、修复状态、授权与各链威胁模型复核、工具结果 | v1（2026-12-14） |
| [passkey-drill.md](passkey-drill.md) | Passkey 真机演练脚本与记录模板 | 可执行 |
| [roadmap.md](roadmap.md) | v1.0.0 工作分解、依赖与验收映射 | v1 |

尚未编写（随对应子任务交付）：钱包验收脚本、API 参考、升级与回滚、已知限制。
