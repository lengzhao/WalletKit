# v1.0.0 工作分解

| # | 子任务 | 主要交付 | 依赖 | 需要人工 | 对应验收 |
|---|---|---|---|---|---|
| 1 | 文档梳理 | docs/ 下架构、授权模型、兼容矩阵、演练脚本、路线图 | — | 负责人审阅 | 1、2、4 |
| 2 | 核心接口 + Passkey 交易授权 | `walletkit` 错误分类、`passkey` 包、`examples/passkey`、自动化测试 | — | — | 2、3 |
| 3 | EVM / MetaMask 适配 | `chains/evm`：EIP-1559/712/personal_sign 编码与验签、Sepolia 广播与回执、MetaMask 浏览器示例 | 2 | — | 1 |
| 4 | Solana / Phantom 适配 | `chains/solana`：legacy/v0 message、devnet 广播与确认、Phantom 示例 | 2 | — | 1 |
| 5 | Bitcoin / UniSat 适配 | `chains/bitcoin`：PSBT P2WPKH/P2TR、signet 广播与回执（mempool.space）、UniSat 示例 | 2 | — | 1 |
| 6 | 密钥保护与安全评审 | 加密密钥库 Signer、威胁模型复核、依赖与 fuzz 测试、评审报告 | 2–5 | — | 3 |
| 7 | 真机验收 | 钱包 3×（授权/确认/签名/广播/回执/拒签）与 Passkey 演练证据 | 3–6 | Rock：真机操作、测试币 | 1、2 |
| 8 | 发布 v1.0.0 | API 文档、升级与回滚、已知限制、CHANGELOG；PR 合并与打 tag | 7 | Rock：合并、打 tag | 4 |

代码一律走分支 + PR，由 Rock Zheng 合并、打 tag、发布。
