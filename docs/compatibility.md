# 兼容矩阵（v1.0.0 候选）

范围由负责人于 2026-12-14 确认（方案 A）。下表“状态”列只有在附上真机证据后才改为“已验证”。

## 链与钱包

| 链 | 测试网 | 钱包 | 钱包版本基线 | 接入方式 | 状态 |
|---|---|---|---|---|---|
| Bitcoin | signet | UniSat | 1.7.x（GitHub 最新 release v1.7.4；Chrome 商店版本以验收时为准） | `window.unisat`：`switchChain('BITCOIN_SIGNET')`、`getPublicKey`、`signPsbt`、`pushPsbt`；广播回执用 mempool.space signet API | 待开发 |
| Ethereum | Sepolia | MetaMask | 13.61.0 (2026-12-10) | EIP-6963 发现；`eth_requestAccounts`、`wallet_switchEthereumChain`、`eth_sendTransaction`、`personal_sign`、`eth_signTypedData_v4` | 待开发 |
| Solana | devnet | Phantom | 验收时记录 | `window.phantom.solana` / Wallet Standard；`signTransaction` 后由 Go 侧经 devnet RPC 广播 | 待开发 |
| 任意 | — | Passkey | 见平台表 | `passkey` 包 + `examples/passkey` | 代码与自动化测试完成，待真机 |
| GoChainKit 账户 v1 | 内存平台 | SPC 原生确认 | 见 [spc.md 兼容表](spc.md#兼容表) | `BeginPaymentConfirmation` + `gckpass.PaymentIntent` | 旧版账户 v3 曾通过 Chrome 159 模拟与 macOS Chrome 真机演练，当前 v1 真机待复测；原生弹窗地址尾部截断，不能单独确认完整地址（页面批准前展示完整地址，工具行尾号辅助待实测，大金额显示待实测） |

## 已核实的限制（2026-12-14）

| 项 | 结论 | 证据 |
|---|---|---|
| UniSat 是否支持 signet | 支持，`BITCOIN_SIGNET` 为正式链（label `Bitcoin Signet`；testnet4 标注 `Bitcoin Testnet4 (Beta)`） | 文档：https://docs.unisat.io/dev/unisat-developer-center/unisat-wallet/supported-chains ；源码：https://github.com/unisat-wallet/extension/blob/5c58409b1066f7634910be67379a9cdeadf408b7/src/shared/constant/index.ts#L268-L290 |
| UniSat 地址类型 | P2WPKH、P2TR、P2SH-P2WPKH、P2PKH | https://github.com/unisat-wallet/extension/blob/5c58409b1066f7634910be67379a9cdeadf408b7/src/shared/constant/index.ts#L104-L150 （`ADDRESS_TYPES`） |
| MetaMask `eth_signTransaction` | **不支持**，provider 以 `errorCodes.rpc.methodNotSupported`（-32004）拒绝。只能用 `eth_sendTransaction` 让钱包签名并广播，Go 侧通过回执和交易字段核对 | MetaMask 官方 e2e 测试：https://github.com/MetaMask/metamask-extension/blob/ef286577f61c622a584211fa15dc8ad2eb2c11d1/test/e2e/tests/dapp-interactions/provider-api.spec.ts#L26-L50 |
| Phantom 选网络 | dApp 不能切换；用户需在 设置 → 开发者设置 → Testnet Mode 选 devnet | https://docs.phantom.com/developer-powertools/testnet-mode |
| Phantom 交易格式 | 支持 legacy 与 v0 | https://docs.phantom.com/developer-powertools/solana-versioned-transactions |
| Solana devnet 空投 | RPC `requestAirdrop` 已关闭，测试币需网页水龙头 | 2026-12-14 实测 `POST https://api.devnet.solana.com` `requestAirdrop` → HTTP 410，`{"code":410,"message":"The RPC faucet is closed on this cluster. Request test SOL at https://faucet.solana.com"}` |
| mempool.space signet API | `POST /tx` 广播、`GET /tx/{txid}/status` 回执可用 | 2026-12-14 实测：`GET https://mempool.space/signet/api/blocks/tip/height` → 200（高度 335134）；接口说明 https://mempool.space/signet/docs/api/rest |
| MetaMask 版本基线 | v13.61.0，2026-12-10 发布 | https://github.com/MetaMask/metamask-extension/releases/tag/v13.61.0 |
| Go 最低版本 1.26 | go-webauthn v0.18.2 的 go.mod 声明 `go 1.26.0` | https://github.com/go-webauthn/webauthn/blob/v0.18.2/go.mod |

## 平台（Passkey 与浏览器钱包）

平台表是 v1 验收目标，不是已核实结论；每个平台在 [passkey-drill.md](passkey-drill.md) 演练记录提交后才算覆盖。

| 平台 | 浏览器 | Passkey | 浏览器钱包 |
|---|---|---|---|
| macOS 15+ | Chrome 最新稳定版 | iCloud 钥匙串 / 安全密钥 | MetaMask、Phantom、UniSat |
| Windows 11 | Chrome 最新稳定版 | Windows Hello | MetaMask、Phantom、UniSat |
| iOS 18+ | Safari | iCloud 钥匙串 | 不在 v1 范围 |
| Android 14+ | Chrome | Google 密码管理器 | 不在 v1 范围 |

## Go 版本

Go ≥ 1.26（go-webauthn v0.18.2 的要求，证据见上表）。CI 使用最新稳定版。

## 测试币需求（真机验收用）

| 网络 | 数量 | 水龙头 |
|---|---|---|
| Sepolia ETH | 0.05 | https://cloud.google.com/application/web3/faucet/ethereum/sepolia |
| Solana devnet SOL | 1 | https://faucet.solana.com |
| signet BTC | 0.001 | https://signet.bc-2.jp |
