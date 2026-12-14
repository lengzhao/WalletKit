# 兼容矩阵（v1.0.0 候选）

范围由负责人于 2026-12-14 确认（方案 A）。下表“状态”列只有在附上真机证据后才改为“已验证”。

## 链与钱包

| 链 | 测试网 | 钱包 | 钱包版本基线 | 接入方式 | 状态 |
|---|---|---|---|---|---|
| Bitcoin | signet | UniSat | 1.7.x（Chrome 商店版本以验收时为准） | `window.unisat`：`switchChain('BITCOIN_SIGNET')`、`getPublicKey`、`signPsbt`、`pushPsbt`；广播回执用 mempool.space signet API | 待开发 |
| Ethereum | Sepolia | MetaMask | 13.61.0 (2026-12-10) | EIP-6963 发现；`eth_requestAccounts`、`wallet_switchEthereumChain`、`eth_sendTransaction`、`personal_sign`、`eth_signTypedData_v4` | 待开发 |
| Solana | devnet | Phantom | 验收时记录 | `window.phantom.solana` / Wallet Standard；`signTransaction` 后由 Go 侧经 devnet RPC 广播 | 待开发 |
| 任意 | — | Passkey | 见平台表 | `passkey` 包 + `examples/passkey` | 代码与自动化测试完成，待真机 |

## 已核实的限制（2026-12-14）

| 项 | 结论 | 证据 |
|---|---|---|
| UniSat 是否支持 signet | 支持，`BITCOIN_SIGNET` 为正式链（testnet4 标注 Beta） | https://docs.unisat.io/dev/unisat-developer-center/unisat-wallet/supported-chains ；https://github.com/unisat-wallet/extension/blob/master/src/shared/constant/index.ts |
| UniSat 地址类型 | P2WPKH、P2TR、P2SH-P2WPKH、P2PKH | 同上 constant/index.ts |
| MetaMask `eth_signTransaction` | **不支持**（4200）。只能用 `eth_sendTransaction` 让钱包签名并广播，Go 侧通过回执和交易字段核对 | https://github.com/MetaMask/metamask-extension/blob/main/test/e2e/tests/dapp-interactions/provider-api.spec.ts |
| Phantom 选网络 | dApp 不能切换；用户需在 设置 → 开发者设置 → Testnet Mode 选 devnet | https://docs.phantom.com/developer-powertools/testnet-mode |
| Phantom 交易格式 | 支持 legacy 与 v0 | https://docs.phantom.com/developer-powertools/solana-versioned-transactions |
| Solana devnet 空投 | RPC `requestAirdrop` 已关闭（410），测试币需网页水龙头 | 2026-12-14 实测 api.devnet.solana.com |
| mempool.space signet API | `POST /tx` 广播、`GET /tx/{txid}/status` 回执可用 | 2026-12-14 实测 https://mempool.space/signet/api |

## 平台（Passkey 与浏览器钱包）

| 平台 | 浏览器 | Passkey | 浏览器钱包 |
|---|---|---|---|
| macOS 15+ | Chrome 最新稳定版 | iCloud 钥匙串 / 安全密钥 | MetaMask、Phantom、UniSat |
| Windows 11 | Chrome 最新稳定版 | Windows Hello | MetaMask、Phantom、UniSat |
| iOS 18+ | Safari | iCloud 钥匙串 | 不在 v1 范围 |
| Android 14+ | Chrome | Google 密码管理器 | 不在 v1 范围 |

## Go 版本

Go ≥ 1.26（go-webauthn v0.18.2 的要求）。CI 使用最新稳定版。

## 测试币需求（真机验收用）

| 网络 | 数量 | 水龙头 |
|---|---|---|
| Sepolia ETH | 0.05 | https://cloud.google.com/application/web3/faucet/ethereum/sepolia |
| Solana devnet SOL | 1 | https://faucet.solana.com |
| signet BTC | 0.001 | https://signet.bc-2.jp |
