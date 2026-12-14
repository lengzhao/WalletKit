# Bitcoin / UniSat（signet）

包：[`chains/bitcoin`](../chains/bitcoin/bitcoin.go)；示例：[`examples/unisat`](../examples/unisat/main.go)。

## 范围

| 项 | 支持 | 说明 |
|---|---|---|
| 地址类型 | P2WPKH（BIP143）、P2TR key path（BIP341 / BIP86，无脚本树） | P2PKH、P2SH-P2WPKH、多签、tapscript 不在 v1 范围，`SigningBytes` 直接拒绝 |
| 网络 | `bitcoin.Signet`（v1 验收），另有 `Mainnet` / `Testnet` / `Regtest` | 链 ID 用 CAIP-2：`bip122:` + 创世块哈希前 32 位 |
| 交易格式 | PSBT（BIP174），每个输入必须带 `WitnessUtxo` 且属于该账户；P2WPKH 输入还必须带 `NonWitnessUtxo`（前序交易） | BIP143 的 sighash 只承诺本输入金额，仅凭 `WitnessUtxo` 可在两次批准间伪造金额、隐藏手续费（安全评审 BTC-1）；`NonWitnessUtxo` 必须与 `WitnessUtxo` 一致。`BuildTransfer` 要求 P2WPKH 的 `UTXO.PrevTx`，用 `Client.LoadPrevTxs` 获取并校验哈希 |
| sighash | P2WPKH 只用 `SIGHASH_ALL`，P2TR 只用 `SIGHASH_DEFAULT` | PSBT 指定其他类型时拒绝 |
| 广播与回执 | Esplora 兼容 REST（默认 `https://mempool.space/signet/api`） | `Client.UTXOs / Transaction / LoadPrevTxs / Fees / Broadcast / TxStatus / WaitConfirmed` |

## 签名字节

```
"walletkit/bitcoin/psbt/v1" | len|chainID | len|address | u32 输入数 | 每个输入: 类型(1=P2WPKH, 2=P2TR) + 32 字节 sighash
```

sighash 覆盖全部输出、本输入金额（P2TR 覆盖全部输入金额与脚本）、版本与 locktime，所以 passkey 授权（`sha256(签名字节)`）绑定的就是整笔交易。账户 `Key` 是 secp256k1 公钥；P2TR 时是 BIP86 内部公钥（即 UniSat `getPublicKey` 返回值），验签使用调整后的输出公钥。

## 三种签名来源

| 来源 | 用法 |
|---|---|
| 服务端密钥 | `walletkit.Sign(ctx, bitcoin.Adapter{ChainID: bitcoin.Signet}, account, packet, bitcoin.NewKeySigner(priv))`；需要用户确认时把签名器换成 `passkey.Guard(signer, auth)` |
| UniSat | 前端 `signPsbt(hex)` → 后端 `SignaturesFromPSBT(account, unsigned, signed)` → `Finalize`（内部验签，失败返回 `ErrInvalidProof`）→ 前端 `pushPsbt` 或后端 `Client.Broadcast` |
| 拒签 | 前端把钱包错误 `{code, message}` 交给 `bitcoin.WalletError`：UniSat 取消为 4001（源码 `src/background/service/notification.ts`，提交 5c58409）→ `ErrRejected` |

`SignaturesFromPSBT` 先比对钱包返回的 PSBT 与原始 PSBT 的 txid（钱包改了输入、输出、金额或 locktime 都会被拒），再取签名；验签始终使用服务端保存的原始 PSBT 中的金额，而不是钱包返回的。

## 测试

| 测试 | 覆盖 |
|---|---|
| `TestBIP143Vector` | BIP143 “Native P2WPKH” 示例：sighash 与签名 |
| `TestBIP341Vectors` | BIP341 `wallet-test-vectors.json`（bitcoin/bips e35a46ec）keyPathSpending 全部 7 个输入的 sighash 与签名；BIP86 tweak |
| `TestSignVerifyFinalize` | 两种地址类型签名后用 btcd 共识脚本引擎执行，并核对手续费 |
| `TestRejectsTampering` | 改输出金额/脚本、输入金额、locktime，错误签名者，缺签名，非规范编码 |
| `TestRejectsWrongNetworkAndAccount` | 错链、错网地址、地址与公钥不符、外部输入、非默认 sighash、缺 WitnessUtxo |
| `TestPasskeyGuard` | passkey 授权后篡改被拒、重放被拒 |
| `TestUniSatFlow`（examples/unisat） | 模拟钱包：取消→`rejected`、改输出→`invalid_proof`、错签名者、广播 txid 不一致、正常流程 |
| `TestSignetBroadcast` | **真实 signet**：构造→签名→广播→等待确认。设置 `WALLETKIT_BTC_SIGNET_WIF` 才运行 |

```sh
WALLETKIT_BTC_SIGNET_WIF=<WIF> WALLETKIT_BTC_SIGNET_TYPE=p2tr \
  go test -run TestSignetBroadcast -v -timeout 90m ./chains/bitcoin
```

默认把 1000 sat 转回自己，只消耗手续费。

## UniSat 真机演练（子任务 7 使用）

1. `go run ./examples/unisat`，Chrome 打开 http://localhost:8082 。
2. UniSat 选 Native SegWit 或 Taproot 账户，账户里有 signet 币。

| # | 操作 | 预期 |
|---|---|---|
| 1 | Connect | UniSat 弹窗切到 Bitcoin Signet 并授权；页面显示地址与公钥 |
| 2 | Send（收款留空 = 转给自己，1000 sat） | 日志显示 PSBT 摘要；UniSat 弹窗展示同样的收款与金额 |
| 3 | 在 UniSat 弹窗点取消 | 红色 `409 rejected: walletkit: request rejected` |
| 4 | 再次 Send 并确认 | 绿色 `Go verified every input signature`，随后 `pushPsbt → <txid>` 与 mempool.space 链接 |
| 5 | 等待 | 约 10 分钟后绿色 `confirmed in block N` |
| 6 | 切换到另一种地址类型的账户重复 2–5 | 同上 |

记录：UniSat 版本、Chrome 版本、地址类型、txid、区块高度、整段日志。
