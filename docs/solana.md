# Solana / Phantom

`chains/solana` 只依赖标准库，提供：

| 能力 | API |
|---|---|
| legacy / v0 message 编译、序列化、解析（含地址查找表） | `NewMessage`、`Message.Marshal`、`ParseMessage` |
| 交易序列化与 Ed25519 验签 | `NewTransaction`、`Transaction.SetSignature`、`Transaction.Verify`、`ParseTransaction` |
| 适配器（证明为 64 字节签名，可直接配 `ed25519mem`、`passkey.Guard`） | `Adapter{ChainID}`、`Adapter.VerifySigned`（核对外部钱包返回的整笔交易） |
| signMessage 验签（拒绝可解析为交易的文本） | `TextAdapter{ChainID}` |
| 钱包错误分类（4001 → `walletkit.ErrRejected`） | `WalletError(code, message)` |
| devnet RPC：集群核对、blockhash、广播、模拟、确认 | `Client.ChainID`、`LatestBlockhash`、`Send`、`Simulate`、`Status`、`WaitForConfirmation` |

## 编码依据

- 测试向量由 [github.com/gagliardetto/solana-go](https://github.com/gagliardetto/solana-go) v1.27.0 生成：`chains/solana/testdata/gen`（独立 module，WalletKit 本身不依赖 solana-go），结果在 `testdata/vectors.json`。覆盖 legacy 转账、多签名者/账户合并、v0 转账、v0 + 地址查找表，message 与签名后交易均逐字节一致。
- 账户排序与 Solana SDK 一致：付费者第一，其后可写签名者、只读签名者、可写非签名者、只读非签名者，组内按公钥字节排序。
- 解析严格：拒绝非最短 compact-u16、尾随字节、未知版本、只读付费者、越界索引、重复账户、空查找表、超过 1232 字节的交易。fuzz 测试保证"能解析的输入重新编码后不变"。
- 2026-12-14 对 `https://api.devnet.solana.com` 实测：legacy 与 v0 签名交易在 `simulateTransaction(sigVerify=true)` 中通过验签，未注资付费者只报 `InvalidAccountForFee`，未知 blockhash 报 `BlockhashNotFound`。

## 安全要点

- Solana message 不含链 ID，集群由 recent blockhash 绑定。`Account.ChainID` 必须与 `Adapter.ChainID` 一致，blockhash 必须取自 `Client.ChainID()` 与之相同的节点（示例启动时核对）。
- 外部钱包返回的交易必须与请求的 message 逐字节相同（`VerifySigned`），钱包增删指令、改 blockhash、改版本都会以 `ErrInvalidProof` 拒绝。
- `Client.Send` 只发送所有签名都有效的交易；`WaitForConfirmation` 区分链上失败（`*TxError`，已扣手续费）和 blockhash 过期（`ErrExpired`，可安全重建重签）。
- 与 passkey 组合：`passkey.Intent.Payload` 用 `Adapter.SigningBytes` 的结果，签名器用 `passkey.Guard` 包装，见 `TestPasskeyGuard`。

## 集成测试（devnet）

默认跳过，凭环境变量启用：

```sh
# 不需要测试币：模拟 legacy / v0 签名交易
WALLETKIT_SOLANA_DEVNET=1 go test -v -run Devnet ./chains/solana

# 需要已注资账户：各发一笔 1000 lamports 自转账并等待 confirmed（每笔手续费 5000 lamports）
WALLETKIT_SOLANA_DEVNET_KEY=<base58 64 字节私钥或 solana-keygen JSON 数组> go test -v -run Devnet ./chains/solana
```

`WALLETKIT_SOLANA_RPC` 可替换节点地址；非 devnet 节点会被拒绝。devnet RPC 空投已关闭（HTTP 410），测试币用 <https://faucet.solana.com>。

## Phantom 示例

```sh
go run ./examples/phantom   # http://localhost:8081
```

页面不依赖任何 JS 库，通过 Wallet Standard 发现 Phantom，调用 `standard:connect`、`solana:signMessage`、`solana:signTransaction`（不使用 signAndSend）。Go 侧构造交易、核对钱包返回、广播并查询确认。

### 真机验收步骤（子任务 7）

1. Phantom → 设置 → 开发者设置 → 打开 Testnet Mode，选 Solana Devnet；账户在 faucet 领取 devnet SOL。记录 Phantom 版本与浏览器版本。
2. `go run ./examples/phantom`，打开页面，点 Connect，确认日志出现地址。
3. 点 signMessage → 在 Phantom 确认 → 日志显示 `server verified`。再点一次并在 Phantom 拒绝 → 日志显示 `user rejected (409)`。
4. 选 legacy，点 signTransaction and broadcast → Phantom 确认 → 日志出现签名和 explorer 链接，随后 `confirmed in slot …`。
5. 选 v0 重复第 4 步。
6. 再发起一次并在 Phantom 拒绝 → `user rejected (409)`，服务端日志 `rejected (409)`，无广播。
7. 保存页面日志、服务端日志和 explorer 链接作为证据。
