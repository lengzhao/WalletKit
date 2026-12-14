# EVM 与 MetaMask（Sepolia）

包 `chains/evm`，依赖 go-ethereum v1.17.11（RLP、交易类型、secp256k1、EIP-712 编码）。

## 签名字节

所有 Adapter 返回 keccak-256 的**原像**，签名者自行做 keccak 后签名；这样 passkey `Intent.Payload` 绑定的就是协议原文。

| Adapter | 类型 T | 签名字节 | 链绑定 |
|---|---|---|---|
| `TxAdapter` | `*types.DynamicFeeTx` | `0x02 ‖ rlp([chainId, nonce, tip, feeCap, gas, to, value, data, accessList])` | `tx.ChainID` 必须等于账户链 |
| `TypedDataAdapter` | `apitypes.TypedData` | `0x19 0x01 ‖ domainSeparator ‖ hashStruct(message)` | `domain.chainId` 必填且等于账户链 |
| `PersonalAdapter` | `[]byte` | `"\x19Ethereum Signed Message:\n" ‖ len ‖ msg` | 格式本身无链 ID，需写进消息文本（示例写入链、账户、nonce、过期时间） |

账户 `evm.Account = walletkit.Account[common.Address]`，`ChainID` 用 CAIP-2（`eip155:11155111`），`Address` 必须与 `Key` 相同。

验签：签名 65 字节 `r ‖ s ‖ v`，`v` 接受 0/1 或 27/28（钱包返回后者），拒绝 high-s，恢复出的地址必须等于账户。

## 广播与回执

| 函数 | 作用 |
|---|---|
| `Prepare` | 用 pending nonce、建议小费、`maxFeePerGas = 2·baseFee + tip`、估算 gas 构造交易 |
| `Broadcast` | 核对 RPC 链 ID → 验签 → 组装 → `eth_sendRawTransaction` |
| `WaitReceipt` | 轮询回执；执行失败返回回执和 `ErrReverted` |
| `VerifySent` | 外部钱包自己签名并广播后，核对链上交易的哈希、发送者、链、收款人、金额、calldata、access list，且 nonce ≥ 请求创建时的 pending nonce（费用由钱包决定，不比较）。函数无状态：同一笔付款可满足两个相同请求，记账方必须自行记录已用哈希（示例已实现） |

`Backend` 是 `*ethclient.Client` 的子集；测试用 go-ethereum `ethclient/simulated` 内存链，CI 不需要网络。

## MetaMask

MetaMask **不支持** `eth_signTransaction`（-32004，见 [compatibility.md](compatibility.md)），因此：

- 交易：`eth_sendTransaction` 由钱包签名并广播，服务端用 `VerifySent` + `WaitReceipt` 核对。发现被替换只能事后告警，不能阻止。
- 消息：`personal_sign`、`eth_signTypedData_v4` 返回签名，服务端用 Adapter 验签。`evm.TypedDataJSON` 生成 v4 参数。
- 错误：浏览器把 `{code, message}` 交给 `evm.WalletError`；4001 → `walletkit.ErrRejected`，4100 → `walletkit.ErrUnauthorized`。

## 与 Passkey 组合

托管密钥路径：`passkey.Intent{Payload: TxAdapter.SigningBytes(...)}` → 用户 passkey 批准 → `passkey.Guard(evm.KeySigner, auth)` 只签这一笔、只签一次。见 `chains/evm/evm_test.go` 的 `TestPasskeyAuthorizedTx`。外部钱包路径不经过 passkey（钱包自己确认）。

`evm.KeySigner` 是内存密钥，仅用于测试与示例；生产密钥库在子任务 6 交付。

## 测试

| 测试 | 内容 |
|---|---|
| `TestTxMatchesGoEthereum` | 签名哈希与 go-ethereum London signer 一致，签名后 go-ethereum 能解码并恢复发送者 |
| `TestTypedDataOfficialVector` | EIP-712 官方 Mail 示例：domain separator、struct hash、digest、官方签名 (v=28) 全部一致 |
| `TestPersonalSignVector` | `"Hello World"` 哈希等于 go-ethereum `TestTextHash` 向量 |
| `Test*Rejections` | 篡改金额/收款人/data/nonce/费用/gas/access list、错误链 ID、错误签名者、high-s、错误 v、长度、非法账户 |
| `TestBroadcastAndReceipt` 等 | 内存链上广播、回执、回滚、超时、`VerifySent` 替换检测 |
| `TestSepolia` | 真实 Sepolia：0 ETH 自转账并等待回执，设置 `WALLETKIT_SEPOLIA_RPC`、`WALLETKIT_SEPOLIA_KEY` 后运行 |
| `examples/metamask` `TestMetaMaskFlow` | 模拟钱包走完整 HTTP 流程：发送、替换交易、两种签名、错误签名者、4001、重放 |

```sh
WALLETKIT_SEPOLIA_RPC=https://sepolia.drpc.org WALLETKIT_SEPOLIA_KEY=<64位hex私钥> \
  go test -run TestSepolia -v ./chains/evm
```

## 真机演练（子任务 7）

```sh
go run ./examples/metamask            # http://localhost:8081，默认 RPC https://sepolia.drpc.org
go run ./examples/metamask -rpc <URL> # 自备 RPC
```

1. Chrome + MetaMask 打开 http://localhost:8081，页面列出 EIP-6963 钱包，点 Connect MetaMask → 授权账户。
2. 若不在 Sepolia，页面调用 `wallet_switchEthereumChain`，在钱包确认切换。
3. Send：To 留空（自转）、Value `0` 或 `0.0001` → 钱包确认 → 日志显示 `success in block N` 与 Etherscan 链接。
4. personal_sign、eth_signTypedData_v4 → 日志显示 `signature verified`。
5. 任一操作在钱包点“拒绝”→ 日志显示 `rejected: wallet error 4001 …`。

记录：MetaMask 版本、浏览器版本、交易哈希、截图。

注：2026-12-14 本机网络到 `ethereum-sepolia-rpc.publicnode.com` 连接被重置，`sepolia.drpc.org` 与 `1rpc.io/sepolia` 可用。
