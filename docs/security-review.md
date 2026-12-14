# 安全评审报告（v1.0.0 前）

- 日期：2026-12-14
- 评审对象：分支 `feat/keystore-security`。它合并了 PR #1（核心 + passkey）、#2（EVM）、#3（Solana）、#4（Bitcoin），并加入新的 `signer/keystore`。
- 方法：
  - 按模块做了独立的只读代码评审，范围是核心与 passkey、EVM、Solana、Bitcoin 四块。每条发现都要求给出具体失败场景，能写测试的都用临时测试验证过。
  - 修复后，每个中危及以上的问题都配了回归测试。
  - 工具：`go vet`、`staticcheck`、`govulncheck`、`go test -race`，以及 fuzz 冒烟。
- 严重度：
  - **严重**：无需用户参与即可盗取资金或私钥。
  - **高**：可绕过授权或接管账户。
  - **中**：需要特定条件才能造成资金或授权损失。
  - **低**：加固项，或仅影响示例。
  - **信息**：文档或设计说明。

## 结论

- 没有严重问题。
- 有 2 个高危，都在 passkey 的授权管理上，已修复。
- 有 5 个中危，已全部修复，见下表。
- 低危和信息项部分已修，其余列为已知限制，不阻塞 v1.0.0。
- `govulncheck` 没有可达漏洞。`staticcheck` 无告警。

## 发现汇总

| ID | 严重度 | 模块 | 问题 | 状态 | 回归测试 |
|---|---|---|---|---|---|
| P-1 | 高 | examples/passkey | 示例没有任何鉴权。任何能访问服务的人都可以先 `GET /api/state` 拿到凭据 ID，逐个 `POST /api/revoke`，在凭据清零后走首次注册路径，注册自己的 passkey 并授权转账。按文档用 TLS 隧道公开给手机访问时，这条路径完全暴露 | 已修复：撤销改为需要 passkey 授权（`purpose: "revoke"`）；POST 必须是 JSON 且来自配置的 origin，Host 必须匹配（防 CSRF 和 DNS rebinding）；增加服务器超时；仪式记录有保留期和上限 | `TestDrillOverHTTP`、`TestSameOrigin` |
| P-2 | 高 | passkey | `Service.Revoke` 不需要授权，而凭据为零时 `BeginRegistration` 不要求批准。只要拿到应用会话（被盗 cookie、XSS），就能撤销全部 passkey 再注册自己的，"添加 passkey 需管理授权"形同虚设 | 已修复：`Revoke(ctx, userID, credID, approval)` 需要有效 passkey 对 `RevokeIntent(userID, credID)` 的授权；不经 passkey 的撤销改名为 `RecoveryRevoke`，文档说明只能在带外身份核验后调用 | `TestManagementApprovals` |
| P-3 | 中 | passkey | `BeginRegistration` 按调用方传入的 `*User` 判断凭据数，传 `&User{ID: id}` 就能绕过批准。另外，在零凭据时打开的注册仪式，在用户注册首个 passkey 之后仍可完成 | 已修复：改为按 `userID` 从存储加载用户；`Pending.Approved` 记录是否已批准，`FinishRegistration` 发现期间已有凭据且未批准时拒绝 | `TestStaleFirstEnrollment` |
| P-4 | 中 | passkey | 注册批准可以无限复用：不是一次性，没有时效，批准它的 passkey 被撤销后仍然有效 | 已修复：`Authorization` 只能由 `FinishAuthorization` 签发；签发时封存字段摘要，使用时校验；在 TTL 内有效，只能用一次，复制品共享同一次使用权；批准者必须仍是有效凭据 | `TestManagementApprovals` |
| P-5 | 低 | passkey | 同一凭据的两个仪式并发完成时，签名计数器可能被写回较小的值，削弱克隆检测 | 已修复：`Store.UpdateCredential` 的约定改为不得降低计数；`MemStore` 已实现该约定 | `TestMemStoreCounterNeverDecreases` |
| P-6 | 信息 | passkey 文档 | iCloud、Google 等同步 passkey 的计数恒为 0，克隆检测对它们无效，原文档的说法过强 | 已修正 authorization.md | — |
| P-7 | 低 | passkey | `Authorization` 没有过期时间，可以手工构造；`Guard` 的"只签一次"只针对单个 Guard 实例 | 已修复（与 P-4 同一机制）：Guard 先校验载荷，再消耗授权 | `TestGuardRequiresIssuedAuthorization` |
| P-8 | 信息 | passkey | `take` 使用可注入的时钟，go-webauthn 使用墙钟，存在两套过期判断 | 接受：先执行的 `take` 判断更严格 | — |
| E-1 | 中 | chains/evm | `VerifySent` 不绑定请求。同一笔交易哈希可以完成多个相同的请求；请求创建之前就已上链的同参数交易也会通过 | 已修复：链上交易的 nonce 必须 ≥ 请求创建时的 pending nonce；同时核对 `tx.Hash()` 和回执中的 `TxHash`；文档说明调用方需记录已用哈希；MetaMask 示例加了原子的"已用哈希"集合 | `TestBroadcastAndReceipt`（older nonce）、`TestMetaMaskFlow/reused_transaction_hash` |
| E-2 | 低 | examples/metamask | 接受跨站 text/plain POST；`pending` 无上限；没有服务器超时 | 已修复：只接受 JSON（跨站请求必须先过 CORS 预检）；过期清理并设上限；设置 Read/Write/Idle 超时 | — |
| E-3 | 低 | evm / 示例 | RPC 的 HTTP 客户端没有超时；启动时用无超时的 ctx；回执和交易都没有核对哈希 | 已修复：30 秒客户端超时，启动 ctx 30 秒，并核对哈希 | — |
| E-4 | 低 | examples/metamask | `-rpc` 中的 URL 可能带 API key，会被写进日志、通过 `/api/config` 返回，并经 `wallet_addEthereumChain` 写入 MetaMask | 已知限制：请使用不含密钥的公共 RPC。v1.0 文档会注明 | — |
| E-5 | 信息 | evm | v∈{0,1} 和 v∈{27,28} 两种编码都接受；go-ethereum 的 apitypes 对数组长度较宽松 | 接受：不要用签名字节做去重键；类型化数据由服务端构造 | — |
| S-1 | 低 | chains/solana | `TextAdapter` 的"是否像交易"检查比运行时更严：零指令的 message 会被当作文本 | 已知限制：要利用它，公钥和 blockhash 都必须恰好是合法 UTF-8（约 1e-7 概率），而且 Phantom 自身会拒绝 | — |
| S-2 | 低 | examples/phantom | `pending` 无界，接受跨站 POST，状态查询可被当作 RPC 代理 | 已知限制（示例，只监听 localhost）。建议在 v1.0 前按 E-2 的方式加固 | — |
| S-3 | 低 | examples/phantom | 登录文本没有绑定域名和过期时间 | 已知限制：示例不建立会话；正式接入请使用 Sign-In With Solana 字段 | — |
| S-4 | 信息 | solana | 集群绑定依赖对 RPC 节点的信任 | 文档说明：RPC 属于可信组件 | — |
| S-5 | 信息 | solana | 判断"可安全重签"（`ErrExpired`）用的是 Confirmed 而非 Finalized | 已知限制：极端回滚下可能双花，v1.0 文档注明 | — |
| S-6 | 信息 | examples/phantom | 没有服务器超时和 CSP；钱包错误原样写进日志 | 已知限制（示例） | — |
| B-1 | 中 | chains/bitcoin | BIP143 的 sighash 只承诺本输入的金额。控制 PSBT 或 UTXO 来源的一方，可以在两次批准中分别谎报不同输入的金额，再把两次签名拼成一笔交易，隐藏手续费。实测在真实输入 110,000 sat 时，隐藏的手续费达到 51,000 sat | 已修复：P2WPKH 输入必须带 `NonWitnessUtxo`，并与 `WitnessUtxo` 一致；`UTXO.PrevTx` 与 `Client.Transaction/LoadPrevTxs` 会核对哈希；`BuildTransfer` 结束时自检；P2TR 不受影响（BIP341 承诺全部金额） | `TestP2WPKHRequiresPrevTx`、`TestClient` |
| B-2 | 低 | chains/bitcoin | 输出总额可能溢出 int64，从而绕过"输出 > 输入"的检查（共识层仍会拒绝这种交易） | 已修复：输入和输出总额都不得超过 MaxSatoshi | `TestOutputSumOverflow` |
| B-3 | 低 | examples/unisat | 费率直接取自浏览器 API，库里的上限是 10,000 sat/vB | 已修复（示例）：费率上限 100 sat/vB，最多使用 20 个 UTXO。库的上限保持不变，由调用方设置 | — |
| B-4 | 低 | examples/unisat | 没有 CSRF/Host 检查和服务器超时；`pending` 只按小时清理 | 部分修复（UTXO 数量上限）；其余为已知限制（示例，只监听 localhost） | — |
| B-5 | 信息 | examples/unisat | 示例由 UniSat `pushPsbt` 自行广播，Go 侧事后才核对 txid | 已知限制：正式接入应改用 `Finalize` + `Client.Broadcast` | — |
| B-6 | 信息 | docs | authorization.md 说 Bitcoin 绑定的是"PSBT 规范序列化"，实际绑定的是各输入的 sighash | 已修正 | — |
| B-7 | 信息 | chains/bitcoin | 较短的 txid 被补零后接受；UTXO 金额没有上限 | 已修复：txid 必须 64 位 hex，金额不超过 MaxSatoshi | — |
| B-8 | 信息 | chains/bitcoin | `WaitConfirmed(every<=0)` 会 panic | 已修复：默认 5 秒 | — |
| B-9 | 信息 | chains/bitcoin | `KeySigner` 会签任何格式正确的载荷 | 设计如此：请用 `passkey.Guard` 包装（文档已说明） | — |
| D-1 | 中 | 依赖 | Go 1.27.3 标准库有可达漏洞：GO-2026-6859、7038、7049、7051、7052（net/http、encoding/json）；otel/trace v1.46.0 有 GO-2026-6974 | 已修复：`go.mod` 固定 `toolchain go1.27.5`；otel 升级到 v1.47.0 | CI `govulncheck` |
| D-2 | 信息 | 依赖 | golang.org/x/crypto 中的 openpgp 有 GO-2026-5932 | 不可达（未导入 openpgp），等待 x/crypto 发布正式版本后升级 | — |
| K-1 | 信息 | signer/keystore | Go 无法保证擦除内存；会话密钥与密文在同一进程内 | 已知限制，见 keystore.md | — |

## 授权模型复核

文档 authorization.md 威胁表中的每一条都在代码中核对过：

- challenge 对每个字段加长度前缀，覆盖 rpID、userID、链、账户、载荷哈希、展示文案、nonce 和过期时间。
- 授权完成时按即将签名的 intent 重新计算 challenge。
- Pending 记录在互斥锁下原子消费。评审期间用临时测试验证过：8 个协程并发、50 轮，每轮恰好 1 次成功（`-race`）。
- origin 和 rpIdHash 都有校验，注册和授权都要求 UV，BackupEligible 被篡改会被拒绝。
- `walletkit.Sign` 只在本地验签通过后才返回签名，签名器拿到的是载荷副本。

本次新增的约束：

- 授权必须由服务签发，一次性，有时效，不可篡改。
- 管理操作（添加、撤销）同样必须有 passkey 授权。
- 恢复入口显式化为 `RecoveryRevoke`。

## 各链适配威胁模型复核

| 链 | 签名字节绑定 | 主要威胁与对策 | 残余风险 |
|---|---|---|---|
| EVM | EIP-1559 `0x02‖rlp(...)` 含 chainId；EIP-712 domain 必须声明并等于账户链；personal_sign 用 EIP-191 前缀 | 跨链重放（chainId 校验）、high-s 和错误的 v（拒绝）、替换交易（`VerifySent` 核对字段、nonce、哈希） | `eth_sendTransaction` 由钱包广播，被替换只能事后发现；RPC 需可信（E-4） |
| Solana | 规范序列化的 legacy/v0 message；严格解析（compact-u16 最小编码、无尾随字节、索引范围、重复 key） | 解析歧义（重编码必须逐字节相等）、签名槽位错位（唯一 signer index）、文本与交易混淆（TextAdapter） | 集群绑定依赖 RPC 与 blockhash（S-4）；S-1 |
| Bitcoin | 链、账户和每个输入的 sighash（BIP143/BIP341，固定 SIGHASH_ALL/DEFAULT） | 输入归属（脚本必须等于账户脚本）、金额伪造（B-1）、sighash 类型降级（拒绝）、脚本路径（不支持）、DER 严格且 low-S | 浏览器 API 提供的 UTXO 和费率（B-3） |
| 外部钱包 | 钱包展示并签名的内容 | 用 Adapter 独立重建字节并验签；拒签映射为 `ErrRejected` | 钱包 UI 与应用页面之间的一致性由钱包负责 |

## 工具结果（2026-12-14，go1.27.5）

| 工具 | 结果 |
|---|---|
| `go vet ./...` | 通过 |
| `staticcheck ./...`（2026.x） | 通过。修复了 4 处 SA1019：直接访问 `ecdsa.PrivateKey.D` 和 `PublicKey.X/Y` |
| `govulncheck ./...` | 0 个可达漏洞（修复前为 6 个，见 D-1） |
| `go test -race ./...` | 全部通过 |
| fuzz 冒烟 | `FuzzParse`、`FuzzOpen`（keystore）、`FuzzVerifySignature`（evm）、`FuzzParseTransaction`（solana）、`FuzzParsePayload`（bitcoin），各跑 15 秒，已加入 CI 的 `security` 任务 |
