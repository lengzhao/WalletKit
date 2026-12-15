# GoChainKit 集成（账户 v3）

`chains/gochainkit` 是独立 Go 模块（`github.com/lengzhao/WalletKit/chains/gochainkit`），用 WalletKit 的 `Sign` 流程签 GoChainKit 分片平台的账户 v3 交易。对齐 GoChainKit `docs/sharding/wallet.md`（分片 07）。

## 复用而不重写

| 内容 | 来源 |
|---|---|
| 交易类型与规范编码 | GoChainKit `model/account.Transaction`（`SigningPayload`，`json.Marshal`） |
| 签名域 | `account.Domain(ShardChainID)` = `{Chain, "account/tx", "3"}` |
| 交易 ID | `account.Wrap(tx, chain)`：`sha256("gochainkit/account/tx/v3\0" ‖ chain ‖ JSON)` |
| 密钥与签名 | GoChainKit `keystore`（加密文件 / 内存）+ `keystore/signer`，私钥不出 GoChainKit 签名器 |
| 本地验签 | `keystore/ed25519.Verifier`，与节点同一实现 |
| 回执格式 | `account.TransferReceipt`、`account.DecodeReceipt`、`cap/shard.DecodeEnvelope` |

## 依赖方向

```
WalletKit 核心 + passkey  ◀──  chains/gochainkit（独立 go.mod） ──▶  GoChainKit
```

- WalletKit 根模块不依赖 GoChainKit：`go list -m all` 在根目录不含 GoChainKit。
- GoChainKit 不导入 WalletKit。
- 只有需要 GoChainKit 的应用才引入此模块。模块内 `replace github.com/lengzhao/WalletKit => ../..` 只在本仓库开发时生效；外部使用时按 `require` 的版本解析。

## 用法

```go
gw := &gochainkit.Gateway{Base: "http://127.0.0.1:47999"}
p, _ := gw.Platform(ctx)                       // 各片 ShardChainID 与费表
ks, _ := kssigner.New(kssigner.Config{KeyID: "account-000"}, kssigner.Deps{Store: encryptedStore})
acct, _ := p.KeystoreAccount(ctx, ks)           // 同一地址在每条链上各有独立账户
signer := gochainkit.KeystoreSigner{S: ks}

tx := gochainkit.Tx{Kind: account.KindTransfer, Shard: account.ShardID(1), Nonce: n + 1, To: to, Amount: 100}
tx.Fee, _ = p.Quote(tx)                         // 按执行链报价
signed, err := gochainkit.Sign(ctx, p, acct, tx, signer)          // 可换成 passkey.Guard(signer, auth)
adm, err := gw.Submit(ctx, signed)              // 网关按签名中的 Shard 路由，节点解码并验签
receipt, err := gw.Wait(ctx, signed)            // 等确认，并用 CheckReceipt 核对回执属于这笔交易
```

签名前拒绝（不调用签名器）：缺少 `Shard`、片号或目的片超出平台、目的片等于执行片、费用低于执行链报价、nonce 为 0、账户不属于该平台、地址与公钥不符、交易公钥不是账户公钥。

`KeystoreSigner` 只签账户 v3 的签名信封（`Purpose = "account/tx"`、`Version = "3"`），不会被用来签共识投票等其他域。

## 授权与链上签名

| | 谁 | 签什么 |
|---|---|---|
| 链上签名（必需） | GoChainKit 账户密钥 `ed25519/gck-domain-v1`，在 GoChainKit keystore 内 | 执行链域下的规范交易 JSON，节点验签 |
| 授权（可选） | 用户 passkey（WebAuthn，UV） | `Adapter.SigningBytes`：信封 = 前缀 ‖ 执行链 ID ‖ 用途 ‖ 版本 ‖ 规范交易，覆盖片号、目的片、费用、nonce、金额 |

`passkey.Guard(KeystoreSigner, auth)` 只在信封与批准内容一致时才调用 keystore，且以 Store 为准只能用一次。批准后改片号、费用或 nonce 返回 `ErrUnauthorized`，keystore 不会被调用。不用 passkey 时直接传 `KeystoreSigner`。

## 回执核对

`CheckReceipt` / `Gateway.Wait` 要求回执与交易 ID 和执行片一致，并且有区块：

- 链内转账：`TransferReceipt`；
- 跨片转账：回执携带首跳信封，核对 `Origin` = 执行片、`OriginTx` = 交易 ID、`Dst` = 目的片，以及付款方、收款方和金额。它只证明源链扣款并发出了消息，**不证明目的链到账**；到账与终局见下文的跨片查询。
- 合约：`account.Receipt`。

## 测试

```sh
cd chains/gochainkit && go test -race ./...    # 单元：节点引擎验签、篡改、签名前拒绝、回执、passkey
scripts/gochainkit-e2e.sh                       # 真实节点：克隆 go.mod 锁定的 GoChainKit，起 2 片 × 1 节点 + 网关
```

| 测试 | 覆盖 |
|---|---|
| `TestNodeVerifiesExplicitShardTransaction` | 用 GoChainKit keystore 签 shard 1 转账和 0→1 跨片；执行片的 `account.Engine.DecodeTransaction` 接受，交易 ID 一致；另一片返回 `WrongShardError{Expected}` |
| `TestNodeRejectsTampering` | 签名后改 / 删 `Shard`，改 / 删 `DstShard`，改 `Fee`（升或降）、`Nonce`、`Amount`，节点均拒绝；用他链 ID 签名，节点和 Adapter 都拒绝 |
| `TestRejectedBeforeSigning` | 10 种非法请求在签名器被调用前失败 |
| `TestKeystoreSignerScope` | 原始字节、其他用途的域、带尾随字节的信封都被拒签 |
| `TestCheckReceipt`、`TestCheckCrossShardReceipt` | 回执属于其他交易、其他片、无区块、类型不符，或信封的来源、交易、目的、金额、收款方不符时拒绝 |
| `TestOptionalPasskeyAuthorization` | passkey 批准后改片号、费用、nonce 被拒；批准的交易签一次且节点接受；第二次使用和过期被拒；不用 passkey 也能签 |
| `TestLiveNetwork`（e2e 脚本） | 见下 |

### 实测记录（2026-12-14，本机，GoChainKit 3e05f53，2 片 × 1 节点，费表：片 0 为 1/3，片 1 为 2/5）

`scripts/gochainkit-e2e.sh` 一次通过，证据为 19 条（`evidence.jsonl`）：

| 步骤 | 结果 |
|---|---|
| shard 1 转账 100，keystore 签名 | 确认并取得回执（`transfer: true`）；片 1 余额 1000000000000 → 999999999898（100 + 费用 2），nonce 1；片 0 不变 |
| 同一笔重复提交 | 不重复执行，nonce 不变 |
| 每笔提交前，先提交改过 `Shard` / `Fee` / `Nonce` / `Amount` 的副本 | 节点都返回 HTTP 400 `invalid_input`（3 笔 × 4 项） |
| passkey 批准 shard 0 转账 70，再试用于 shard 1 | `ErrUnauthorized`，keystore 未被调用 |
| passkey 批准的 shard 0 转账 | 确认并取得回执；片 0 余额 −71（费用 1）；再用一次同一批准返回 `ErrUnauthorized` |
| 0→1 跨片 30 | 片 0 确认，回执信封与交易绑定；片 0 余额 −33（费用 3），nonce +1；目的链到账不判定 |

CI 的 `gochainkit` 任务进入嵌套模块运行 `go vet` 和 `go test -race`，再跑同一个 e2e 脚本，并把证据作为 artifact 上传。

## 跨片到账与终局查询（G3，依赖 GoChainKit S6）

`Gateway.Transfer(ctx, origin, tx)` 单次读取网关的 `GET /v1/transfers/{origin}/{tx}`（GoChainKit S6，#59）。`Gateway.TransferOf(ctx, p, signed)` 从签名字节解出源片，并在该链上用 `account.Wrap` 重算交易 ID，确认与 `signed.ID` 一致后再查询；查到的不是 unknown 时，还核对目的片和金额。

返回的是网关的原始视图 `TransferStatus`。每一跳 `TransferHop` 给出计划槽 `slot`，以及处理块 `block` / `height` / `actualSlot` / `final`，另外附上作答快照 `at`。处理块和快照分开展示：链头前进只改变 `at`；重组则会替换 `block`。

| 网关 `status` | 含义 | 本模块的核对（不满足即报错，不返回状态） |
|---|---|---|
| `unknown` | 源片规范链上没有发出记录（尚未包含、已回滚，或交易 ID 与源片不配） | 首跳无记录、无读取错误 |
| `in_flight` | 已核验的前缀；首跳已核验即"源片已包含" | 至少一跳已核验，未全部核验，无冲突、无读取错误 |
| `incomplete` | 某跳读不到或记录冲突（常见于重组期间或片不可达） | 至少一跳有 `conflict` 或 `error` |
| `credited` | 每跳都已核验，目的片已到账 | 全部核验，路线从源片到目的片，至少两跳 |
| `credited` + `final: true` | 已到账，且每跳的处理块都已终局 | 每一跳 `final` 都为真；未全部终局时报 `final` 的响应会被拒绝 |

按 #59 的协议，还要核对路线和每一个已核验的跳，避免在缺少目的片到账记录时报到账或终局：

- **路线**：源片发出未核验时，视图只能有源片一跳。核验之后，各跳必须正好是 `shardcap.Path(origin, dst)` 的树路径，目的片不等于源片；计划槽按 `slot_0 + i×K` 排列，K 对所有跳相同且大于 0。
- **角色**：已核验的跳，首跳必须是 `sent`，中继必须是 `forwarded`，末跳必须是 `credited`。因此，末跳只记了 `forwarded` 或缺少角色时，即使各跳的块和终局标记都齐全，也不算到账，更不算终局。
- **时隙**：已核验的跳，实际处理槽 `actualSlot` 必须等于计划槽 `slot`。
- **无记录的跳**：不得带角色、块或终局标记。

此外，以下响应也会被拒绝：源片或交易 ID 与请求不符；路线不从源片开始；已核验的跳没有处理块，或带有冲突；在一跳无记录之后又出现已核验的跳；有记录但既未核验也无冲突；状态值无法识别（例如把节点自身的记录当成网关视图）。

其他行为：

- **不支持的接口**：网关是 S6 之前的版本时，路由会返回纯文本 404，此时报 `ErrNoTransferQuery`，不给任何状态。S6 网关自身的 JSON 错误（400、404、502 等）以 `*APIError` 返回。
- **超时**：查询遵从调用方的 `ctx` 截止时间，以及 HTTP 客户端的超时（默认 30 s）。
- **重组与重放**：每次查询都反映各片当前的规范状态。源块被替换后，旧的到账不会再出现（变为 `unknown`）；在新分支上重放后，以新的处理块重新报告。

### 对接边界

- 本模块只做**单次**查询和核对，不判定阶段，也不做撤销或重新到账的判定，更不负责等待。持续跟踪（included / arrived / final 阶段、`revoked` / `recredited`、等待预算）由 GoChainKit 钱包的跟踪器（分片 07，#60）负责。上游把跟踪器抽成可导入的包之后，本模块直接复用，不另写一份。
- 只通过 HTTP 读取，不新增 Go 依赖。go.mod 仍固定 GoChainKit 3e05f53；接口要求是**包含 S6 第二阶段（#59）的 GoChainKit main**。

### 测试

| 测试 | 覆盖 |
|---|---|
| `TestTransferStatuses` | unknown、仅源片包含、多跳在途、读不到、冲突、读取错误之后的跳仍可核验、多跳到账未终局、多跳终局、邻片终局；逐跳证据原样返回 |
| `TestTransferRejectsMismatch` | 33 种不符的响应，每种按预期原因被拒绝：角色错位或缺失（末跳 forwarded / 空 / sent，中继 credited / 空，首跳 forwarded / 空，在途时中继记成 credited，邻片末跳 forwarded）；时隙不一致（末跳或首跳实际槽不等于计划、计划不等距、首跳之后的计划槽不晚于发出）；路线错（跳过中继、走错中继、目的片不符、目的片等于源片、未核验发出却带路线）；其余与请求或逐跳证据不符的情况；节点记录冒充网关视图；交易 ID 大小写 |
| `TestTransferEndpointErrors` | 纯文本 404 报 `ErrNoTransferQuery`；JSON 404、502、400 报 `APIError`；非法 ID 不发请求；`ctx` 截止时间生效 |
| `TestTransferFollowsReorg` | 在途 → 到账(A1,B1,C1) → 源块被替换后为 unknown → 仅目的片回滚后在途 → 到账(A2,B2,C2) → 终局；旧到账带冲突跳时被拒绝 |
| `TestTransferOf` | 按签名字节重算的交易 ID 和源片查询；金额或目的片不符时拒绝；ID 不属于签名字节、改过片号标签、链内转账、乱码、其他平台，都在发请求前拒绝 |
| `TestLiveNetwork` 第 4 步 | 跨片转账后用 `TransferOf` 查询。在 S6 之前的网关上记录 `ErrNoTransferQuery`；设置 `WALLETKIT_GCK_S6=1` 时要求接口存在，等到 `credited` 且 `final`，并核对同一 ID 换到其他源片时为 `unknown` |

### 实测（2026-12-15，本机）

- **固定版本 3e05f53**：`scripts/gochainkit-e2e.sh` 通过，共 20 条证据，最后一条为 `transfer query unsupported (pre-S6 gateway)`。
- **S6 草稿 #59 ab135d7（接口预检，不算验收）**：`GOCHAINKIT_SRC=<ab135d7 的克隆> WALLETKIT_GCK_S6=1`。该草稿的基线上 `init` 还没有 `--fee` 参数，所以用去掉费率参数的脚本副本运行，费表为 0。2 片 × 1 节点，邻片 0→1 金额 30，共 23 条证据：
  - `in_flight`：首跳块 c55cd0d2…，未终局；
  - `credited`：目的片块 8fc74535…，未终局；
  - `credited`，`final: true`：两跳都已终局；
  - 同一 ID 换到源片 1 查询：`unknown`。

S6 正式合入 main 后，还要完成以下核验：把 go.mod 升级到该版本，用真实节点跑多跳、重组撤销与重放（含 CI 和逐跳证据）。之后本模块才能宣称跨片终局已通过验收。模拟测试不能代替实网验收。
