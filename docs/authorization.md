# Passkey 授权与链上签名

## 为什么 Passkey 不能直接做链签名

WebAuthn 认证器签的是 `authenticatorData || SHA-256(clientDataJSON)`，算法通常为 P-256 (ES256)，部分为 Ed25519。

- Bitcoin、EVM 账户要求 secp256k1 对交易哈希的签名。
- Solana 账户要求 Ed25519 对原始 message 的签名，而 WebAuthn 的签名输入多了认证器数据和 clientData，链上无法验证。

所以 WalletKit 采用 **Passkey 授权 + 密钥库最终签名**：Passkey 证明"这个用户批准了这笔确切的交易"，然后由受保护的链密钥签名。

## 各链关系

| 链 | 授权者 | 最终签名者 | 绑定对象 | 说明 |
|---|---|---|---|---|
| EVM | 用户 passkey（WebAuthn 断言，UV） | 密钥库 secp256k1，经 `Guard` 包装 | EIP-1559 签名哈希的原始字节 (`0x02 ‖ rlp(...)`)，连同链 ID、账户、展示文案、nonce、过期时间进 challenge | 合约钱包 (ERC-4337 + P-256 验证器) 可让 passkey 直接上链，不在 v1 范围 |
| Solana | 用户 passkey（WebAuthn 断言，UV） | 密钥库 Ed25519，经 `Guard` 包装 | 序列化 message（legacy 或 v0），其余字段同上 | secp256r1 预编译程序可用于自定义程序，不在 v1 范围 |
| Bitcoin | 用户 passkey（WebAuthn 断言，UV） | 密钥库 secp256k1 (ECDSA/Schnorr)，经 `Guard` 包装 | 未签名 PSBT 的规范序列化，其余字段同上 | 无 P-256 脚本支持 |
| 外部钱包 (MetaMask/Phantom/UniSat) | 用户在钱包弹窗中确认（钱包自身的解锁与确认） | 钱包自身（私钥不出钱包） | 钱包展示并签名的交易/消息本身；不经过 passkey。WalletKit 用 Adapter 独立重建签名字节并验签，MetaMask 走 `eth_sendTransaction` 时改为核对回执中的交易字段 | 拒签映射为 `ErrRejected` |

## 绑定方式

`challenge = SHA-256(len‖"walletkit/passkey/authorize/v1" ‖ len‖rpID ‖ len‖userID ‖ len‖chainID ‖ len‖account ‖ len‖SHA-256(payload) ‖ len‖summary ‖ len‖nonce ‖ expiresUnix)`

- `nonce` 16 字节随机数、`expires` 默认 2 分钟，只保存在服务端的 Pending 记录里。
- `FinishAuthorization` 不读取存储的 challenge，而是用**即将签名的** intent 重新计算，所以任何字段被改动，clientData 中的 challenge 都对不上。
- Pending 记录由 `TakePending` 原子删除，同一仪式只能完成一次。
- `Authorization` 只能由 `FinishAuthorization` 签发：签发时在 Store 写入一条一次性 grant 记录（过期时间 = TTL，默认 2 分钟），并在对象内封存字段摘要。字段被改动、自行构造、过期或已用都会被拒绝。
- 授权的“已用”状态**以 Store 为准**：使用时 `TakePending` 原子删除 grant 记录。因此同一授权（含复制品）无论包进多少个 `Guard`、并发调用还是跨进程共享同一 Store，都只能成功一次。先做本地校验（摘要、载荷哈希），失败不会消耗授权。
- `Guard(signer, auth)` 只允许签 `SHA-256(payload) == auth.PayloadHash` 的字节，并消耗该授权。
- 管理操作同样需要授权：添加 passkey 需 `RegistrationIntent`，撤销需 `RevokeIntent(userID, credentialID)`，批准者必须是当前有效的 passkey。`RecoveryRevoke` 是不需要 passkey 的显式恢复入口，只能在带外身份核验后调用。
- 注册以 Store 为准原子校验：`Store.AddCredential(ctx, userID, cred, approver)` 在同一事务里检查前提——`approver == nil`（首次注册）时账户必须没有有效 passkey，否则 `approver` 必须仍然有效；不满足返回 `ErrConflict`，对外为 `ErrUnauthorized`。所以并发首次注册只有一个成功；批准者在注册完成前被撤销，注册失败。

## 威胁与对策

| 威胁 | 对策 | 自动化测试 |
|---|---|---|
| 批准后篡改金额/收款人/链/展示文案 | challenge 重算 | `TestRejections/tampered_*`、HTTP 演练 tamper |
| 重放同一断言 | Pending 单次消费 + 新仪式新 nonce | `replayed_ceremony`、`assertion_replayed_into_new_ceremony` |
| 钓鱼站点 / 错误来源 | origin 白名单、rpIdHash | `wrong_origin`、`wrong_rp_id` |
| 无用户验证 | 注册和授权都要求 UV | `no_user_verification`、`TestRegistrationRequiresUV` |
| 克隆认证器 | signCount 非零且不增则拒绝；存储不允许计数回退。iCloud/Google 等同步 passkey 的计数恒为 0，对它们无效 | `cloned_authenticator`、`TestMemStoreCounterNeverDecreases` |
| 丢失设备 | 撤销 + 备用 passkey | `revoked`、`TestBackupPasskeyRecovery` |
| 用授权直接添加攻击者 passkey | 已有 passkey 时添加新 passkey 需专用管理授权，交易授权不可复用；管理授权一次性、限时、须来自有效 passkey | `TestBackupPasskeyRecovery`、`TestManagementApprovals`、`TestApprovalConcurrentAndRevokedApprover` |
| 并发首次注册 / 期间有人注册后完成旧的首次注册 | Store 在 `AddCredential` 内原子校验前提 | `TestConcurrentFirstEnrollment`、`TestStaleFirstEnrollment` |
| 仅凭应用会话撤销全部 passkey 后注册自己的 | 撤销需 `RevokeIntent` 的 passkey 授权 | `TestManagementApprovals`、示例 `TestDrillOverHTTP` |
| 伪造或篡改 `Authorization` | 签发时封存字段摘要，使用时校验 | `TestGuardRequiresIssuedAuthorization`、`TestManagementApprovals` |
| 同一授权多 Guard / 并发 / 复制后重复签名 | Store grant 记录原子消费 | `TestGuardConcurrentSingleUse`、`TestGuardRequiresIssuedAuthorization` |
| 授权后签另一笔交易 | Guard 校验载荷哈希、单次使用 | `TestAuthorizeThenSign` |

| 页面展示与交易不符（SPC） | 展示字段进 challenge，`clientDataJSON.payment` 与重建的 intent 逐字比对 | `TestPaymentConfirmationRejections`、`TestSPCApprovesAccountV3Transfer` |
| 用普通断言替代 SPC（降级） | SPC 仪式只接受 `payment.get`；普通仪式只接受 `webauthn.get` | `TestPaymentConfirmationRejections`、`scripts/spc-e2e.sh` |

## SPC 原生确认

普通 passkey 弹窗不显示交易明细。`BeginPaymentConfirmation` 改由浏览器原生对话框展示收款方、金额与支付工具，展示内容写入 `clientDataJSON` 并被签名，服务端逐字比对。challenge 在上式末尾追加展示字段（`spc/v1`、payeeName、payeeOrigin、currency、value、instrumentName、instrumentIcon，各带长度前缀）。`Authorization.SPC` 标记来源。详见 [spc.md](spc.md)。

## 不在保护范围内

- 普通 WebAuthn 模式下认证器 UI 不显示交易明细。用户看到的是应用页面，`summary` 绑定进 challenge，只能保证"服务端签的就是页面上展示的那笔"，不能防御已被攻破的前端。SPC 模式把展示移到浏览器原生弹窗，但弹窗能否完整显示长地址与大金额尚待真机确认（见 spc.md）。
- 所有 passkey 丢失后的账户恢复由应用自行实现（KYC、恢复码等），WalletKit 只提供"在调用方已认证用户时允许首个 passkey 注册"的入口。
