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
- `Guard(signer, auth)` 只允许签 `SHA-256(payload) == auth.PayloadHash` 的字节，并且只能签一次。

## 威胁与对策

| 威胁 | 对策 | 自动化测试 |
|---|---|---|
| 批准后篡改金额/收款人/链/展示文案 | challenge 重算 | `TestRejections/tampered_*`、HTTP 演练 tamper |
| 重放同一断言 | Pending 单次消费 + 新仪式新 nonce | `replayed_ceremony`、`assertion_replayed_into_new_ceremony` |
| 钓鱼站点 / 错误来源 | origin 白名单、rpIdHash | `wrong_origin`、`wrong_rp_id` |
| 无用户验证 | 注册和授权都要求 UV | `no_user_verification`、`TestRegistrationRequiresUV` |
| 克隆认证器 | signCount 不增则拒绝 | `cloned_authenticator` |
| 丢失设备 | 撤销 + 备用 passkey | `revoked`、`TestBackupPasskeyRecovery` |
| 用授权直接添加攻击者 passkey | 已有 passkey 时添加新 passkey 需专用管理授权，交易授权不可复用 | `TestBackupPasskeyRecovery` |
| 授权后签另一笔交易 | Guard 校验载荷哈希、单次使用 | `TestAuthorizeThenSign` |

## 不在保护范围内

- 认证器 UI 不显示交易明细。用户看到的是应用页面，`summary` 绑定进 challenge，只能保证"服务端签的就是页面上展示的那笔"，不能防御已被攻破的前端。
- 所有 passkey 丢失后的账户恢复由应用自行实现（KYC、恢复码等），WalletKit 只提供"在调用方已认证用户时允许首个 passkey 注册"的入口。
