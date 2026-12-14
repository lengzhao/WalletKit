# 架构

## 分层

```
应用 (展示交易、收集用户确认)
  │
  ├── walletkit.Sign(ctx, Adapter, Account, Tx, Signer)   核心：准备 → 签名 → 本地验签
  │
  ├── Adapter[T,K,P]   每条链一个：规范签名字节 + 独立验签
  │     chains/gochainkit  GoChainKit 账户 v3，独立 Go 模块（见 gochainkit.md）
  │     chains/evm      EIP-1559 / EIP-712 / personal_sign       (计划)
  │     chains/solana   legacy + v0 message                      (计划)
  │     chains/bitcoin  PSBT, P2WPKH / P2TR                      (计划)
  │
  ├── Signer[P]        谁持有密钥谁实现
  │     signer/ed25519mem   内存临时密钥（测试/示例）
  │     gochainkit.KeystoreSigner  GoChainKit keystore/signer（加密密钥库）
  │     signer/keystore     加密密钥库（计划）
  │     外部钱包            MetaMask / Phantom / UniSat 在浏览器签名，Go 侧只验签（计划）
  │
  └── passkey          WebAuthn 交易授权：Service + Guard(Signer)
```

核心包只依赖标准库；`passkey` 依赖 go-webauthn（要求 Go ≥ 1.26）。新增链只实现 Adapter，新增密钥来源只实现 Signer，通过构造参数组合，没有全局注册表。

## 核心接口

```go
type Account[K any] struct { ChainID, Address string; Key K }
type Signer[P any]  interface { Sign(ctx, payload []byte) (P, error) }
type Adapter[T, K, P any] interface {
    SigningBytes(Account[K], T) ([]byte, error) // 拒绝错误链、错误账户、非法交易
    Verify(Account[K], T, P) error               // 独立重建签名字节后验签
}
func Sign[T, K, P any](ctx, Adapter, Account, T, Signer) (P, error)
```

`Sign` 不广播。广播与回执查询由各链适配包提供独立函数，便于调用方控制重试与 nonce。

## 错误分类

用 `errors.Is` 判断：

| 错误 | 含义 | 典型来源 |
|---|---|---|
| `ErrRejected` | 用户或外部钱包拒签 | MetaMask 4001、Phantom 4001、UniSat 取消 |
| `ErrUnauthorized` | 授权缺失、过期、已用或与签名字节不符 | passkey、Guard |
| `ErrInvalidProof` | 返回的签名/断言验签失败 | `Sign` 本地验签 |
| `context.Canceled` / `DeadlineExceeded` | 调用方取消或超时 | 任意阶段 |

## 签名流程

1. `Adapter.SigningBytes` 生成规范字节（链协议编码 + 域分隔）。
2. `Signer.Sign` 只拿到字节副本。
3. `Adapter.Verify` 用账户的可信公钥独立验签，失败返回 `ErrInvalidProof`，签名不会交给调用方。
