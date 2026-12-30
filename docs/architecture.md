# WalletKit 架构

WalletKit 提供账户绑定、签名、验签、密钥托管与设备授权。链项目实现 Adapter，负责 ABI、交易编码、域分隔、RPC 和回执。应用显式注入适配器和签名器。可用 wallettest.CheckAdapter 测试适配器契约。

## 密钥托管与原生 SPC

- `cap/keystore` 的 Store 和 SecretSource 管理独占写入与按需读取。新建加密文件使用 `keystore.NewEncryptedFile`。读取旧文件无需重新加密。使用 `keystore/ed25519.Generate` 可直接生成密钥并只返回公钥。
- `cap/signer.Signer[C]` 接收链 ID、用途和版本，独立实现可直接替换本地签名器。C 由调用方指定。
- `signer/domain.Sign` 负责获取公钥、生成待签名载荷、调用签名器并独立验签。规范化字节由链端提供。签名器只能看到该次授权的载荷副本。用于示例的 ed25519mem 直接签原始字节，不能替代 gck-domain-v1 套件。
- `spc.Prepare` 冻结交易。浏览器异步确认使用 Payment.Finish，外部设备可实现 Device.Confirm 并通过 Payment.Sign 调用。链适配器负责根据冻结交易验证断言并封装证明，设备取消后立即停止，不切换凭据。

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
