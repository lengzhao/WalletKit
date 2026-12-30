# Secure Payment Confirmation（SPC）原生交易确认

普通 passkey 验证时，系统弹窗只显示站点和账户，看不到交易内容；用户核对的是网页，而网页可能被篡改。SPC（[W3C Secure Payment Confirmation](https://www.w3.org/TR/secure-payment-confirmation/)）让**浏览器**在原生对话框里展示收款方、金额和支付工具，再用 passkey 签名，并把实际展示的内容写进 `clientDataJSON`。服务端据此验证：用户在原生弹窗里看到的内容，就是即将签名的交易。

## 流程

```
页面                       服务端（passkey.Service）                  链适配器
 │ 选择收款方/金额/分片 ──▶ 由应用根据交易构造 Intent  ─────────────▶ 签名信封（执行链域 + 规范交易）
 │                         BeginPaymentConfirmation(intent)
 │ ◀── PaymentRequest 数据 （challenge = H(信封, 展示字段, nonce, 过期时间, …)）
 │ new PaymentRequest(...).show()   ← 浏览器原生弹窗 + Touch ID / Windows Hello
 │ ── payment.get 断言 ──▶ FinishAuthorization(intent 重建)
 │                         ├ type 必须是 payment.get（普通断言拒绝）
 │                         ├ payment.rpId / topOrigin / payeeName / total / instrument 逐字比对
 │                         └ challenge、origin、rpIdHash、UV、签名、计数器（go-webauthn）
 │                         Authorization{SPC: true} ─▶ Guard 只放行这一笔、一次 ─▶ keystore 签名 ─▶ 节点验签
```

## API

| 位置 | API | 说明 |
|---|---|---|
| `passkey` | `Intent.Payment *PaymentDisplay` | 原生弹窗展示内容：`PayeeName`、`PayeeOrigin`、`Currency`、`Value`、`InstrumentName`、`InstrumentIcon`。设置后进入 challenge。 |
| `passkey` | `Service.BeginPaymentRegistration` | 注册支付凭据：WebAuthn `payment` 扩展 `{isPayment: true}`，`platform` + `residentKey: required` + `userVerification: required`。批准规则同 `BeginRegistration`。 |
| `passkey` | `Service.BeginPaymentConfirmation` | 发起 SPC 仪式，返回原样交给浏览器的 `PaymentRequest`（`iconMustBeShown: true`）。 |
| `passkey` | `Service.FinishAuthorization` | 两种仪式共用。SPC 仪式只接受 `payment.get` 且展示一致的断言；普通仪式只接受 `webauthn.get`。 |
| `passkey` | `Authorization.SPC` | 是否来自 SPC。计入封存摘要，改动即失效。应用可据此要求"必须 SPC"。 |

## 服务端校验（对应规范 §9.1）

1. 仪式类型：`BeginPaymentConfirmation` 建的仪式只能用 SPC 完成。`clientDataJSON.type` 不是 `payment.get` → `ErrUnauthorized`（"普通断言替代"被拒）。反之，SPC 断言也不能完成普通仪式（go-webauthn 要求 `webauthn.get`）。
2. 展示字段：`payment.rpId` 等于 RP ID；`payment.topOrigin` 在允许的 origin 内；`payeeName`、`payeeOrigin`、`total.currency`、`total.value`、`instrument.displayName`、`instrument.icon` 与服务端**重建**的 intent 逐字相等。
3. challenge：由即将签名的 intent（签名字节、链、账户、摘要、展示字段）+ 服务端保存的 16 字节随机数和过期时间重算，任何改动都对不上。
4. WebAuthn 其余步骤交给 go-webauthn `ValidateLogin`：challenge、origin、`crossOrigin`、rpIdHash、UP/UV、凭据归属、签名、计数器。签名覆盖原始 `clientDataJSON`。为通过库的类型检查，只在解析副本上把 type 改写为 `webauthn.get`，原始字节不变。
5. Chrome 每次 SPC 都会返回未请求的 `payment` 客户端扩展输出（以及 clientData 中的 `browserBoundPublicKey`）。这些不在 passkey 签名范围内，WalletKit 不使用浏览器绑定密钥，所以丢弃该输出。这是真 Chrome 模拟演练中发现的问题，软件认证器现在也会产生这个输出，作为回归测试。
6. 一次性：仪式记录与授权 grant 都由 `Store.TakePending` 原子删除。重放、过期、取消都得不到授权，`Guard` 拒签。

浏览器可能截断收款地址。批准前应展示完整地址，设备验证不能证明用户核对了所有字符。
