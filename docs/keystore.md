# 加密密钥库 `signer/keystore`

把 secp256k1（EVM、Bitcoin）和 Ed25519（Solana）私钥加密存盘，解锁后为各链适配器提供 `Signer`。私钥明文只在单次签名期间存在。

## 用法

```go
pass := readPassphrase()                 // 调用方负责获取并在用后 clear(pass)
data, _ := keystore.Generate(keystore.Secp256k1, pass, keystore.DefaultParams)
_ = keystore.Save("evm.key.json", data)  // 0600，且拒绝覆盖已有文件

key, err := keystore.Open(data, pass)    // 口令错误或文件被改：ErrDecrypt
defer key.Close()                        // 清除会话密钥，之后签名返回 ErrClosed

evmSigner, _ := key.EVM()                // keccak256 + r‖s‖v（v∈{0,1}，low-s）
btcSigner, _ := key.Bitcoin()            // P2WPKH ECDSA / P2TR BIP86 Schnorr
// Ed25519 密钥：solSigner, _ := key.Ed25519()

// 与 passkey 组合：先授权，再用 Guard 包装
sig, err := walletkit.Sign(ctx, evm.TxAdapter{}, acct, tx, passkey.Guard(evmSigner, auth))
```

曲线不匹配时（例如对 Ed25519 密钥调用 `EVM()`）直接报错。`Inspect` 不解密即可读出曲线与公钥，但这两个值在 `Open` 成功前未经认证。

## 文件格式（version 1）

```json
{
  "version": 1,
  "curve": "secp256k1",
  "public_key": "02…",               // secp256k1 压缩 33 字节；Ed25519 32 字节
  "kdf": {"name": "argon2id", "salt": "…16 字节…", "time": 3, "memory_kib": 65536, "threads": 4},
  "cipher": {"name": "xchacha20-poly1305", "nonce": "…24 字节…"},
  "ciphertext": "…32 字节密文 + 16 字节标签…"
}
```

- 密钥派生：Argon2id（RFC 9106 第二推荐参数：t=3、64 MiB、p=4）。读写都强制参数范围：t 1–20，内存 19 MiB（OWASP 下限）到 1 GiB，线程 1–64，防止弱参数文件，也防止恶意文件在 `Open` 时耗尽内存。
- 加密：XChaCha20-Poly1305，随机 24 字节 nonce。除密文外的**所有字段**都以带长度前缀的编码作为 AEAD 附加数据，所以改公钥、曲线、KDF 参数、盐或 nonce 与输错口令一样得到 `ErrDecrypt`。
- 解密后再由私钥推导公钥，与文件中的公钥比较。
- 严格解析：未知字段、尾随数据、错误长度、未知算法返回 `ErrFormat`；`version` 不是 1（包括 geth v3 keystore）返回 `ErrVersion`，在运行 KDF 之前就拒绝。

## 内存中的明文

`Open` 解密后立即用进程内随机生成的会话密钥重新加密私钥，并清除明文和口令派生密钥。每次签名时解密到临时缓冲区，签名后清零（secp256k1 标量用 `PrivateKey.Zero()`）。`Close` 清除会话密钥。

局限（如实说明）：

- Go 无法保证擦除：运行时可能复制内存，曲线库（btcec、crypto/ed25519）在栈上留有中间值。
- 会话密钥与密文在同一进程内，能读取进程内存的攻击者仍可还原私钥。这一设计缩短的是明文驻留窗口，减少 core dump、swap、内存快照中出现裸私钥的概率，不能防御已攻破的进程。
- 未使用 `mlock`。需要更强隔离时请用 HSM、KMS 或独立签名进程实现 `Signer`。

## 测试

| 测试 | 覆盖 |
|---|---|
| `TestRoundTripKnownKeys` | 两种曲线加解密往返，文件中无明文 |
| `TestWrongPassphrase` | 错误、空、多一字节的口令 → `ErrDecrypt` |
| `TestTamperedFile` | 改密文/nonce/盐/公钥/KDF 参数/曲线 → `ErrDecrypt`；截断、未知算法、弱或超大参数、多余字段、坏 hex、缺字段 → `ErrFormat`；version 0/2/3、geth v3 → `ErrVersion` |
| `TestEncryptRejects` | 空口令、错误长度、secp256k1 标量为 0 或 ≥ n、未知曲线、弱参数 |
| `TestSaveDoesNotOverwrite` | 0600 权限，拒绝覆盖，拒绝保存畸形文件 |
| `TestSolanaSigner` / `TestEVMSigner` / `TestBitcoinSigner` | 经 `walletkit.Sign` 与各链 Adapter 本地验签（EVM 交易、personal_sign；BTC P2WPKH 与 P2TR；Solana 文本） |
| `TestClose` | 并发签名与 Close，关闭后 `ErrClosed`；取消的 ctx |
| `TestNoPlaintextInKey` | `Key` 结构中不含明文 |
| `FuzzParse` / `FuzzOpen` | 任意输入不 panic；对合法文件的任意单字节变异要么失败，要么得到同一把密钥 |
