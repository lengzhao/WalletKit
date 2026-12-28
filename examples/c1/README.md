# C1 原生 Passkey 测试钱包

使用 GoChainKit v0.2.0，凭据解析与原生交易准备见 [webauthn](../../chains/gochainkit/webauthn/payment.go)。仅供隔离的单根片测试网使用。由 Atlas 启动独立环境后，从 http://localhost:18725 打开。服务监听 127.0.0.1:18725，网关固定为 http://127.0.0.1:31900。单独运行钱包服务时，在同一网络命名空间内执行

```sh
C1_SCRIPT=/native/scripts/c1-local.sh go run .
```

脚本必须指向独立测试网。水龙头运行 bash "$C1_SCRIPT" wallet transfer --key account-000 --shard 1 --to ADDRESS --amount-gck 10000，要求返回 admission.id。未配置时禁用。全局间隔 10 秒，同地址 60 秒。

1. 创建平台支付 Passkey。浏览器站点数据仅保存用户句柄、凭据 ID、COSE 公钥和备份资格标志。请保留站点数据和设备凭据。每个浏览器配置文件只支持一个本地钱包，清除站点数据后无法恢复。刷新后通过 WebAuthn UV 重新进入。
2. 领取测试币，等回执成功后输入 64 位小写十六进制收款地址和正十进制 GCK 金额（最多 18 位小数，1 GCK = 10¹⁸ 最小单位）。核对根片、链 ID、nonce、手续费及总额，再用 SPC 确认。取消或不支持时不会提交。提交后若响应丢失，先核对交易 ID、余额和 nonce。
3. 地址由 ES256 未压缩公钥派生。PrepareSPC 生成交易挑战和展示字段。服务核对凭据 ID，Finish 将原始认证数据、客户端数据和 DER 签名封入交易，节点验证。普通登录不能代替支付。

离线执行 go test -count=1 -v . 和 go vet ./...。TestWeb 使用 Node 22、临时回环端口、模拟 DOM 和虚拟认证器。显式设置 C1_LIVE=1 运行 TestFlow 或 C1_WEB=1 运行 TestWeb 会使用真实网关和水龙头，需串行并遵守限流。真机 SPC 需另验。

本地统一入口 http://localhost:18725/#explorer/ 内嵌 localhost:18727 只读浏览器。可分享 #explorer/tx/{id}，切换导航保留钱包页面。
