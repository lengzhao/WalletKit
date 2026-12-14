# Passkey 真机演练脚本

对应验收标准 2。演练用 `examples/passkey`，密钥只在内存里，进程退出就清空。

## 准备

1. 桌面（Chrome）：`go run ./examples/passkey`，打开 http://localhost:8080 。localhost 被浏览器视为安全上下文，不需要 HTTPS。
2. 手机（iOS Safari / Android Chrome）需要 HTTPS 域名，用任意 TLS 隧道把 8080 暴露出去，例如：
   ```sh
   cloudflared tunnel --url http://localhost:8080      # 得到 https://xxx.trycloudflare.com
   go run ./examples/passkey -rpid xxx.trycloudflare.com -origin https://xxx.trycloudflare.com
   ```
3. 每个平台单独跑一次。页面底部的日志带时间戳，演练结束后整段复制进记录。

## 步骤与预期

| # | 操作 | 预期 |
|---|---|---|
| 1 | 点「Register first passkey」，按系统提示完成生物识别 | 绿色 `registered`；凭据表出现 1 条，signCount 0 |
| 2 | 点「Authorize and sign」（bob / 10） | 设备弹出验证；返回 `signed`、`payloadSHA256`、`signature`；signCount 增加 |
| 3 | 在系统弹窗点取消 | 红色 `NotAllowedError`，服务端无签名 |
| 4 | 点「Replay last assertion」 | 红色 `403 … unknown or used ceremony` |
| 5 | 点「Authorize, then server tampers amount」并完成验证 | 红色 `403 … Error validating challenge`，没有签名 |
| 6 | 错误来源：用 `-origin http://localhost:9999` 重启服务后在 8080 页面重复第 2 步 | 红色 `403 … Error validating origin`（演示完再用正确参数重启并重新注册） |
| 7 | 点「Register backup passkey」（未批准） | 红色 `403 … requires approval from an existing passkey` |
| 8 | 点「Approve adding a backup passkey」，用第 1 个 passkey 验证；再点「Register backup passkey」，选另一认证器（安全密钥、另一台设备或“使用其他设备”扫码） | 先 `approved`，后 `registered`；凭据表 2 条 |
| 9 | 在第 1 条凭据上点「Revoke」，用备用 passkey 完成验证（撤销需要 passkey 批准）；然后「Authorize and sign」，选择被撤销的 passkey | 红色 `403 … not owned by the user` 或浏览器不再提供该凭据 |
| 10 | 再次「Authorize and sign」，用备用 passkey | 绿色 `signed`，完成恢复 |

## 记录模板

```
平台 / 系统版本 / 浏览器版本：
认证器（iCloud 钥匙串 / Google 密码管理器 / Windows Hello / YubiKey 型号）：
WalletKit commit：
步骤 1-10 结果（通过/失败 + 日志片段）：
截图：系统验证弹窗、页面日志
```

自动化对照：`go test -v -run TestDrillOverHTTP ./examples/passkey` 用软件认证器跑同一套 HTTP 流程（第 3 步除外）。
