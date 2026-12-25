# C1 本地测试钱包

WalletKit 03d27c4，Atlas vault 97f3012，GoChainKit 0d912c2，Forge 脚本 3fe17ec。Go 1.26.1+，Node 22。仅限本机测试资产。模块通过 ../../../gck 引用 WalletKit 同级 GoChainKit 目录，当前交付目录已配置。另行克隆时在本目录执行 go mod edit -replace github.com/lengzhao/GoChainKit=/absolute/path/to/GoChainKit。

## 共用 Forge 网关

在本目录执行，C1_SCRIPT 指向**正在运行的网络**的脚本。与 Probe 共用时只检查网关，启动和停止由网络持有人负责。独立新环境由持有人先执行 bash "$C1_SCRIPT" init 和 bash "$C1_SCRIPT" start。

```sh
export C1_SCRIPT="$HOME/.agentdock/taskloom/agents/agent-ed9e7747ca21/c1/scripts/c1-local.sh"
curl -fsS http://127.0.0.1:31880/v1/shards
go run .
```

确认仅根片 1、reachable 为 true、chain 与 CLI 和 Snap 相同。访问 http://localhost:18705 ，新建并下载备份，锁定后用备份和密码恢复，检查地址一致。注册支付凭据，领币，记录 ID 并查询回执和余额。输入收款地址、整数基础单位，准备后核对 chain、全地址、金额、手续费和 nonce。先取消并检查余额，再重新准备、点击 SPC 确认。accepted 后按 ID 查 confirmed 和 receipt success，再核对双方余额。GCK 在弹窗中表示测试基础单位。未支持 SPC 的环境不会降级签名。

网页密钥仅由 vault 持有。首次注册需对随机挑战签名。服务端内存保存支付凭据和一次性请求，重启后重注册。SPC 是本网页的授权流程，链验证 Ed25519，其他原生客户端仍可自行签名。信任本机服务生成的交易和页面代码。水龙头调用指定脚本的 account-000，仅付 10000，进程内全局 10 秒、同地址 60 秒一次，失败也计入。与其他客户端共用该账户时请串行操作。

## 验证

```sh
node --check app.mjs
node --test vault.test.mjs
go test -count=1 .
# 以下会实际支出本地测试币，每次运行使用新账户
C1_LIVE=1 go test -count=1 -v -run TestFlow .
C1_WEB=1 go test -count=1 -v -run TestWeb .
```

TestFlow 使用虚拟认证器验证注册、重复请求、限流、取消、收款人篡改、签名、回执和余额。TestWeb 使用模拟 DOM、PaymentRequest 和虚拟认证器执行实际 app.mjs、vault 和 HTTP，验证恢复、取消、提交和回执。均不代表物理设备或三端互转验收。

本次独立演练使用同级 drill 目录的 Forge 克隆，将 c1-local.sh 的 31600/31700/31880 分别改为 33600/33700/33880 生成 scripts/drill.sh。复跑时使用已初始化目录，先设置以下环境，再执行上述联调命令。结束后执行 bash "$C1_SCRIPT" stop。

```sh
export C1_SCRIPT="$PWD/../../../drill/scripts/drill.sh" C1_DRILL=1
bash "$C1_SCRIPT" start
curl -fsS http://127.0.0.1:33880/v1/shards
```
