# GCK Explorer 与原生 Passkey 测试钱包

使用 GoChainKit v0.2.0，凭据解析与原生交易准备见 [webauthn](../../chains/gochainkit/webauthn/payment.go)。仅供隔离的单根片测试网使用。由 Atlas 启动独立环境后，从 http://localhost:18725 打开。服务监听 127.0.0.1:18725，网关固定为 http://127.0.0.1:31900。单独运行钱包服务时，在同一网络命名空间内执行

```sh
C1_SCRIPT=/native/scripts/c1-local.sh go run .
```

脚本必须指向独立测试网。水龙头运行 bash "$C1_SCRIPT" wallet transfer --key account-000 --shard 1 --to ADDRESS --amount-gck 10000，要求返回 admission.id。未配置时禁用。全局间隔 10 秒，同地址 60 秒。

1. 创建平台支付 Passkey。浏览器站点数据仅保存用户句柄、凭据 ID、COSE 公钥和备份资格标志。请保留站点数据和设备凭据。每个浏览器配置文件只支持一个本地钱包，清除站点数据后无法恢复。刷新后通过 WebAuthn UV 重新进入。
2. 领取测试币，等回执成功后输入 64 位小写十六进制收款地址和正十进制 GCK 金额（最多 18 位小数，1 GCK = 10¹⁸ 最小单位）。核对根片、链 ID、nonce、手续费及总额，再用 SPC 确认。取消或不支持时不会提交。提交后若响应丢失，先核对交易 ID、余额和 nonce。
3. 地址由 ES256 未压缩公钥派生。PrepareSPC 生成交易挑战和展示字段。服务核对凭据 ID，Finish 将原始认证数据、客户端数据和 DER 签名封入交易，节点验证。普通登录不能代替支付。

离线执行 go test -count=1 -v . 和 go vet ./...。TestWeb 使用 Node 22、临时回环端口、模拟 DOM 和虚拟认证器。显式设置 C1_LIVE=1 运行 TestFlow 或 C1_WEB=1 运行 TestWeb 会使用真实网关和水龙头，需串行并遵守限流。真机 SPC 需另验。

统一入口 http://localhost:18725/ 默认打开链上概览。「合约」和「钱包」分别对应 #explorer/contracts 和 #wallet。支持分享 #explorer/tx/{id}，切换导航保留钱包页面。钱包单独运行时可直接打开 http://localhost:18725/#wallet 。

C1_EXPLORER 指定只读 Explorer 服务的内部地址，默认 http://127.0.0.1:18727 。Docker Compose 中设为 http://explorer:8080，Explorer 设置 C1_GATEWAY=http://c1:31901，无需发布 18727 端口。统一入口仅代理浏览器公开查询、ABI 下载和合约只读表单。

## 原生 SPC 合约开发网

单仓构建使用 GoChainKit v0.2.0，仅支持原生转账。开发网合约需要配套构建，使用同级 GoChainKit 中含有 `--spc-contract-shard` 的版本。也可通过 `GOCHAINKIT_SRC` 指定目录。以下命令从 WalletKit 根目录运行，脚本使用临时 Go 工作区，不修改 go.mod。

```sh
scripts/c1-spc.sh test
scripts/c1-spc.sh build /tmp/c1-web
C1_DEV_SPC=1/PUBLISH,1/DEPLOY,1/CALL scripts/c1-spc.sh run
```

在新的隔离开发网中运行 GoChainKit 的 `gochainkit-shard init`，为目标片增加 `--source --spc-contract-shard 1`。源码模式需按链侧文档提供固定镜像 ID 的 GCK_WORKER。仅使用原包时将 `--source` 换为 `--contracts`。开关影响创世协议身份，不要直接替换已有网络。实际启用需要链配置与钱包的分片、操作白名单同时匹配。转账仍限根片，合约回执按提交时的分片查询。

在钱包「合约」页签选择「导入与调用」「发布源码」或「部署合约包」。地址可带 contract_ 前缀。导入后自动加载 ABI，读取方法固定在导入时的锚点，重新导入可刷新。写入会重新核对最新 ABI 并展示扣款上限，需用户确认。发布可上传 .go 文件或粘贴源码，使用开发网默认编译器和运行时。部署接受二进制压缩包。当前账户最近 20 个地址保存在浏览器本地。

浏览器地址详情可直接带入收款地址，金额始终留空。合约详情可带入分片和地址，打开钱包时重新获取最新合约。钱包侧的地址记录、合约详情和根片交易详情可返回浏览器。已锁定时先验证 Passkey。跳转本身不会签名或广播。

如需手工指定请求，展开「高级模式」。Shard 和 Gas 使用正整数，大整数 ABI 参数与 GCK 金额使用字符串。以下为字段示例，地址、源码和参数须换成目标链的实际值。

```json
{"Shard":1,"Op":"PUBLISH","Source":"源码","Compiler":"编译器地址","Runtime":"运行时地址","Gas":3000000}
{"Shard":1,"Op":"DEPLOY","Code":"压缩包十六进制","Gas":15000000}
{"Shard":1,"Op":"CALL","Target":"64位十六进制地址","Method":"Write","Params":["42"],"Allowance":"0.5","Gas":3000000}
```

源码合约须等 Active 后才能调用。原包合约可从成功部署回执点击「调用已部署的合约」，按表单填写方法、参数和 Gas。高级模式则需填写 RawDeployID。服务只缓存当前进程最近 8 笔已提交的部署候选。每次核对钱包、分片、原交易、区块位置、成功回执、压缩包和 ABI。缓存缺失时停止。未提供 RawDeployID 时只走源码路径。

确认前核对网络、片、账户、操作、目标、方法、参数、Gas、核对码及扣款上限。原生 GCK 上限为 Allowance + MaxFee，不含代币、NFT 和长期授权的影响。编辑后须重新预览。提交超时按原片及交易 ID 查询，不自动重发。

可选测试环境变量 `C1_TEST_CHROME` 指向 Chrome 可执行文件，用隔离配置模拟确认与取消。设置 `C1_DEPLOY_FIXTURE` 可运行原包 Relay 样本回归，样本为 1315351 字节，SHA256 为 `221ff29bc52076a8ff790b3e614ba359cffe3037313bf5d2dfbdd445041528fa`。这些测试不代表物理认证器或真实资产验证。

## 展示名称与兼容性

统一入口为 GCK Explorer，网络标签为「本地测试网」。新注册使用 GCK 账户名。已有 Passkey 的名称由设备保存，继续使用原凭据即可。不要删除站点数据或重新注册来改名。

保留 localhost:18725、RP ID、用户句柄、解锁域、浏览器存储键和加密附加数据。c1 路径、C1_* 环境变量、PrepareC1 和 Snap 的 c1 编码值均为已有接口。

SPC 支付工具名称属于签名内容。仅在已统一升级的隔离本地网设置 GCK_SPC_DISPLAY=1，运行 scripts/c1-spc.sh test 或 build，配套 GoChainKit 所有节点须使用 -tags gckdisplay。旧网和固定版依赖默认继续使用原名称。已有 GCK 签名交易上链后，回退至只识别旧名称的节点将无法完整重放交易。
