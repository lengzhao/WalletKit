# 升级与回滚

本仓库只发布根模块。链适配器、示例应用和节点联调脚本已迁至对应链仓库。原有独立模块标签保留，升级时先切换应用导入路径，再执行 go mod tidy。根包 Account、Adapter、Signer、Sign 的用法不变。

使用 GOWORK=off 运行 scripts/check.sh。调用方应另外验证交易签名字节、历史密钥文件和链上回执。回滚时恢复应用的 go.mod 和 go.sum，保持原有签名套件和密钥文件格式。
