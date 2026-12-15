# sandbox-eval — 本地 Dovecot 沙箱与 IMAP 连通性冒烟测试

本目录用于本地 IMAP 沙箱和连通性验证，不依赖真实 QQ/163 授权码即可跑通关键 IMAP 命令。

## 启动沙箱

```bash
docker compose -f sandbox-eval/docker-compose.yml up -d
```

- 镜像：`dovecot/dovecot:latest`（Dovecot 2.4.x）
- 测试账号：用户名任意（脚本默认 `agent`），密码由 `USER_PASSWORD` 指定，默认 `testpass`
- IMAP + STARTTLS：`127.0.0.1:31143`
- IMAPS（自签证书）：`127.0.0.1:31993`
- 说明：`dovecot/dovecot` 官方镜像默认使用 31143 / 31993 这类非特权端口，本地映射仅绑定 `127.0.0.1`。生产环境真实邮箱使用标准 993/TLS，客户端通过配置项选择端口。

## 运行冒烟测试

```bash
python3 sandbox-eval/imap_smoke_test.py
```

测试项（共 9 项）：

1. IMAP 连接 + STARTTLS + 登录
2. IMAPS 直连登录
3. `ID` 命令（RFC 2971，适配 163 登录流程）
4. `CREATE PhishGuard-Quarantine` 创建隔离文件夹
5. `APPEND` 投递测试邮件
6. `EXAMINE` 只读 + `UID FETCH BODY.PEEK[]`，确认不改变 `\Seen`
7. `IDLE` 长连接接收新邮件 `EXISTS` 推送
8. `UID MOVE` 移入隔离文件夹
9. `UID STORE \Deleted` + `UID EXPUNGE`（UIDPLUS 降级路径）

最近一次测试记录见 `connectivity-report.md`。

## 清理

```bash
docker compose -f sandbox-eval/docker-compose.yml down
```

## 标准评测集（30 封）

评测集由脚本生成，样本 `.eml` 不提交 Git，可随时重建：

```bash
# 生成 30 封样本（18 恶意 + 10 正常 + 2 畸形）与 dataset/manifest.json
python3 sandbox-eval/generate_dataset.py

# 仅校验 manifest 预期分数与 shared/rules.json 一致
python3 sandbox-eval/generate_dataset.py --check

# 投递到本地 Dovecot 沙箱（先启动 compose）
docker compose -f sandbox-eval/docker-compose.yml up -d
python3 sandbox-eval/deliver_dataset.py --category malicious
python3 sandbox-eval/deliver_dataset.py --category normal

# 可选：通过 SMTP 投递
python3 sandbox-eval/deliver_dataset.py --mode smtp --smtp-host 127.0.0.1 --smtp-port 1025
```

- `dataset/manifest.json`：记录每封样本的类别、预期命中规则、权重和、底线分、风险分、风险等级与说明；
- 投递脚本默认使用 IMAP `APPEND` 写入 `INBOX`，可避开沙箱未开放 SMTP 的限制；`--dry-run` 可预览但不连接服务器；
- `X-01` 为 26MB 超大样本（默认生成，约 36MB 磁盘占用），可用 `--skip-oversize` 跳过；
- 详见 [D3 详细设计说明书 §9](../docs/D3-详细设计说明书.md)。
