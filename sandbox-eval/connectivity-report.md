# 本地沙箱与 IMAP 连通性实测报告

- 测试日期：2026-12-15
- 测试环境：macOS，Python 3.13.5，Docker 28.3.3
- 沙箱镜像：`dovecot/dovecot:latest`（运行版本 Dovecot 2.4.5）
- 测试脚本：`sandbox-eval/imap_smoke_test.py`（仅使用 Python 标准库）

## 1. 本地 Dovecot 沙箱结果

启动方式：`docker compose -f sandbox-eval/docker-compose.yml up -d`
监听端口：`127.0.0.1:31143`（IMAP + STARTTLS）、`127.0.0.1:31993`（IMAPS，自签证书）

| # | 测试项 | 结果 | 说明 |
| --- | --- | --- | --- |
| 1 | IMAP 连接 + STARTTLS + LOGIN | 通过 | 服务端能力包含 `IMAP4rev1 IMAP4rev2 ID ENABLE IDLE SORT MOVE UIDPLUS` 等 |
| 2 | IMAPS 直连 LOGIN | 通过 | 本地自签证书校验关闭，仅用于冒烟测试 |
| 3 | `ID` 命令（RFC 2971） | 通过 | `ID completed`，满足 163 邮箱登录后发送 ID 的兼容要求 |
| 4 | `CREATE PhishGuard-Quarantine` | 通过 | 隔离文件夹创建成功 |
| 5 | `APPEND` 投递测试邮件 | 通过 | 写入 INBOX，获得 UID |
| 6 | `EXAMINE` 只读 + `UID FETCH BODY.PEEK[]` | 通过 | 读取正文后 FLAGS 中无 `\Seen`，不改变已读状态 |
| 7 | `IDLE` 长连接推送 | 通过 | 挂起 IDLE 后用第二个连接 APPEND，新连接收到 `EXISTS` 推送 |
| 8 | `UID MOVE` 移入隔离夹 | 通过 | 原 INBOX 中该 UID 消失，隔离夹可查到邮件 |
| 9 | `UID STORE \Deleted` + `UID EXPUNGE` | 通过 | UIDPLUS 降级路径成功且只清理指定 UID |

**合计：9/9 项通过。**

结论：D2 要求的在线模式关键协议路径（ID 命令、只读 EXAMINE+BODY.PEEK[]、IDLE 推送、隔离文件夹 MOVE/UID EXPUNGE）本地 Dovecot 沙箱均可用；离线模式不依赖这些协议，继续用于单元测试和断网兜底。

## 2. 真实邮箱服务器 993/TLS 拨测

2026-12-15 时未持有用户 QQ/163 授权码，因此只做 DNS/TCP/TLS 握手与服务器 Banner 检查，不做登录、IDLE 与 MOVE。

2026-12-15 初测：

| 服务器 | 端口 | 结果 |
| --- | --- | --- |
| `imap.qq.com` | 993 | TLS 握手成功；Banner 能力含 `IMAP4 IMAP4rev1 ID AUTH=PLAIN AUTH=LOGIN AUTH=XOAUTH2 NAMESPACE` |
| `imap.163.com` | 993 | TLS 握手成功；返回 Coremail IMAP Banner |

2026-12-16 复测（TLS 握手 + 未登录 `CAPABILITY`）：

| 服务器 | 握手耗时 | CAPABILITY 关键能力 | 对 PhishGuard 的含义 |
| --- | --- | --- | --- |
| `imap.qq.com` | 303 ms | `IMAP4rev1 XLIST MOVE IDLE UIDPLUS …` | 支持 IDLE 推送 + UID MOVE，在线路径与本地 Dovecot 沙箱一致 |
| `imap.163.com` | 210 ms | `IMAP4rev1 XLIST SPECIAL-USE ID LITERAL+ UIDPLUS …`（**无 IDLE / 无 MOVE**） | 按 D2 约定自动降级为 15~30 秒增量 UID 轮询；隔离走 `UID STORE \Deleted` + `UID EXPUNGE`（UIDPLUS 可用） |

待补测项（需要用户提供授权码在系统钥匙串中配置后执行）：QQ 登录、授权码登录实际拉取与隔离表现（163 已于 2026-12-18 实测通过，见 §3）。

## 3. 真实 163 邮箱在线拉取实测（2026-12-18）

使用真实 163 邮箱授权码完成在线 IMAP 全链路实测：

| 测试项 | 结果 | 说明 |
| --- | --- | --- |
| `imap.163.com:993` SSL 登录 + RFC 2971 `ID` | 通过 | `ReadOnlyImap` 连接成功 |
| 只读 `EXAMINE INBOX` | 通过 | `UIDVALIDITY=1`，收件箱 3 封，不改变 `\Seen` |
| `BODY.PEEK[]` 拉取 + 本地 `scan_bytes` 扫描 | 通过 | 拉取一封 65958 字节邮件 → 状态 `SCANNED`、风险 `LOW`、15 分 |

说明：163 服务器无 IDLE / MOVE（见上表），在线路径按只读 `EXAMINE` + `BODY.PEEK[]` 的增量 UID 轮询实现（`phishguard imap` 子命令）；QQ 授权码尚未配置，仍为待补测项。
