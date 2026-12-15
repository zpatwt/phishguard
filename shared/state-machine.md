# 客户端本地 SQLite 状态机（4+2 冻结契约）

> 冻结契约 · 改动需全组同意。来源：D2 需求规格说明书 v3.2 §3.4。

## 1. 存储与去重

- 本地队列使用 **SQLite（WAL 模式）**；只保存元数据、定位信息、去重哈希、IMAP 水位、脱敏载荷和本地计数，**不保存邮件正文、原附件、真实明文邮箱**。
- 单端去重键：`local_mail_hash = sha256(raw_bytes)`（64 位小写十六进制）。
- IMAP 水位去重：记录 `(account, UIDVALIDITY, UID)`；`UIDVALIDITY` 变化时重建水位。
- 幂等键：`idempotency_key = "sha256:" + sha256(client_id + "|" + local_mail_hash)`。
- 优先级：`priority=1`（在线实时新信）优先于 `priority=2`（启动补拉 / 离线批量导入）。
- 消费：有界工作池，默认 2 个 Worker，上限 4 个；单封硬超时 10 秒；单封异常不影响其他任务。
- 崩溃恢复：`PENDING` 按 UID 重新从邮箱拉取（或重新读取离线文件）再检测；`QUEUED` 直接补报已存的脱敏载荷。

## 2. 状态定义

| 状态 | 类别 | 定义 |
| --- | --- | --- |
| `PENDING` | 核心态 | 已接入并按 `local_mail_hash` 去重入队；IMAP 邮件同步记录水位；离线导入记录文件路径 |
| `SCANNED` | 核心态 | 5 维检测完成，记录本地告警与 `local_case_id`；`LOW` 计入本地当日计数；`MEDIUM / HIGH` 进入脱敏流程 |
| `QUEUED` | 核心态 | 脱敏载荷通过 `Egress Guard`，断网或等待上报 |
| `REPORTED` | 核心态 | 服务端按 `(client_id, idempotency_key)` 幂等确认入库 |
| `BLOCKED` | 异常态 | `Egress Guard` 校验失败；禁止网络发送和自动重试，仅本地记录阻断原因并告警 |
| `FAILED` | 异常态 | 邮件解析异常或网络重试超次；隔离并支持受限指数退避重试，不阻塞其他邮件 |

## 3. 状态迁移

![客户端本地 SQLite 4+2 UML 状态机图](../docs/assets/d2-state-local-queue.svg)

| 迁移 | 触发条件 |
| --- | --- |
| → `PENDING` | 在线 IMAP 拉取或离线 `.eml` 导入，按内容哈希去重入队 |
| `PENDING` → `SCANNED` | Worker 在内存完成解析与 5 维评分（硬超时 10 秒） |
| `PENDING` → `FAILED` | MIME 畸形、ZIP 损坏或 10 秒硬超时（`fail_stage=PARSE`） |
| `SCANNED` → 终结（当日计数） | 判定为 `LOW`，同事务累加本地当日计数并置 `counted=true`，不逐封上报、不上报任何域名 |
| `SCANNED` → `QUEUED` | 判定为 `MEDIUM / HIGH`，组装脱敏载荷并通过 `Egress Guard` 三层安检 |
| `SCANNED` → `BLOCKED` | `Egress Guard` 任一校验失败（安全阻断终态，严禁发包与自动重试） |
| `QUEUED` → `REPORTED` | `POST /api/v1/alerts` 返回 200 / 201 幂等确认 |
| `QUEUED` → `FAILED` | 网络重试超上限或服务端返回 `422` 契约拒绝（`fail_stage=REPORT`） |
| `FAILED` → `PENDING` / `QUEUED` | 按 `fail_stage`（`PARSE` 回 `PENDING`、`REPORT` 回 `QUEUED`）执行受限指数退避重试 |
| 进程异常重启 | 未完成 `PENDING` 重拉再检；未计数 `SCANNED(LOW)` 补计；`QUEUED` 直接补报已存载荷；`REPORTED`/`BLOCKED` 不再重试 |

## 4. 在线 / 离线模式差异

| 项 | 在线模式 | 离线模式 |
| --- | --- | --- |
| 接入方式 | IMAP over TLS（真实邮箱 / Dovecot 沙箱） | 本地 `.eml` / 目录 / 可选 `.mbox` 导入 |
| 去重与定位 | 内容哈希 + `(account, UIDVALIDITY, UID)` | 内容哈希 + 文件路径 |
| 防护模式隔离 | 支持：`HIGH` 邮件移入 `PhishGuard-Quarantine`（先 `CREATE`，优先 `UID MOVE`，降级 `UID COPY` + `STORE \Deleted` + `UID EXPUNGE`），并依据 `COPYUID`（降级按 `Message-ID` 回查）原子更新本地定位映射 `(folder, uid)` | 不支持，不修改邮箱 |
| `ingest_source` | `imap_idle` 或 `imap_poll` | `eml_import` |
