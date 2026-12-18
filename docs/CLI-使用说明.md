# PhishGuard CLI 使用说明

> 面向使用者：安装 → 初始化 → 日常扫描 / 导入 / 上报 → 体检与排障。
> 命令入口：`phishguard`（= `phishguard.cli:main`，见 `client-agent/pyproject.toml`）。

## 0. 三步上手（大多数时候只用记这三条）

```bash
phishguard init            # 1) 粘贴 Web「复制绑定信息」的整段（client_id=… / token=…），回车走完
phishguard run inbox/      # 2) 一条命令跑完：同步规则 → 导入 → 上报 → 日计数
phishguard doctor          # 3) 体检；全绿就可以不管了
```

`run` 之后什么都可以不做：下次有新的 `.eml` 再跑一次 `phishguard run <路径>` 即可（重复文件自动跳过）。
想交互式操作就直接运行 `phishguard`（无参数）进面板。

## 1. 安装

仓库根目录已带虚拟环境 `.venv/`；新环境按下面装：

```bash
python -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/pip install -e ./client-agent      # 客户端 CLI + 规则引擎
```

装好后：

```bash
.venv/bin/phishguard --version    # → phishguard 1.0.1
.venv/bin/phishguard --help       # 子命令一览 + 示例
```

> 下文为简洁写作 `phishguard`，等价于 `.venv/bin/phishguard`。

## 2. 初始化：`phishguard init`

配置文件写到 `~/.phishguard/config.json`，权限 **600**（只写本机，不写仓库）。

### 2.1 交互向导

```bash
phishguard init
```

会依次问四样东西（回车沿用方括号里的默认值）：

```
PhishGuard 初始化（回车沿用方括号里的默认值）
  提示：可直接粘贴 Web「复制绑定信息」的整段（client_id=... / token=...）
  服务端地址 [http://127.0.0.1:8000]:
  client_id（或直接粘贴整段绑定信息） []:
  设备 Token（粘贴一次，仅写入本机文件） []:
  本地 DB 路径 [~/.phishguard/phishguard.sqlite3]:
已写入配置: /root/.phishguard/config.json（权限 600）
```

**快捷做法**：在 Web「规则与设备 → 设备 Token」点「复制绑定信息」后，在 `client_id` 那一问直接粘贴整段
（`client_id=pg-dev-xxxxxxxx` 换行 `token=…`）——`client_id` 和 `token` 会一起填好，后面的 Token 问题自动跳过。

### 2.2 非交互（脚本 / CI）

```bash
phishguard init \
  --server http://127.0.0.1:8000 \
  --client-id pg-dev-7a3b9c12 \
  --token <Agent Token> \
  --db ~/.phishguard/phishguard.sqlite3
```

### 2.3 init 之后可以省略参数

`config.json` 里已保存的值会自动兜底，子命令不必再写 `--db/--server/--token`：

```bash
phishguard scan mail.eml          # 用配置里的 db / client_id
phishguard deliver                # 用配置里的 server + token
phishguard doctor                 # 全部取配置
```

取值优先级：**命令行显式参数 > 环境变量 > 配置文件 > 默认值**。

| 配置项 | 环境变量 | 说明 |
| --- | --- | --- |
| `server_url` | `PHISHGUARD_SERVER_URL` | 平台地址，如 `http://127.0.0.1:8000` |
| `client_id` | `PHISHGUARD_CLIENT_ID` | 设备标识 `pg-dev-xxxxxxxx` |
| `token` | `PHISHGUARD_TOKEN` | 设备 Token（Agent Token） |
| `db` | `PHISHGUARD_DB` | 本地 SQLite 路径，默认 `~/.phishguard/phishguard.sqlite3` |

另：`PHISHGUARD_CONFIG` 可以把配置路径整体指到别处（测试/多环境用），默认 `~/.phishguard/config.json`。

## 3. 子命令

### 3.1 `phishguard run [路径...]`（一键，日常首选）

一条命令跑完整个日常流程：

```
① 同步规则（304 则不变更）→ ② 导入 .eml（目录默认递归）→ ③ 上报 QUEUED 告警 → ④ 上报每日计数
```

```bash
phishguard run inbox/                    # 最常见：一个目录，一条命令
phishguard run a.eml b.eml               # 也可以传多个文件
phishguard run                           # 不传路径：只做同步规则 + 上报 + 日计数
```

输出是一段人话汇总：

```
PhishGuard 一键跑：
  · 规则: updated v1.0.0
  · 导入: 18 封：待报 18 / 拦截 0 / 低危 0 / 失败 0 / 重复 0
  · 上报: 18/18 封
  · 日计数: 已上报
```

- 重复执行安全：同内容的 `.eml` 按哈希去重（显示「重复 N」），已上报的告警不会重发；
- 规则拉取失败会直接停止并说明原因（不会在没规则的情况下硬跑）；
- 需要精细控制时，下面的分步命令仍然可用（`run` 只是把它们串起来）。

### 3.2 `phishguard scan <文件.eml>`

只解析 + 评分单封邮件，**不落库、不联网**，输出 JSON 评分摘要。

```bash
phishguard scan sandbox-eval/dataset/malicious/M-11-fake-pdf-mz.eml
```

关键字段：`local_case_id` / `state`（SCANNED·QUEUED·BLOCKED·FAILED）/ `risk_level` /
`risk_score` / `sum_weights` / `override_floor` / `rules` / `evidences`。
`--rules <路径>` 可指定规则包（缺省 `shared/rules.json`）。

### 3.3 `phishguard import <路径...>`

把 .eml 导入本地队列：中高危进待报（`QUEUED`，须通过 Egress Guard 三层检查），
低危只累计本地每日计数，畸形样本记 `FAILED(PARSE)` 隔离且不崩溃。

```bash
phishguard import sandbox-eval/dataset --recursive
phishguard import a.eml b.eml --account team-a
```

- 目录**默认递归**（`--no-recursive` 可关）；重复内容按 `local_mail_hash` 去重（返回 `duplicate: true`）；
- `--account` 账号别名（仅本地记录，不上报）；
- 目录里没有 .eml 时提示并退出码 1。

### 3.4 `phishguard lookup <本机定位号>`

按 `PG-XXXX-YYYYMMDD-NNNN` 反查本地证据链、风险分与 EML 原文件位置（仅本机）。

```bash
phishguard lookup PG-0513-20261217-0004
```

定位号来自 `scan` / `import` 的输出。查不到 → 退出码 1 并提示检查定位号或 `--db`。

### 3.5 `phishguard sync-rules`

条件拉取规则包（60 秒周期任务用）：带 `If-None-Match`，304 不变更；200 时先校验
Schema + 规范化 JSON 摘要，通过才切换。

```bash
phishguard sync-rules
phishguard sync-rules --server http://127.0.0.1:8000 --token <Token>
```

返回：`{"result": "not_modified"|"updated", "version": "...", "sha256": "..."}`。
Token 被拒（401/403）→ 退出码 1，提示检查 Token 是否吊销 / 账号停用。

### 3.6 `phishguard deliver`

补报本地 `QUEUED` 的脱敏告警到 `POST /api/v1/alerts`，幂等键
`sha256(client_id + "|" + local_mail_hash)`，成功即标 `REPORTED`。

```bash
phishguard deliver
```

输出 `{"queued_total": N, "reported": M}`。遇 401/403 / 422 / 其他错误会立即停止并说明原因。

### 3.7 `phishguard daily`

上报本地每日扫描计数（只发数字 + client_id，无域名无正文）。

```bash
phishguard daily                    # 今天
phishguard daily --date 2026-12-17
```

当天没有计数时输出 `{"result": "no_counts"}` 且退出码 0。

### 3.8 `phishguard doctor`

逐项体检，人话结论 + 退出码：

| 检查项 | 说明 |
| --- | --- |
| 配置 | 配置文件是否存在 / 可读 / 三项必填是否齐 |
| 本地库 | DB 是否存在、能否打开、`mail_queue` 表在不在 |
| 服务端 | 探 `GET /api/v1/rules/latest`：200 / 401 / 403 都算「服务已在跑」 |
| Token | 拉一次规则包验 Token；401/403 判失败 |
| 规则版本 | 服务端版本 vs 本地 `rule_cache` 版本 |
| 待报队列 | `QUEUED` 数量，>0 提醒 `deliver` |

```bash
phishguard doctor
phishguard doctor --json      # 机器可读，便于脚本
```

输出示例：

```
PhishGuard doctor 体检结果：
  ✓ [PASS] 配置: /root/.phishguard/config.json 已配置 server=http://127.0.0.1:8000 client_id=pg-dev-7a3b9c12
  ✓ [PASS] 本地库: /root/.phishguard/phishguard.sqlite3 可读，表结构正常
  ✗ [FAIL] 服务端: 连不上 http://127.0.0.1:8000：<urlopen error [Errno 111] Connection refused>
  ...
有 1 项失败：先按上面提示处理，再跑一次 `phishguard doctor`。
```

### 3.9 `phishguard imap`（在线模式：真实邮箱 IMAP 增量拉取）

在线模式主路径：只读 `EXAMINE` → 按 `(账号别名, 文件夹)` 的 `UIDVALIDITY` / `last_uid` 水位做 `UID SEARCH` 增量 → `BODY.PEEK[]` 逐封取回（不改变已读状态）→ 走同一条解析 / 21 条规则 / Egress Guard 评分链路写入本地库 → 推进水位。**一次性执行，不是常驻循环**；中/高危会进入 `QUEUED`，之后照旧用 `phishguard deliver` 上报。

```bash
# 163 / QQ：网页版先开启 IMAP 后取得 16 位授权码（不是登录密码）
phishguard imap --host imap.163.com --ssl --user you@163.com --password <授权码>

# 加 --limit 5 只拉最新 5 封
phishguard imap --host imap.qq.com --ssl --user you@qq.com --limit 5 --folder INBOX
```

| 选项 | 说明 |
| --- | --- |
| `--host` | IMAP 服务器（163：`imap.163.com`；QQ：`imap.qq.com`） |
| `--ssl` | IMAPS 直连（163 / QQ 用这个）；不加则 STARTTLS。端口缺省 993（`--ssl`）/ 143 |
| `--port` | 端口，缺省按 `--ssl` 取 993 / 143 |
| `--user` / `--password` | 邮箱账号 + 授权码（TTY 下不给 `--password` 会交互输入，不回显） |
| `--folder` | 文件夹，缺省 `INBOX` |
| `--limit` | 本轮最多处理最新 N 封，缺省 20；`0` 表示不限制 |
| `--timeout` | IMAP 超时秒数，缺省 20 |
| `--send-id` | 登录后发送 RFC 2971 `ID`（`163.com` 自动发送） |
| `--no-verify-cert` | 跳过证书校验（仅本地自签沙箱用） |
| `--account` | 本地水位 / 记录用的账号别名（缺省 = `--user`） |

凭证优先级：命令行参数 > 环境变量（`PHISHGUARD_IMAP_HOST` / `_PORT` / `_USER` / `_PASSWORD` / `_FOLDER`）> `~/.phishguard/config.json` 的 `imap_host` / `imap_port` / `imap_user` / `imap_password` / `imap_folder`。

输出（JSON）：

```json
{
  "folder": "INBOX", "uidvalidity": 1, "total_uids": 3, "pulled": 3,
  "results": [{"uid": 101, "local_case_id": "PG-…", "state": "SCANNED", "risk_level": "LOW", "risk_score": 15, "duplicate": false}],
  "new_last_uid": 103
}
```

- 第二次运行只拉 `uid > last_uid` 的新邮件；`UIDVALIDITY` 变了会把 `last_uid` 重置为 0 从头拉（靠内容哈希去重）；
- 只读：`EXAMINE` + `BODY.PEEK[]`，不标已读、不移动邮件；邮件原文不落盘、不上传；
- 缺凭证 / 连接失败 / 登录失败都会给出中文提示与非 0 退出码。

## 4. 交互面板（无参数运行）

```bash
phishguard
```

只在 **TTY** 下进入；脚本 / 管道 / CI 里运行 `phishguard`（无参数）会直接打印
`usage: phishguard ...` 并退出码 0，**不会挂住等输入**。

面板内容：

```
────────────────────────────────────────────────────────
 PhishGuard 本地客户端 · 交互面板
────────────────────────────────────────────────────────
 服务端    : http://127.0.0.1:8000
 规则版本  : v1.0.0
 待报队列  : 2 封
 本地 DB   : /root/.phishguard/phishguard.sqlite3
────────────────────────────────────────────────────────
  1. 一键跑 同步规则 → 导入 .eml → 上报 → 日计数
  2. 扫描   扫描单封 .eml 并输出评分摘要（不落库）
  3. 诊断   doctor：配置 / DB / 服务端 / Token / 规则 / 队列
  4. 帮助   打印命令速查表

phishguard>
```

| 输入 | 行为 |
| --- | --- |
| `1` | 一键跑：问你一个路径（回车则只做同步+上报+日计数） |
| `2` / `3` / `4` | 扫描 / 诊断 / 帮助 |
| `?`、`help`、`ls` | 打印命令速查表 |
| 直接输入命令（`import …`、`deliver`、`sync-rules`、`doctor`） | 等价于在命令行里敲 |
| `q`、`quit`、`exit` | 退出面板（退出码 0） |
| `clear` / `cls` | 清屏并重绘状态条 |
| 其他未知输入 | 提示「没有这个选项」并保留在原面板，不退出 |

面板里单个动作失败不会把面板带崩（打印原因后重绘状态条）；`Ctrl-C` 中断当前动作，
再按 `Ctrl-D` / `q` 退出。

## 5. 退出码

| 退出码 | 含义 |
| --- | --- |
| `0` | 成功 / 面板正常退出 / `doctor` 全通过（最多带 WARN） |
| `1` | 业务失败：`doctor` 有 FAIL 项、`lookup` 查不到定位号、`deliver`/`sync-rules`/`daily` 被服务端拒绝、导入目录里没有 .eml |
| `2` | 用法/参数问题：缺 `--server`/`--token`、文件或路径不存在、非 TTY 下跑 `phishguard init` 没给 flag、配置文件缺必填项 |
| `130` | Ctrl-C 取消 |

错误信息一律人话 + 修复建议，不打印 Python 堆栈：

```
错误：缺少服务端地址。运行 `phishguard init`，或加 --server http://127.0.0.1:8000
错误：文件不存在: /tmp/nope.eml（检查路径，或先运行生成评测集的命令）
```

## 6. FAQ

**Q：`phishguard` 跑起来没输出就退出了？**
A：当前不是 TTY（被管道/脚本/CI 包着），按设计只打印 usage 退出。交互面板请直接在终端里跑。

**Q：报「缺少服务端地址 / 缺少 Token」？**
A：先 `phishguard init`（写 `~/.phishguard/config.json`），或临时用
`--server` / `--token`，或用 `PHISHGUARD_SERVER_URL` / `PHISHGUARD_TOKEN` 环境变量。

**Q：`doctor` 说 Token 被拒绝（HTTP 401）？**
A：Token 明文只在签发时展示一次。到 Web 平台「规则与设备管理 / 我的设备 Token」重新签发，
再 `phishguard init --token <新 Token>`。

**Q：`doctor` 说连不上服务端？**
A：确认平台已启动（`make run` 或 `uvicorn app.main:app`），地址端口要写对（含 `http://`）。

**Q：`lookup` 找不到定位号？**
A：定位号只在 `scan` / `import` 的输出里有；另外确认 `--db`（或配置里的 `db`）指向同一个库文件。

**Q：本地 DB 在哪？想重置怎么办？**
A：默认 `~/.phishguard/phishguard.sqlite3`。想重置就停掉 CLI 后删掉这个文件，下次 `import` 会自动重建。

**Q：`import` 后队列一直是 `QUEUED`，平台没收到？**
A：`QUEUED` 表示本地待报（中高危未上报），跑 `phishguard deliver` 补报（需 `--server` + `--token`）。

**Q：`R-BL-001` / `R-BL-002` 本地 scan 从来不命中？**
A：黑名单规则要规则包里的 `blacklists` 有值才会触发。`shared/rules.json` 的默认
`blacklists` 是空表（平台通过规则包下发后才非空）；评测与覆盖测试是在内存里注入评测用
黑名单来验证这两条规则的。
