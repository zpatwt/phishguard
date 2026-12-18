<div align="center">

# 🛡️ PhishGuard

**企业邮件安全与反钓鱼系统** · 终端本地检测 × 平台研判 × 全白盒规则 × 防篡改审计

![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)
![Vue 3](https://img.shields.io/badge/Vue-3.5-42b883?logo=vuedotjs&logoColor=white)
![pytest](https://img.shields.io/badge/pytest-145%20passed-2ea44f)
![Eval](https://img.shields.io/badge/eval-20%2F20%20detection-2ea44f)
![License](https://img.shields.io/badge/License-MIT-lightgrey)
[![CI](https://github.com/zpatwt/phishguard/actions/workflows/ci.yml/badge.svg)](https://github.com/zpatwt/phishguard/actions/workflows/ci.yml)

[⚡ 快速开始](#-快速开始) · [📸 界面预览](#-界面预览) · [📈 评测与测试](#-评测与测试) · [📚 文档](#-文档) · [🤝 贡献](#-贡献) · [English](./README.en.md)

</div>

PhishGuard 是面向企业邮箱场景的邮件安全与反钓鱼系统，覆盖 **终端检测 → 告警上报 → 平台研判 → 规则运营 → 态势看板 → 防篡改审计** 的完整闭环。系统由本地客户端 Agent、服务端 API 与 Web 管理平台三部分组成，检测逻辑采用 5 维 21 条确定性规则的完全白盒评分。架构图与详细设计见 [D3 详细设计说明书](docs/D3-详细设计说明书.md)。

## 📸 界面预览

<p align="center">
  <img src="./docs/assets/screenshot-dashboard.png" alt="PhishGuard 风险态势看板" width="100%" />
</p>
<p align="center"><sub><b>风险态势看板</b> · 实时安全状态 · 7 日扫描 / 告警趋势 · 5 维攻击分布 · 同源钓鱼战役</sub></p>

<p align="center">
  <img src="./docs/assets/screenshot-alerts.png" alt="PhishGuard 可疑告警中心" width="100%" />
</p>
<p align="center"><sub><b>可疑告警中心</b> · 风险等级 / 状态 / 发件域筛选 · 命中依据与处置入口</sub></p>


## 📊 速览

| 维度 | 数字 |
| --- | --- |
| 检测规则 | 5 维 21 条 · 全白盒确定性评分 |
| 自动化测试 | pytest 145 项（client 123 / server 22）+ 4 个契约校验 |
| 标准评测集 | 32 封（20 恶意 / 10 正常 / 2 畸形）· 检出 20/20 · 误报 0/10 · 规则覆盖 21/21 |
| API | 9 组 · 17 路径 · 20 操作（OpenAPI 3.1） |
| 数据模型 | 客户端 SQLite 8 表 · 平台 14 表（WAL） |
| 交付 | 一条命令：`./scripts/start-dev.sh` |

## 🎯 为什么是 PhishGuard

- **原文不出端的隐私模型** — 解析、检测、评分全部在终端内存里完成，平台只接收脱敏指标；从架构上杜绝原文泄露；
- **全白盒、可复核** — 不依赖黑盒模型：21 条确定性规则 + 加权评分 + 证据模板，每次命中都能逐项复算；
- **端云闭环** — 终端检测 → 上报 → 平台研判 → 一键拉黑 → 新规则版本热同步，而不是几个孤立的工具拼在一起；
- **轻到能一键跑** — 单进程 FastAPI + SQLite WAL，前端同源托管，零 Redis / MQ / Nginx。

## ✨ 核心特性

| Feature | Description |
| --- | --- |
| 🔍 **5 维 21 条白盒规则** | 身份认证对齐 · 形近仿冒域名 · 链接欺骗 · 附件魔数 · 黑名单与诱饵内容；确定性加权评分，证据链逐条可追溯 |
| 🔒 **原文不离端** | 邮件正文、主题原文、真实明文邮箱、原始附件与文件名只在终端内存中处理，不上传、不落库、不写日志 |
| 🚧 **Egress Guard 出站安检** | 三层 Fail-Closed：Schema 白名单 → 证据模板 → 敏感内容黑名单；6 类脏数据 `DG-01~06` 全部本地拦截 |
| 📍 **定位号反查** | 定位号 `PG-XXXX-YYYYMMDD-NNNN`，`phishguard lookup` 只读反查本地证据链与原始邮件位置 |
| ⚡ **一键拉黑 & 回溯重标** | 同一事务内：写黑名单 → 发布新规则版本 → 回溯标记历史告警（P1-02） |
| 🧩 **跨端钓鱼战役** | 按发件域 / 附件哈希 / 诱饵标签自动归并告警，统计受影响用户（P1-01） |
| 📊 **态势看板** | 统计卡 · 7 日趋势 · 5 维攻击分布 · 同源钓鱼战役 · 规则效能（P1-03） |
| 🔗 **审计哈希链** | 敏感操作全量留痕，`prev_hash` 链式 SHA-256 + 锚点导出，可检测篡改 / 缺行 / 截断 / 整链重算 |
| 👥 **三权分立 RBAC** | 员工 / 安全管理员 / 审计员，按角色裁剪数据可见范围 |
| 🧪 **标准评测集** | 32 封 = 20 恶意 + 10 正常 + 2 畸形；当前 `v1.0.0` 规则包 TP=20、FN=0、FP=0、TN=10，检出率 100%，规则覆盖 21/21 |
| 🚀 **一键启动** | `./scripts/start-dev.sh` —— 建 venv、装包、构建前端、seed 演示数据、启动服务，访问 `http://127.0.0.1:8000` |
| 📦 **零中间件** | 单进程 FastAPI + SQLite WAL，无 Redis / MQ / Nginx；预留 PostgreSQL / MySQL 迁移 |

## 🧱 三条安全红线

1. **原文不离端**：邮件正文、主题原文、真实明文邮箱、原始附件与文件名不离开终端，不上传、不落平台库、不写日志；
2. **低危不露域**：低危邮件仅在终端本地按天计数，平台只接收纯数字统计，不包含任何域名；
3. **检测全白盒**：5 维 21 条规则（`identity_auth`、`lookalike_domain`、`phishing_url`、`attachment_magic`、`blacklist_bait`）确定性加权评分，证据链可逐条追溯，无黑盒模型。

## 🏗️ 技术栈

```
终端 Agent   Python 3.13 · imaplib · sqlite3 (WAL) · jsonschema · tldextract · rapidfuzz · confusable-homoglyphs
服务端 API   FastAPI · Uvicorn · SQLite (WAL) · bcrypt · PyJWT · jsonschema
Web 前端     Vue 3 · TypeScript · Vite 5 · Naive UI · Pinia · Vue Router · ECharts 5 · Tailwind CSS
沙箱 / 评测  Docker Dovecot 2.4.5 · pytest 9 · 32 封标准评测集
```

## 🚀 快速开始

### 环境要求

- Python 3.11 及以上（本地验证环境：Python 3.13.5）
- Node.js 20 及以上、npm（本地验证环境：Node 26.15.0 / npm 11.21.3）
- 可选：Docker（仅在使用 `sandbox-eval/docker-compose.yml` 启动本地 Dovecot 沙箱时需要）

### 一键启动

在仓库根目录执行：

```bash
./scripts/start-dev.sh
```

脚本依次完成以下步骤：

1. 创建 `.venv` 并安装 `client-agent`、`server-api`（editable 安装）；
2. 首次运行时执行 `npm install && npm run build` 生成 `web-ui/dist`；
3. 首次运行时初始化演示数据库 `server-api/data/phishguard.db`，写入审计员、管理员、两名员工账号与默认规则包 `v1.0.0`；
4. 生成并持久化本地 JWT 密钥（`server-api/data/.jwt_secret`，权限 600）；
5. 启动服务，浏览器访问 **http://127.0.0.1:8000** 即可进入登录页。

首次启动会打印四个演示账号及密码。密码可通过环境变量覆盖（仅在首次建库时生效）：

| 账号 | 角色 | 口令环境变量 |
| --- | --- | --- |
| `auditor` | 审计员（全局唯一） | `PG_AUDITOR_PASSWORD` |
| `admin` | 安全管理员 | `PG_ADMIN_PASSWORD` |
| `alice` | 员工 | `PG_EMPLOYEE_PASSWORD` |
| `bob` | 员工 | `PG_EMPLOYEE2_PASSWORD` |

其他常用环境变量：`PORT`（默认 `8000`）、`PHISHGUARD_DB`（平台库路径）、`PHISHGUARD_JWT_SECRET`（不设置则读取或生成本地密钥文件）、`REBUILD_WEB=1`（强制重建前端）。

> 上述默认账号与自动生成密钥仅用于本地开发与课程演示。正式部署必须使用强密码并通过 `PHISHGUARD_JWT_SECRET` 显式提供固定密钥。

<details>
<summary>手工启动（等价步骤）</summary>

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e ./client-agent -e ./server-api

# 构建前端（产物由 FastAPI 同源托管）
(cd web-ui && npm install && npm run build)

# 初始化演示账号与规则包（自行设置强密码）
phishguard-admin --db server-api/data/phishguard.db seed \
  --auditor-password '<审计员密码>' --admin-password '<管理员密码>' \
  --employee-password '<员工密码>' --employee2-password '<员工2密码>'

export PHISHGUARD_DB="$PWD/server-api/data/phishguard.db"
export PHISHGUARD_JWT_SECRET="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
uvicorn app.main:app --app-dir server-api --host 127.0.0.1 --port 8000
```

</details>

前端独立开发时可在 `web-ui/` 下执行 `npm run dev`，Vite 已将 `/api` 代理到 `http://127.0.0.1:8000`。

## 🗂️ 项目结构

```
PhishGuard/
├── client-agent/              # 本地邮件安全 Agent（Python 3.13 · phishguard CLI）
│   ├── phishguard/
│   │   ├── cli.py             # scan / import / lookup / sync-rules / deliver / daily
│   │   ├── imap_client.py     # IMAP 只读接入（EXAMINE + BODY.PEEK[] · IDLE · 163 ID · UID MOVE）
│   │   ├── parser.py          # 静态解析（MIME / HTML / 附件魔数 / ZIP 中央目录）
│   │   ├── rules_engine.py    # 5 维 21 条白盒规则与评分
│   │   ├── egress.py          # Egress Guard 三层出站安检
│   │   ├── pipeline.py        # 扫描流水线 · 4+2 队列
│   │   ├── store.py           # 本地 SQLite（WAL，8 表）
│   │   ├── domains.py         # IDNA / TR39 同形字折叠
│   │   └── timeout.py         # 10 秒子进程硬超时
│   └── tests/                 # 123 项 pytest
├── server-api/                # 平台 API（FastAPI + SQLite WAL）
│   ├── app/
│   │   ├── main.py            # 9 组 17 路径 20 操作 · 鉴权 / RBAC / 限流
│   │   ├── audit.py           # SHA-256 审计哈希链 · 锚点 · 校验
│   │   ├── security.py        # bcrypt · JWT · Agent Token 哈希
│   │   ├── db.py              # 建库 · 事务（BEGIN IMMEDIATE）
│   │   ├── rules_utils.py     # 规则包规范化 / 摘要 / 校验
│   │   ├── seed.py            # 演示账号 · 默认规则包
│   │   └── cli.py             # phishguard-admin 运维 CLI
│   └── tests/                 # 22 项 pytest
├── web-ui/                    # 管理平台前端（Vue 3 + TypeScript + Vite）
│   └── src/{views,components,stores,router,api}/
├── shared/                    # 冻结契约（唯一口径）
│   ├── schemas/               # 3 个 JSON Schema
│   ├── rules.json             # 5 维 21 条规则与黑白名单（v1.0.0）
│   ├── openapi.yaml           # OpenAPI 3.1 · 17 路径 / 20 操作
│   ├── ddl/                   # 客户端 8 表 / 平台 14 表
│   ├── api-contract.md · rbac.md · state-machine.md · dirty-data.md
│   └── tests/                 # validate.py 等契约门禁
├── sandbox-eval/              # 32 封标准评测集 · Dovecot 沙箱 · 端到端评测
├── Makefile                   # make help / validate / test / eval / run
├── .github/workflows/ci.yml   # CI：契约校验 + pytest + 评测 + 前端构建
├── scripts/
│   ├── start-dev.sh           # 一键启动
│   └── render_whiteboard.py   # .whiteboard → SVG 渲染器
└── docs/                      # D1 立项 · D2 需求 · D3 设计 · D4 测试报告 / 演示脚本
    └── assets/                # 架构图与 UML 图（SVG / PNG）
```

> `sandbox-eval/dataset/*.eml` 体积较大（含 26MB 超大附件样本），可由 `generate_dataset.py` 随时重建，不纳入版本库。

## 🖥️ CLI 使用

命令行手册见 **[`docs/CLI-使用说明.md`](docs/CLI-使用说明.md)**（安装 / `init` / `run` / 每个子命令 / 交互面板 / 退出码 / FAQ）。

**三步上手**（日常只记这三条）：

```bash
.venv/bin/phishguard init            # 1) 粘贴 Web「复制绑定信息」整段（client_id=… / token=…），回车走完
.venv/bin/phishguard run inbox/      # 2) 一条命令跑完：同步规则 → 导入 → 上报 → 日计数
.venv/bin/phishguard doctor          # 3) 体检：配置 / DB / 服务端 / Token / 规则版本 / 待报队列
```

- `phishguard`（无参数）→ 交互面板（1 一键跑 / 2 扫描 / 3 诊断 / 4 帮助；非 TTY 下打印 usage 退出，不挂脚本）
- `import` 的目录默认递归；重复 `.eml` 按哈希去重；`run` 重复执行幂等
- `init` 之后子命令可以省略 `--db/--server/--token`（配置兜底；优先级 显式参数 > 环境变量 > 配置文件 > 默认值）

## 🧪 客户端使用

1. 登录 Web 平台，管理员或员工均可在「规则与设备管理 / 我的设备 Token」中签发设备 Token：只需填写设备备注名，`client_id` 由服务端自动生成，Token 明文仅展示一次。
2. 生成并导入评测样本（默认 `--db` 为 `~/.phishguard/phishguard.sqlite3`）：

```bash
.venv/bin/python sandbox-eval/generate_dataset.py          # 生成 32 封样本（含 26MB 超大附件样本）
.venv/bin/phishguard --db /tmp/pg-demo.sqlite3 import sandbox-eval/dataset --recursive --client-id <client_id>
.venv/bin/phishguard --db /tmp/pg-demo.sqlite3 lookup PG-7A3B-20261215-0042
.venv/bin/phishguard --db /tmp/pg-demo.sqlite3 sync-rules --server http://127.0.0.1:8000 --token <Token>
.venv/bin/phishguard --db /tmp/pg-demo.sqlite3 deliver --server http://127.0.0.1:8000 --token <Token>
.venv/bin/phishguard --db /tmp/pg-demo.sqlite3 daily --server http://127.0.0.1:8000 --token <Token> --client-id <client_id>
```

- `import` 将中高危邮件放入待报队列（须通过 Egress Guard 三层检查）或阻断记录，低危邮件仅累计在本地 `daily_local_counts`，畸形样本记为 `FAILED`，不崩溃；
- `lookup` 依据本机定位号 `PG-XXXX-YYYYMMDD-NNNN` 反查本地证据链与原始邮件位置，便于隔离与取证；
- `deliver` 补报本地 `QUEUED` 告警，幂等键为 `sha256(client_id + "|" + local_mail_hash)`，重复上报由服务端去重；
- `sync-rules` 携带 `If-None-Match` 条件拉取规则包，304 时不变更；200 时校验 Schema 与规范化 JSON 摘要后才切换；
- `imap_client.ReadOnlyImap` 提供只读 `EXAMINE` + `BODY.PEEK[]` 拉取、163 `ID` 命令与隔离移动（`UID MOVE`，降级 `UID COPY + STORE \Deleted + UID EXPUNGE`）；本地 Dovecot 沙箱见 `sandbox-eval/README.md`。
- `phishguard imap`：在线模式一次增量拉取（只读 `EXAMINE` + `BODY.PEEK[]`，按 `UIDVALIDITY` / `last_uid` 水位）——`phishguard imap --host imap.163.com --ssl --user you@163.com --password <授权码>`；详见 `docs/CLI-使用说明.md` §3.9。

## 📊 服务端 API 概览

接口契约以 `shared/openapi.yaml` 为准，共 9 组 17 路径 20 个操作，核心能力如下：

| 模块 | 能力 |
| --- | --- |
| 认证与账号 | `POST /api/v1/auth/login`：bcrypt 校验、按 IP 与用户名双桶限流、失败 10 次锁定 15 分钟；HS256 JWT 有效期 7200 秒；每次请求校验账号启用状态 |
| 设备 Token | 签发 / 列表 / 吊销；`client_id` 格式 `pg-dev-<8位十六进制>`；列表绝不返回 Token 明文或哈希；员工仅可管理本人设备；`GET /api/v1/users` 仅管理员可查用户列表（设备绑定弹窗选归属员工） |
| 告警接入 | `POST /api/v1/alerts` 支持 Agent Token，二次 Schema 校验，`(client_id, idempotency_key)` 幂等；写入告警、证据、附件脱敏元数据并归并跨端钓鱼战役 |
| 告警检索与处置 | 按角色裁剪可见范围；状态机 `pending → appealed / confirmed_malicious / false_positive`；管理员一键拉黑在同一事务内提取发件域与附件 SHA256 写入黑名单、补丁位递增发布新规则版本并回溯标记历史告警 |
| 规则管理 | `GET /api/v1/rules/latest` 支持 `ETag` / `If-None-Match` → 304；管理员发布、查看历史、回滚（以新版本发布旧内容）；`include=efficacy` 输出规则效能 |
| 统计看板 | `GET /api/v1/stats/overview?include=campaigns`：扫描总数、告警数、高危占比、确认恶意率、误报率、7 日趋势、5 维攻击分布与战役；员工视角仅本人数据且不暴露其他受害人数 |
| 每日计数 | `POST /api/v1/stats/daily`：仅接收 `client_id/date/scanned_total/low/medium/high`，并校验总数等于三类之和 |
| 审计与合规 | 所有敏感操作写入 SHA-256 哈希链（`prev_hash` + 规范化 JSON），导出锚点、全链/锚点校验，可检测篡改、缺行、尾部截断与整链重算 |
| 运维 CLI | `phishguard-admin init-db / seed / create-user / disable-user / set-role`；停用账号级联吊销其全部 Token |

权限矩阵与状态机细节见 `shared/rbac.md`、`shared/state-machine.md`、`shared/api-contract.md`。

## 🖥️ Web 管理平台

- **登录与角色守卫**：未登录跳转登录页；`/audit` 仅审计员可访问；审计员全局只读，员工不可见他人告警；
- **风险态势看板**：统计卡片、7 日扫描/告警趋势图、5 维攻击分布图、P1-01 同源钓鱼战役列表；
- **告警中心**：风险等级 / 处置状态 / 发件域 / 回溯标记筛选与分页；详情抽屉展示脱敏元数据、证据链、附件类型与 SHA256、处置记录；员工可对本人待处置告警提交一次误报申诉，管理员可确认恶意、标记误报或一键拉黑；
- **规则与设备管理**：管理员可查看并编辑 21 条规则与黑白名单 JSON，校验后发布新版本；查看版本历史并回滚、规则效能（P1-03）、签发/吊销设备 Token；
- **合规审计中心**：分页查看审计日志、复制哈希、导出当前锚点、执行全链或锚点校验并展示结果。

## 📈 评测与测试

```bash
# 1) 契约校验（Schema / 规则 / 示例 / 脏数据门禁 / DDL / OpenAPI）
.venv/bin/python shared/tests/validate.py
.venv/bin/python shared/tests/validate_ddl.py
.venv/bin/python shared/tests/validate_openapi.py
.venv/bin/python sandbox-eval/generate_dataset.py --check

# 2) 自动化测试
(cd client-agent && ../.venv/bin/python -m pytest -q)   # 123 passed
(cd server-api && ../.venv/bin/python -m pytest -q)     # 22 passed

# 3) 32 封评测集端到端评测（输出混淆矩阵、检出率、误报率、P50/P95、规则覆盖）
.venv/bin/python sandbox-eval/run_evaluation.py --out sandbox-eval/evaluation-report.json
```

也可用 Makefile 一条命令跑：`make validate`（契约校验）· `make test`（校验 + 145 项 pytest）· `make eval`（32 封评测）· `make run`（一键启动）· `make help` 看全部。

当前评测结果（规则包 `v1.0.0`，32 封 = 20 恶意 + 10 正常 + 2 畸形）：

| 指标 | 结果 |
| --- | --- |
| 混淆矩阵 | TP=20，FN=0，FP=0，TN=10 |
| 检出率 | 20/20 = 100% |
| 误报率 | 0/10 = 0% |
| 崩溃 / 超时 | 0 |
| 单封耗时 | 均值 13.5 ms，P50 1.1 ms，P95 8.4 ms，最大 382.9 ms（26MB 超限样本） |
| 规则覆盖 | 21/21（含 R-BL-001 / R-BL-002） |
| 验收项 | 恶意检出 ≥16/20 ✓；误报 ≤1/10 ✓；崩溃为 0 ✓；规则覆盖 21/21 ✓ |

完整测试记录、需求覆盖对照与已知限制见 [`docs/D4-测试报告.md`](docs/D4-测试报告.md)；现场演示步骤见 [`docs/D4-演示脚本.md`](docs/D4-演示脚本.md)；21 条规则的正反例与评测命中见 [`docs/规则覆盖矩阵.md`](docs/规则覆盖矩阵.md)（由 `scripts/build_rule_coverage.py` 自动生成）；命令行手册见 [`docs/CLI-使用说明.md`](docs/CLI-使用说明.md)。

## 🔐 安全与数据边界

- 客户端出站前执行 Egress Guard 三层 Fail-Closed 检查：L1 `alert.schema.json` 校验、L2 `evidence_template` 模板匹配、L3 敏感内容黑名单（明文邮箱、长段中文、Base64 长串、敏感查询参数等）；6 类脏数据 `DG-01~06` 全部在本地拦截；
- 单封扫描在独立子进程中执行，10 秒硬超时；解析器不执行代码、不下载外链、不解压落盘，ZIP 仅读取中央目录，附件魔数按文件头判定；
- 平台数据库、日志与审计记录只保存脱敏指标与证据，运维人员亦无法还原邮件原文；
- 本地 SQLite 文件权限收紧为 0600；平台侧仅保存 Agent Token 的 SHA-256，明文只在签发时一次性展示。

## ⚠️ 已知限制与 Roadmap

- **真实邮箱在线验收**：**163 邮箱已实测通过**——使用真实 163 邮箱授权码经 `imap.163.com:993`（SSL + RFC 2971 `ID`）只读 `EXAMINE` + `BODY.PEEK[]` 拉取并完成本地 `scan_bytes` 检测（`phishguard imap` 子命令）；QQ 授权码暂未配置，仍以本地 Dovecot 沙箱（9/9 冒烟）与 993/TLS 握手探测覆盖；
- **评测集运行路径**：32 封样本走客户端 `scan_bytes` 离线流水线，未逐封经 Dovecot 投递后 IMAP 拉取（在线协议路径由沙箱冒烟单独覆盖）；
- **前端包体积（已优化）**：路由懒加载 + ECharts 按需引入（`echarts` / `zrender` 独立 chunk）——主包 344.75 kB（gzip 111.07 kB），最大 chunk 344.75 kB，`vue-tsc` + `vite build` 已无 >500 kB 警告；
- **依赖提示**：服务端测试有 1 条 Starlette 关于 `httpx` 的弃用警告，不影响结果；
- **规则权重校准**：32 封样本上 `v1.0.0` 规则包全部符合预期，未调权重；扩展评测集后可结合规则效能数据复核。

## 🤝 贡献

欢迎 Issue / PR！提交前请确认：

1. `shared/` 契约是唯一口径 —— 改动后跑 `shared/tests/validate*.py` 与 `generate_dataset.py --check`；
2. 回归通过 —— 两端 pytest 145 项，`run_evaluation.py` 的 TP=20 / FP=0 应保持不变；
3. 启动冒烟 —— `./scripts/start-dev.sh` 能起，`http://127.0.0.1:8000` 可登录。

## 📚 文档

| 文档 | 内容 |
| --- | --- |
| [D1 小组立项方案](docs/D1-小组立项方案.md) | 立项、目标与总体方案 |
| [D2 需求规格说明书](docs/D2-需求规格说明书.md) | 需求规格、判定口径与验收标准 |
| [D3 详细设计说明书](docs/D3-详细设计说明书.md) | 详细设计、接口契约与核心算法 |
| [D4 测试报告](docs/D4-测试报告.md) | 测试记录、需求覆盖对照与已知限制 |
| [D4 演示脚本](docs/D4-演示脚本.md) | 现场演示步骤与讲解要点 |
| [shared/api-contract.md](shared/api-contract.md) | API 契约与错误码 |
| [shared/rbac.md](shared/rbac.md) · [state-machine.md](shared/state-machine.md) · [dirty-data.md](shared/dirty-data.md) | 权限矩阵 · 状态机 · 脏数据门禁 |
| [sandbox-eval/connectivity-report.md](sandbox-eval/connectivity-report.md) | Dovecot 沙箱 9/9 冒烟报告 |

## 💐 Contributors

感谢一起把 PhishGuard 做出来的伙伴（人类 + AI）：

<div align="center">
<table>
  <tr>
    <td align="center"><img src="./docs/assets/contributors/deepseek.png" width="64" alt="DeepSeek" /><br /><sub><b>DeepSeek</b></sub></td>
    <td align="center"><img src="./docs/assets/contributors/gemini.png" width="64" alt="Gemini" /><br /><sub><b>Gemini</b></sub></td>
    <td align="center"><img src="./docs/assets/contributors/cindy.png" width="64" alt="Cindy" /><br /><sub><b>Cindy</b></sub></td>
    <td align="center"><img src="./docs/assets/contributors/alma.png" width="64" alt="Alma" /><br /><sub><b>Alma</b></sub></td>
  </tr>
</table>
</div>

## 📄 License

[MIT](LICENSE) © 2026 zpatwt

---

<sub>架构图由 GenOffice 白板手绘，经 [`scripts/render_whiteboard.py`](scripts/render_whiteboard.py) 渲染；README 结构参考 FastAPI · Supabase · Dify · MemChat 等开源项目。</sub>
