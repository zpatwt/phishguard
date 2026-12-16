# PhishGuard 企业邮件安全与反钓鱼系统

PhishGuard 是面向企业邮箱场景的邮件安全与反钓鱼系统，覆盖终端检测、平台研判、规则运营、态势看板与防篡改审计的完整闭环。系统由本地客户端 Agent、服务端 API 与 Web 管理平台三部分组成，检测逻辑采用 5 维 21 条确定性规则的完全白盒评分，并贯穿三条不可妥协的安全红线：

1. **原文不离端**：邮件正文、主题原文、真实明文邮箱、原始附件与文件名不离开终端，不上传、不落平台库、不写日志；
2. **低危不露域**：低危邮件仅在终端本地按天计数，平台只接收纯数字统计，不包含任何域名；
3. **检测全白盒**：5 维 21 条规则（`identity_auth`、`lookalike_domain`、`phishing_url`、`attachment_magic`、`blacklist_bait`）确定性加权评分，证据链可逐条追溯，无黑盒模型。

## 系统架构总览

<p align="center">
  <img src="./docs/assets/phishguard-functional-architecture.png" alt="PhishGuard 功能架构图" width="100%" />
</p>
<p align="center"><sub><b>功能架构图</b> · 三类角色（员工 / 安全管理员 / 合规审计员）与公共能力</sub></p>

<p align="center">
  <img src="./docs/assets/phishguard-technical-architecture.png" alt="PhishGuard 技术架构图" width="620" />
</p>
<p align="center"><sub><b>技术架构图</b> · 展示层 / 接入层 / 应用层 / 数据层 / 运行环境</sub></p>

## 目录结构

| 目录 / 文件 | 说明 |
| --- | --- |
| `shared/` | 冻结契约：3 个 JSON Schema、21 条规则 `rules.json`、OpenAPI 3.1、客户端/平台 DDL、状态机与 RBAC 说明、脏数据门禁、校验脚本 |
| `client-agent/` | 本地邮件安全 Agent（Python 3.13）：`phishguard` 命令行、静态解析器、规则引擎、Egress Guard、4+2 队列、定位号反查、IMAP 只读接入、规则热同步 |
| `server-api/` | 平台 API（FastAPI + SQLite WAL）：登录限流与 JWT、设备 Token、告警幂等接入、处置状态机、一键拉黑与回溯重标、规则发布/回滚/ETag、看板统计、审计哈希链、运维 CLI |
| `web-ui/` | 管理平台前端（Vue 3 + TypeScript + Vite + Naive UI + Pinia + Vue Router + ECharts） |
| `sandbox-eval/` | 30 封标准评测集生成器、Dovecot 沙箱与 IMAP 冒烟脚本、端到端评测脚本与评测报告 |
| `scripts/start-dev.sh` | 本地一键启动脚本 |
| `docs/` | D1 立项、D2 需求规格、D3 详细设计、D4 测试报告与演示脚本 |
| `sandbox-eval/dataset/*.eml` | 评测样本（体积较大，可由生成器随时重建，不纳入版本库） |

## 环境要求

- Python 3.11 及以上（本地验证环境：Python 3.13.5）
- Node.js 20 及以上、npm（本地验证环境：Node 26.15.0 / npm 11.21.3）
- 可选：Docker（仅在使用 `sandbox-eval/docker-compose.yml` 启动本地 Dovecot 沙箱时需要）

## 一键启动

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

### 手工启动（等价步骤）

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

前端独立开发时可在 `web-ui/` 下执行 `npm run dev`，Vite 已将 `/api` 代理到 `http://127.0.0.1:8000`。

## 客户端使用

1. 登录 Web 平台，管理员或员工均可在「规则与设备管理 / 我的设备 Token」中签发设备 Token：只需填写设备备注名，`client_id` 由服务端自动生成，Token 明文仅展示一次。
2. 生成并导入评测样本（默认 `--db` 为 `~/.phishguard/phishguard.sqlite3`）：

```bash
.venv/bin/python sandbox-eval/generate_dataset.py          # 生成 30 封样本（含 26MB 超大附件样本）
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

## 服务端 API 概览

接口契约以 `shared/openapi.yaml` 为准，共 9 组 15 路径 18 个操作，核心能力如下：

| 模块 | 能力 |
| --- | --- |
| 认证与账号 | `POST /api/v1/auth/login`：bcrypt 校验、按 IP 与用户名双桶限流、失败 10 次锁定 15 分钟；HS256 JWT 有效期 7200 秒；每次请求校验账号启用状态 |
| 设备 Token | 签发 / 列表 / 吊销；`client_id` 格式 `pg-dev-<8位十六进制>`；列表绝不返回 Token 明文或哈希；员工仅可管理本人设备 |
| 告警接入 | `POST /api/v1/alerts` 支持 Agent Token，二次 Schema 校验，`(client_id, idempotency_key)` 幂等；写入告警、证据、附件脱敏元数据并归并跨端钓鱼战役 |
| 告警检索与处置 | 按角色裁剪可见范围；状态机 `pending → appealed / confirmed_malicious / false_positive`；管理员一键拉黑在同一事务内提取发件域与附件 SHA256 写入黑名单、补丁位递增发布新规则版本并回溯标记历史告警 |
| 规则管理 | `GET /api/v1/rules/latest` 支持 `ETag` / `If-None-Match` → 304；管理员发布、查看历史、回滚（以新版本发布旧内容）；`include=efficacy` 输出规则效能 |
| 统计看板 | `GET /api/v1/stats/overview?include=campaigns`：扫描总数、告警数、高危占比、确认恶意率、误报率、7 日趋势、5 维攻击分布与战役；员工视角仅本人数据且不暴露其他受害人数 |
| 每日计数 | `POST /api/v1/stats/daily`：仅接收 `client_id/date/scanned_total/low/medium/high`，并校验总数等于三类之和 |
| 审计与合规 | 所有敏感操作写入 SHA-256 哈希链（`prev_hash` + 规范化 JSON），导出锚点、全链/锚点校验，可检测篡改、缺行、尾部截断与整链重算 |
| 运维 CLI | `phishguard-admin init-db / seed / create-user / disable-user / set-role`；停用账号级联吊销其全部 Token |

权限矩阵与状态机细节见 `shared/rbac.md`、`shared/state-machine.md`、`shared/api-contract.md`。

## Web 管理平台

- **登录与角色守卫**：未登录跳转登录页；`/audit` 仅审计员可访问；审计员全局只读，员工不可见他人告警；
- **风险态势看板**：统计卡片、7 日扫描/告警趋势图、5 维攻击分布图、P1-01 跨端战役列表；
- **告警中心**：风险等级 / 处置状态 / 发件域 / 回溯标记筛选与分页；详情抽屉展示脱敏元数据、证据链、附件类型与 SHA256、处置记录；员工可对本人待处置告警提交一次误报申诉，管理员可确认恶意、标记误报或一键拉黑；
- **规则与设备管理**：管理员可查看并编辑 21 条规则与黑白名单 JSON，校验后发布新版本；查看版本历史并回滚、规则效能（P1-03）、签发/吊销设备 Token；
- **合规审计中心**：分页查看审计日志、复制哈希、导出当前锚点、执行全链或锚点校验并展示结果。

## 评测与测试

```bash
# 1) 契约校验（Schema / 规则 / 示例 / 脏数据门禁 / DDL / OpenAPI）
.venv/bin/python shared/tests/validate.py
.venv/bin/python shared/tests/validate_ddl.py
.venv/bin/python shared/tests/validate_openapi.py
.venv/bin/python sandbox-eval/generate_dataset.py --check

# 2) 自动化测试
(cd client-agent && ../.venv/bin/python -m pytest -q)   # 24 passed
(cd server-api && ../.venv/bin/python -m pytest -q)     # 18 passed

# 3) 30 封评测集端到端评测（输出混淆矩阵、检出率、误报率、P50/P95）
.venv/bin/python sandbox-eval/run_evaluation.py --out sandbox-eval/evaluation-report.json
```

当前评测结果（规则包 `v1.0.0`，30 封 = 18 恶意 + 10 正常 + 2 畸形）：

| 指标 | 结果 |
| --- | --- |
| 混淆矩阵 | TP=18，FN=0，FP=0，TN=10 |
| 检出率 | 18/18 = 100% |
| 误报率 | 0/10 = 0% |
| 崩溃 / 超时 | 0 |
| 单封耗时 | 均值 15.3 ms，P50 1.1 ms，P95 13.6 ms，最大 405.1 ms（26MB 超限样本） |
| 验收项 | 恶意检出 ≥16/18 ✓；误报 ≤1/10 ✓；崩溃为 0 ✓ |

完整测试记录、需求覆盖对照与已知限制见 [`docs/D4-测试报告.md`](docs/D4-测试报告.md)；现场演示步骤见 [`docs/D4-演示脚本.md`](docs/D4-演示脚本.md)。

## 安全与数据边界

- 客户端出站前执行 Egress Guard 三层 Fail-Closed 检查：L1 `alert.schema.json` 校验、L2 `evidence_template` 模板匹配、L3 敏感内容黑名单（明文邮箱、长段中文、Base64 长串、敏感查询参数等）；6 类脏数据 `DG-01~06` 全部在本地拦截；
- 单封扫描在独立子进程中执行，10 秒硬超时；解析器不执行代码、不下载外链、不解压落盘，ZIP 仅读取中央目录，附件魔数按文件头判定；
- 平台数据库、日志与审计记录只保存脱敏指标与证据，运维人员亦无法还原邮件原文；
- 本地 SQLite 文件权限收紧为 0600；平台侧仅保存 Agent Token 的 SHA-256，明文只在签发时一次性展示。

## 文档索引

- [`docs/D1-小组立项方案.md`](docs/D1-小组立项方案.md)
- [`docs/D2-需求规格说明书.md`](docs/D2-需求规格说明书.md)
- [`docs/D3-详细设计说明书.md`](docs/D3-详细设计说明书.md)
- [`docs/D4-测试报告.md`](docs/D4-测试报告.md)
- [`docs/D4-演示脚本.md`](docs/D4-演示脚本.md)
- [`shared/api-contract.md`](shared/api-contract.md)
- [`sandbox-eval/connectivity-report.md`](sandbox-eval/connectivity-report.md)
