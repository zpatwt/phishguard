# Changelog

PhishGuard 的版本变更记录。格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本号遵循 [语义化版本](https://semver.org/lang/zh-CN/)。

## [1.0.1] - 2026-12-18

### Added

- **`phishguard imap` 在线 IMAP 一次拉取子命令**：接入 `ReadOnlyImap`（只读 `EXAMINE` + `BODY.PEEK[]`，163 登录后发 RFC 2971 `ID`），按 `(账号别名, 文件夹)` 的 `UIDVALIDITY` / `last_uid` 水位增量拉取，逐封 `scan_bytes` 入库；支持 `--ssl` / STARTTLS / `--no-verify-cert` / `--limit` / `--folder` / `--account`，凭证可走参数、`PHISHGUARD_IMAP_*` 环境变量或 `~/.phishguard/config.json`。
- `LocalStore.process_imap_bytes` / `get_watermark` / `set_watermark`：在线邮件不落盘，只写脱敏结果与位置；`UIDVALIDITY` 变更自动重建水位。

### Changed

- 全仓文档数字校准：评测集 32 封（20 恶意 / 10 正常 / 2 畸形）、TP=20、pytest 145 项（client 123 / server 22，含 `phishguard imap` 在线拉取 14 项测试）、OpenAPI 17 路径 20 操作；评测页样本数改为读报告动态显示。
- README / README.en / D4 报告「已知限制」更新：163 邮箱在线 IMAP 已实测通过（`imap.163.com:993` → `EXAMINE` + `BODY.PEEK[]` → `scan_bytes`）。

## [1.0.0] - 2026-12-18

首个正式版本：终端本地检测 × 平台研判 × 全白盒规则 × 防篡改审计的完整闭环。

### Added

- **client-agent**：5 维 21 条确定性白盒规则（身份认证对齐、形近仿冒域名、链接欺骗、附件魔数、黑名单与诱饵内容），加权评分 + 证据模板；Egress Guard 三层 Fail-Closed 出站安检（6 类脏数据 `DG-01~06` 本地拦截）；定位号反查；本地 SQLite（WAL，8 表）。
- **server-api**：FastAPI + SQLite WAL 平台侧（14 表，OpenAPI 3.1，9 组 17 路径 20 操作）；告警研判、一键拉黑与回溯重标、规则版本发布 / 回滚 / 热同步、设备 Token 签发吊销、同源钓鱼战役、防篡改审计哈希链。
- **web-ui**：Vue 3 + Vite + TypeScript + Naive UI 管理端；登录、风险态势看板、告警中心、规则与设备管理、合规审计中心；三权分立 RBAC（员工 / 安全管理员 / 审计员）。
- **CLI `phishguard`**：`init` / `doctor` / `run` / 交互面板 / `import` / `lookup` / `deliver` / `daily`，一条命令跑完日常流程。
- **sandbox-eval**：32 封标准评测集（20 恶意 / 10 正常 / 2 畸形）与端到端评测脚本；Dovecot 沙箱冒烟。
- **shared/**：冻结契约区 —— JSON Schema、`rules.json`、OpenAPI 3.1、双库 DDL 与 4 个校验脚本。
- **一键启动**：`./scripts/start-dev.sh`。
- **CI**：GitHub Actions（契约校验 + 两端 pytest + 评测 + 前端构建 + Playwright 冒烟）。
- **文档**：D1 立项方案、D2 需求规格说明书、D3 详细设计说明书、D4 测试报告 / 演示脚本、CLI 使用说明、规则覆盖矩阵。

### Quality

- 自动化测试：pytest 130 项（client 108 / server 22）+ 4 项契约校验
- 评测结果：TP=20 / FN=0 / FP=0 / TN=10，检出率 100%，误报率 0%，规则覆盖 21/21
