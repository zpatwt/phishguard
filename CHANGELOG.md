# Changelog

PhishGuard 的版本变更记录。格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本号遵循 [语义化版本](https://semver.org/lang/zh-CN/)。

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
