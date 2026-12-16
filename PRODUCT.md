# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

- **安全管理员（`admin`）**：企业安全运营人员。查看全组织看板与告警，确认恶意 / 标记误报 / 一键拉黑，维护并发布规则与黑白名单，为员工管理设备 Token。
- **审计员（`auditor`）**：独立合规监督者。全平台只读，专属查看审计日志、导出锚点、校验哈希链；不能改任何业务数据。
- **运维脚本（服务器本机 CLI）**：建库、初始化账号（唯一审计员创建入口）、建 / 停员工与管理员账号、调整角色——不提供 Web 在线账号管理页面。
- **企业邮箱员工（被保护者）**：本机客户端 Agent 在其电脑上对邮件做本地检测。

## Product Purpose

PhishGuard 是面向企业邮箱场景的邮件安全与反钓鱼系统，覆盖「终端检测 → 告警上报 → 平台研判 → 规则运营 → 态势看板 → 防篡改审计」的完整闭环：所有接触邮件原文的操作都收敛在员工本机 Agent 内存里，只有通过 `Egress Guard` 的脱敏线索进入 Web 管理平台。成功 = 端到端闭环可现场演示（评测集 18/18 检出、0/10 误报，一条命令一键启动）。

## Positioning

终端本地白盒检测 × 脱敏上云运营 × 三权分立防篡改审计 —— 原文不出端，平台只见脱敏线索；5 维 21 条确定性规则逐项可复算；Append-Only 哈希链审计。

## Operating Context

《软件项目开发与实践》课程项目：D1 立项 → D5 交付，交付文档 + 源码 + Git 仓库 + 演示材料；单机一键 `./scripts/start-dev.sh` 启动（FastAPI + SQLite WAL 服务端，Vue 3 前端同源托管）；页面按登录角色动态裁剪菜单与按钮，后端接口再强制鉴权一次。

## Capabilities and Constraints

- 5 维 21 条确定性白盒规则（身份认证对齐、形近仿冒域名、链接欺骗、附件魔数、黑名单与诱饵内容），加权评分 + 证据模板。
- Egress Guard 出站安检 Fail-Closed：Schema 白名单 → 证据模板 → 敏感内容黑名单；6 类脏数据 `DG-01~06` 本地拦截。
- 定位号 `PG-XXXX-YYYYMMDD-NNNN` 反查本地证据链；一键拉黑 + 回溯重标；规则热同步 60 秒内生效。
- Web 页面：登录页 + 风险态势看板 `/dashboard`、告警中心 `/alerts`、规则与设备管理 `/rules`（含 `/tokens`）、合规审计中心 `/audit`。
- 技术栈：Vue 3 + Vite + TypeScript + Naive UI + ECharts + Tailwind；FastAPI + SQLite(WAL)；不依赖 Redis / MQ / Nginx。
- 明确不做：云端留存原文、大模型黑盒判别、Web 在线用户与角色管理、多租户 / SSO / K8s 集群。

## Brand Commitments

- 名称：**PhishGuard**（企业邮件安全与反钓鱼威胁治理平台），README 使用 🛡️ 盾牌标识。
- 术语固定：告警、研判、拉黑、规则版本、定位号、审计锚点。
- 语气：安全、克制、可信；文案中文为主。

## Evidence on Hand

- 文档：`docs/D1-小组立项方案.md`、`docs/D2-需求规格说明书.md`、`docs/D3-详细设计说明书.md`、`docs/D4-测试报告.md`、`docs/D4-演示脚本.md`。
- 截图：`docs/assets/screenshot-dashboard.png`、`docs/assets/screenshot-alerts.png`。
- 契约：`shared/`（脱敏 Schema、规则权重表、API 路由、RBAC 矩阵、状态机）。
- 评测集：`sandbox-eval` 30 封样本（18 恶意 / 10 正常 / 2 畸形）。
- 说明：`README.md`、`README.en.md`；真实实现代码在 `web-ui/`、`server-api/`、`client-agent/`。

## Product Principles

1. **原文不出端**：原始邮件正文、主题原文、真实明文邮箱、原始附件与文件名只留在终端内存。
2. **全白盒可复核**：每条告警给出命中的规则编号、维度、权重与人类可读证据链。
3. **端云闭环**：终端检测 → 脱敏上报 → 平台研判 → 一键拉黑 → 规则热同步。
4. **轻到能一键跑**：单进程服务 + SQLite WAL，同源托管前端。
5. **三权分立、防篡改审计**：员工 / 安全管理员 / 审计员权限隔离，关键操作写入 Append-Only 哈希链。
