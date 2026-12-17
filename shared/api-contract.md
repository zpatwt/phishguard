# 核心 API 契约（v1.0 冻结）

> 冻结契约 · 改动需全组同意。来源：D2 需求规格说明书 v4.0 §3.5，与 `schemas/*.schema.json`、`rules.json` 配套使用。
> 本文件定义 9 组接口（共 17 个路径 / 20 个操作），客户端、服务端、Web 前端一律以此为准。OpenAPI 3.1 形态见 `shared/openapi.yaml`，双库物理结构见 `shared/ddl/*.sql`。

## 0. 通用约定

| 项 | 约定 |
| --- | --- |
| Web 鉴权 | `Authorization: Bearer <JWT>`（HS256，`exp - iat = 7200s`；claims：`sub` / `uid` / `role` / `iat` / `exp`；每次请求须同步核验数据库 `user.is_active == true`，账号停用立即失效） |
| Agent 鉴权 | `X-Agent-Token: <明文>`（兼容 `Authorization: Bearer <明文>`）；服务端仅存 `sha256(明文)`；`client_id` 必须与 Token 绑定一致 |
| 传输 | 生产环境强制 HTTPS；本地演示允许 `http://127.0.0.1` |
| 角色枚举 | `employee`（员工）/ `admin`（安全管理员）/ `auditor`（审计员） |
| 密码存储 | `bcrypt` 加盐哈希 |
| Agent Token 绑定 | 每个 Token 绑定 `(user_id, client_id)`，服务端记录标签、创建时间、吊销状态；`client_id` 由服务端签发 Token 时自动生成（`pg-dev-` + 至少 8 位小写十六进制随机串，数据库唯一约束，偶发撞号自动重生成），员工只填设备备注名；仅自动化测试允许手工指定 `client_id`，重复返回 `409`；员工只能为本人签发，管理员可指定任意 `user_id`；账号停用时吊销名下全部 Token |
| 分页 | 查询参数 `limit`（默认 100，范围 1~500）、`offset`（默认 0，>= 0）；响应包裹 `{items, total, limit, offset}` |
| 时间 | 统一 ISO-8601 字符串（带时区偏移） |
| 告警幂等 | `(client_id, idempotency_key)` 唯一；重复或并发补报返回已有记录，不重复入库 |
| 每日计数幂等 | 按 `(client_id, date)` 唯一，重复上报覆盖更新 |
| 规则条件请求 | `ETag: "<version>"`；`If-None-Match` 支持带/不带引号及 `W/` 前缀；命中返回 `304` 且 body 为空 |
| 错误响应 | `{"detail": "..."}`；参数校验失败 `422`，未认证 `401`，越权 `403`，不存在或无权查看 `404`，冲突 `409`，登录限流 `429` |
| 规则包摘要 `sha256` | 对 `{"rules": rules, "blacklists": blacklists}` 做规范化 JSON（UTF-8、`sort_keys=True`、`separators=(",", ":")`、`ensure_ascii=False`）后计算 SHA256 小写十六进制 |

## 1. 接口总览（9 组）

| # | 接口组 | 方法 | 路径 | 鉴权 / 角色 |
| --- | --- | --- | --- | --- |
| 1 | 登录 | POST | `/api/v1/auth/login` | 公开 |
| 2 | Agent Token 与用户列表 | GET / POST / DELETE | `/api/v1/tokens`、`/api/v1/tokens/{id}`、`/api/v1/users` | Web JWT：员工（仅本人）/ 管理员（任意用户）；`/api/v1/users` 仅管理员 |
| 3 | 告警上报 | POST | `/api/v1/alerts` | Agent Token |
| 4 | 每日计数上报 | POST | `/api/v1/stats/daily` | Agent Token |
| 5 | 规则热同步 | GET | `/api/v1/rules/latest` | Agent Token |
| 6 | 告警检索与处置 | GET / PATCH | `/api/v1/alerts`、`/api/v1/alerts/{id}`、`/api/v1/alerts/{id}/verdict` | Web JWT：员工（仅本人）/ 管理员（全组织）/ 审计员（只读） |
| 7 | 规则与黑白名单管理 | GET / PUT / POST | `/api/v1/rules`、`/api/v1/rules/history`、`/api/v1/rules/rollback` | Web JWT：管理员读写与回滚 / 审计员只读 / 员工 403 |
| 8 | 风险态势看板 | GET | `/api/v1/stats/overview` | Web JWT：全角色（按数据范围） |
| 9 | 审计 | GET / POST | `/api/v1/audit/logs`、`/api/v1/audit/anchor`、`/api/v1/audit/verify` | Web JWT：仅审计员（管理员/员工 403） |

> 账号创建、停用和角色分配由初始化或运维脚本完成，**不提供在线用户/角色管理接口**；审计员账号仅能在系统初始化（seed）阶段生成。任何在线接口都不能创建、授予或撤销审计员角色。

### 1.1 P1 拓展的向后兼容约定（不新增路径）

| 拓展 | 可选参数 / 附加字段 | 说明 |
| --- | --- | --- |
| P1-01 跨端同源战役聚类 | `GET /api/v1/stats/overview?include=campaigns` → 响应附加 `campaigns[]` | 仅组织范围（admin/auditor）返回全组织战役；员工范围仅返回包含本人告警的战役且不暴露其他用户身份 |
| P1-02 一键拉黑历史回溯重标 | `GET /api/v1/alerts?retro_tagged=true`；告警对象附加 `retro_tags[]`；`PATCH verdict`（blocklist）响应附加 `retro_tagged_count` | 仅筛选带未处理回溯标记的告警；缺省参数与 P0 响应保持兼容 |
| P1-03 规则效能与误报率分析 | `GET /api/v1/rules?include=efficacy` → 响应附加 `efficacy[]` | 管理员/审计员可用；仅附加字段，规则包 P0 字段不变 |

> P1 字段均为可选附加：未携带扩展参数时，接口响应与 P0 冻结形状完全一致。

## 2. 分接口说明

### 2.1 `POST /api/v1/auth/login`

- 鉴权：公开。
- 请求：`{"username": string, "password": string}`
- 响应 `200`：
```json
{
  "access_token": "<jwt>",
  "token_type": "bearer",
  "expires_in": 7200,
  "user": {"id": 1, "username": "alice", "display_name": "Alice", "role": "employee"}
}
```
- 失败：凭据错误 `401`；账号停用 `403`；同 IP/账号短时高频失败触发防爆破限流返回 `429`。

### 2.2 `GET /api/v1/tokens` / `POST /api/v1/tokens` / `DELETE /api/v1/tokens/{id}`

- 鉴权：Web JWT；`employee` 只能操作本人（`user_id` 省略或等于本人），`admin` 可指定任意 `user_id`；`auditor` `403`。
- 查询列表 `GET /api/v1/tokens`：支持可选筛选 `user_id`（仅 `admin` 生效）、`include_revoked`（默认 `false`）、`limit`/`offset`；响应 `200` 返回 `{items: [{id, client_id, label, user_id, revoked, created_at}], total, limit, offset}`（**绝不返回 Token 明文或哈希**）。
- 创建请求（普通场景不用传 `client_id`，由服务端自动生成）：
```json
{"label": "工位电脑", "user_id": 1}
```
`label` 可为 `null`；`user_id` 仅 `admin` 可指定，`employee` 省略或填本人。`client_id` 由服务端自动生成（格式 `pg-dev-` + 至少 8 位小写十六进制随机串，数据库唯一约束，偶发撞号自动重新生成）；仅自动化测试允许手工传 `client_id`，与已有设备重复返回 `409`。
- 创建响应 `201`（Token 明文仅返回一次，页面将返回的 `client_id` 与 `token` 作为绑定信息一次性展示，员工复制粘贴到客户端配置即完成绑定）：
```json
{"id": 3, "client_id": "pg-dev-7a3b9c12", "label": "工位电脑", "user_id": 1, "token": "<明文，仅此一次>", "created_at": "2026-12-15T10:00:00+08:00"}
```
- 吊销响应 `200`：`{"id": 3, "revoked": true}`；吊销后该 Token 调用任何 Agent 接口均返回 `401`。
- `GET /api/v1/users`（仅 `admin`，员工/审计员 `403`）：设备绑定弹窗选归属员工用。支持可选筛选 `role`（`employee`/`admin`/`auditor`），响应 `200` 返回 `{items: [{id, username, display_name, role, is_active}], total}`；**绝不返回口令哈希**。不提供在线创建/停用/改角色（仍由运维脚本完成）。

### 2.3 `POST /api/v1/alerts`

- 鉴权：Agent Token。
- 请求体：严格符合 `schemas/alert.schema.json`（`additionalProperties: false`）。任何未声明字段、明文邮箱或超长字段 → `422`。
- 幂等：按 `(client_id, idempotency_key)` 唯一；首次 `201`，重复/并发 `200`；响应：
```json
{
  "status": "REPORTED",
  "deduplicated": false,
  "id": 1,
  "client_id": "pg-dev-7a3b9c12",
  "idempotency_key": "sha256:982c6927e7eb0dad7f85285aa263e86d3aeacd5bbd208ae031caad486ec3e98e"
}
```
- 告警归属员工由 Token 绑定的 `user_id` 决定，客户端不能自报 `user_id`。

### 2.4 `POST /api/v1/stats/daily`

- 鉴权：Agent Token。
- 请求体：严格符合 `schemas/stats_daily.schema.json`，应用层额外校验 `scanned_total == low + medium + high`，否则 `422`。
- 幂等：按 `(client_id, date)` 幂等覆盖更新；响应 `200`：
```json
{"status": "ok", "upserted": true, "client_id": "pg-dev-7a3b9c12", "date": "2026-12-14"}
```
- 严禁包含任何域名、主题或附件字段。

### 2.5 `GET /api/v1/rules/latest`

- 鉴权：Agent Token。
- 请求头：`If-None-Match: "<version>"`（可选）。
- 响应 `200`：规则包 `schemas/rules_package.schema.json` 结构（含 `sha256`）：
```json
{
  "version": "v1.0.0",
  "sha256": "<规范化 JSON 摘要>",
  "rules": [{"id": "R-AUTH-001", "name": "...", "dimension": "identity_auth", "weight": 20, "floor": null, "condition": "...", "evidence_template": "...", "enabled": true, "params": {}}],
  "blacklists": {"protected_domains": ["corp-finance.com"], "sender_domains": [], "attachment_sha256": []},
  "updated_at": "2026-12-15T12:00:00+08:00",
  "change_note": "D3 初始规则包：5 维 21 条 P0 白盒规则"
}
```
- 响应头：`ETag: "<version>"`。
- 条件请求命中返回 `304 Not Modified`，body 为空。

### 2.6 `GET /api/v1/alerts`、`GET /api/v1/alerts/{id}`、`PATCH /api/v1/alerts/{id}/verdict`

- 鉴权：Web JWT。
- 数据范围：`employee` 仅本人（按 Token 绑定的 `user_id`）；`admin`、`auditor` 全组织。`employee` 访问非本人告警返回 `404`。
- `GET /alerts` 查询参数：`risk_level`（`MEDIUM|HIGH`）、`status`（`pending|appealed|confirmed_malicious|false_positive`）、`sender_domain`、`start`、`end`、`limit`、`offset`。
- `GET /alerts` 响应：`{"items": [<Alert>], "total": int, "limit": int, "offset": int}`。
- `<Alert>` = `alert.schema.json` 全部字段 + 服务端补充：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `id` | int | 告警 ID |
| `user_id` | int | 归属员工（由 Agent Token 解析） |
| `verdict_status` | string | `pending｜appealed｜confirmed_malicious｜false_positive` |
| `verdict_reason` | string/null | 申诉或处置原因 |
| `verdict_at` | string/null | 最近处置时间 |
| `created_at` | string | 入库时间 |

- `PATCH /alerts/{id}/verdict` 请求：
```json
{"action": "appeal|confirm_malicious|false_positive|blocklist", "reason": null, "blacklist_type": "sender_domain|attachment_sha256|null", "blacklist_value": null}
```
  - `employee`：仅可对本人处于 `pending` 状态的告警执行 `appeal`，状态变为 `appealed`（对非 `pending` 告警重复申诉返回 `409`）；
  - `admin`：可执行 `confirm_malicious`、`false_positive`、`blocklist`，审计员 `403`；
  - `blocklist` 省略 `blacklist_type/value` 时，默认取该告警的 `sender_domain` 与全部附件 `sha256` 写入黑名单，自动发布新的规则版本（版本号补丁位自增），并将该告警 `verdict_status` 置为 `confirmed_malicious`（与审计日志处于同一事务）；
  - 响应：`{"id": 1, "verdict_status": "confirmed_malicious", "action": "confirm_malicious", "published_rule_version": null}`；执行 `blocklist` 时 `published_rule_version` 为新版本号。

### 2.7 `GET /api/v1/rules` / `PUT /api/v1/rules` / `GET /api/v1/rules/history` / `POST /api/v1/rules/rollback`

- 鉴权：Web JWT；`admin` 读写与回滚，`auditor` 只读（`GET /rules` 与 `GET /rules/history`），`employee` 一律 `403`。
- `GET /api/v1/rules`：返回当前生效规则包（含 `sha256`）。
- `PUT /api/v1/rules` 请求（仅 `admin`）：
```json
{"rules": [<规则项>], "blacklists": {"protected_domains": [], "sender_domains": [], "attachment_sha256": []}, "change_note": "str|null"}
```
  - 每条规则必须含 `id`；`rules` 与 `blacklists` 必须通过 `schemas/rules_package.schema.json` 校验；
  - 版本号补丁位自增（`vX.Y.Z` → `vX.Y.(Z+1)`），重新计算 `sha256`，保留历史快照并返回更新后的规则包；
  - 规则发布必须与审计日志写入处于同一强串行化事务。
- `GET /api/v1/rules/history`：分页返回历史规则版本列表 `{items: [{version, sha256, change_note, updated_at, actor}], total, limit, offset}`。
- `POST /api/v1/rules/rollback`（仅 `admin`）：请求 `{"target_version": "v1.0.0", "change_note": "回滚说明"}`；将目标历史快照内容作为新递增版本发布（保持 `ETag` 单调向前，确保终端 60 秒热同步生效），与审计日志（`action="rule.rollback"`）同事务提交，目标版本不存在返回 `404`。

### 2.8 `GET /api/v1/stats/overview`

- 鉴权：Web JWT，全角色可访问；`employee` 返回 `scope="self"`，`admin`/`auditor` 返回 `scope="org"`。
- 响应：
```json
{
  "scope": "self|org",
  "scanned_total": 120,
  "alerts_total": 8,
  "high_risk_ratio": 0.5,
  "confirmed_malicious_rate": 0.75,
  "false_positive_rate": 0.125,
  "trend_7d": [{"date": "2026-12-14", "scanned": 42, "alerts": 3}],
  "attack_dimension_distribution": [{"dimension": "身份与认证", "count": 5}],
  "generated_at": "2026-12-15T10:00:00+08:00"
}
```
- 口径：`high_risk_ratio` 为 `HIGH` 告警占全部告警比例；`confirmed_malicious_rate`、`false_positive_rate` 按管理员处置标记计算；趋势取最近 7 天；员工范围只聚合本人数据。

### 2.9 审计（仅审计员）

- 鉴权：Web JWT，仅 `auditor`；`admin`、`employee` 一律 `403`。
- `GET /api/v1/audit/logs`：查询 `limit`/`offset`；响应：
```json
{"items": [{"seq_id": 1, "ts": "...", "actor": "alice", "actor_role": "admin", "action": "rule.publish", "target": "v1.0.1", "detail": "变更说明", "prev_hash": "000...000", "entry_hash": "..."}], "total": 1, "limit": 100, "offset": 0}
```
- `GET /api/v1/audit/anchor` → `{"seq_id": 10, "entry_hash": "...", "exported_at": "2026-12-15T10:00:00+08:00"}`。
- `POST /api/v1/audit/verify` 请求可选：`{"seq_id": 10, "entry_hash": "..."}`；响应：
```json
{"valid": true, "checked_entries": 10, "first_invalid_seq": null, "reason": null, "anchor_match": true}
```
- 哈希链：`entry_hash = sha256(canonical_json(seq_id, ts, actor, actor_role, action, target, detail, prev_hash))`，首条 `prev_hash` 为 64 个 `"0"`；可检出内容篡改、中间删行、锚点失配、整链重算或尾截断。**并发硬约束**：所有审计写入事务须使用 SQLite `BEGIN IMMEDIATE` 排他写锁强串行化，杜绝并发分叉。

### 2.10 `GET /api/v1/evaluation/report`

- 鉴权：Web JWT（任意已登录角色）。
- 返回 `sandbox-eval/evaluation-report.json` 的内容并附加 `available: true`；文件不存在或无法解析时返回 `{"available": false, "detail": "..."}`（不暴露服务器文件路径）。
- `POST /api/v1/audit/verify` 的 `seq_id` 与 `entry_hash` 必须成对提供，只给一半返回 `422`。
