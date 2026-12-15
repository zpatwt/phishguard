# shared/ — 冻结契约区

> 冻结契约：本目录是客户端、服务端、Web 前端和评测脚本的唯一对接基准，任何一方不得私自在本地复制一份“自己的版本”。修改需全组同意，并在提交信息中注明「契约变更 + 影响范围」。来源：D2 需求规格说明书 v4.0（2026-12-15）。

## 文件索引

| 文件 | 内容 |
| --- | --- |
| `schemas/alert.schema.json` | `MEDIUM / HIGH` 脱敏告警上报体 `DesensitizedMailAlertV1`，严格禁止多余字段 |
| `schemas/stats_daily.schema.json` | `LOW` 每日扫描计数 `DailyScanStatsV1`，只含计数，不含任何域名 |
| `schemas/rules_package.schema.json` | 规则包结构（`GET/PUT /api/v1/rules` 与 `GET /api/v1/rules/latest`） |
| `rules.json` | 5 维 21 条 P0 白盒规则（权重、底线、判定条件、例外、证据模板、参数表、默认黑白名单），版本 `v1.0.0` |
| `api-contract.md` | 9 组接口（共 15 个路径 / 18 个操作，含规则历史与回滚）的方法、鉴权、角色、请求/响应字段、幂等、ETag/304、分页、审计哈希链 |
| `openapi.yaml` | OpenAPI 3.1 全量接口描述（15 路径 / 18 操作），含外部 `$ref` 到 `schemas/*.schema.json` 与 P1 可选扩展参数 |
| `ddl/client_sqlite.sql` | 客户端本地 SQLite 物理结构（8 张表，WAL，约束/索引与状态 CHECK） |
| `ddl/server_sqlite.sql` | 平台数据库物理结构（14 张表，WAL，含 P1 战役/回溯表与审计链） |
| `state-machine.md` | 客户端本地 SQLite 4+2 状态机、去重/幂等键、优先级、在线/离线差异与崩溃恢复 |
| `rbac.md` | 三角色权限矩阵与三权分立硬约束 |
| `dirty-data.md` | `Egress Guard` 三层校验与 `DG-01~06` 脏数据单测门禁 |
| `examples/alert.example.json` | 通过 Schema 的高危告警示例（含 6 条证据，风险分 100） |
| `examples/stats_daily.example.json` | 每日计数示例 |
| `tests/test_contracts.py` | 契约自动校验：Schema、规则数量/唯一性、评分一致性、脏数据负例 |
| `tests/validate_ddl.py` | 双库 DDL 在内存 SQLite 实跑校验：建表、唯一约束、状态 CHECK、规则当前版本唯一 |
| `tests/validate_openapi.py` | OpenAPI 解析校验：15 路径、18 操作、鉴权声明与全部 `$ref` 可解析 |

## 关键编码口径

1. **幂等键**：`idempotency_key = "sha256:" + sha256(client_id + "|" + local_mail_hash)`，其中 `local_mail_hash = sha256(raw_bytes)` 取 64 位小写十六进制。
2. **时间**：统一 ISO-8601 字符串，带时区偏移；`received_hour` 允许完整时间戳（`maxLength: 32`）。
3. **规则摘要 `sha256`**：对 `{"rules": rules, "blacklists": blacklists}` 做规范化 JSON（UTF-8、`sort_keys=True`、`separators=(",", ":")`、`ensure_ascii=False`）后计算小写 SHA256。
4. **floor-only 规则**：`R-BL-001`、`R-BL-002` 的 `weight=0`、`floor=85`，证据里 `weight=0`，风险由 `override_floor` 体现。
5. **规则维度键与中文名**：
   - `identity_auth` = 身份与认证对齐
   - `lookalike_domain` = 形近仿冒域名
   - `phishing_url` = 链接与 HTML 欺骗
   - `attachment_magic` = 附件魔数家族
   - `blacklist_bait` = 黑名单与诱饵内容
6. **风险分**：`risk_score = min(100, max(sum_weights, override_floor))`；`0–29 → LOW`，`30–64 → MEDIUM`，`65–100 → HIGH`。
7. **严格 Schema**：所有上报体 `additionalProperties: false`，出现未声明字段直接 `422` / 客户端 `BLOCKED`。
8. **原文零出站**：任何协议字段都不得携带邮件正文、真实明文邮箱、原始附件内容、附件文件名原文、URL 路径与查询参数、授权码、密码或 Token 明文。
9. **`client_id` 自动生成**：服务端签发 Token 时生成全局唯一的 `pg-dev-` + 至少 8 位小写十六进制随机串；员工只填设备备注名，将返回的 `client_id` 与 Token 粘贴到客户端配置完成绑定；仅测试允许手工指定，重复返回 `409`。

## 使用约定

- **服务端**：用 `schemas/*.schema.json` 做严格校验，拒收未声明字段或疑似原文载荷；`POST /alerts` 按 `(client_id, idempotency_key)` 唯一，`POST /stats/daily` 按 `(client_id, date)` 覆盖更新；告警归属按 Agent Token 绑定的 `user_id` 解析。
- **客户端**：`Egress Guard` 先用同一份 `alert.schema.json` 校验，再检查模板化 summary 和黑名单兜底；规则同步后用 `rules_package.schema.json` 校验并核对 `version + sha256` 后再原子切换。
- **Web 前端**：按 `rbac.md` 显示菜单和按钮；员工只看到本人数据，审计员只看到只读页面和审计页。
- **评测脚本**：按 `rules.json` 的 id/权重/floor 校验命中规则与评分，按告警 Schema 校验上报载荷。
- **P1 拓展（向后兼容，不新增路径）**：`GET /api/v1/stats/overview?include=campaigns` 附加战役列表；`GET /api/v1/alerts?retro_tagged=true` 与告警 `retro_tags` 字段返回拉黑回溯标记；`GET /api/v1/rules?include=efficacy` 附加规则效能统计。P0 缺省请求的响应形状保持不变。

## 校验方式

```bash
# 仅校验 shared 契约（需要 jsonschema）
python3 shared/tests/validate.py
# 双库 DDL 与 OpenAPI 结构校验
python3 shared/tests/validate_ddl.py
python3 shared/tests/validate_openapi.py
# 或使用 pytest
pytest shared/tests
```

`shared/` 本身不是 Python 包（无 `__init__.py`），测试使用 `pythonpath = ["."]` 直接以文件路径加载契约。
