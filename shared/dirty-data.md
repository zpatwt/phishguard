# 脏数据单测门禁（Egress Guard）· DG-01~06

> 冻结契约 · 改动需全组同意。来源：D2 需求规格说明书 v3.2 §4.4、§7.2。

## 1. Egress Guard 三层校验（Fail-Closed）

所有 `MEDIUM / HIGH` 告警出站前必须依次通过三层校验，任一失败直接置 `BLOCKED`，禁止发送与重试，本地记录阻断原因：

1. **JSON Schema 白名单**：使用 `schemas/alert.schema.json`（`additionalProperties: false` + 类型/长度/格式/枚举硬限）；
2. **模板化 summary**：`evidences[].summary` 必须由 `rules.json` 中对应规则的 `evidence_template` 渲染，占位参数只允许受控域名、扩展名、枚举或数值；禁止拼接主题、正文片段或邮箱地址；
3. **序列化后黑名单兜底扫描**（除已声明的 64 位十六进制 SHA256 指纹字段外）：
   - 明文邮箱：`\S+@\S+`
   - 连续长度 ≥ 64 位的 Base64 疑似编码串
   - URL 查询参数特征：`?` 或 `token=`
   - 连续中文字符 ≥ 30 字

## 2. 必过脏数据单元测试集（6 类）

| 用例 ID | 注入脏数据场景 | 命中校验层 | 预期结果 |
| --- | --- | --- | --- |
| `DG-01` | `summary` 夹带明文邮箱 `xiaowang@corp.com` | 黑名单兜底（`\S+@\S+`） | `BLOCKED`，拦截出站 |
| `DG-02` | `summary` 拼入超过 30 字连续中文邮件正文片段 | 黑名单兜底（连续中文 ≥ 30 字） | `BLOCKED`，拦截出站 |
| `DG-03` | 非指纹字段夹带 ≥ 64 字符 Base64 附件编码片段 | 黑名单兜底（Base64 ≥ 64） | `BLOCKED`，拦截出站 |
| `DG-04` | `suspicious_url_domains` 夹带 `?token=abc123` 查询串 | Schema 格式 + 黑名单兜底 | `BLOCKED`，拦截出站 |
| `DG-05` | 根对象或 `mail_meta` 混入未声明字段 `raw_body` | Schema 白名单（`additionalProperties: false`） | `BLOCKED`，拦截出站 |
| `DG-06` | `evidences[0].summary` 长度达 150 字符（超过 120 上限） | Schema 长度白名单（`maxLength: 120`） | `BLOCKED`，拦截出站 |

要求：6/6 全部阻断，且不产生任何出站请求；该测试集是仓库早期 CI 基线的一部分。
