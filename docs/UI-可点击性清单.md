# PhishGuard Web · UI 可点击性清单（AC-A2）

- 日期：2026-12-17
- 方法：对 `web-ui/src/views/*.vue`、`web-ui/src/components/AppLayout.vue` 逐文件审计所有 `button` / `router-link` / `@click` / `cursor:pointer` 元素；配合 Playwright e2e（`web-ui/e2e/smoke.spec.ts`）回归。
- 结论：**无 dead control**（`cursor:pointer` 必有行为；`<a>` 必有 `to`；`@click` 必有 handler）。
- 本次修复：
  - **AC-A1** 同源钓鱼表行尾「查看」原为 `<span class="drill-cue" aria-hidden="true">查看</span>`（纯装饰）→ 改为 `<router-link :to="alertsLink(c.sender_domain)">`，可键盘 Tab、可读屏，跳转 `/alerts?sender_domain=<domain>`（与标题/域名同一目标）。
  - **AC-A2/A3** 补键盘 + 读屏语义：告警行 `tr` `tabindex=0` + Enter/Space；可复制的 `pill.is-copy` / `copyable` 加 `role="button" tabindex="0"` + `aria-label` + Enter/Space；规则页指纹胶囊 / 黑名单胶囊 / 版本校验、审计页 hash-chip 与 head 节点补 `role="button" tabindex="0"` + `aria-label` + Enter/Space。
  - **AC-E4** `.q-mark`（口径 `?` 提示）全部 `tabindex="0"` + `aria-label="口径说明：…"`（保留 `title`，去掉 `aria-hidden`）。
  - **AC-E5** 新增 404 页（未知路由不再静默 redirect 回 dashboard）。
  - **AC-B5** 规则表加「权重 / floor」列；**AC-B6** 告警详情算分板；**AC-B7/B8** 新增 `/evaluation` 页面（评测与覆盖）。

## 1. 全局（AppLayout）

| 元素 | 应有行为 | 结论 |
| --- | --- | --- |
| 导航 · 风险态势看板 / 告警中心 / 规则与设备 / 合规审计 / 评测与覆盖 | router-link → 路由切换（按角色裁剪） | ✅ |
| 顶部「退出」按钮 | button → 清 localStorage → /login | ✅ |
| 主题切换（ThemeSwitcher） | button → 切 `pg_theme_preset` | ✅ |
| 导航图标 SVG 装饰层 | `aria-hidden`，不参与交互 | ✅ |

## 2. `/dashboard`（DashboardView）

| 元素 | 应有行为 | 结论 |
| --- | --- | --- |
| 「刷新」按钮 | `@click="load"` 重新拉取 stats | ✅ |
| 错误态「重试」按钮 | `@click="load"` | ✅ |
| 统计卡「可疑告警」整卡 | router-link → `/alerts` | ✅ |
| 统计卡「高危占比」整卡 | router-link → `/alerts` | ✅ |
| 同源钓鱼表 · 攻击特征 `title` | router-link → `/alerts?sender_domain=…` | ✅ |
| 同源钓鱼表 · 发件域名 | router-link → `/alerts?sender_domain=…` | ✅ |
| 同源钓鱼表 · 行尾「查看」 | **（本次修复）** router-link → `/alerts?sender_domain=…` | ✅ 原为 `aria-hidden` span |
| 排序按钮：告警数 / 波及人数 / 最近出现 | button `@click="campaignSort = key"` | ✅ |
| 「查看全部 N 条」/「收起，只看前 10 条」 | button `@click="toggleCampaigns"` | ✅ |
| 口径 `?` 提示（6 处） | `tabindex=0` + `title` + `aria-label` | ✅ |
| 7 日趋势 / 5 维分布图 | ECharts canvas（无点击承诺，只有 hover tooltip） | ✅ |

## 3. `/alerts`（AlertsView）

| 元素 | 应有行为 | 结论 |
| --- | --- | --- |
| 快捷筛选：全部 / 待处理 / 高危 / 已申诉 / 黑名单关联 | button → 设筛选并 reload；「全部」清空搜索词 | ✅ |
| 搜索 / 清空 | NButton → `load()` / 清空输入 | ✅ |
| 列表行 `tr` | `tabindex=0` + Enter/Space → 打开详情（等价点击） | ✅ |
| 行内「详情」按钮 | 打开详情抽屉 | ✅ |
| 分页 上一页 / 下一页 | button → 翻页 | ✅ |
| 详情抽屉：确认恶意 / 标记误报 / 误报申诉 / 提交申诉 / 关闭 / 取消 | 按角色权限显示，`@click` 调对应 API | ✅ |
| 「一键拉黑」 | 确认后 `@click` 调 blocklist API | ✅ |
| 可复制胶囊（sender_domain / 附件 SHA / 定位号 等） | `role="button" tabindex="0"` + Enter/Space 触发复制 | ✅ 原仅 @click |
| 口径 `?` 提示 | `tabindex=0` + `aria-label` | ✅ |

## 4. `/rules`（RulesView）

| 元素 | 应有行为 | 结论 |
| --- | --- | --- |
| 页签（规则 / 历史版本 / 规则效能 / 设备 Token） | Naive UI `NTabs` 切换 | ✅ |
| 「刷新」按钮 | 重新 load 当前 tab 数据 | ✅ |
| 「编辑并发布新版本」→「校验并发布」/「取消」 | modal 打开 / PUT 规则 / 关闭 | ✅ |
| 历史版本「回滚」 | 以新递增版本发布旧内容 | ✅ |
| 「绑定新设备」→「生成密钥」→「我已保存，关闭」 | modal → POST token（明文只显示一次） | ✅ |
| 设备 Token「吊销」 | 确认后 DELETE token | ✅ |
| 规则表「权重」「floor」列 | **（本次新增）** 来自 rule.weight / rule.floor | ✅ |
| 指纹胶囊 / 黑名单胶囊 | `role="button" tabindex="0"` + 复制 | ✅ |

## 5. `/audit`（AuditView，auditor 专用）

| 元素 | 应有行为 | 结论 |
| --- | --- | --- |
| 「刷新」 | 拉取审计日志 | ✅ |
| 「立即核验」 | POST audit/verify → 显示「校验通过：审计链完整 / 锚点匹配：是」 | ✅ |
| 「生成校验凭证」 | 导出锚点 | ✅ |
| 分页 上一页 / 下一页 | 翻页 | ✅ |
| hash-chip / 链头节点 | `role="button" tabindex="0"` + `aria-label` | ✅ |

## 6. `/evaluation`（EvaluationView，本次新增）

| 元素 | 应有行为 | 结论 |
| --- | --- | --- |
| 「刷新」按钮 | 重新拉 `/api/v1/evaluation/report` | ✅ |
| 混淆矩阵 / 覆盖率 / 规则命中 / 30×21 热图 | 纯展示（无点击承诺） | ✅ |
| 接口不可用空态 | `available:false` 提示 | ✅ |

## 7. 404（NotFoundView）

| 元素 | 应有行为 | 结论 |
| --- | --- | --- |
| 「返回安全总览」 | push `/dashboard` | ✅ |
| 「回到上一页」 | `router.back()` | ✅ |

## 8. 结论

- `style.css` 中 `cursor:pointer` 选择器共 7 处（`.nav-link`、`.stat-card--link`、`.chip-btn`、`table.data tr.clickable`、`.copyable`、`.error-detail summary`、`.pill.is-copy`）——逐个人对到了真实行为/原生控件，无 `cursor:pointer` 无 handler 的情况。
- Playwright e2e（`web-ui/e2e/smoke.spec.ts`）覆盖：登录 → 看板 → 点「查看」→ /alerts 过滤 → 详情算分板 → /rules 权重列 → /evaluation → auditor /audit 校验 → 404 → q-mark 可聚焦。**3 passed**。
