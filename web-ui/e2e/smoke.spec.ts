import { expect, test } from '@playwright/test'
import { E2E_PASSWORDS, clearSession, login, logout } from './helpers'

test.describe('PhishGuard Web 冒烟（AC-A4）', () => {
  test.beforeEach(async ({ page }) => {
    await clearSession(page)
  })

  test('admin 全链路：看板 → 查看 → 告警过滤 → 详情算分板 → 规则权重 → 评测页 → 退出 → auditor 审计校验', async ({
    page,
  }) => {
    await login(page, 'admin', E2E_PASSWORDS.admin)

    // 1. 看板：核心指标与同源钓鱼表都渲染出来了
    await expect(page.getByRole('heading', { name: '安全总览' })).toBeVisible()
    await expect(page.getByText('当前安全状态')).toBeVisible()

    // 2. 点行尾「查看」——必须是真链接（AC-A1），点完跳到 /alerts?domain=…
    const drillCue = page.locator('a.drill-cue').first()
    await expect(drillCue).toBeVisible()
    await expect(drillCue).not.toHaveAttribute('aria-hidden', 'true')
    await drillCue.click()
    await expect(page).toHaveURL(/\/alerts\?.*(sender_)?domain=/)

    // 3. 列表已按该域名过滤：表里每行的发件域都包含 URL 上的域名，且筛选框已带上它
    const params = new URL(page.url()).searchParams
    const domain = params.get('sender_domain') || params.get('domain') || ''
    expect(domain.length).toBeGreaterThan(0)
    const domainInput = page.locator('#alerts-sender-domain')
    await expect(domainInput).toHaveValue(domain)
    await expect(page.locator('table.data tbody tr').first()).toBeVisible()
    const domainsInTable = await page.locator('table.data tbody tr td.domain-cell').allTextContents()
    expect(domainsInTable.length).toBeGreaterThan(0)
    for (const d of domainsInTable) {
      expect(d.toLowerCase()).toContain(domain.toLowerCase())
    }

    // 4. 打开一条告警详情，看「算分板」（AC-B6）
    await page.getByRole('button', { name: '详情' }).first().click()
    const drawer = page.locator('.n-drawer')
    await expect(drawer).toBeVisible()
    await expect(drawer.getByText(/算分板（命中 \d+ 条规则）/)).toBeVisible()
    await expect(drawer.locator('.score-formula')).toContainText(/Σ 权重/)
    await expect(drawer.locator('.score-formula')).toContainText(/floor/)
    await expect(drawer.locator('.score-formula')).toContainText(/min\(100, max\(/)
    await expect(drawer.locator('table.scoreboard tbody tr').first()).toBeVisible()
    const scoreboardText = await drawer.locator('table.scoreboard').innerText()
    expect(scoreboardText).toMatch(/R-[A-Z]+-\d{3}/)
    await page.keyboard.press('Escape')

    // 5. 规则页：权重 / floor 列（AC-B5）
    await page.goto('/rules')
    await expect(page.getByRole('heading', { name: '规则与设备' })).toBeVisible()
    const rulesTable = page.locator('table.data').first()
    await expect(rulesTable).toBeVisible()
    const headerText = await rulesTable.locator('thead').innerText()
    expect(headerText).toContain('权重')
    expect(headerText).toContain('floor')
    const weights = await rulesTable.locator('tbody tr td:nth-child(4)').allTextContents()
    expect(weights.length).toBeGreaterThan(0)
    expect(weights.some((w) => /^\d+$/.test(w.trim()))).toBe(true)

    // 6. 评测页（AC-B7 / B8）
    await page.goto('/evaluation')
    await expect(page.getByRole('heading', { name: '评测与规则覆盖' })).toBeVisible()
    await expect(page.getByTestId('confusion-matrix')).toBeVisible()
    await expect(page.getByTestId('detection-rate')).not.toBeEmpty()
    await expect(page.getByTestId('false-positive-rate')).not.toBeEmpty()
    await expect(page.getByTestId('coverage-ratio')).toContainText('/')
    await expect(page.getByTestId('avg-rules-per-malicious')).not.toBeEmpty()
    await expect(page.getByTestId('multi-rule-ratio')).toContainText('/')
    await expect(page.getByTestId('rule-hit-table')).toBeVisible()
    await expect(page.getByTestId('hit-heatmap')).toBeVisible()
    const heatmapRows = await page.locator('[data-testid="hit-heatmap"] tbody tr').count()
    expect(heatmapRows).toBeGreaterThan(0)

    // 7. 退出
    await logout(page)

    // 8. auditor 登录 → /audit 校验通过
    await login(page, 'auditor', E2E_PASSWORDS.auditor)
    await page.goto('/audit')
    await expect(page.getByRole('heading', { name: '审计日志' })).toBeVisible()
    await page.getByRole('button', { name: '立即核验' }).click()
    await expect(page.getByText('校验通过：审计链完整')).toBeVisible({ timeout: 20_000 })
  })

  test('未知路由渲染 404 页（AC-E5）', async ({ page }) => {
    await login(page, 'admin', E2E_PASSWORDS.admin)
    await page.goto('/this-route-does-not-exist')
    await expect(page.getByTestId('not-found')).toBeVisible()
    await expect(page.getByRole('heading', { name: '页面不存在' })).toBeVisible()
    // 未登录时先被守卫带回登录页
    await clearSession(page)
    await page.goto('/another-missing-page')
    await expect(page).toHaveURL(/\/login/)
  })

  test('口径提示 ? 可键盘聚焦且有可读名（AC-E4）', async ({ page }) => {
    await login(page, 'admin', E2E_PASSWORDS.admin)
    const marks = page.locator('.q-mark')
    await expect(marks.first()).toBeVisible()
    await expect(marks.first()).toHaveAttribute('tabindex', '0')
    expect((await marks.first().getAttribute('aria-label'))?.length || 0).toBeGreaterThan(0)
    expect((await marks.first().getAttribute('title'))?.length || 0).toBeGreaterThan(0)
  })
})
