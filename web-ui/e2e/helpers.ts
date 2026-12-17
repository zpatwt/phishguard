import { expect, type Page } from '@playwright/test'

/** 本地/CI 演示账号密码：默认值来自 scripts/start-dev.sh 的 seed 默认值，可用 E2E_*_PASSWORD 覆盖。 */
export const E2E_PASSWORDS = {
  admin: process.env.E2E_ADMIN_PASSWORD || 'admin123',
  auditor: process.env.E2E_AUDITOR_PASSWORD || 'auditor123',
  employee: process.env.E2E_EMPLOYEE_PASSWORD || 'alice123',
}

/** 登录：从 /login 填账号密码并等待进入 dashboard。 */
export async function login(page: Page, username: string, password: string) {
  await page.goto('/login')
  await page.locator('#login-username').fill(username)
  await page.locator('#login-password').fill(password)
  await page.getByRole('button', { name: '登录', exact: true }).click()
  await expect(page).toHaveURL(/\/dashboard/, { timeout: 20_000 })
}

/** 清掉本地登录态，保证每个用例从「未登录」开始。 */
export async function clearSession(page: Page) {
  await page.goto('/login')
  await page.evaluate(() => {
    localStorage.removeItem('pg_token')
    localStorage.removeItem('pg_user')
  })
}

/** 退出登录（顶部「退出」按钮）。 */
export async function logout(page: Page) {
  await page.getByRole('button', { name: '退出' }).click()
  await expect(page).toHaveURL(/\/login/)
}
