import { defineConfig, devices } from '@playwright/test'

/**
 * PhishGuard Web E2E。
 *
 * 前提：服务端已在 http://127.0.0.1:8000 跑着（且已 seed 演示数据，web-ui/dist 由同一服务托管）。
 * 可用 E2E_BASE_URL 覆盖地址；CHROME_PATH 可指定本机已装的 Chrome，免去 playwright install。
 * 账号密码见环境变量 E2E_ADMIN_PASSWORD / E2E_AUDITOR_PASSWORD。
 */
const baseURL = process.env.E2E_BASE_URL || 'http://127.0.0.1:8000'
const chromePath = process.env.CHROME_PATH

export default defineConfig({
  testDir: './e2e',
  timeout: 60_000,
  expect: { timeout: 10_000 },
  fullyParallel: false,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 1 : 0,
  workers: 1,
  reporter: process.env.CI ? [['list'], ['html', { open: 'never' }]] : 'list',
  use: {
    baseURL,
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
    video: 'off',
    locale: 'zh-CN',
    launchOptions: chromePath ? { executablePath: chromePath } : {},
  },
  projects: [
    {
      name: 'chromium',
      use: { ...devices['Desktop Chrome'] },
    },
  ],
})
