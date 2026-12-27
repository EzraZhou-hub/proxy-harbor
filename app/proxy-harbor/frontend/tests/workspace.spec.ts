import { test, expect } from '@playwright/test'
import { mkdirSync } from 'node:fs'
import { resolve } from 'node:path'
import { isolatedData, startBackend } from './backend-host'

test('real backend: configuration persists, diagnostics stay unverified, no protected launch', async ({ page }) => {
 const errors: string[] = []
 const externalRequests: string[] = []
 page.on('pageerror', error => errors.push(error.message))
 page.on('request', request => { if (!request.url().startsWith('http://127.0.0.1:19345') && !request.url().startsWith('data:')) externalRequests.push(request.url()) })
 await page.goto('/')
 await expect(page.getByRole('heading', { name: 'Claude Desktop', exact: true })).toBeVisible()
 await expect(page.getByRole('button', { name: '接管并重启 Claude', exact: true })).toBeDisabled()
 await expect(page.getByRole('button', { name: '本机验证', exact: true })).toHaveCount(0)
 const ip = page.getByLabel('固定代理出口 IPv4')
 const edit = page.getByRole('button', { name: '修改出口设置', exact: true })
 const save = page.getByRole('button', { name: '保存出口设置', exact: true })
 await expect(ip).not.toBeEditable()
 await page.getByRole('button', { name: '配置固定出口', exact: true }).click()
 await expect(ip).toBeFocused()
 await ip.fill('1.1.1.1')
 await expect(page.getByText('有尚未保存的出口设置。')).toBeVisible()
 await save.click()
 await expect(page.getByRole('status')).toContainText('出口设置已保存')
 await expect(ip).not.toBeEditable()
 await expect(save).toHaveCount(0)
 await page.reload()
 await expect(ip).toHaveValue('1.1.1.1')
 await expect(ip).not.toBeEditable()
 await edit.click()
 await expect(ip).toBeFocused()
 await ip.fill('127.0.0.1')
 await save.click()
 await expect(page.getByRole('alert')).toContainText('请输入固定代理的公网 IPv4 地址')
 await expect(ip).toBeEditable()
 await page.getByRole('button', { name: '取消', exact: true }).click()
 await expect(ip).toHaveValue('1.1.1.1')
 await expect(ip).not.toBeEditable()
 await edit.click()
 await ip.fill('8.8.8.8')
 await save.click()
 await expect(page.getByRole('status')).toContainText('出口设置已保存')
 await page.reload()
 await expect(ip).toHaveValue('8.8.8.8')
 await expect(ip).not.toBeEditable()
 await expect(page.getByRole('button', { name: '接管并重启 Claude', exact: true })).toBeDisabled()
 await page.getByRole('button', { name: '应用管理', exact: true }).click()
 await expect(page.locator('article').getByRole('heading', { name: 'Claude Desktop', exact: true })).toBeVisible()
 await expect(page.getByRole('heading', { name: 'Google Chrome', exact: true })).toHaveCount(0)
 await expect(page.getByRole('heading', { name: 'Codex', exact: true })).toHaveCount(0)
 await page.getByRole('button', { name: '连接概览', exact: true }).click()
 const scratch = resolve(process.cwd(), '../../../.local')
 mkdirSync(scratch, { recursive: true })
 await page.screenshot({ path: resolve(scratch, 'preview-overview.png'), fullPage: true })

 await page.getByRole('button', { name: /^代理配置/ }).click()
 for (const protocol of ['HTTP', 'HTTPS', 'SOCKS5']) {
  await page.getByRole('button', { name: '添加代理', exact: true }).first().click()
  const modal = page.getByRole('dialog')
  await modal.getByLabel('配置名称').fill(`${protocol} 测试入口`)
  await modal.getByRole('radio', { name: protocol, exact: true }).check()
  await modal.getByLabel('代理地址').fill('127.0.0.1')
  await modal.getByLabel('端口').fill('7890')
  await modal.getByRole('button', { name: '保存配置' }).click()
  await expect(modal).toBeHidden()
  await expect(page.getByRole('heading', { name: `${protocol} 测试入口`, exact: true })).toBeVisible()
 }
 await page.getByRole('button', { name: '编辑 HTTP 测试入口', exact: true }).click()
 await page.getByRole('dialog').getByLabel('配置名称').fill('HTTP 已编辑')
 await page.getByRole('dialog').getByRole('button', { name: '保存配置' }).click()
 await expect(page.getByRole('heading', { name: 'HTTP 已编辑', exact: true })).toBeVisible()
 await page.reload()
 await expect(page.getByRole('heading', { name: 'Claude Desktop', exact: true })).toBeVisible()
 await page.getByRole('button', { name: /代理配置/ }).first().click()
 await expect(page.getByRole('heading', { name: 'HTTP 已编辑', exact: true })).toBeVisible()

 await page.getByRole('button', { name: '添加代理', exact: true }).first().click()
 const modal = page.getByRole('dialog')
 await modal.getByLabel('配置名称').fill('不应保存')
 await modal.getByLabel('代理地址').fill('user:do-not-store@proxy.example.com')
 await modal.getByRole('button', { name: '保存配置' }).click()
 await expect(modal.getByRole('alert')).toContainText('不含协议、端口、账号和密码')
 await modal.getByRole('button', { name: '取消', exact: true }).click()
 await expect(page.getByRole('heading', { name: '不应保存', exact: true })).toHaveCount(0)
 await page.getByRole('button', { name: '删除 SOCKS5 测试入口', exact: true }).click()
 await expect(page.getByRole('heading', { name: 'SOCKS5 测试入口', exact: true })).toHaveCount(0)

 await page.getByRole('button', { name: '诊断与日志', exact: true }).click()
 await expect(page.getByText('未运行', { exact: true })).toHaveCount(2)
 await expect(page.locator('.check-card').filter({ has: page.getByRole('heading', { name: '系统 DNS', exact: true }) })).toContainText('待启动')
 await expect(page.getByRole('heading', { name: 'WebRTC', exact: true })).toHaveCount(0)
 await page.getByRole('button', { name: '刷新本机信息', exact: true }).click()
 await expect(page.getByRole('status')).toContainText('本机信息已刷新')
 const downloadPromise = page.waitForEvent('download')
 await page.getByRole('button', { name: '导出报告', exact: true }).click()
 expect((await downloadPromise).suggestedFilename()).toBe('proxy-harbor-report.json')
 await page.screenshot({ path: resolve(scratch, 'preview-diagnostics.png'), fullPage: true })
 await page.getByRole('button', { name: '连接概览', exact: true }).click()
 await expect(page.getByRole('button', { name: '本机验证', exact: true })).toHaveCount(0)
 await page.setViewportSize({ width: 960, height: 760 })
 expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBeTruthy()
 expect(errors).toEqual([])
 expect(externalRequests).toEqual([])
})

test('diagnostics distinguish an exit retry from an expired verification', async ({ page }) => {
 let state = {
  available: true, state: 'monitoring', applicationId: 'fixture', reason: 'proxy_only',
  directory: 'fixture', proxyExit: '1.1.1.1', lastExitSuccessAt: '2026-11-26T03:42:00Z',
  componentImages: 129, verifiedImages: 129, componentGrowths: 1, componentCapacity: 256,
  jobMembers: 257, jobPeak: 300, jobGrowths: 1, firstComponentStage: 'journal_write', firstComponentError: 32,
  forcedStopReason: '', jobTerminateError: 0, blockError: 0,
  exitState: 'retrying', exitFailures: 2, exitFailureLimit: 3, exitStopCause: '',
  detail: '本轮出口核验失败，正在复核固定代理出口（2/3 轮）。',
 }
 await page.route('**/wails/runtime', async route => {
  const { args } = route.request().postDataJSON()
  if (args?.methodID === 3747138472) return route.fulfill({ json: state })
  return route.continue()
 })
 await page.goto('/')
 await page.getByRole('button', { name: '诊断与日志', exact: true }).click()
 await expect(page.getByText('正在复核出口', { exact: true })).toBeVisible()
 await expect(page.getByText('上次核验通过', { exact: true })).toBeVisible()
 await expect(page.getByText('累计 129 条 · 已核验 129 条 · 扩容 1 次')).toBeVisible()
 await expect(page.getByText('最近扫描 257 个 · 观测峰值 300 个 · 扩容 1 次')).toBeVisible()
 await expect(page.getByText('journal_write', { exact: true })).toBeVisible()
 state = {
  ...state, state: 'stopped', exitState: 'failed', reason: 'exit_unverified',
  exitStopCause: 'verification_expired', detail: '距上次成功核验已满 60 秒，已触发断开。',
 }
 await expect(page.getByText('距上次成功核验已满 60 秒，已触发断开。', { exact: true })).toBeVisible()
 state = {
  ...state, state: 'cleanup_required', reason: 'blocking_not_confirmed', forcedStopReason: 'exit_mismatch',
  jobTerminateError: 5, blockError: 2150760451, exitState: 'mismatch', exitStopCause: '',
  detail: '代理出口与固定 IP 不符。紧急阻断未确认。已请求强制终止，尚未确认清理完成。',
 }
 await expect(page.getByText('强制终止原因', { exact: true })).toBeVisible()
 await expect(page.getByText('exit_mismatch', { exact: true })).toBeVisible()
 await expect(page.getByText('Windows 2150760451', { exact: true })).toBeVisible()
 await expect(page.getByText('Windows 5', { exact: true })).toBeVisible()
 await expect(page.getByText('阻断已保留', { exact: true })).toHaveCount(0)
})

test('saving new settings keeps the active session values visible', async ({ page }) => {
 await page.route('**/wails/runtime', async route => {
  const { args } = route.request().postDataJSON()
  if (args?.methodID === 3747138472) return route.fulfill({
   json: { available: true, state: 'monitoring', applicationId: 'fixture', expectedProxyIPv4: '9.9.9.9', v2rayNHTTPPort: 10808 },
  })
  return route.continue()
 })
 await page.goto('/')
 const active = page.locator('.session-metrics')
 await expect(active).toContainText('当前会话固定公网 IPv4')
 await expect(active).toContainText('9.9.9.9')
 await expect(active).toContainText('127.0.0.1:10808')
 await page.getByRole('button', { name: /^(修改出口设置|配置固定出口)$/ }).click()
 await page.getByLabel('固定代理出口 IPv4').fill('8.8.4.4')
 await page.getByRole('button', { name: '保存出口设置', exact: true }).click()
 await expect(page.getByRole('status')).toContainText('下次启动会话时生效')
 await expect(active).toContainText('9.9.9.9')
 await expect(active).toContainText('127.0.0.1:10808')
})

test('an existing legacy session can still be stopped from the overview', async ({ page }) => {
 let stops = 0
 let state = {
  available: true, state: 'monitoring', applicationId: 'chrome', detail: '会话保护中。',
 }
 await page.route('**/wails/runtime', async route => {
  const { args } = route.request().postDataJSON()
  if (args?.methodID === 3747138472) return route.fulfill({ json: state })
  if (args?.methodID === 1340240764) {
   stops++
   state = { ...state, state: 'stopped', detail: '会话已停止。' }
   return route.fulfill({ json: state })
  }
  return route.continue()
 })
 await page.goto('/')
 const stop = page.getByRole('button', { name: '结束当前会话', exact: true })
 await stop.click()
 await expect(stop).toHaveCount(0)
 expect(stops).toBe(1)
})

test('the desktop defaults to v2rayN takeover with a saved IPv4 and HTTP port', async ({ page }) => {
 const host = await startBackend(isolatedData('e2e-v2rayn-'), 19346)
 try {
  await page.route('**/wails/runtime', async route => {
   const { args } = route.request().postDataJSON()
   if (args?.methodID === 3747138472) return route.fulfill({ json: { available: true, takeoverAvailable: true, state: 'idle' } })
   return route.continue()
  })
  await page.goto(host.url)
  const start = page.getByRole('button', { name: '接管并重启 Claude', exact: true })
  const port = page.getByLabel('v2rayN 本机 HTTP 端口')
  await expect(start).toBeDisabled()
  await expect(port).toHaveValue('10808')
  await expect(page.getByText('当前 Windows 账户', { exact: true })).toBeVisible()
  await page.getByRole('button', { name: '配置固定出口' }).click()
  await page.getByLabel('固定代理出口 IPv4').fill('1.1.1.1')
  await port.fill('10809')
  await page.getByRole('button', { name: '保存出口设置', exact: true }).click()
  await expect(page.locator('.session-metrics')).toContainText('127.0.0.1:10809')
  await page.reload()
  await expect(port).toHaveValue('10809')
  await expect(start).toBeEnabled()
  await expect(page.getByRole('button', { name: '使用 HTTPS 网关启动' })).toHaveCount(0)

  await page.getByRole('button', { name: /^代理配置/ }).click()
  await page.getByRole('button', { name: '添加代理', exact: true }).first().click()
  const modal = page.getByRole('dialog')
  await modal.getByLabel('配置名称').fill('会话网关测试')
  await modal.getByRole('radio', { name: 'HTTPS', exact: true }).check()
  await modal.getByLabel('代理地址').fill('9.9.9.9')
  await modal.getByLabel('端口').fill('443')
  await modal.getByRole('button', { name: '保存配置' }).click()
  await expect(modal).toBeHidden()
  await page.getByRole('button', { name: '连接概览', exact: true }).click()
  await expect(start).toBeEnabled()
  await expect(page.getByRole('button', { name: '使用 HTTPS 网关启动' })).toBeEnabled()
  await expect(page.locator('.session-metrics')).toContainText('127.0.0.1:10809')
 } finally { await host.stop() }
})
