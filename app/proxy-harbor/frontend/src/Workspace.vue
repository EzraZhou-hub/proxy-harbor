<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref, watch } from 'vue'
import { Events } from '@wailsio/runtime'
import Icon from './components/AppIcon.vue'
import WorkspaceBar from './components/WorkspaceBar.vue'
import ProxyEditor from './components/ProxyEditor.vue'
import DomainReference from './components/DomainReference.vue'
import { backend, type Snapshot, type ProxyProfile, type ManagedSession } from './api'
import buildInfo from '../../build/windows/info.json'

const releaseVersion = buildInfo.fixed.product_version

type Page = 'overview' | 'applications' | 'proxies' | 'diagnostics'
const page = ref<Page>('overview')
const navigation = [
 { id: 'overview', name: '连接概览', icon: 'grid' },
 { id: 'applications', name: '应用管理', icon: 'apps' },
 { id: 'proxies', name: '代理配置', icon: 'proxy' },
 { id: 'diagnostics', name: '诊断与日志', icon: 'activity' },
] as const
const pageIndex = computed(() => navigation.findIndex(item => item.id === page.value))
function selectPage(index: number) {
 if (pageIndex.value === index) window.scrollTo(0, 0)
 else page.value = navigation[index].id
}
const pageHeading = ref<HTMLHeadingElement | null>(null)

async function openSessionDiagnostics() {
 page.value = 'diagnostics'
 await nextTick()
 pageHeading.value?.focus()
}
const snapshot = ref<Snapshot | null>(null)
type SessionAction = 'start' | 'stop' | 'recover'
const flashCleanupDetail = '清除当前 Windows 用户的独立 Flash 共享对象。请先关闭使用 Flash 的程序。'
const cookieToolsAvailable = ref(false)
const cookieDialog = ref<HTMLDialogElement | null>(null)
const cleaningCookies = ref(false)
const cookieFeedback = ref<{ message: string; failed: boolean } | null>(null)
const managed = ref<ManagedSession | null>(null)
const managedBusy = ref<SessionAction | null>(null)
const statusIssue = ref(false)
const stopRequested = ref(false)
const defaultHTTPPort = 10808
const editingNetwork = ref(false)
const expectedExit = ref('')
const httpPort = ref<number | ''>(defaultHTTPPort)
const exitInput = ref<HTMLInputElement | null>(null)
const editNetworkButton = ref<HTMLButtonElement | null>(null)
let statusTimer: ReturnType<typeof setInterval> | undefined
let statusRead = 0
let pollInProgress = false
const status = computed(() => managed.value?.state ?? 'idle')
const managedActive = computed(() => ['preparing', 'monitoring', 'blocking', 'holding'].includes(status.value))
const exitRetrying = computed(() => status.value === 'monitoring' && managed.value?.exitState === 'retrying')
const needsRecovery = computed(() => status.value === 'cleanup_required')
const exitBlockRetained = computed(() => !statusIssue.value && (managed.value?.filterCount ?? 0) > 0 &&
 ((status.value === 'holding' && !['blocking_not_confirmed', 'component_coverage_failed', 'component_limit_reached'].includes(managed.value?.reason ?? '')) ||
  (needsRecovery.value && managed.value?.reason === 'takeover_exit_requires_recovery')))
const abnormalStop = computed(() => status.value === 'stopped' &&
 !['user_stopped', 'application_exited', 'desktop_exited', 'recovered'].includes(managed.value?.reason ?? ''))
const statusLabels: Record<string, string> = {
 idle: '未受保护', unavailable: '保护不可用', preparing: '正在准备',
 monitoring: '会话保护中', blocking: '正在阻断并结束',
 stopped: '已停止', failed: '启动失败', cleanup_required: '需要恢复', holding: '正在核对阻断规则',
}
const managedLabel = computed(() => {
 if (statusIssue.value) return '状态读取失败'
 if (stopRequested.value && status.value !== 'blocking') return '正在结束会话'
 if (exitBlockRetained.value) return status.value === 'holding' ? '会话保持阻断' : '阻断已保留'
 if (abnormalStop.value) return '会话异常结束'
 if (status.value === 'stopped' && managed.value?.coworkStopError) return 'Cowork 退出未确认'
 if (exitRetrying.value) return '正在复核出口'
 return statusLabels[status.value] ?? '未受保护'
})
const sessionTone = computed(() => {
 if (status.value === 'stopped' && managed.value?.coworkStopError) return 'warning'
 if (statusIssue.value || needsRecovery.value || abnormalStop.value || ['failed', 'holding'].includes(status.value) || exitRetrying.value) return 'warning'
 if (stopRequested.value) return 'working'
 if (status.value === 'monitoring') return 'good'
 if (managedActive.value) return 'working'
 return 'neutral'
})
const claudeSession = computed(() => managed.value?.applicationId === 'claude')
const savedExit = computed(() => snapshot.value?.config.expectedProxyIPv4 ?? '')
const savedHTTPPort = computed(() => snapshot.value?.config.v2rayNHTTPPort || defaultHTTPPort)
const networkDirty = computed(() => expectedExit.value !== savedExit.value || httpPort.value !== savedHTTPPort.value)
const activeExit = computed(() => managed.value?.expectedProxyIPv4 || managed.value?.proxyExit || '待核对')
const claudeStartBlocked = computed(() => !managed.value?.available || statusIssue.value || busy.value ||
 !!managedBusy.value || managedActive.value || needsRecovery.value || cleaningCookies.value ||
 !savedExit.value || networkDirty.value)
const takeoverStartBlocked = computed(() => claudeStartBlocked.value || !managed.value?.takeoverAvailable)
const sessionConfigLocked = computed(() => managedActive.value || !!managedBusy.value || needsRecovery.value)
const sessionDescription = computed(() => {
 if (statusIssue.value) return '正在重试读取守护状态。'
 if (stopRequested.value && status.value !== 'blocking') return '已请求结束会话，正在核对清理状态。'
 if (!managed.value) return '正在读取本机守护程序状态。'
 if (!managed.value.available || status.value !== 'idle') return managed.value.detail
 if (!savedExit.value) return '先设置 v2rayN 节点的固定公网 IPv4 和本机端口，再启动保护。'
 if (networkDirty.value) return '有尚未保存的出口设置，请先保存。'
 if (!managed.value.takeoverAvailable) return '当前守护程序未开放 Windows 账户接管。'
 return '请先保存工作，并开启 v2rayN 全局模式和 TUN。\n接管会重启 Claude，结束会话时会请求停止本机 Cowork 服务。'
})
const observedExit = computed(() => managed.value?.exitCheckedAt
 ? managed.value.lastObservedExit || '查询失败'
 : '尚未核验')
const sessionChecks = computed(() => {
 const active = !statusIssue.value && status.value === 'monitoring'
 const holding = !statusIssue.value && status.value === 'holding'
 const probeState = managed.value?.exitState
 const probeStopped = managed.value?.reason === 'exit_monitor_unavailable'
 const heldProbe = probeStopped ? '检测已停止' : probeState === 'mismatch' ? '出口不符' : probeState === 'failed' || probeState === 'retrying' ? '正在重试' : '持续核验中'
 const dns = statusIssue.value ? '状态未知' : managed.value?.dns === 'system_blocked' ? '全机临时限制' : managed.value?.dns === 'restored' ? '限制已解除' : '待启动'
 return [
  {id:'exit',name:'代理出口',state:holding ? heldProbe : active ? (exitRetrying.value ? '正在复核' : managed.value?.proxyExit ? '已核对' : '待核对') : '未运行',
   detail:holding ? (probeStopped ? managed.value?.detail : '阻断期间继续核验。出口不符或同轮两站均失败时强制终止受管进程树。') : active ? `上次核验通过的出口 ${managed.value?.proxyExit || '待核对'}。出口不符或同轮两站均失败时立即阻断并强制终止受管进程树。` : '启动前和运行中核对指定代理的公网 IPv4 出口。'},
   {id:'rules',name:'连接限制',
    state:exitBlockRetained.value ? '阻断已保留' : holding ? '正在核对' : active && (managed.value?.filterCount ?? 0)>0 ? '已安装' : '未运行',
    detail:holding || exitBlockRetained.value ? managed.value?.detail : active ? `本次 ${managed.value?.filterCount} 条限制，只允许指定代理入口。IPv6 和 UDP 阻断。` : '代理或 TUN 短暂中断时阻断等待。规则失效或无法确认阻断时强制终止受管进程树。'},
  {id:'dns',name:'系统 DNS',state:dns,detail:'保护期间限制全机传统 DNS 和 Windows DNS 服务出站。异常残留可在概览执行恢复。'},
 ]
})
async function refreshManaged() {
 const read = ++statusRead
 try {
  const result = await backend.ManagedStatus()
  if (read === statusRead) {
   managed.value = result
   statusIssue.value = false
   if (!managedActive.value) stopRequested.value = false
  }
 } catch {
  if (read === statusRead) statusIssue.value = true
 }
}
async function pollManaged() {
 if (pollingPaused.value || managedBusy.value || pollInProgress) return
 pollInProgress = true
 try { await refreshManaged() }
 finally { pollInProgress = false }
}
// 窗口收起到托盘后停止每秒轮询，重新显示时立即补一次，避免后台空转。
function applyWindowVisibility(visible: boolean) {
 const paused = !visible
 if (pollingPaused.value === paused) return
 pollingPaused.value = paused
 if (visible) void pollManaged()
}
function onDocumentVisibility() { applyWindowVisibility(document.visibilityState !== 'hidden') }
async function managedAction(kind: SessionAction, action: () => Promise<ManagedSession>) {
 if (managedBusy.value) return
 ++statusRead
 managedBusy.value = kind
 error.value = ''; notice.value = ''
 try {
  managed.value = await action()
  if (kind === 'stop' && managedActive.value) stopRequested.value = true
 }
 catch (cause) { error.value = messageOf(cause) }
 finally { await refreshManaged(); managedBusy.value = null }
}
const loading = ref(true), busy = ref(false), error = ref(''), notice = ref('')
watch(page, () => {
 error.value = ''
 notice.value = ''
 window.scrollTo(0, 0)
}, { flush: 'post' })
const proxyDialog = ref<InstanceType<typeof ProxyEditor>>()
const proxyEditorOpen = ref(false)
const pollingPaused = ref(false)
let stopTrayEvents: (() => void) | undefined
const resetConfirmed = ref(false)
const profiles = computed(() => snapshot.value?.config.profiles ?? [])
const selected = computed(() => profiles.value.find(item => item.id === snapshot.value?.config.selectedProfileId))
const gatewaySelected = computed(() => selected.value?.protocol === 'https' && /^(?:\d{1,3}\.){3}\d{1,3}$/.test(selected.value.host))
async function openExitSetup() {
 if (busy.value || managedBusy.value) return
 error.value = ''; notice.value = ''
 editingNetwork.value = true
 page.value = 'overview'
 await nextTick()
 exitInput.value?.focus()
}
async function closeNetworkEditor() {
 expectedExit.value = savedExit.value
 httpPort.value = savedHTTPPort.value
 editingNetwork.value = false
 await nextTick()
 editNetworkButton.value?.focus()
}
async function cancelNetworkEdit() {
 if (busy.value || managedBusy.value) return
 error.value = ''
 await closeNetworkEditor()
}
function accept(value: Snapshot) {
 const previousExit = snapshot.value?.config.expectedProxyIPv4 ?? ''
 if (!editingNetwork.value || expectedExit.value === previousExit) expectedExit.value = value.config.expectedProxyIPv4 ?? ''
 if (!editingNetwork.value || httpPort.value === savedHTTPPort.value) httpPort.value = value.config.v2rayNHTTPPort || defaultHTTPPort
 snapshot.value = value
}
function messageOf(value: unknown) { return value instanceof Error ? value.message : String(value) }
function confirmCookieCleanup() {
 if (sessionConfigLocked.value || cleaningCookies.value) return
 cookieDialog.value?.showModal()
}
async function clearCookies() {
 if (cleaningCookies.value || sessionConfigLocked.value) return
 cookieDialog.value?.close()
 cleaningCookies.value = true
 cookieFeedback.value = null
 try {
  const deleted = Number(await backend.ClearBrowserCookies('flash', true))
  cookieFeedback.value = { message: deleted ? `已清除 ${deleted} 个 Flash Cookie 文件。` : '未找到可清除的 Flash Cookie 文件。', failed: false }
 } catch (cause) { cookieFeedback.value = { message: messageOf(cause), failed: true } }
 finally { cleaningCookies.value = false }
}
async function run(action: () => Promise<Snapshot>, success = '') {
 if (busy.value) return
 busy.value = true; error.value = ''; notice.value = ''
 try { accept(await action()); notice.value = success } catch (cause) { error.value = messageOf(cause) }
 finally { busy.value = false }
}
async function load() { loading.value = true; await run(() => backend.Snapshot()); loading.value = false }
function editProxy(profile?: ProxyProfile) {
 if (proxyEditorOpen.value || busy.value) return
 error.value = ''; notice.value = ''
 proxyDialog.value?.open(profile)
 proxyEditorOpen.value = true
}
function onProxyDialogClose() {
 proxyEditorOpen.value = false
 error.value = ''
}
async function saveProxy(profile: ProxyProfile) {
 if (busy.value) return
 await run(() => backend.SaveProxy(profile), '代理入口已保存，尚未进行连接测试。')
 if (!error.value) {
  await nextTick()
  proxyDialog.value?.close()
 }
}
async function saveSessionNetwork() {
 if (!editingNetwork.value || busy.value || managedBusy.value || !networkDirty.value) return
 const ip = expectedExit.value
 await run(() => backend.SaveSessionNetwork(ip, Number(httpPort.value)), '出口设置已保存，下次启动会话时生效。')
 if (!error.value) await closeNetworkEditor()
 else exitInput.value?.focus()
}
async function openConfigDirectory() {
 if (busy.value) return
 busy.value = true; error.value = ''
 try { await backend.OpenConfigDirectory() } catch (cause) { error.value = messageOf(cause) }
 finally { busy.value = false }
}
async function resetConfiguration() {
 await run(() => backend.ResetConfiguration(resetConfirmed.value), '原配置已备份，已恢复默认配置。')
 if (!error.value) {
  resetConfirmed.value = false
  await closeNetworkEditor()
 }
}
async function reloadConfiguration() {
 resetConfirmed.value = false
 await run(() => backend.ReloadConfiguration())
}
function downloadReport() {
 if (!snapshot.value) return
 const report = { formatVersion: 2, exportedAt: new Date().toISOString(), ...snapshot.value, version: releaseVersion, managedSession: managed.value }
 const url = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' }))
 const anchor = document.createElement('a'); anchor.href = url; anchor.download = 'proxy-harbor-report.json'; anchor.click()
 setTimeout(() => URL.revokeObjectURL(url), 1000)
 notice.value = '报告已导出，其中包含本机地址和应用路径，请按需分享。'
}
function localTime(value: string) { return new Date(value).toLocaleTimeString('zh-CN', { hour12: false }) }
function localDateTime(value: string) {
 return new Date(value).toLocaleString('zh-CN', { month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false })
}
onMounted(() => {
 void load()
 void pollManaged()
 backend.CookieCleanupAvailable().then(value => { cookieToolsAvailable.value = value }, () => {})
 statusTimer = setInterval(pollManaged, 1000)
 stopTrayEvents = Events.On('tray:visibility', event => applyWindowVisibility(event.data !== false))
 document.addEventListener('visibilitychange', onDocumentVisibility)
})
onUnmounted(() => {
 if (statusTimer) clearInterval(statusTimer)
 stopTrayEvents?.()
 document.removeEventListener('visibilitychange', onDocumentVisibility)
})
</script>

<template>
 <div class="shell">
  <WorkspaceBar :items="navigation" :active="pageIndex" @select="selectPage" />

  <main>
   <header class="page-heading">
    <h1 ref="pageHeading" tabindex="-1">{{ navigation[pageIndex].name }}</h1>
    <button v-if="page === 'overview' && snapshot && !snapshot.startup.error" class="button glass" @click="openSessionDiagnostics">
     <Icon name="activity" :size="18" />查看会话诊断<Icon name="arrow" :size="14" />
    </button>
    <button v-else-if="page === 'proxies'" class="button primary" :disabled="!snapshot || !!snapshot.startup.error || busy" @click="editProxy()">
     <Icon name="plus" :size="17" />添加代理
    </button>
    <button v-else-if="page === 'diagnostics'" class="button glass" :disabled="!snapshot || !!snapshot.startup.error || busy" @click="downloadReport">
     <Icon name="download" :size="17" />导出报告
    </button>
   </header>

   <div v-if="error && !proxyEditorOpen && !(editingNetwork && page === 'overview')" class="feedback error" role="alert">
    <Icon name="info" /><span>{{ error }}</span>
    <button class="icon-button" aria-label="关闭错误提示" @click="error = ''"><Icon name="close" :size="16" /></button>
   </div>
   <div v-if="notice" class="feedback success" role="status">
    <Icon name="check" /><span>{{ notice }}<template v-if="snapshot?.startup.backupPath"> 备份位置 {{ snapshot.startup.backupPath }}</template></span>
    <button class="icon-button" aria-label="关闭提示" @click="notice = ''"><Icon name="close" :size="16" /></button>
   </div>

   <div v-if="loading" class="empty-state panel"><span class="loading-ring"></span><h2>正在读取本机配置</h2></div>
   <div v-else-if="!snapshot" class="empty-state panel">
    <Icon name="info" :size="30" /><h2>无法读取本机服务</h2>
    <button class="button" @click="load">重新连接</button>
   </div>
   <section v-else-if="snapshot.startup.error" class="panel recovery-panel" aria-labelledby="recovery-title">
    <Icon name="info" :size="28" /><h2 id="recovery-title">配置暂时无法加载</h2>
    <p>可以修复文件后重新读取，或先备份原文件再恢复默认配置。</p>
    <p class="recovery-error" role="alert">{{ snapshot.startup.error }}</p>
    <div class="config-location"><span>配置文件</span><code>{{ snapshot.configPath }}</code></div>
    <div class="inline-actions">
     <button class="button" :disabled="busy" @click="reloadConfiguration"><Icon name="refresh" :size="16" />重新读取配置</button>
     <button class="button" :disabled="busy" @click="openConfigDirectory"><Icon name="folder" :size="16" />打开配置目录</button>
    </div>
    <template v-if="snapshot.startup.canReset">
     <label class="reset-confirmation"><input v-model="resetConfirmed" type="checkbox" :disabled="busy" />我确认备份原文件，并重置当前配置</label>
     <button class="button primary" :disabled="busy || !resetConfirmed" @click="resetConfiguration">备份并重置配置</button>
    </template>
    <p v-else>当前错误无法通过重置恢复，请检查文件访问权限后重试。</p>
   </section>

   <template v-else-if="page === 'overview'">
    <section class="panel session-hero" aria-labelledby="claude-title">
     <div class="session-intro">
      <header class="session-heading">
       <div class="app-title">
        <Icon name="claude" class="app-mark" :size="40" />
        <h2 id="claude-title">Claude Desktop</h2>
       </div>
       <span class="pill session-status" :data-tone="sessionTone" aria-live="polite">{{ managedLabel }}</span>
      </header>
      <p class="session-description">{{ sessionDescription }}</p>
      <div class="inline-actions">
       <button v-if="needsRecovery" class="button primary" :disabled="!!managedBusy || !managed?.available"
        @click="managedAction('recover', () => backend.RecoverManagedSession())">
        <Icon name="refresh" :size="18" />{{ managedBusy === 'recover' ? '正在发起恢复…' : '核对并恢复限制' }}
       </button>
       <button v-else-if="managedActive" class="button stop-session"
        :disabled="!!managedBusy || stopRequested || status === 'blocking'" @click="managedAction('stop', () => backend.StopManagedApplication())">
        <Icon name="stop" :size="17" filled />{{ stopRequested || status === 'blocking' ? '正在结束…' : claudeSession ? '结束 Claude 会话' : '结束当前会话' }}
       </button>
       <template v-else>
        <button v-if="!savedExit && !editingNetwork" ref="editNetworkButton" class="button primary" aria-controls="fixed-exit-form"
         :disabled="busy || !!managedBusy" @click="openExitSetup"><Icon name="edit" :size="17" />配置固定出口</button>
        <button class="button primary" :disabled="takeoverStartBlocked"
         @click="managedAction('start', () => backend.StartManagedApplication('claude'))">
         <Icon name="shield" :size="19" />{{ managedBusy === 'start' ? '正在请求管理员授权…' : '接管并重启 Claude' }}
        </button>
        <button v-if="gatewaySelected" class="button" :disabled="claudeStartBlocked"
         @click="managedAction('start', () => backend.StartManagedApplicationWithGateway('claude'))">使用 HTTPS 网关启动</button>
       </template>
      </div>
     </div>
     <dl v-if="managedActive" class="session-metrics live-metrics">
      <div><dt>当前会话固定公网 IPv4</dt><dd class="mono">{{ activeExit }}</dd></div>
      <div><dt>当前会话 HTTP 入口</dt><dd class="mono">{{ managed?.v2rayNHTTPPort ? '127.0.0.1:' + managed.v2rayNHTTPPort : '待核对' }}</dd></div>
     </dl>
    </section>

    <div class="dashboard-grid">
     <section class="panel panel-body network-panel" aria-labelledby="setup-title">
      <div class="section-topline">
       <h2 id="setup-title">{{ managedActive ? '下次会话配置' : '固定出口配置' }}</h2>
       <button v-if="!editingNetwork && (savedExit || managedActive || needsRecovery)" ref="editNetworkButton"
        class="button small tinted" aria-controls="fixed-exit-form" :disabled="busy || !!managedBusy" @click="openExitSetup">
        <Icon name="edit" :size="16" />{{ savedExit ? '修改出口设置' : '配置固定出口' }}
       </button>
      </div>
      <dl v-if="!editingNetwork" class="saved-metrics" :class="{ 'session-metrics': !managedActive }">
       <div>
        <dt><Icon name="globe" :size="22" />固定公网 IPv4</dt>
        <dd :class="{ mono: savedExit }">{{ savedExit || '尚未设置' }}</dd>
       </div>
       <div>
        <dt><Icon name="proxy" :size="22" />v2rayN 本机入口</dt>
        <dd class="mono">127.0.0.1:{{ savedHTTPPort }}</dd>
       </div>
      </dl>
      <form v-show="editingNetwork" id="fixed-exit-form" class="exit-form" @submit.prevent="saveSessionNetwork" @keydown.esc="cancelNetworkEdit">
       <label for="expected-exit">固定代理出口 IPv4</label>
       <input id="expected-exit" ref="exitInput" v-model.trim="expectedExit" class="mono" maxlength="15"
        autocomplete="off" spellcheck="false" placeholder="节点的公网 IPv4"
        :readonly="!editingNetwork" :disabled="busy || !!managedBusy" aria-describedby="exit-hint" />
       <label for="v2rayn-http-port">v2rayN 本机 HTTP 端口</label>
       <input id="v2rayn-http-port" v-model.number="httpPort" class="mono" type="number" min="1024" max="65535"
        required :readonly="!editingNetwork" :disabled="busy || !!managedBusy" />
       <p id="exit-hint" class="field-note" :class="{ 'pending-text': networkDirty }">
        {{ networkDirty ? '有尚未保存的出口设置。' : '填写代理实际使用的公网出口 IPv4。' }}
        <template v-if="managedActive">本次修改在下次启动会话时生效。</template>
       </p>
       <p v-if="error" class="form-error" role="alert">{{ error }}</p>
       <div class="inline-actions exit-actions">
        <button class="button" type="button" :disabled="busy || !!managedBusy" @click="cancelNetworkEdit">取消</button>
        <button class="button primary" type="submit" :disabled="busy || !!managedBusy || !networkDirty">{{ busy ? '正在保存…' : '保存出口设置' }}</button>
       </div>
      </form>
      <p v-if="!editingNetwork" class="network-note"><Icon name="info" :size="17" />本机入口使用 v2rayN 的 HTTP 或混合端口。</p>
     </section>

     <section class="panel panel-body" aria-labelledby="scope-title">
      <h2 id="scope-title">会话保护</h2>
      <ul class="scope-list">
       <li><Icon name="person" /><div>
        <strong>当前 Windows 账户</strong>
        <p>接管沿用原有配置和登录。HTTPS 网关使用独立临时账户。</p>
       </div></li>
       <li><Icon name="lock" /><div><strong>固定代理入口</strong><p>限制 Claude 和已识别子进程直连公网。结束保护可能中断本机 Cowork 任务。</p></div></li>
       <li><Icon name="tray" /><div><strong>收起窗口后继续保护</strong><p>关闭窗口会收起到托盘。要结束程序，请从托盘菜单选择「退出 Proxy Harbor」。</p></div></li>
       <li><Icon name="globe" /><div><strong>系统 DNS 临时限制</strong><p>启动需管理员授权。保护期间可能影响其他程序的传统 DNS 查询。</p></div></li>
      </ul>
     </section>
    </div>
   </template>

   <template v-else-if="page === 'applications'">
    <article class="panel app-card">
     <Icon name="claude" class="app-mark" :size="40" />
     <div class="app-details">
      <h2>Claude Desktop</h2>
      <p class="muted-copy">从「连接概览」启动时，自动查找当前 Windows 账户安装的官方 x64 版本。</p>
     </div>
     <button class="button small tinted" @click="page = 'overview'">前往概览<Icon name="arrow" :size="14" /></button>
    </article>
    <DomainReference />
   </template>

   <template v-else-if="page === 'proxies'">
    <section v-if="!profiles.length" class="panel empty-state">
     <Icon name="proxy" :size="44" />
     <h2>还没有保存的代理入口</h2>
     <p>支持 HTTP、HTTPS 和 SOCKS5。保存配置时不发起连接。</p>
    </section>
    <section v-else class="panel proxy-list" aria-label="已保存的代理">
     <article v-for="profile in profiles" :key="profile.id" class="proxy-card">
      <span class="tile-icon" :class="{ selected: selected?.id === profile.id }"><Icon name="proxy" :size="22" :filled="selected?.id === profile.id" /></span>
      <div class="proxy-details">
       <div><h2>{{ profile.name }}</h2><span class="protocol-label">{{ profile.protocol.toUpperCase() }}</span>
        <span v-if="selected?.id === profile.id" class="pill selected-pill"><Icon name="check" :size="14" />已选中</span></div>
       <p class="mono">{{ profile.host }}:{{ profile.port }}</p>
      </div>
      <div class="inline-actions">
       <button v-if="selected?.id !== profile.id" class="button small" :disabled="busy"
        @click="run(() => backend.SelectProxy(profile.id), '已选择代理配置。')">选中配置</button>
       <button class="icon-button" :aria-label="'编辑 ' + profile.name" :disabled="busy" @click="editProxy(profile)"><Icon name="edit" :size="17" /></button>
       <button class="icon-button danger" :aria-label="'删除 ' + profile.name" :disabled="busy"
        @click="run(() => backend.DeleteProxy(profile.id), '代理配置已删除。')"><Icon name="trash" :size="17" /></button>
      </div>
     </article>
    </section>
    <details class="panel detail-panel">
     <summary>代理类型说明</summary>
     <dl class="protocol-explainer">
      <div><dt>HTTP</dt><dd>通过 CONNECT 建立到目标的 TCP 连接。</dd></div>
      <div><dt>HTTPS</dt><dd>先加密连接代理入口，再建立到目标的连接。</dd></div>
      <div><dt>SOCKS5</dt><dd>可以使用远端域名解析，具体能力取决于代理服务。</dd></div>
     </dl>
    </details>
   </template>

   <template v-else>
    <section class="panel panel-body">
     <div class="section-topline">
      <div><h2>{{ claudeSession ? '最近 Claude 会话' : '最近保护会话' }}</h2><p class="muted-copy">{{ status === 'idle' && !statusIssue ? '暂无会话记录。启动保护后，可在这里查看出口核验和连接限制。' : sessionDescription }}</p></div>
      <span class="pill session-status" :data-tone="sessionTone" aria-live="polite">{{ managedLabel }}</span>
     </div>
     <div class="check-grid">
      <div v-for="check in sessionChecks" :key="check.id" class="check-card">
       <div class="check-heading">
        <Icon :name="check.id === 'exit' ? 'globe' : check.id === 'dns' ? 'proxy' : 'shield'" :size="18" />
        <h3>{{ check.name }}</h3><span class="check-state">{{ check.state }}</span>
       </div>
       <p>{{ check.detail }}</p>
      </div>
     </div>
     <dl v-if="managed?.directory" class="diagnostic-facts">
      <div><dt>最近出口观测</dt><dd>{{ observedExit }} <span v-if="managed.exitCheckedAt">· {{ localDateTime(managed.exitCheckedAt) }}</span></dd></div>
      <div v-if="managed.v2rayNHTTPPort"><dt>会话 HTTP 入口</dt><dd class="mono">127.0.0.1:{{ managed.v2rayNHTTPPort }}</dd></div>
      <div v-if="managed.lastExitSuccessAt"><dt>上次核验通过</dt><dd>{{ localDateTime(managed.lastExitSuccessAt) }}</dd></div>
      <div><dt>会话状态更新</dt><dd>{{ managed.updatedAt ? localDateTime(managed.updatedAt) : '暂无记录' }}</dd></div>
      <div v-if="managed.componentCapacity"><dt>子程序路径</dt><dd>累计 {{ managed.componentImages ?? 0 }} 条 · 已核验 {{ managed.verifiedImages ?? 0 }} 条 · 扩容 {{ managed.componentGrowths ?? 0 }} 次</dd></div>
      <div v-if="managed.jobPeak"><dt>受管进程</dt><dd>最近扫描 {{ managed.jobMembers ?? 0 }} 个 · 观测峰值 {{ managed.jobPeak }} 个 · 扩容 {{ managed.jobGrowths ?? 0 }} 次</dd></div>
      <div v-if="managed.firstComponentStage"><dt>首次组件异常</dt><dd><code>{{ managed.firstComponentStage }}</code> · Windows {{ managed.firstComponentError }}</dd></div>
      <div v-if="managed.forcedStopReason"><dt>强制终止原因</dt><dd><code>{{ managed.forcedStopReason }}</code></dd></div>
      <div v-if="managed.jobTerminateError"><dt>直接终止进程树失败</dt><dd>Windows {{ managed.jobTerminateError }}</dd></div>
      <div v-if="managed.blockError"><dt>紧急阻断未确认</dt><dd>Windows {{ managed.blockError }}</dd></div>
      <div><dt>状态代码</dt><dd><code>{{ managed.reason || '暂无记录' }}</code><span v-if="managed.error"> · Windows {{ managed.error }}</span></dd></div>
     </dl>
     <details v-if="managed?.directory" class="log-detail">
      <summary>查看会话文件与阻断详情</summary>
      <dl class="diagnostic-facts">
       <div><dt>会话目录</dt><dd><code>{{ managed.directory }}</code></dd></div>
       <div v-if="managed.componentCapacity"><dt>路径清单</dt><dd><code>component-rules.txt</code> · 当前容量 {{ managed.componentCapacity }} 条</dd></div>
       <div v-if="managed.jobPeak"><dt>最近核验耗时</dt><dd>扫描 {{ managed.componentScanMs ?? 0 }} ms · 规则 {{ managed.verifyRulesMs ?? 0 }} ms · 列表重试累计 {{ managed.jobListRetries ?? 0 }} 次</dd></div>
       <div v-if="managed.blockTransactionMs"><dt>最近阻断事务</dt><dd>{{ managed.blockTransactionMs }} ms</dd></div>
       <div v-if="managed.unexpectedPeerPid"><dt>异常 TCP 对端</dt><dd>PID {{ managed.unexpectedPeerPid }} · {{ managed.unexpectedPeerFamily === 2 ? 'IPv4' : 'IPv6' }} · 端口 {{ managed.unexpectedPeerPort }}</dd></div>
       <div v-if="managed.blockedAt"><dt>最近阻断</dt><dd>{{ localDateTime(managed.blockedAt) }} · {{ managed.blockDirection === 'outbound' ? '出站' : '入站' }} · {{ managed.blockedProtocol === 17 ? 'UDP' : managed.blockedProtocol === 6 ? 'TCP' : '协议号 ' + managed.blockedProtocol }}<span v-if="managed.blockedRemotePort"> · 对端端口 {{ managed.blockedRemotePort }}</span> · WFP 规则 {{ managed.blockedFilterId }}</dd></div>
      </dl>
     </details>
    </section>

    <section class="panel panel-body">
     <div class="section-topline">
      <div><h2>本机环境</h2><p class="muted-copy">本机网络接口与运行平台</p></div>
      <button class="button small" :disabled="busy" @click="run(() => backend.RefreshEnvironment(), '本机信息已刷新。')"><Icon name="refresh" :size="15" />刷新本机信息</button>
     </div>
     <dl class="environment-meta">
      <div><dt>主机名称</dt><dd>{{ snapshot.environment.hostname || '无法读取' }}</dd></div>
      <div><dt>运行平台</dt><dd>{{ snapshot.environment.os }} / {{ snapshot.environment.architecture }}</dd></div>
      <div><dt>读取时间</dt><dd>{{ localTime(snapshot.environment.collectedAt) }}</dd></div>
     </dl>
     <div v-for="item in snapshot.environment.interfaces" :key="item.name" class="interface-row">
      <div><strong>{{ item.name }}</strong><span v-if="item.loopback" class="protocol-label">回环</span></div>
      <span class="mono">{{ item.addresses?.join(' · ') || '未读取到地址' }}</span>
     </div>
     <p v-for="warning in snapshot.environment.warnings" :key="warning" class="warning-text">{{ warning }}</p>
    </section>

    <section v-if="cookieToolsAvailable" class="panel panel-body" aria-labelledby="cookie-tools-title">
     <div class="section-topline">
      <div><h2 id="cookie-tools-title">Flash 数据清理</h2><p class="muted-copy">{{ flashCleanupDetail }}</p></div>
      <button class="button small" :disabled="sessionConfigLocked || cleaningCookies" @click="confirmCookieCleanup">
       {{ cleaningCookies ? '正在清理…' : '清除 Flash Cookies' }}
      </button>
     </div>
     <p v-if="cookieFeedback" :class="['feedback', cookieFeedback.failed ? 'error' : 'success']"
      :role="cookieFeedback.failed ? 'alert' : 'status'">{{ cookieFeedback.message }}</p>
    </section>

    <section class="panel panel-body">
     <h2>操作日志</h2>
     <p v-if="!snapshot.logs?.length" class="muted-copy">暂无操作记录</p>
     <div v-else class="log-list">
      <div v-for="(entry, index) in [...(snapshot.logs ?? [])].reverse()" :key="index" class="log-row">
       <time class="mono">{{ localTime(entry.time) }}</time>
       <span :class="['log-level', entry.level]">{{ entry.level === 'warning' ? '提示' : '信息' }}</span><span>{{ entry.message }}</span>
      </div>
     </div>
     <div class="config-location"><span>配置文件</span><code>{{ snapshot.configPath }}</code>
      <button class="button small" :disabled="busy" @click="reloadConfiguration">重新读取配置</button>
     </div>
    </section>
   </template>
  </main>

  <dialog v-if="cookieToolsAvailable" ref="cookieDialog" class="modal fd-alert cookie-dialog" aria-labelledby="cookie-dialog-title"
   aria-describedby="cookie-dialog-detail">
   <h2 id="cookie-dialog-title">清除 Flash Cookies</h2>
   <p id="cookie-dialog-detail" class="muted-copy">{{ flashCleanupDetail }}清除后，旧 Flash 应用的网站偏好和本地存档可能丢失。</p>
   <div class="modal-actions">
    <button type="button" class="button" autofocus @click="cookieDialog?.close()">取消</button>
    <button type="button" class="button destructive" :disabled="sessionConfigLocked" @click="clearCookies">确认清除</button>
   </div>
  </dialog>

  <ProxyEditor ref="proxyDialog" :busy="busy" :error="error" @close="onProxyDialogClose" @save="saveProxy" />
 </div>
</template>
