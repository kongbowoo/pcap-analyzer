<template>
  <button v-if="!user" class="theme-switch auth-theme" @click="toggleTheme" :aria-label="theme === 'dark' ? '切换浅色主题' : '切换深色主题'">{{ theme === 'dark' ? '☀ Light' : '☾ Dark' }}</button>
  <div v-if="checkingSession" class="auth-loading" role="status">正在验证登录状态…</div>
  <AuthPanel v-else-if="!user" @authenticated="onLogin" :notice="authNotice" />
  <div v-else class="app-shell">
    <aside class="sidebar">
      <button class="brand" @click="backHome" aria-label="返回任务列表">
        <span class="brand-mark">P</span><span class="brand-copy"><strong>PCAP ANALYZER</strong><small>NETWORK FORENSICS</small></span>
      </button>
      <div class="side-label">WORKSPACE</div>
      <button class="side-link" aria-label="分析任务" title="分析任务" :class="{ active: !currentTask }" @click="backHome"><span class="nav-icon">▦</span><span>分析任务</span></button>
      <template v-if="currentTask">
        <div class="side-label">TRAFFIC INSPECTION</div>
        <button v-for="tab in tabs" :key="tab.key" class="side-link" :aria-label="tab.label" :title="tab.label" :class="{ active: activeTab === tab.key }" @click="activeTab = tab.key">
          <span class="nav-icon">{{ tab.icon }}</span><span>{{ tab.label }}</span>
        </button>
      </template>
      <div class="sidebar-spacer"></div>
      <button class="side-link theme-switch" @click="toggleTheme" :aria-label="theme === 'dark' ? '切换浅色主题' : '切换深色主题'" :title="theme === 'dark' ? 'Light' : 'Dark'"><span class="nav-icon">{{ theme === 'dark' ? '☀' : '☾' }}</span><span>{{ theme === 'dark' ? 'Light' : 'Dark' }}</span></button>
      <div class="account-actions">
        <span class="account-name" :title="user.username">{{ user.username }}</span>
        <button class="side-link" aria-label="修改密码" @click="showPassword = true"><span class="nav-icon">⚿</span><span>修改密码</span></button>
        <button class="side-link" aria-label="退出登录" @click="logout"><span class="nav-icon">↪</span><span>退出登录</span></button>
        <p v-if="accountError" class="error-text" role="alert">{{ accountError }}</p>
      </div>
      <div class="sidebar-footer"><span class="status-dot"></span><span>本地离线分析</span><span class="version">v0.1</span></div>
    </aside>
    <div class="workspace">
      <header class="topbar">
        <div class="topbar-heading"><span class="eyebrow">NETWORK SECURITY / PCAP FORENSICS</span><h1>{{ currentTask ? pageTitle : '分析任务' }}</h1></div>
        <div v-if="currentTask" class="task-context"><span class="task-file" :title="currentTask.filename">{{ currentTask.filename || currentTask.id }}</span><span class="badge" :class="'st-' + currentTask.status">{{ statusText(currentTask.status) }}</span></div>
        <div v-else class="topbar-note"><span class="status-dot"></span> 分析工作台</div>
      </header>
      <main class="container">
        <TaskList v-if="!currentTask" @open="openTask" />
        <template v-else>
          <div class="content-heading"><div><p class="content-kicker">{{ currentTask.filename || 'PCAP analysis task' }}</p><p class="content-description">{{ pageDescription }}</p></div><button class="ghost back-button" @click="backHome">← 返回任务</button></div>
          <div v-if="currentTask.status === 'queued' || currentTask.status === 'running'" class="panel" role="status">
            <h2>正在分析抓包</h2>
            <p class="muted">{{ currentTask.stage || '等待分析' }} · {{ Math.round(currentTask.progress * 100) }}%</p>
            <div class="progress-track"><div class="progress-fill" :style="{width: Math.round(currentTask.progress * 100) + '%'}"></div></div>
          </div>
          <div v-else-if="currentTask.status === 'failed'" class="panel" role="alert">
            <h2>分析失败</h2><p class="error-text">{{ currentTask.error_message || '请检查抓包文件格式。' }}</p>
          </div>
          <template v-else>
          <Overview v-show="activeTab === 'overview'" :task-id="currentTask.id" :active="activeTab === 'overview'" @inspect-flow="inspectFlow" />
          <Packets v-show="activeTab === 'packets'" :task-id="currentTask.id" :jump-seq="jumpSeq" :jump-flow="jumpFlow" @clear-jump="jumpSeq = undefined" @clear-flow="jumpFlow = undefined" />
          <Flows v-show="activeTab === 'flows'" :task-id="currentTask.id" @inspect-flow="inspectFlow" />
          <Alerts v-show="activeTab === 'alerts'" :task-id="currentTask.id" @jump-packet="jumpToPacket" />
          <Report v-show="activeTab === 'report'" :task-id="currentTask.id" />
          </template>
        </template>
      </main>
    </div>
    <AuthPanel v-if="showPassword" mode="password" @close="showPassword = false" @password-changed="passwordChanged" />
  </div>
</template>
<script setup lang="ts">
import { computed, defineAsyncComponent, onBeforeUnmount, onMounted, ref } from 'vue'
import { theme, toggleTheme } from './theme'
import { api, type Task, type User } from './api'
import AuthPanel from './components/AuthPanel.vue'
import TaskList from './views/TaskList.vue'
import Packets from './views/Packets.vue'
import Flows from './views/Flows.vue'
import Alerts from './views/Alerts.vue'
import Report from './views/Report.vue'
type TabKey = 'overview' | 'packets' | 'flows' | 'alerts' | 'report'
const Overview = defineAsyncComponent(() => import('./views/Overview.vue'))

const tabs: { key: TabKey; label: string; icon: string; title: string; description: string }[] = [
  { key: 'overview', label: '流量概览', icon: '◫', title: '流量分析概览', description: '查看数据包规模、协议分布、通信趋势与重点端点。' },
  { key: 'packets', label: '数据包检索', icon: '≋', title: '数据包检索', description: '按协议、地址和端口筛选数据包，并追踪原始报文。' },
  { key: 'flows', label: '会话分析', icon: '⇄', title: '网络会话分析', description: '检查通信双方、传输规模与会话时间范围。' },
  { key: 'alerts', label: '安全告警', icon: '⚑', title: '威胁检测与告警', description: '审查检测规则、风险级别和可追溯的报文证据。' },
  { key: 'report', label: '分析报告', icon: '▤', title: '分析报告', description: '导出可归档、可共享的 HTML 或 JSON 分析结果。' },
]
const user = ref<User | null>(null)
const checkingSession = ref(true)
const showPassword = ref(false)
const authNotice = ref('')
const accountError = ref('')
function clearSession(notice = '') {
  backHome(); user.value = null; showPassword.value = false; authNotice.value = notice; accountError.value = ''
}
function onLogin(u: User) { backHome(); user.value = u; authNotice.value = '' }
function expireSession() { if (user.value) clearSession('登录已失效，请重新登录。') }
async function logout() {
  accountError.value = ''
  try { await api.logout(); clearSession() }
  catch (e) { if (user.value) accountError.value = e instanceof Error ? e.message : '退出失败，请重试。' }
}
function passwordChanged() { clearSession('密码已修改，请使用新密码重新登录。') }
onMounted(async () => {
  window.addEventListener('pcap:session-expired', expireSession)
  try { user.value = await api.me() } catch { user.value = null } finally { checkingSession.value = false }
})
const currentTask = ref<Task | null>(null)
const activeTab = ref<TabKey>('overview')
const jumpSeq = ref<number | undefined>(undefined)
const jumpFlow = ref<number | undefined>(undefined)
const pageTitle = computed(() => tabs.find(t => t.key === activeTab.value)?.title ?? '流量分析')
const pageDescription = computed(() => tabs.find(t => t.key === activeTab.value)?.description ?? '')
let pollTimer: number | undefined
function statusText(status: string) { return ({ completed: '已完成', running: '分析中', queued: '排队中', failed: '失败' } as Record<string,string>)[status] ?? status }
function stopPolling() { if (pollTimer !== undefined) { clearInterval(pollTimer); pollTimer = undefined } }
function startPolling(id: string) {
  stopPolling()
  pollTimer = window.setInterval(async () => {
    try { const t = await api.getTask(id); if (currentTask.value?.id === id) { currentTask.value = t; if (t.status !== 'running' && t.status !== 'queued') stopPolling() } else stopPolling() }
    catch { stopPolling() }
  }, 1000)
}
function openTask(id: string, status?: string) {
  activeTab.value = 'overview'; jumpSeq.value = undefined; jumpFlow.value = undefined
  currentTask.value = { id, filename: '', size_bytes: 0, upload_time: 0, status: (status as Task['status']) ?? 'queued', progress: 0, stage: '', packet_total: 0, packet_skipped: 0, parse_duration_ms: 0, ...({ id, status } as Partial<Task>) } as Task
  api.getTask(id).then(t => { if (currentTask.value?.id === id) currentTask.value = t })
  if (!status || status === 'running' || status === 'queued') startPolling(id)
}
function inspectFlow(id: number) { jumpFlow.value = id; activeTab.value = 'packets' }
function jumpToPacket(seq: number) { jumpSeq.value = seq; activeTab.value = 'packets' }
function backHome() { stopPolling(); currentTask.value = null }
onBeforeUnmount(() => { stopPolling(); window.removeEventListener('pcap:session-expired', expireSession) })
</script>
<style scoped>
.auth-theme{position:fixed;top:1rem;right:1rem;z-index:20;background:var(--panel);color:var(--text);border-color:var(--border)}

.auth-loading{padding:4rem;text-align:center;color:var(--text-dim)}.account-actions{border-top:1px solid var(--border);padding:.65rem 0}.account-name{display:block;padding:.3rem .7rem;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:.8rem;color:var(--text)}.app-shell{min-height:100vh;display:flex}.sidebar{width:238px;flex:0 0 238px;min-height:100vh;display:flex;flex-direction:column;padding:1.25rem .9rem 1rem;background:var(--sidebar);border-right:1px solid var(--border)}
.brand{display:flex;align-items:center;gap:.75rem;width:100%;padding:.35rem .45rem 1.65rem;text-align:left;background:transparent;border:0}.brand:hover{filter:none}
.brand-mark{width:38px;height:38px;display:grid;place-items:center;border-radius:11px;background:linear-gradient(145deg,#4d7cff,#3156c8);color:white;font-size:1.25rem;font-weight:800;box-shadow:0 6px 18px #3767e140}
.brand-copy{display:flex;flex-direction:column;gap:.2rem}.brand-copy strong{font-size:.78rem;letter-spacing:.08em;color:var(--text)}.brand-copy small{font-size:.61rem;letter-spacing:.13em;color:var(--text-dim)}
.side-label{padding:1rem .7rem .45rem;color:var(--text-dim);font-size:.64rem;font-weight:700;letter-spacing:.12em}
.side-link{display:flex;align-items:center;gap:.8rem;width:100%;padding:.72rem .75rem;margin:.12rem 0;border-radius:8px;background:transparent;color:var(--text-dim);text-align:left;font-size:.86rem}.side-link:hover{background:#6f91d317;filter:none}.side-link.active{background:#4c77e72b;color:var(--text);box-shadow:inset 2px 0 #6d91ff}
.nav-icon{width:18px;text-align:center;color:var(--accent);font-size:1.05rem}.sidebar-spacer{flex:1}
.sidebar-footer{display:flex;align-items:center;gap:.5rem;padding:.9rem .65rem 0;border-top:1px solid var(--border);color:var(--text-dim);font-size:.74rem}
.status-dot{display:inline-block;width:7px;height:7px;border-radius:50%;background:#36c58b;box-shadow:0 0 0 3px #36c58b1f}.version{margin-left:auto;color:var(--text-dim);font-family:var(--mono)}
.workspace{min-width:0;flex:1}.topbar{min-height:84px;display:flex;align-items:center;justify-content:space-between;gap:1rem;padding:1rem 2rem;background:var(--panel);border-bottom:1px solid var(--border)}
.topbar-heading{display:flex;flex-direction:column;gap:.28rem}.eyebrow{color:var(--text-dim);font-size:.63rem;letter-spacing:.14em;font-weight:700}.topbar h1{color:var(--text);font-size:1.15rem}
.topbar-note{display:flex;align-items:center;gap:.6rem;color:var(--text-dim);font-size:.78rem}.task-context{display:flex;align-items:center;gap:.8rem;min-width:0}.task-file{max-width:320px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--text);font-size:.8rem}
.container{width:100%;max-width:1600px;margin:0 auto;padding:1.65rem 2rem 2.5rem}.content-heading{display:flex;justify-content:space-between;align-items:center;gap:1rem;margin-bottom:1.25rem}
.content-kicker{color:var(--text);font-size:.9rem;font-weight:650;margin-bottom:.28rem}.content-description{color:var(--text-dim);font-size:.78rem}.back-button{white-space:nowrap}
@media(max-width:850px){.sidebar{width:70px;flex-basis:70px;padding-inline:.55rem}.brand{justify-content:center;padding-inline:0}.brand-copy,.side-label,.side-link span:not(.nav-icon){display:none}.side-link{justify-content:center;padding:.8rem .4rem}.account-name{display:none}.sidebar-footer{justify-content:center;padding-inline:0}.sidebar-footer>span:not(.status-dot){display:none}.container{padding:1.2rem 1rem 2rem}.topbar{padding:1rem}}
@media(max-width:560px){.sidebar{width:56px;flex-basis:56px}.topbar{min-height:72px;align-items:flex-start;flex-direction:column;gap:.5rem}.task-context{max-width:100%}.task-file{max-width:190px}.content-heading{align-items:flex-start}.back-button{padding:.4rem .55rem;font-size:.75rem}}

/* Compact forensic workspace; preserve full labels on narrow screens. */
@media(min-width:851px){
.sidebar{width:212px;flex-basis:212px;padding:.85rem .7rem;position:sticky;top:0;height:100vh;overflow-y:auto}
.brand{padding-bottom:1rem}.side-link{padding:.55rem .65rem;border-radius:5px}
.topbar{min-height:64px;padding:.65rem 1.25rem}
.container{max-width:none;padding:1rem 1.25rem 2rem}
.content-heading{margin-bottom:.85rem}
}
.side-link:focus-visible,.brand:focus-visible,.back-button:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
@media(max-width:560px){
.app-shell{display:block}
.sidebar{width:100%;min-height:0;display:flex;flex-direction:row;flex-wrap:wrap;align-items:center;gap:.25rem;padding:.5rem;border-right:0;border-bottom:1px solid var(--border)}
.brand{width:auto;padding:.25rem .5rem;justify-content:flex-start}
.brand-copy{display:flex}.brand-mark{width:30px;height:30px;border-radius:6px}
.sidebar .side-link{width:auto;min-height:44px;padding:.4rem .5rem;gap:.3rem;font-size:.75rem}
.sidebar .side-link span:not(.nav-icon){display:inline}
.sidebar .side-label,.sidebar-spacer,.sidebar-footer{display:none}
.account-actions{display:flex;flex-wrap:wrap;align-items:center;border:0;padding:0}
.topbar{min-height:0;padding:.75rem;gap:.35rem}
.container{padding:.75rem .6rem 1.5rem}
.content-heading{gap:.5rem;margin-bottom:.75rem}
.content-heading>div{min-width:0;overflow-wrap:anywhere}
.task-file{max-width: min(65vw, 260px)}
.back-button{min-height:44px}
}
</style>
