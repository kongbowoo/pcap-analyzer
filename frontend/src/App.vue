<template>
  <button v-if="!user" class="theme-switch auth-theme" @click="toggleTheme" :aria-label="theme === 'dark' ? '切换浅色主题' : '切换深色主题'">{{ theme === 'dark' ? '☀ Light' : '☾ Dark' }}</button>
  <div v-if="checkingSession" class="auth-loading" role="status">正在验证登录状态…</div>
  <AuthPanel v-else-if="!user" @authenticated="onLogin" :notice="authNotice" />
  <div v-else class="app-shell" :class="{ collapsed }" @keydown.esc="drawer = false">
    <button v-if="drawer" class="drawer-shade" aria-label="关闭导航" @click="drawer = false"></button>
    <aside class="sidebar" :class="{ open: drawer }" aria-label="主导航">
      <button class="brand" @click="backHome" aria-label="返回任务列表">
        <span class="brand-mark">P</span><span class="brand-copy"><strong>PcapAnalyzer</strong><small>Network Forensics</small></span>
      </button>
      <div class="side-label">Workspace</div>
      <button class="side-link" aria-label="分析任务" title="分析任务" :class="{ active: !currentTask }" @click="backHome"><NavIcon name="tasks" /><span>分析任务</span></button>
      <template v-if="currentTask">
        <div class="side-label">Traffic Inspection</div>
        <button v-for="tab in tabs" :key="tab.key" class="side-link" :aria-label="tab.label" :title="tab.label" :aria-current="activeTab===tab.key ? 'page' : undefined" :class="{ active: activeTab === tab.key }" @click="navigate(tab.key)">
          <NavIcon :name="tab.key" /><span>{{ tab.label }}</span>
        </button>
      </template>
      <div class="sidebar-spacer"></div>
      <button class="side-link theme-switch" @click="toggleTheme" :aria-label="theme === 'dark' ? '切换浅色主题' : '切换深色主题'" :title="theme === 'dark' ? 'Light' : 'Dark'"><NavIcon :name="theme === 'dark' ? 'sun' : 'moon'" /><span>{{ theme === 'dark' ? 'Light' : 'Dark' }}</span></button>
      <div class="account-actions">
        <span class="account-name" :title="user.username">{{ user.username }}</span>
        <button class="side-link" aria-label="修改密码" @click="drawer = false; showPassword = true"><NavIcon name="key" /><span>修改密码</span></button>
        <button class="side-link" aria-label="退出登录" @click="logout"><NavIcon name="logout" /><span>退出登录</span></button>
        <p v-if="accountError" class="error-text" role="alert">{{ accountError }}</p>
      </div>
      <div class="sidebar-footer"><span class="status-dot"></span><span>本地离线分析</span></div>
    </aside>
    <div class="workspace">
      <header class="topbar">
        <div class="heading-row"><button class="ghost desktop-toggle icon-button" aria-label="收起或展开侧栏" :aria-pressed="collapsed" @click="collapsed = !collapsed"><NavIcon name="collapse" /></button><button class="ghost mobile-toggle icon-button" aria-label="展开导航" :aria-expanded="drawer" @click="drawer = !drawer"><NavIcon name="menu" /></button>
        <div class="topbar-heading"><button v-if="currentTask" class="breadcrumb" @click="backHome">分析任务 /</button><h1>{{ currentTask ? pageTitle : '分析任务' }}</h1></div></div>
        <div v-if="currentTask" class="task-context"><span class="task-file" :title="currentTask.filename">{{ currentTask.filename || currentTask.id }}</span><span class="badge" :class="'st-' + currentTask.status">{{ statusText(currentTask.status) }}</span></div>
        
      </header>
      <main class="container">
        <TaskList v-if="!currentTask" @open="openTask" />
        <template v-else>
          <div v-if="taskPollError" class="panel" role="status">
            <p class="error-text">{{ taskPollError }}</p>
            <button class="ghost" @click="startPolling(currentTask.id)">重试连接</button>
          </div>
          <div v-if="taskLoading" class="panel" role="status"><p class="muted">正在获取任务状态…</p></div>
          <div v-else-if="currentTask.status === 'queued' || currentTask.status === 'running'" class="panel" role="status">
            <h2>正在分析抓包</h2>
            <p class="muted">{{ currentTask.stage || '等待分析' }} · {{ Math.round(currentTask.progress * 100) }}%</p>
            <div class="progress-track"><div class="progress-fill" :style="{width: Math.round(currentTask.progress * 100) + '%'}"></div></div>
          </div>
          <div v-else-if="currentTask.status === 'failed'" class="panel" role="alert">
            <h2>分析失败</h2><p class="error-text">{{ currentTask.error_message || '请检查抓包文件格式。' }}</p>
          </div>
          <template v-else>
          <Overview v-show="activeTab === 'overview'" :task-id="currentTask.id" :active="activeTab === 'overview'" @inspect-flow="inspectFlow" @filter-packets="filterPackets" @open-alert="openAlert" />
          <Packets v-show="activeTab === 'packets'" :task-id="currentTask.id" :jump-seq="jumpSeq"  :jump-flow="jumpFlow" :jump-filter="jumpFilter" @clear-jump="jumpSeq = undefined" @clear-flow="jumpFlow = undefined" @clear-filter="jumpFilter = undefined" />
          <Flows v-show="activeTab === 'flows'" :task-id="currentTask.id" @inspect-flow="inspectFlow" @jump-packet="jumpToPacket" />
          <Alerts v-show="activeTab === 'alerts'"  :task-id="currentTask.id" :jump-alert="jumpAlert" @clear-alert="jumpAlert = undefined" @jump-packet="jumpToPacket" @inspect-flow="inspectFlow" />
          <Report v-if="visitedReport" v-show="activeTab === 'report'" :task-id="currentTask.id" />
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
import { api, ApiError, type Task, type User } from './api'
import NavIcon from './components/NavIcon.vue'
import { type PacketCriteria } from './filters'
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
const collapsed = ref(false)
const drawer = ref(false)
const visitedReport=ref(false)
function navigate(tab: TabKey) { activeTab.value = tab; drawer.value = false; if(tab==='report')visitedReport.value=true; window.scrollTo({top:0}) }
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
const jumpFilter = ref<Partial<PacketCriteria>>()
const jumpAlert = ref<number>()
const taskLoading = ref(false)
const taskPollError = ref('')
let pollTimer: number | undefined
let pollGeneration = 0
function statusText(status: string) { return ({ completed: '已完成', running: '分析中', queued: '排队中', failed: '失败' } as Record<string,string>)[status] ?? status }
function stopPolling() {
  pollGeneration++
  if (pollTimer !== undefined) { clearTimeout(pollTimer); pollTimer = undefined }
}
function startPolling(id: string) {
  stopPolling()
  const generation = pollGeneration
  const valid = () => generation === pollGeneration && currentTask.value?.id === id
  async function poll() {
    if (!valid()) return
    try {
      const task = await api.getTask(id)
      if (!valid()) return
      currentTask.value = task
      taskLoading.value = false
      taskPollError.value = ''
      if (task.status === 'running' || task.status === 'queued') pollTimer = window.setTimeout(poll, 1000)
    } catch (err) {
      if (!valid()) return
      if (err instanceof ApiError && (err.status === 404 || err.status === 403)) {
        taskPollError.value = '任务已不存在或无权访问。请返回任务列表。'
        return
      }
      taskPollError.value = '连接暂时中断，正在重试'
      pollTimer = window.setTimeout(poll, 2500)
    }
  }
  void poll()
}
function openTask(id: string, status?: string) {
  visitedReport.value=false; navigate('overview'); jumpSeq.value = undefined; jumpFlow.value = undefined; jumpFilter.value = undefined; jumpAlert.value = undefined
  taskLoading.value = true
  taskPollError.value = ''
  currentTask.value = { id, filename: '', size_bytes: 0, upload_time: 0, status: (status as Task['status']) ?? 'queued', progress: 0, stage: '', packet_total: 0, packet_skipped: 0, parse_duration_ms: 0 } as Task
  startPolling(id)
}
function inspectFlow(id: number) { jumpFlow.value = id; navigate('packets') }
function filterPackets(filter: Partial<PacketCriteria>) { jumpFilter.value = filter; navigate('packets') }
function openAlert(id: number) { jumpAlert.value = id; navigate('alerts') }
function jumpToPacket(seq: number) { jumpSeq.value = seq; navigate('packets') }
function backHome() { stopPolling(); taskLoading.value = false; taskPollError.value = ''; currentTask.value = null; drawer.value = false; window.scrollTo({top:0}) }
onBeforeUnmount(() => { stopPolling(); window.removeEventListener('pcap:session-expired', expireSession) })
</script>
<style scoped>
.auth-theme{position:fixed;top:1rem;right:1rem;z-index:20;background:var(--panel);color:var(--text);border-color:var(--border)}
.auth-loading{padding:4rem;text-align:center;color:var(--text-dim)}
.app-shell{min-height:100dvh;display:flex;align-items:flex-start}
.sidebar{width:208px;flex:0 0 208px;position:sticky;top:0;height:100dvh;display:flex;flex-direction:column;padding:1rem .65rem;background:var(--sidebar);border-right:1px solid var(--border);overflow-y:auto;z-index:15}
.brand{display:flex;align-items:center;gap:.65rem;width:100%;padding:.45rem .5rem 1.2rem;text-align:left;background:transparent;border:0}
.brand-mark{flex:0 0 32px;height:32px;display:grid;place-items:center;border-radius:8px;background:var(--accent);color:#fff;font-size:1.1rem;font-weight:800}
.brand-copy{display:flex;flex-direction:column;gap:.2rem;white-space:nowrap}.brand-copy strong{font-size:.75rem;color:var(--text);letter-spacing:.03em}.brand-copy small{font-size:.58rem;color:var(--text-dim)}
.side-label{padding:1rem .65rem .4rem;color:var(--text-dim);font-size:.65rem;font-weight:700;letter-spacing:.08em}
.side-link{display:flex;align-items:center;gap:.7rem;width:100%;padding:.58rem .65rem;margin:.12rem 0;border-radius:6px;background:transparent;color:var(--text-dim);text-align:left;font-size:.85rem;white-space:nowrap;min-height:40px}
.side-link:hover,.brand:hover{background:var(--surface-hover)}.side-link.active{background:var(--accent-soft);color:var(--accent);box-shadow:inset 3px 0 var(--accent);font-weight:650}
.sidebar-spacer{flex:1}.account-actions{border-top:1px solid var(--border);padding:.55rem 0}.account-name{display:block;color:var(--text);padding:.4rem .65rem;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:.82rem}
.sidebar-footer{display:flex;align-items:center;gap:.5rem;padding:.8rem .65rem 0;border-top:1px solid var(--border);color:var(--text-dim);font-size:.74rem}
.status-dot{width:7px;height:7px;border-radius:50%;background:var(--ok);flex:none}
.workspace{min-width:0;flex:1}.topbar{position:sticky;top:0;z-index:10;min-height:60px;display:flex;align-items:center;justify-content:space-between;gap:.8rem;padding:.65rem 1.1rem;background:var(--panel);border-bottom:1px solid var(--border)}
.heading-row,.topbar-heading,.task-context{display:flex;align-items:center;gap:.65rem;min-width:0}.topbar h1{font-size:1rem;white-space:nowrap}.breadcrumb{color:var(--text-dim);background:transparent;padding:0;border:0;white-space:nowrap}.task-file{max-width: min(32vw,420px);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font:.78rem var(--mono)}
.container{width:100%;padding:1rem 1.1rem 2rem}.icon-button{display:grid;place-items:center;padding:.45rem;min-width:36px}.mobile-toggle,.drawer-shade{display:none}
.collapsed .sidebar{width:60px;flex-basis:60px;padding-inline:.45rem}.collapsed .brand-copy,.collapsed .side-label,.collapsed .side-link>span,.collapsed .sidebar-footer>span:not(.status-dot),.collapsed .account-name{display:none}.collapsed .side-link,.collapsed .brand,.collapsed .sidebar-footer{justify-content:center;padding-inline:0}
@media(max-width:760px){
.app-shell{display:block}.sidebar,.collapsed .sidebar{display:none;position:fixed;inset:0 auto 0 0;width:min(265px,85vw);height:100dvh;padding:1rem .65rem;box-shadow:12px 0 40px #0005}
.sidebar.open,.collapsed .sidebar.open{display:flex}.collapsed .sidebar.open .brand-copy{display:flex}.collapsed .sidebar.open .side-label,.collapsed .sidebar.open .side-link>span,.collapsed .sidebar.open .account-name,.collapsed .sidebar.open .sidebar-footer>span{display:block}.collapsed .sidebar.open .side-link,.collapsed .sidebar.open .brand,.collapsed .sidebar.open .sidebar-footer{justify-content:flex-start;padding-inline:.65rem}
.drawer-shade{display:block;position:fixed;inset:0;z-index:14;background:#0008;border:0;border-radius:0}.desktop-toggle{display:none}.mobile-toggle{display:grid;min-width:44px;min-height:44px}
.topbar{flex-wrap:wrap;padding:.5rem .65rem;gap:.2rem;min-height:0}.topbar-heading{gap:.35rem}.topbar h1{font-size:.9rem}.task-context{width:100%;padding:.1rem 0 .25rem .2rem;justify-content:space-between}.task-file{max-width:70vw}.container{padding:.7rem .6rem 1.4rem}.side-link{min-height:44px}
}
</style>
