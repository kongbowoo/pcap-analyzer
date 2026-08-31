<template>
  <div class="app">
    <header class="topbar">
      <div class="brand" @click="backHome">
        <h1>pcap 抓包分析器</h1>
        <span class="subtitle">上传 pcap / pcapng 文件，自动提取攻击特征</span>
      </div>
      <div v-if="currentTask" class="crumb">
        <button class="ghost" @click="backHome">任务列表</button>
        <span class="filename">{{ currentTask.filename }}</span>
        <span class="badge" :class="'st-' + currentTask.status">{{ currentTask.status }}</span>
      </div>
    </header>

    <nav v-if="currentTask" class="tabs">
      <button
        v-for="tab in tabs"
        :key="tab.key"
        class="tab"
        :class="{ active: activeTab === tab.key }"
        @click="activeTab = tab.key"
      >{{ tab.label }}</button>
    </nav>

    <main class="container">
      <TaskList
        v-if="!currentTask"
        @open="openTask"
      />
      <template v-else>
        <Overview v-show="activeTab === 'overview'" :task-id="currentTask.id" />
        <Packets v-show="activeTab === 'packets'" :task-id="currentTask.id" :jump-seq="jumpSeq" @clear-jump="jumpSeq = undefined" />
        <Flows v-show="activeTab === 'flows'" :task-id="currentTask.id" />
        <Alerts v-show="activeTab === 'alerts'" :task-id="currentTask.id" @jump-packet="jumpToPacket" />
        <Report v-show="activeTab === 'report'" :task-id="currentTask.id" />
      </template>
    </main>
  </div>
</template>

<script setup lang="ts">
import { onBeforeUnmount, ref } from 'vue'
import { api, type Task } from './api'
import TaskList from './views/TaskList.vue'
import Overview from './views/Overview.vue'
import Packets from './views/Packets.vue'
import Flows from './views/Flows.vue'
import Alerts from './views/Alerts.vue'
import Report from './views/Report.vue'

type TabKey = 'overview' | 'packets' | 'flows' | 'alerts' | 'report'
const tabs: { key: TabKey; label: string }[] = [
  { key: 'overview', label: '概览' },
  { key: 'packets', label: '数据包' },
  { key: 'flows', label: '会话' },
  { key: 'alerts', label: '告警' },
  { key: 'report', label: '报告' },
]

const currentTask = ref<Task | null>(null)
const activeTab = ref<TabKey>('overview')
const jumpSeq = ref<number | undefined>(undefined)

let pollTimer: number | undefined

function stopPolling() {
  if (pollTimer !== undefined) {
    clearInterval(pollTimer)
    pollTimer = undefined
  }
}

function startPolling(id: string) {
  stopPolling()
  pollTimer = window.setInterval(async () => {
    try {
      const t = await api.getTask(id)
      if (currentTask.value && currentTask.value.id === id) {
        currentTask.value = t
        if (t.status !== 'running' && t.status !== 'queued') stopPolling()
      } else {
        stopPolling()
      }
    } catch {
      stopPolling()
    }
  }, 1000)
}

function openTask(id: string, status?: string) {
  activeTab.value = 'overview'
  jumpSeq.value = undefined
  const known = { id, status } as Partial<Task>
  currentTask.value = {
    id,
    filename: '',
    size_bytes: 0,
    upload_time: 0,
    status: (status as Task['status']) ?? 'queued',
    progress: 0,
    stage: '',
    packet_total: 0,
    packet_skipped: 0,
    parse_duration_ms: 0,
    ...known,
  } as Task
  api.getTask(id).then(t => {
    if (currentTask.value?.id === id) currentTask.value = t
  })
  if (!status || status === 'running' || status === 'queued') startPolling(id)
}

function jumpToPacket(seq: number) {
  jumpSeq.value = seq
  activeTab.value = 'packets'
}

function backHome() {
  stopPolling()
  currentTask.value = null
}

onBeforeUnmount(stopPolling)
</script>

<style scoped>
.topbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 0.9rem 1.6rem;
  border-bottom: 1px solid var(--border);
  background: var(--panel);
}
.brand { cursor: pointer; }
.brand h1 { font-size: 1.15rem; }
.subtitle { color: var(--text-dim); font-size: 0.8rem; }
.crumb { display: flex; align-items: center; gap: 0.7rem; }
.filename { font-weight: 600; }

.tabs {
  display: flex;
  gap: 0.25rem;
  padding: 0.5rem 1.6rem 0;
  background: var(--panel);
  border-bottom: 1px solid var(--border);
}
.tab {
  background: transparent;
  color: var(--text-dim);
  border-radius: 6px 6px 0 0;
  padding: 0.5rem 1.1rem;
}
.tab.active {
  color: var(--text);
  background: var(--bg);
  border: 1px solid var(--border);
  border-bottom-color: var(--bg);
}

.container { padding: 1.4rem 1.6rem; max-width: 1400px; margin: 0 auto; }
</style>
