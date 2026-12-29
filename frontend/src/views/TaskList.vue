<template>
  <section class="task-list">
    <div class="upload panel">
      <h2>上传分析文件</h2>
      <div
        class="dropzone"
        :class="{ dragging }"
        @dragover.prevent="dragging = true"
        @dragleave="dragging = false"
        @drop.prevent="onDrop"
        @click="fileInput?.click()"
        @keydown.enter.prevent="fileInput?.click()"
        @keydown.space.prevent="fileInput?.click()"
        role="button"
        tabindex="0"
        aria-label="选择或拖拽 PCAP 文件上传"
      >
        <input
          ref="fileInput"
          type="file"
          accept=".pcap,.pcapng,.cap"
          hidden
          @change="onFileChange"
        />
        <p class="drop-main">点击选择或拖拽 pcap / pcapng 文件到此处</p>
        <p class="muted">单文件最大 500MB，上传后自动开始分析</p>
      </div>
      <p v-if="uploading" class="muted">上传中，请稍候...</p>
      <p v-if="error" class="error-text">{{ error }}</p>
    </div>

    <div class="panel">
      <h2>历史分析任务</h2>
      <div v-if="tasks.length" class="task-table-wrap"><table>
        <thead>
          <tr>
            <th>文件名</th>
            <th class="num">大小</th>
            <th>状态</th>
            <th class="num" style="width: 140px">进度</th>
            <th class="num">数据包</th>
            <th class="num">告警</th>
            <th>上传时间</th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="t in tasks" :key="t.id" class="task-row" @click="open(t)">
            <td class="mono">{{ t.filename || t.id.slice(0, 8) }}</td>
            <td class="num">{{ fmtBytes(t.size_bytes) }}</td>
            <td><span class="badge" :class="'st-' + t.status">{{ t.status }}</span></td>
            <td class="num">
              <div v-if="t.status === 'running' || t.status === 'queued'" class="progress-track">
                <div class="progress-fill" :style="{ width: Math.round(t.progress * 100) + '%' }"></div>
              </div>
              <span v-else-if="t.status === 'completed'">{{ Math.round(t.parse_duration_ms / 100) / 10 }}s</span>
              <span v-else-if="t.status === 'failed'" class="error-text" :title="t.error_message">失败</span>
            </td>
            <td class="num">{{ t.packet_total }}</td>
            <td class="num">{{ alertCounts[t.id] ?? '-' }}</td>
            <td>{{ new Date(t.upload_time * 1000).toLocaleString() }}</td>
            <td>
              <button class="danger" @click.stop="remove(t)">删除</button>
            </td>
          </tr>
        </tbody>
      </table></div>
      <p v-else class="muted">暂无分析任务</p>
    </div>
  </section>
</template>

<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref } from 'vue'
import { api, fmtBytes, type Task } from '../api'

const emit = defineEmits<{ open: [id: string, status?: string] }>()

const tasks = ref<Task[]>([])
const alertCounts = ref<Record<string, number>>({})
const uploading = ref(false)
const error = ref('')
const dragging = ref(false)
const fileInput = ref<HTMLInputElement>()

let pollTimer: number | undefined

async function refresh() {
  try {
    tasks.value = await api.listTasks()
    for (const t of tasks.value) {
      if (t.status === 'completed') {
        api.alerts(t.id).then(r => { alertCounts.value[t.id] = r.total }).catch(() => {})
      }
    }
    if (tasks.value.some(t => t.status === 'running' || t.status === 'queued')) scheduleRefresh()
  } catch { /* 后端未就绪时静默重试 */ }
}

function scheduleRefresh() {
  if (pollTimer !== undefined) return
  pollTimer = window.setInterval(async () => {
    const active = tasks.value.some(t => t.status === 'running' || t.status === 'queued')
    await refresh()
    if (!active) stopRefresh()
  }, 1500)
}

function stopRefresh() {
  if (pollTimer !== undefined) {
    clearInterval(pollTimer)
    pollTimer = undefined
  }
}

async function handleUpload(file: File) {
  error.value = ''
  uploading.value = true
  try {
    const t = await api.upload(file)
    await refresh()
    emit('open', t.id, t.status)
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    uploading.value = false
  }
}

function onFileChange(ev: Event) {
  const files = (ev.target as HTMLInputElement).files
  if (files?.length) handleUpload(files[0])
  const el = ev.target as HTMLInputElement
  el.value = ''
}

function onDrop(ev: DragEvent) {
  dragging.value = false
  const files = ev.dataTransfer?.files
  if (files?.length) handleUpload(files[0])
}

function open(t: Task) {
  emit('open', t.id, t.status)
}

async function remove(t: Task) {
  if (!confirm(`删除任务 ${t.filename || t.id} 及其分析结果？`)) return
  await api.deleteTask(t.id)
  await refresh()
}

onMounted(refresh)
onBeforeUnmount(stopRefresh)
</script>

<style scoped>
.task-list { display: flex; flex-direction: column; gap: 1.2rem; }
.dropzone {
  border: 2px dashed var(--border);
  border-radius: 10px;
  padding: 2.2rem 1rem;
  text-align: center;
  cursor: pointer;
  transition: border-color 0.15s, background 0.15s;
}
.dropzone:hover, .dropzone.dragging { border-color: var(--accent); background: var(--accent-soft); }
.drop-main{font-size:.95rem;margin-bottom:.3rem}
.task-table-wrap{overflow:auto;max-height:68vh;overscroll-behavior:contain}
.task-table-wrap table{min-width:850px}
.dropzone:focus-visible{outline:2px solid var(--accent);outline-offset:3px}
@media(max-width:600px){
 .dropzone{padding:1.5rem .7rem}
 .drop-main{font-size:.85rem;line-height:1.5}
 .task-table-wrap{max-height:60vh}
 .task-table-wrap table{min-width:780px}
 .task-list{gap:.7rem}
}
.task-row { cursor: pointer; }
</style>
