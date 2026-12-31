<template>
  <section class="task-list">
    <div class="metric-grid">
      <div class="panel metric"><span class="muted">全部任务</span><strong>{{ tasks.length }}</strong></div>
      <div class="panel metric"><span class="muted">已完成</span><strong>{{ tasks.filter(t=>t.status==='completed').length }}</strong></div>
      <div class="panel metric"><span class="muted">处理中</span><strong>{{ tasks.filter(t=>['running','queued'].includes(t.status)).length }}</strong></div>
      <div class="panel metric"><span class="muted">累计数据包</span><strong>{{ tasks.reduce((n,t)=>n+t.packet_total,0).toLocaleString() }}</strong></div>
    </div>
    <div class="upload panel">
      <div class="toolbar"><h2>新建分析</h2><button :disabled="uploading" @click="fileInput?.click()"><NavIcon name="upload" /> 选择文件</button></div>
      <div
        class="dropzone"
        :class="{ dragging }"
        @dragover.prevent="dragging = true"
        @dragleave="dragging = false"
        @drop.prevent="onDrop"
        @click="!uploading && fileInput?.click()"
        @keydown.enter.prevent="!uploading && fileInput?.click()"
        @keydown.space.prevent="!uploading && fileInput?.click()"
        role="button"
        tabindex="0"
        aria-label="选择或拖拽 PCAP 文件上传"
      >
        <input
          ref="fileInput"
          type="file"
          accept=".pcap,.pcapng,.cap"
          hidden
          :disabled="uploading"
          @click.stop
          @change="onFileChange"
        />
        <p class="drop-main">点击选择或拖拽 pcap / pcapng 文件到此处</p>
        <p class="muted">单文件最大 500MB，上传后自动开始分析</p>
      </div>
      <p v-if="uploading" class="muted">上传中，请稍候...</p>
      <p v-if="error" class="error-text">{{ error }}</p>
    </div>

    <div class="panel">
      <div class="toolbar task-toolbar"><h2>历史分析任务 <span class="muted">({{ filtered.length }})</span></h2><input v-model="search" placeholder="搜索文件名" aria-label="搜索任务" /><select v-model="status" aria-label="任务状态"><option value="">全部状态</option><option v-for="(label,key) in statuses" :key="key" :value="key">{{label}}</option></select><select v-model="sort" aria-label="任务排序"><option value="new">最新上传</option><option value="old">最早上传</option><option value="size">文件大小</option></select><button class="ghost" @click="refresh">刷新</button></div>
      <p v-if="loadError" class="error-text" role="alert">{{loadError}}</p>
      <div v-if="filtered.length" class="task-table-wrap"><table>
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
          <tr v-for="t in filtered" :key="t.id" class="task-row" @click="open(t)">
            <td class="mono"><button class="link-button" @click.stop="open(t)">{{ t.filename || t.id.slice(0, 8) }}</button></td>
            <td class="num">{{ fmtBytes(t.size_bytes) }}</td>
            <td><span class="badge" :class="'st-' + t.status">{{ statuses[t.status] }}</span></td>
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
              <button class="danger" :disabled="['queued','running'].includes(t.status)" :title="['queued','running'].includes(t.status) ? '分析完成后才能删除' : '删除任务及分析结果'" @click.stop="remove(t)">删除</button>
            </td>
          </tr>
        </tbody>
      </table></div>
      <p v-else class="muted">{{ tasks.length ? '没有匹配的任务，尝试调整筛选条件。' : '暂无分析任务，请上传抓包文件开始分析。' }}</p>
    </div>
  </section>
</template>

<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import NavIcon from '../components/NavIcon.vue'
import { api, fmtBytes, type Task } from '../api'

const emit = defineEmits<{ open: [id: string, status?: string] }>()

const tasks = ref<Task[]>([])
const alertCounts = ref<Record<string, number>>({})
const uploading = ref(false)
const statuses = {completed:'已完成',running:'分析中',queued:'排队中',failed:'失败'}
const search=ref(''), status=ref(''), sort=ref('new'), loadError=ref('')
const filtered=computed(()=>tasks.value.filter(t=>(!status.value || t.status===status.value) && (t.filename||t.id).toLowerCase().includes(search.value.trim().toLowerCase())).sort((a,b)=>sort.value==='size'?b.size_bytes-a.size_bytes:sort.value==='old'?a.upload_time-b.upload_time:b.upload_time-a.upload_time))
const pendingCounts = new Set<string>()
let refreshing=false
const error = ref('')
const dragging = ref(false)
const fileInput = ref<HTMLInputElement>()

let pollTimer: number | undefined

async function refresh() {
  if(refreshing) return
  refreshing=true
  loadError.value=""
  try {
    tasks.value = (await api.listTasks()) ?? []
    for (const t of tasks.value) {
      if (t.status === 'completed' && !(t.id in alertCounts.value) && !pendingCounts.has(t.id)) {
        pendingCounts.add(t.id)
        api.alerts(t.id).then(r => { alertCounts.value[t.id] = r.total }).catch(() => {}).finally(()=>pendingCounts.delete(t.id))
      }
    }
    if (tasks.value.some(t => t.status === 'running' || t.status === 'queued')) scheduleRefresh()
  } catch (e) { loadError.value = e instanceof Error ? e.message : String(e) } finally { refreshing=false }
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
  if(uploading.value) return
  error.value = ''
  if (!/\.(pcap|pcapng|cap)$/i.test(file.name) || file.size===0 || file.size>500*1024*1024) { error.value='请选择非空、最大 500MB 的 PCAP/PCAPNG/CAP 文件'; return }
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
  try { await api.deleteTask(t.id); delete alertCounts.value[t.id]; await refresh() } catch(e) { loadError.value=e instanceof Error?e.message:String(e) }
}

onMounted(refresh)
onBeforeUnmount(stopRefresh)
</script>

<style scoped>
.toolbar button{display:inline-flex;align-items:center;gap:.35rem}.task-toolbar{margin-bottom:.6rem}.dropzone{margin-top:.7rem}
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
