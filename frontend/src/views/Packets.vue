<template>
  <section class="packets">
    <div class="panel filters">
      <select v-model="filterProto">
        <option value="">全部协议</option>
        <option value="TCP">TCP</option>
        <option value="UDP">UDP</option>
        <option value="ICMP">ICMP</option>
        <option value="ARP">ARP</option>
      </select>
      <input v-model="filterIP" placeholder="精确 IP 地址" />
      <input v-model.number="filterPort" type="number" placeholder="端口" class="port" />
      <input v-model="keyword" placeholder="端口关键字" class="kw" />
      <button class="ghost" @click="applyFilter">筛选</button>
      <button class="ghost" @click="resetFilter">重置</button>
      <button v-if="flowFilter" class="ghost" @click="resetFilter">会话 #{{ flowFilter }} ×</button>
      <span class="muted result">共 {{ total.toLocaleString() }} 包</span>
    </div>

    <div class="inspection-grid"><div class="packet-list"><div class="table-wrap panel">
      <table>
        <thead>
          <tr>
            <th class="num">#</th>
            <th class="num">时间</th>
            <th>源</th>
            <th class="num">源端口</th>
            <th>目的</th>
            <th class="num">目的端口</th>
            <th>协议</th>
            <th class="num">长度</th>
            <th class="num">会话</th>
          </tr>
        </thead>
        <tbody>
          <tr
            v-for="p in items"
            :key="p.seq"
            :class="{ selected: p.seq === selectedSeq }"
            @click="selectedSeq = p.seq"
          >
            <td class="num">{{ p.seq }}</td>
            <td class="num">{{ fmtTs(p.ts_offset_us) }}</td>
            <td class="mono">{{ p.src_ip }}</td>
            <td class="num">{{ p.src_port || '-' }}</td>
            <td class="mono">{{ p.dst_ip }}</td>
            <td class="num">{{ p.dst_port || '-' }}</td>
            <td>{{ p.proto }}</td>
            <td class="num">{{ p.length }}</td>
            <td class="num">{{ p.flow_id || '-' }}</td>
          </tr>
        </tbody>
      </table>
      <p v-if="!items.length" class="muted empty">无匹配数据包</p>
      <p v-if="error" class="error-text">{{ error }}</p>
    </div>

    <div class="pager">
      <button class="ghost" :disabled="offset === 0" @click="page(-1)">上一页</button>
      <span class="muted">{{ total ? offset + 1 : 0 }} - {{ Math.min(offset + limit, total) }}</span>
      <button class="ghost" :disabled="offset + limit >= total" @click="page(1)">下一页</button>
    </div>

    </div>
    <PacketDetail
      :task-id="taskId"
      :seq="selectedSeq"
      @close="selectedSeq = undefined"
      @inspect-flow="filterByFlow"
    /></div>
  </section>
</template>

<script setup lang="ts">
import { onMounted, ref, watch } from 'vue'
import { api, fmtTs, type PacketListItem } from '../api'
import PacketDetail from '../components/PacketDetail.vue'

const props = defineProps<{ taskId: string; jumpSeq?: number; jumpFlow?: number }>()
const emit = defineEmits<{ 'clear-jump': []; 'clear-flow': [] }>()

const items = ref<PacketListItem[]>([])
const total = ref(0)
const offset = ref(0)
const limit = 100
const selectedSeq = ref<number | undefined>(undefined)
const error = ref('')

const filterProto = ref('')
const filterIP = ref('')
const filterPort = ref<number | undefined>(undefined)
const keyword = ref('')
const flowFilter = ref<number>()
let requestVersion = 0

async function load() {
  const version = ++requestVersion
  error.value = ''
  try {
    const resp = await api.packets(props.taskId, {
      proto: filterProto.value,
      ip: filterIP.value,
      port: filterPort.value,
      keyword: keyword.value,
      flow_id: flowFilter.value,
      limit,
      offset: offset.value,
    })
    if (version !== requestVersion) return
    items.value = resp.items
    total.value = resp.total
  } catch (e) {
    if (version !== requestVersion) return
    error.value = e instanceof Error ? e.message : String(e)
  }
}

function applyFilter() {
  offset.value = 0
  load()
}

function resetFilter() {
  flowFilter.value = undefined
  filterProto.value = ''
  filterIP.value = ''
  filterPort.value = undefined
  keyword.value = ''
  applyFilter()
}

function page(dir: number) {
  offset.value = Math.max(0, offset.value + dir * limit)
  load()
}

watch(() => props.taskId, () => {
  resetFilter()
  selectedSeq.value = undefined
})

function filterByFlow(id: number) {
  filterProto.value = ''; filterIP.value = ''; filterPort.value = undefined; keyword.value = ''
  flowFilter.value = id
  applyFilter()
}
watch(() => props.jumpFlow, id => {
  if (id === undefined) return
  selectedSeq.value = undefined
  filterByFlow(id)
  emit('clear-flow')
})
watch(() => props.jumpSeq, seq => {
  if (seq === undefined) return
  resetFilter()
  offset.value = Math.floor(seq / limit) * limit
  load()
  selectedSeq.value = seq
  emit('clear-jump')
})

onMounted(load)
</script>

<style scoped>
.packets { display: flex; flex-direction: column; gap: 1rem; }
.filters { display:flex; gap:.5rem; align-items:center; flex-wrap:wrap; position:sticky; top:0; z-index:3; }
.filters .port { width: 90px; }
.filters .kw { flex: 1; min-width: 160px; }
.result { margin-left: auto; }
.table-wrap { overflow-x: auto; padding: 0.5rem 0.2rem; }
tbody tr { cursor: pointer; }
tr.selected { background: var(--accent-soft); }
.empty { padding: 1rem; }
.pager { display: flex; gap: 1rem; align-items: center; justify-content: center; }
.inspection-grid { display: grid; grid-template-columns: minmax(0, 1.4fr) minmax(0, 1fr); gap: 1rem; align-items: start; }
.packet-list { min-width: 0; display: grid; gap: 1rem; }
.table-wrap { max-height: min(68vh, 760px); overflow:auto; overscroll-behavior:contain; }\n.packet-table{min-width:900px}\n.packet-table tbody tr:focus-within,.packet-table tbody tr.selected{outline:1px solid var(--accent);outline-offset:-1px}\n.packet-table td{font-variant-numeric:tabular-nums}\n.filters input,.filters select{min-height:38px}\n@media(max-width:600px){.filters{position:static;display:grid;grid-template-columns:1fr 1fr;gap:.45rem}.filters select,.filters input{width:100%;min-width:0}.filters .kw{grid-column:1/-1}.filters button{min-height:42px}.result{grid-column:1/-1;margin:0}.table-wrap{max-height:55vh}.inspection-grid{gap:.65rem}.pager{gap:.6rem;justify-content:space-between}.pager button{min-height:42px}}
thead th { position: sticky; top: 0; background: var(--panel); z-index: 1; }
@media(max-width: 1100px) { .inspection-grid { grid-template-columns: minmax(0, 1fr); } }
</style>
