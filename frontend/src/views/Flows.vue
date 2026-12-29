<template>
  <section class="flows">
    <div class="panel table-wrap">
      <table class="flow-table">
        <thead>
          <tr>
            <th class="num">ID</th>
            <th>源</th>
            <th class="num">源端口</th>
            <th>目的</th>
            <th class="num">目的端口</th>
            <th>协议</th>
            <th class="num">包数</th>
            <th class="num">字节</th>
            <th class="num">起止时间</th><th>取证</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="f in flows" :key="f.flow_id">
            <td class="num">{{ f.flow_id }}</td>
            <td class="mono">{{ f.src_ip }}</td>
            <td class="num">{{ f.src_port || '-' }}</td>
            <td class="mono">{{ f.dst_ip }}</td>
            <td class="num">{{ f.dst_port || '-' }}</td>
            <td>{{ protoName(f.proto) }}</td>
            <td class="num">{{ f.pkt_count }}</td>
            <td class="num">{{ fmtBytes(f.byte_count) }}</td>
            <td class="num mono">{{ fmtTs(f.first_ts_us) }} ~ {{ fmtTs(f.last_ts_us) }}</td><td><button class="ghost" @click="$emit('inspect-flow', f.flow_id)">查看报文</button></td>
          </tr>
        </tbody>
      </table>
      <p v-if="!flows.length" class="muted empty">无会话数据</p>
      <p v-if="error" class="error-text">{{ error }}</p>
    </div>
    <div class="pager">
      <button class="ghost" :disabled="offset === 0" @click="page(-1)">上一页</button>
      <span class="muted">第 {{ offset / limit + 1 }} 页</span>
      <button class="ghost" :disabled="flows.length < limit" @click="page(1)">下一页</button>
    </div>
  </section>
</template>

<script setup lang="ts">
import { onMounted, ref, watch } from 'vue'
import { api, fmtBytes, fmtTs, protoName, type FlowRow } from '../api'

const props = defineProps<{ taskId: string }>()
defineEmits<{ 'inspect-flow': [id: number] }>()

const flows = ref<FlowRow[]>([])
const offset = ref(0)
const limit = 100
const error = ref('')

async function load() {
  error.value = ''
  try {
    flows.value = await api.flows(props.taskId, limit, offset.value)
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  }
}

function page(dir: number) {
  offset.value = Math.max(0, offset.value + dir * limit)
  load()
}

watch(() => props.taskId, () => {
  offset.value = 0
  load()
})
onMounted(load)
</script>

<style scoped>
.flows { display: flex; flex-direction: column; gap: 1rem; }
.table-wrap{overflow:auto;padding:.35rem .2rem;overscroll-behavior:contain}\n.flow-table{min-width:1050px}\n.flow-table tbody tr:hover{background:var(--accent-soft)}\n@media(max-width:600px){.table-wrap{max-height:65vh}.pager{justify-content:space-between}.pager button{min-height:42px}}
.empty { padding: 1rem; }
.pager { display: flex; gap: 1rem; align-items: center; justify-content: center; }
</style>
