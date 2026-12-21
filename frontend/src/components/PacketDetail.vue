<template>
  <div class="panel inspector">
    <div class="head"><h2>报文检查器 <span v-if="detail">#{{ detail.seq }}</span></h2><button v-if="seq !== undefined" class="ghost" @click="$emit('close')">关闭</button></div>
    <p v-if="loading" role="status" class="muted">正在读取原始报文…</p>
    <p v-else-if="error" role="alert" class="error-text">{{ error }}</p>
    <p v-else-if="!detail" class="muted">选择数据包或告警证据查看协议字段。</p>
    <template v-else>
      <div class="summary">
        <span class="badge">{{ detail.proto }}</span><span>{{ detail.length }} 字节</span><span>{{ fmtTs(detail.ts_offset_us) }}</span>
        <button v-if="detail.flow_id > 0" class="ghost" @click="$emit('inspect-flow', detail.flow_id)">会话 #{{ detail.flow_id }}</button>
      </div>
      <p class="mono endpoints">{{ detail.src_ip || '—' }}{{ detail.src_port ? ':' + detail.src_port : '' }} → {{ detail.dst_ip || '—' }}{{ detail.dst_port ? ':' + detail.dst_port : '' }}</p>
      <p v-if="detail.orig_len > detail.length" class="muted">原始 {{ detail.orig_len }} 字节，抓包截断。</p>
      <h3>协议层 / Protocol layers</h3>
      <details v-for="(layer, index) in detail.layers || []" :key="detail.seq + ':' + index" open>
        <summary>{{ layer.name }} <span class="muted">{{ Object.keys(layer.fields).length }} 字段</span></summary>
        <dl><template v-for="(value, name) in layer.fields" :key="name"><dt>{{ name }}</dt><dd>{{ value }}</dd></template></dl>
      </details>
      <p v-if="!detail.layers?.length" class="muted">无可解析的协议层。</p>
      <h3>原始字节 / Hex &amp; ASCII</h3>
      <p v-if="detail.length > 1024" class="muted">当前接口仅提供前 1024 字节预览。</p>
      <pre class="hex mono">{{ detail.hex_dump }}</pre>
    </template>
  </div>
</template>
<script setup lang="ts">
import { watch, ref } from 'vue'
import { api, fmtTs, type PacketDetail } from '../api'
const props = defineProps<{ taskId: string; seq: number | undefined }>()
defineEmits<{ close: []; 'inspect-flow': [id: number] }>()
const detail = ref<PacketDetail | null>(null)
const error = ref('')
const loading = ref(false)
watch(() => [props.taskId, props.seq] as const, async ([id, seq], _, onCleanup) => {
  let cancelled = false
  onCleanup(() => { cancelled = true })
  detail.value = null; error.value = ''; loading.value = false
  if (seq === undefined) return
  loading.value = true
  try {
    const result = await api.packetDetail(id, seq)
    if (!cancelled) detail.value = result
  } catch (e) {
    if (!cancelled) error.value = e instanceof Error ? e.message : String(e)
  } finally { if (!cancelled) loading.value = false }
}, { immediate: true })
</script>
<style scoped>
.inspector { min-width: 0; position: sticky; top: 1rem; max-height: 85vh; overflow: auto; }
.head, .summary { display: flex; align-items: center; gap: .6rem; flex-wrap: wrap; }
.head { justify-content: space-between; }
.head h2 { margin: 0; }
.summary { margin: 1rem 0 .6rem; }
.endpoints { overflow-wrap: anywhere; }
h3 { margin: 1.15rem 0 .6rem; font-size: .85rem; color: var(--text-dim); }
details { border: 1px solid var(--border); margin: .4rem 0; border-radius: 5px; }
summary { cursor: pointer; padding: .6rem; color: var(--text); background: var(--panel-2); }
summary .muted { float: right; }
dl { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 2fr); gap: .4rem; padding: .65rem; margin: 0; font-family: var(--mono); font-size: .75rem; }
dt { color: var(--text-dim); overflow-wrap: anywhere; } dd { margin: 0; overflow-wrap: anywhere; }
.hex { background: var(--bg); padding: .8rem; overflow: auto; white-space: pre; line-height: 1.65; }
@media(max-width:1100px) { .inspector { position: static; max-height: none; } }
</style>
