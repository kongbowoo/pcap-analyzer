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
      <div class="split-controls"><label class="muted">协议窗格宽度 <input type="range" min="30" max="65" step="5" v-model.number="protocolWidth" aria-label="调整协议窗格宽度"/></label></div>
      <div class="detail-grid" :style="{'--protocol-width':protocolWidth+'%'}">
      <section class="protocol-pane"><h3>协议层</h3>
      <details v-for="(layer, index) in detail.layers || []" :key="detail.seq + ':' + index" open>
        <summary>{{ layer.name }} <span class="muted">{{ Object.keys(layer.fields).length }} 字段</span></summary>
        <div class="fields">
          <template v-for="(value, name) in layer.fields" :key="name">
            <button v-if="layer.ranges?.[name]" class="field selectable" :class="{ selected: selection?.key === index + ':' + name }"
              :aria-pressed="selection?.key === index + ':' + name" @click="selectField(index, name, layer.ranges?.[name])">
              <span>{{ name }}</span><strong>{{ value }}</strong>
            </button>
            <div v-else class="field"><span>{{ name }}</span><strong>{{ value }}</strong></div>
          </template>
        </div>
      </details>
      <p v-if="!detail.layers?.length" class="muted">无可解析的协议层。</p>
      </section><section class="raw-pane"><h3>原始字节 / Hex &amp; ASCII</h3>
      <p v-if="(detail.captured_bytes ?? detail.length) > 1024" class="muted">仅显示已捕获报文的前 1024 字节。</p>
      <div v-if="selection" class="selection-info" role="status">
        <span>偏移 0x{{ offsetHex(selection.range.offset) }} · {{ selection.range.length }} 字节{{ selection.range.offset + selection.range.length > bytes.length ? '（部分或全部超出预览）' : '' }}</span>
        <button class="ghost" @click="selection = null">清除</button>
      </div>
      <p v-else-if="detail.bytes_hex !== undefined" class="muted">选择带字节位置的协议字段，即可定位原始数据。</p>
      <div v-if="detail.bytes_hex !== undefined" ref="hexPane" class="hex mono" tabindex="0" aria-label="报文十六进制与 ASCII">
        <div v-for="(line, i) in lines" :key="i" class="hex-row" :data-offset="i * 16">
          <span class="offset">{{ offsetHex(i * 16) }}</span>
          <span class="hex-values"><span v-for="(byte, j) in line" :key="j" class="octet" :class="{ marked: highlighted(i * 16 + j), split: j === 7 }">{{ byte }}</span></span>
          <span class="ascii"><span v-for="(byte, j) in line" :key="j" :class="{ marked: highlighted(i * 16 + j) }">{{ ascii(byte) }}</span></span>
        </div>
      </div>
      <pre v-else class="hex mono">{{ detail.hex_dump }}</pre>
      </section></div>
    </template>
  </div>
</template>
<script setup lang="ts">
import { watch, ref, computed, nextTick } from 'vue'
import { api, fmtTs, type PacketDetail, type ByteRange } from '../api'
const props = defineProps<{ taskId: string; seq: number | undefined }>()
defineEmits<{ close: []; 'inspect-flow': [id: number] }>()
const detail = ref<PacketDetail | null>(null)
const protocolWidth=ref(45)
const error = ref('')
const loading = ref(false)
const selection = ref<{ key: string; range: ByteRange } | null>(null)
const hexPane = ref<HTMLElement | null>(null)
const bytes = computed(() => detail.value?.bytes_hex?.match(/[0-9a-f]{2}/gi) ?? [])
const lines = computed(() => Array.from({ length: Math.ceil(bytes.value.length / 16) }, (_, i) => bytes.value.slice(i * 16, i * 16 + 16)))
const offsetHex = (n: number) => n.toString(16).padStart(4, '0')
const ascii = (byte: string) => { const n = parseInt(byte, 16); return n >= 32 && n <= 126 ? String.fromCharCode(n) : '.' }
function highlighted(index: number) {
  const range = selection.value?.range
  return !!range && index >= range.offset && index < range.offset + range.length
}
async function selectField(index: number, name: string, range: ByteRange | undefined) {
  if (!range) return
  const key = index + ':' + name
  selection.value = selection.value?.key === key ? null : { key, range }
  await nextTick()
  if (selection.value?.key !== key || range.offset >= bytes.value.length) return
  const line = hexPane.value?.querySelector<HTMLElement>('[data-offset="' + Math.floor(range.offset / 16) * 16 + '"]')
  if(line && hexPane.value) hexPane.value.scrollTop=Math.max(0,line.offsetTop-hexPane.value.offsetTop-40)
}
watch(() => [props.taskId, props.seq] as const, async ([id, seq], _, onCleanup) => {
  let cancelled = false
  onCleanup(() => { cancelled = true })
  selection.value = null; detail.value = null; error.value = ''; loading.value = false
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
.inspector { min-width:0; position:sticky; top:.75rem; max-height:calc(100vh - 1.5rem); overflow:auto; overscroll-behavior:contain; }
.head, .summary { display: flex; align-items: center; gap: .6rem; flex-wrap: wrap; }
.head { justify-content: space-between; }
.head h2 { margin: 0; }
.summary { margin: 1rem 0 .6rem; }
.endpoints { overflow-wrap: anywhere; }
h3 { margin: 1.15rem 0 .6rem; font-size: .85rem; color: var(--text-dim); }
details { border: 1px solid var(--border); margin: .4rem 0; border-radius: 5px; }
summary { cursor: pointer; padding: .6rem; color: var(--text); background: var(--panel-2); }
summary .muted { float: right; }
.fields { padding: .3rem; }
.field { display:grid; grid-template-columns:minmax(0, .85fr) minmax(0, 1.5fr); gap:.5rem; padding:.36rem .45rem; width: 100%; text-align: left; font: .75rem var(--mono); color: var(--text); background: transparent; border: 1px solid transparent; border-radius: 3px; overflow-wrap: anywhere; }
.field span { color: var(--text-dim); } .field strong { font-weight: 400; }
.selectable { cursor: pointer; } .selectable:hover, .selectable:focus-visible { border-color: var(--field-border); }
.field.selected { background: var(--field-selected); border-color: var(--field-border); }
.selection-info { display: flex; align-items: center; justify-content: space-between; gap: .5rem; flex-wrap: wrap; font-size: .75rem; color: var(--text); }
.hex-row { display: grid; grid-template-columns: 5ch 50ch 16ch; gap: 1ch; min-width: max-content; }
.offset { color: var(--text-dim); }
.hex-values { display: flex; gap: 1ch; }
.octet { width: 2ch; flex: 0 0 2ch; }
.octet.split { margin-right: 1ch; }
.ascii { white-space: pre; }
.marked { background: #90caf9; color: #10243a; border-radius: 2px; }
.hex { background:var(--bg);border:1px solid var(--border);border-radius:6px;padding:.65rem;overflow:auto;white-space:pre;line-height:1.65;max-height:24rem;font-size:.7rem;overscroll-behavior:contain}
@media(max-width:1100px){.inspector{position:static;max-height:none}}
@media(max-width:600px){.summary{gap:.4rem;font-size:.76rem}.endpoints{font-size:.7rem}.fields{padding:.2rem}.field{grid-template-columns:minmax(0,.8fr) minmax(0,1.2fr);font-size:.68rem;padding:.45rem .35rem}.hex{font-size:.65rem;max-height:20rem;padding:.5rem}.hex-row{grid-template-columns:4ch 50ch 16ch;gap:.7ch}details summary{min-height:42px;display:flex;align-items:center;justify-content:space-between}}
@media(max-width:1100px) { .inspector { position: static; max-height: none; } }
</style>

<style scoped>
.inspector{position:static;max-height:none;padding:.7rem;overflow:visible}
.detail-grid{display:grid;grid-template-columns:minmax(0,var(--protocol-width)) minmax(0,1fr);gap:.7rem;align-items:start;margin-top:.55rem}
.protocol-pane,.raw-pane{min-width:0;border:1px solid var(--border);border-radius:6px;padding:.6rem;overflow:auto;max-height:390px;overscroll-behavior:contain}
.detail-grid h3{position:sticky;top:-.6rem;z-index:2;background:var(--panel);padding:.4rem 0;margin:0 0 .55rem;color:var(--text);font-size:.82rem}
.split-controls{display:flex;justify-content:flex-end}.split-controls label{display:flex;align-items:center;gap:.5rem}.split-controls input{padding:0;width:100px;accent-color:var(--accent)}
.hex{position:relative;max-height:300px;margin-top:.5rem;font-size:.75rem}
@media(max-width:900px){.detail-grid{grid-template-columns:minmax(0,1fr)}.split-controls{display:none}.protocol-pane{max-height:340px}.raw-pane{max-height:none}.hex{max-height:240px}.field{min-height:36px}}
</style>