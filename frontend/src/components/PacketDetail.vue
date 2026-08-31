<template>
  <div class="packet-detail panel" v-if="detail">
    <div class="head">
      <h2>包 #{{ detail.seq }}</h2>
      <button class="ghost" @click="$emit('close')">关闭</button>
    </div>
    <p class="muted">
      {{ detail.proto }} · {{ detail.length }} 字节
      <template v-if="detail.orig_len !== detail.length">（原始 {{ detail.orig_len }}，已截断）</template>
      · t = {{ fmtTs(detail.ts_offset_us) }} · 会话 #{{ detail.flow_id }}
    </p>

    <h3>协议分层</h3>
    <div v-for="l in detail.layers" :key="l.name" class="layer">
      <p class="layer-name">{{ l.name }}</p>
      <table class="fields">
        <tbody>
          <tr v-for="(v, k) in l.fields" :key="k">
            <td class="k mono">{{ k }}</td>
            <td class="mono">{{ v }}</td>
          </tr>
        </tbody>
      </table>
    </div>
    <p v-if="!detail.layers.length" class="muted">无法解析出协议层</p>

    <h3>十六进制数据</h3>
    <pre class="hex mono">{{ detail.hex_dump }}</pre>
  </div>
  <div v-else class="panel muted">选择左侧数据包查看详情</div>
</template>

<script setup lang="ts">
import { watch, ref } from 'vue'
import { api, fmtTs, type PacketDetail } from '../api'

const props = defineProps<{ taskId: string; seq: number | undefined }>()
defineEmits<{ close: [] }>()

const detail = ref<PacketDetail | null>(null)
const error = ref('')

watch(
  () => [props.taskId, props.seq] as const,
  async () => {
    detail.value = null
    error.value = ''
    if (props.seq === undefined) return
    try {
      detail.value = await api.packetDetail(props.taskId, props.seq)
    } catch (e) {
      error.value = e instanceof Error ? e.message : String(e)
    }
  },
  { immediate: true },
)
</script>

<style scoped>
.packet-detail { position: sticky; top: 1rem; max-height: calc(100vh - 2rem); overflow: auto; }
.head { display: flex; align-items: center; justify-content: space-between; margin-bottom: 0.4rem; }
h3 { font-size: 0.85rem; color: var(--text-dim); text-transform: uppercase; letter-spacing: 0.04em; margin: 1rem 0 0.4rem; }
.layer { margin-bottom: 0.5rem; }
.layer-name { font-weight: 600; color: var(--accent); font-size: 0.85rem; margin-bottom: 0.15rem; }
.fields td { padding: 0.15rem 0.6rem 0.15rem 0; border: none; }
.fields .k { color: var(--text-dim); }
.hex {
  background: var(--panel-2);
  border-radius: 6px;
  padding: 0.7rem;
  overflow-x: auto;
  line-height: 1.5;
  white-space: pre;
  margin: 0;
}
</style>
