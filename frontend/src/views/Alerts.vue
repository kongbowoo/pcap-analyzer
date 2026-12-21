<template>
  <section class="alerts">
    <div class="panel">
      <div class="filters">
        <h2>攻击告警</h2>
        <select v-model="severity" @change="load">
          <option value="">全部级别</option>
          <option value="high">高</option>
          <option value="medium">中</option>
          <option value="low">低</option>
        </select>
        <select v-model="category" @change="load">
          <option value="">全部类别</option>
          <option v-for="c in categories" :key="c" :value="c">{{ c }}</option>
        </select>
      </div>

      <table v-if="alerts.length">
        <thead>
          <tr>
            <th>规则</th>
            <th>类别</th>
            <th>级别</th>
            <th class="num">事件数</th>
            <th>参与实体</th>
            <th class="num">时间范围</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="a in alerts" :key="a.alert_id" @click="openDetail(a.alert_id)">
            <td>{{ a.rule_name }}</td>
            <td>{{ a.category }}</td>
            <td><span class="badge" :class="'sev-' + a.severity">{{ sevText(a.severity) }}</span></td>
            <td class="num">{{ a.event_count }}</td>
            <td class="mono entities">{{ entitiesText(a) }}</td>
            <td class="num mono">{{ fmtTs(a.first_ts_us) }} ~ {{ fmtTs(a.last_ts_us) }}</td>
          </tr>
        </tbody>
      </table>
      <p v-else class="muted">未检测到攻击特征</p>
      <p v-if="error" class="error-text">{{ error }}</p>
    </div>

    <div v-if="detail" class="panel detail">
      <div class="head">
        <h2>{{ detail.alert.rule_name }}</h2>
        <button class="ghost" @click="detail = null">关闭</button>
      </div>
      <p class="muted">{{ detail.alert.evidence?.description }}</p>
      <div class="meta-grid">
        <div><span class="label">级别</span><span class="badge" :class="'sev-' + detail.alert.severity">{{ sevText(detail.alert.severity) }}</span></div>
        <div><span class="label">事件数</span> {{ detail.alert.event_count }}</div>
        <div v-for="(v, k) in detail.alert.entities" :key="k">
          <span class="label">{{ k }}</span> <span class="mono">{{ v }}</span>
        </div>
      </div>

      <h3>统计特征</h3>
      <table class="stats">
        <tbody>
          <tr v-for="(v, k) in detail.alert.evidence?.stats ?? {}" :key="k">
            <td class="mono k">{{ k }}</td>
            <td class="mono">{{ formatStat(v) }}</td>
          </tr>
        </tbody>
      </table>

      <h3>证据包</h3>
      <div class="evidence">
        <button
          v-for="seq in evidenceSeqs.slice(0, evidenceLimit)"
          :key="seq"
          class="ghost seq-btn"
          @click="$emit('jump-packet', seq)"
        >#{{ seq }}</button>
        <span v-if="evidenceSeqs.length > evidenceLimit" class="muted">
          <button class="ghost" @click="evidenceLimit += 60">加载更多（共 {{ evidenceSeqs.length }} 个）</button>
        </span>
      </div>
      <p class="muted hint">点击证据包编号可跳转到数据包详情</p>
    </div>
  </section>
</template>

<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { api, fmtTs, type Alert, type AlertDetail } from '../api'

const props = defineProps<{ taskId: string }>()
defineEmits<{ 'jump-packet': [seq: number] }>()

const alerts = ref<Alert[]>([])
const detail = ref<AlertDetail | null>(null)
const severity = ref('')
const category = ref('')
const categories = ['reconnaissance', 'dos', 'web_attack', 'credential_access', 'dns', 'spoofing', 'data_leak']
const error = ref('')
const evidenceLimit = ref(60)

const evidenceSeqs = computed(() => detail.value?.alert.evidence?.packet_seqs ?? [])

function sevText(s: string): string {
  return { high: '高', medium: '中', low: '低' }[s] ?? s
}

function entitiesText(a: Alert): string {
  return Object.entries(a.entities ?? {}).map(([k, v]) => `${k}=${v}`).join('  ')
}

function formatStat(v: unknown): string {
  if (Array.isArray(v)) return v.join(', ')
  if (typeof v === 'object' && v !== null) return JSON.stringify(v)
  return String(v)
}

async function load() {
  error.value = ''
  try {
    const resp = await api.alerts(props.taskId, category.value || undefined, severity.value || undefined)
    alerts.value = resp.items
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  }
}

async function openDetail(id: number) {
  evidenceLimit.value = 60
  try {
    detail.value = await api.alertDetail(props.taskId, id)
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  }
}

watch(() => props.taskId, () => {
  detail.value = null
  severity.value = ''
  category.value = ''
  load()
})
onMounted(load)
</script>

<style scoped>
.alerts { display: flex; flex-direction: column; gap: 1rem; }
.filters { display: flex; gap: 0.8rem; align-items: center; margin-bottom: 0.8rem; }
.filters h2 { margin: 0; margin-right: auto; }
tbody tr { cursor: pointer; }
.entities { font-size: 0.78rem; }
.detail .head { display: flex; justify-content: space-between; align-items: center; }
.meta-grid { display: flex; gap: 1.4rem; flex-wrap: wrap; margin: 0.7rem 0; }
.meta-grid .label { color: var(--text-dim); font-size: 0.8rem; text-transform: uppercase; margin-right: 0.3rem; }
h3 { font-size: 0.85rem; color: var(--text-dim); text-transform: uppercase; margin: 1rem 0 0.4rem; }
.stats td { border: none; padding: 0.15rem 0.6rem 0.15rem 0; }
.stats .k { color: var(--text-dim); }
.evidence { display: flex; flex-wrap: wrap; gap: 0.4rem; align-items: center; }
.seq-btn { padding: 0.15rem 0.55rem; font-size: 0.8rem; }
.hint { margin-top: 0.5rem; }
</style>
