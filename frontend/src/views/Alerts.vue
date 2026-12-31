<template>
  <section class="alerts">
    <div class="panel">
      <div class="filters">
        <h2>安全告警 <span class="muted">({{alerts.length}})</span></h2>
        <select aria-label="告警级别" v-model="severity" @change="load">
          <option value="">全部级别</option>
          <option value="high">高</option>
          <option value="medium">中</option>
          <option value="low">低</option>
        </select>
        <select aria-label="告警类别" v-model="category" @change="load">
          <option value="">全部类别</option>
          <option v-for="c in categories" :key="c" :value="c">{{ c }}</option>
        </select>
      </div>

      <div v-if="alerts.length" class="scroll-table"><table>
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
            <td><button class="link-button" @click.stop="openDetail(a.alert_id)">{{ a.rule_name }}</button></td>
            <td>{{ a.category }}</td>
            <td><span class="badge" :class="'sev-' + a.severity">{{ sevText(a.severity) }}</span></td>
            <td class="num">{{ a.event_count }}</td>
            <td class="mono entities">{{ entitiesText(a) }}</td>
            <td class="num mono">{{ fmtTs(a.first_ts_us) }} ~ {{ fmtTs(a.last_ts_us) }}</td>
          </tr>
        </tbody>
      </table></div>
      <p v-else class="muted">{{ loading ? '正在读取告警…' : '当前条件下无规则告警（不代表不存在安全风险）' }}</p>
      <p v-if="error" class="error-text">{{ error }}</p>
    </div>

    <div v-if="detail" class="panel detail">
      <div class="head">
        <h2>{{ detail.alert.rule_name }}</h2>
        <button class="ghost" @click="detailVersion++; detail = null">关闭</button>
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
      <div v-if="detail.evidence_packets?.length" class="scroll-table evidence-table"><table>
      <thead><tr><th>报文</th><th>时间</th><th>源</th><th>目的</th><th>协议</th><th>会话</th></tr></thead>
      <tbody><tr v-for="p in detail.evidence_packets.slice(0,evidenceLimit)" :key="p.seq"><td><button class="link-button mono" @click="$emit('jump-packet',p.seq)">#{{p.seq}}</button></td><td>{{fmtTs(p.ts_offset_us)}}</td><td class="mono">{{p.src_ip}} : {{p.src_port}}</td><td class="mono">{{p.dst_ip}} : {{p.dst_port}}</td><td>{{p.proto}}</td><td><button v-if="p.flow_id>0" class="link-button" @click="$emit('inspect-flow',p.flow_id)">#{{p.flow_id}}</button><span v-else>—</span></td></tr></tbody></table></div>
      <p v-if="!evidenceSeqs.length" class="muted">该告警未记录报文编号。</p>
      <div class="evidence">
        <button
          v-for="seq in evidenceSeqs.slice(0, evidenceLimit)"
          :key="seq"
          class="ghost seq-btn"
          @click="$emit('jump-packet', seq)"
        >#{{ seq }}</button>
        <span v-if="Math.max(evidenceSeqs.length,detail.evidence_packets?.length||0) > evidenceLimit" class="muted">
          <button class="ghost" @click="evidenceLimit += 60">加载更多（更多证据）</button>
        </span>
      </div>
      <p class="muted hint">点击证据包编号可跳转到数据包详情；会话编号可检索关联报文。</p>
      <h3 v-if="detail.events?.length">事件记录</h3><details v-for="(e,i) in (detail.events??[]).slice(0,evidenceLimit)" :key="i"><summary class="mono">{{fmtTs(e.ts_offset_us)}} · #{{e.seq}}</summary><pre class="event-data">{{JSON.stringify(e.detail,null,2)}}</pre></details>
    </div>
  </section>
</template>

<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { api, fmtTs, type Alert, type AlertDetail } from '../api'

const props = defineProps<{ taskId: string; jumpAlert?:number }>()
const emit=defineEmits<{ 'jump-packet': [seq: number]; 'inspect-flow':[id:number]; 'clear-alert':[] }>()

const alerts = ref<Alert[]>([])
const detail = ref<AlertDetail | null>(null)
const severity = ref('')
const category = ref('')
const categories = ['reconnaissance', 'dos', 'web_attack', 'credential_access', 'dns', 'spoofing', 'data_leak']
const error = ref('')
const loading=ref(false)
let listVersion=0, detailVersion=0
const evidenceLimit = ref(60)

const evidenceSeqs = computed(() => [...new Set([...(detail.value?.alert.evidence?.packet_seqs ?? []),...(detail.value?.evidence_packets??[]).map(p=>p.seq)])])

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
  const v=++listVersion; loading.value=true; error.value = ''
  try {
    const resp = await api.alerts(props.taskId, category.value || undefined, severity.value || undefined)
    if(v===listVersion) alerts.value = resp.items??[]
  } catch (e) {
    if(v===listVersion){alerts.value=[];error.value = e instanceof Error ? e.message : String(e)}
  } finally {if(v===listVersion)loading.value=false}
}

async function openDetail(id: number) {
  const v=++detailVersion; evidenceLimit.value = 60; error.value='';detail.value=null
  try {
    const result=await api.alertDetail(props.taskId, id);if(v===detailVersion)detail.value=result
  } catch (e) {
    if(v===detailVersion)error.value = e instanceof Error ? e.message : String(e)
  }
}

watch(()=>props.jumpAlert,id=>{if(id===undefined)return;severity.value='';category.value='';load();openDetail(id);emit('clear-alert')})
watch(() => props.taskId, () => {
  detailVersion++;detail.value = null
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
<style scoped>.filters{flex-wrap:wrap}.filters h2{min-width:120px}.scroll-table{max-height:48vh}.evidence-table{margin-bottom:.8rem}.stats td{white-space:normal;overflow-wrap:anywhere}.event-data{white-space:pre-wrap;overflow-wrap:anywhere;font-size:.75rem;color:var(--text-dim)}.detail details{border-top:1px solid var(--border);padding:.5rem}.detail .head{gap:.6rem}.evidence{margin:.5rem 0}@media(max-width:760px){.filters select,.detail button{min-height:44px}.meta-grid{gap:.6rem;overflow-wrap:anywhere}}</style>
