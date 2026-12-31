<template>
  <section>
    <div class="cards" v-if="ov">
      <div class="panel card">
        <p class="label">数据包总数 </p>
        <p class="value">{{ ov.packet_total.toLocaleString() }}</p>
        <p class="muted">跳过 {{ taskSkipped }}</p>
      </div>
      <div class="panel card">
        <p class="label">流量规模 </p>
        <p class="value">{{ fmtBytes(ov.byte_total) }}</p>
      </div>
      <div class="panel card">
        <p class="label">网络会话 </p>
        <p class="value">{{ ov.flow_count.toLocaleString() }}</p>
      </div>
      <div class="panel card">
        <p class="label">抓包时长 </p>
        <p class="value">{{ duration }}</p>
        <p class="muted">{{ fmtTs(ov.first_ts_us) }} ~ {{ fmtTs(ov.last_ts_us) }}</p>
      </div>
    </div>
    <p v-if="error" class="error-text" role="alert">{{ error }} <button class="ghost" @click="load">重试</button></p><p v-else-if="!ov" class="empty-state" role="status">正在读取流量统计…</p>

    <div class="charts" v-if="ov">
      <div class="panel">
        <h2>时间趋势</h2><p class="muted">非空时间桶的报文数与字节数</p>
        <div ref="trendEl" class="chart"></div><p v-if="!ov.time_buckets.length" class="muted">时间跨度不足，暂无可展示的时间桶。</p>
      </div>
      <div class="panel">
        <h2>协议分布</h2>
        <div ref="protoEl" class="chart proto-chart"></div>
        <div class="protocol-legend"><button v-for="p in ov.proto_dist" :key="p.proto" class="link-button" :disabled="p.proto===0" @click="emit('filter-packets',{proto:String(p.proto)})">{{ p.name || protoName(p.proto) }} <strong>{{p.count.toLocaleString()}}</strong></button></div>
      </div>
    </div>

    <div class="visuals" v-if="ov">
      <div class="panel">
        <div class="section-head"><div><h2>网络通信拓扑</h2><p class="muted">基于 Top 会话的双向端点关系（非完整拓扑）</p></div></div>
        <div ref="topologyEl" class="chart topology-chart"></div><p v-if="!ov.top_flows.length" class="muted">无可用会话拓扑</p>
      </div>
      <div class="panel">
        <div class="section-head"><div><h2>安全事件时间线</h2><p class="muted">按告警首次出现时间展示检测事件</p></div></div>
        <div v-if="!alertItems.length" class="timeline-empty">当前抓包没有规则告警</div>
        <div v-else ref="timelineEl" class="chart"></div>
      </div>
    </div>

    <div class="tops" v-if="ov">
      <div class="panel">
        <h2>Top 会话</h2>
        <table>
          <thead><tr><th>源</th><th>目的</th><th>协议</th><th class="num">包数</th><th class="num">字节</th><th>取证</th></tr></thead>
          <tbody>
            <tr v-for="f in ov.top_flows" :key="f.flow_id">
              <td class="mono">{{ f.src_ip }}:{{ f.src_port }}</td>
              <td class="mono">{{ f.dst_ip }}:{{ f.dst_port }}</td>
              <td>{{ protoName(f.proto) }}</td>
              <td class="num">{{ f.pkt_count }}</td>
              <td class="num">{{ fmtBytes(f.byte_count) }}</td><td><button class="ghost" @click="emit('inspect-flow', f.flow_id)">报文</button></td>
            </tr>
          </tbody>
        </table>
        <p v-if="!ov.top_flows.length" class="muted">无数据</p>
      </div>
      <div class="panel">
        <h2>Top 源</h2>
        <table>
          <thead><tr><th>端点</th><th class="num">包数</th><th class="num">字节</th></tr></thead>
          <tbody>
            <tr v-for="e in ov.top_srcs" :key="e.endpoint">
              <td class="mono"><button class="link-button" :disabled="!e.endpoint" @click="emit('filter-packets',{ip:e.endpoint})">{{ e.endpoint || '—' }}</button></td>
              <td class="num">{{ e.count }}</td>
              <td class="num">{{ fmtBytes(e.bytes) }}</td>
            </tr>
          </tbody>
        </table>
        <h2 style="margin-top: 1.2rem">Top 目的</h2>
        <table>
          <thead><tr><th>端点</th><th class="num">包数</th><th class="num">字节</th></tr></thead>
          <tbody>
            <tr v-for="e in ov.top_dsts" :key="e.endpoint">
              <td class="mono"><button class="link-button" :disabled="!e.endpoint" @click="emit('filter-packets',{ip:e.endpoint})">{{ e.endpoint || '—' }}</button></td>
              <td class="num">{{ e.count }}</td>
              <td class="num">{{ fmtBytes(e.bytes) }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  </section>
</template>

<script setup lang="ts">
import { GraphChart, LineChart, PieChart, ScatterChart } from 'echarts/charts'
import { GridComponent, TooltipComponent, LegendComponent } from 'echarts/components'
import { init, use, type EChartsType } from 'echarts/core'
import { CanvasRenderer } from 'echarts/renderers'
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { type PacketCriteria } from '../filters'
import { theme } from '../theme'
import { api, fmtBytes, fmtTs, protoName, type Alert, type Overview } from '../api'

use([GraphChart, LineChart, PieChart, ScatterChart, GridComponent, TooltipComponent, LegendComponent, CanvasRenderer])

const props = defineProps<{ taskId: string; active: boolean }>()
const emit = defineEmits<{ 'inspect-flow': [id: number]; 'filter-packets':[filter:Partial<PacketCriteria>]; 'open-alert':[id:number] }>()

const ov = ref<Overview | null>(null)
const taskSkipped = ref(0)
const error = ref('')
const trendEl = ref<HTMLElement>()
const protoEl = ref<HTMLElement>()
const topologyEl = ref<HTMLElement>()
const timelineEl = ref<HTMLElement>()
const alertItems = ref<Alert[]>([])

let trendChart: EChartsType | undefined
let protoChart: EChartsType | undefined
let topologyChart: EChartsType | undefined
let timelineChart: EChartsType | undefined

const duration = computed(() => {
  if (!ov.value || !ov.value.packet_total) return '—'
  return fmtTs(ov.value.last_ts_us - ov.value.first_ts_us)
})

function canRender() {
  return props.active && !!trendEl.value?.clientWidth && !!trendEl.value.clientHeight
}

function disposeCharts() {
  trendChart?.dispose(); trendChart = undefined
  protoChart?.dispose(); protoChart = undefined
  topologyChart?.dispose(); topologyChart = undefined
  timelineChart?.dispose(); timelineChart = undefined
}

function renderCharts() {
  if (!ov.value || !canRender()) return
  const css = getComputedStyle(document.documentElement)
  const ink = css.getPropertyValue('--text').trim()
  const muted = css.getPropertyValue('--text-dim').trim()
  const border = css.getPropertyValue('--border').trim()
  const axisStyle = { color: muted, fontSize: 11 }
  if (trendEl.value) {
    trendChart?.dispose()
    trendChart = init(trendEl.value)
    const b = ov.value.time_buckets
    trendChart.setOption({
      grid: { left: 55, right: 64, top: 50, bottom: 34 },
      legend:{top:2,textStyle:{color:muted},data:['包数','字节']},
      tooltip: { trigger: 'axis', renderMode:'richText', formatter:(params:any)=>[fmtTs(params[0]?.value?.[0]??0),...params.map((p:any)=>p.seriesName+': '+(p.seriesName==='字节'?fmtBytes(p.value[1]):p.value[1].toLocaleString()))].join('\n') },
      xAxis: {
        type: 'value',
        axisLabel: {...axisStyle,formatter:(v:number)=>fmtTs(v)},
        name:'相对时间',nameTextStyle:{color:muted},
      },
      yAxis: [
        { type: 'value', minInterval:1, name: '包数', axisLabel: { color: muted }, splitLine: { lineStyle: { color: border, type: "dashed" } } },
        { type: 'value', name: '字节', axisLabel: { color: muted, formatter:(v:number)=>fmtBytes(v) }, splitLine: { show: false } },
      ],
      series: [
        {
          name: '包数', type: 'line', smooth: false, showSymbol: b.length<12,
          data: b.map(x => [x.bucket_us,x.count]), itemStyle:{color:'#7199fa'}, lineStyle: { color: '#7199fa' }, areaStyle: { color: 'rgba(74,108,247,0.15)' },
        },
        {
          name: '字节', type: 'line', smooth: false, showSymbol: b.length<12, yAxisIndex: 1,
          data: b.map(x => [x.bucket_us,x.bytes]), itemStyle:{color:'#28b5a3'}, lineStyle: { color: '#28b5a3' },
        },
      ],
    })
  }
  if (topologyEl.value && ov.value.top_flows.length) {
    topologyChart?.dispose()
    topologyChart = init(topologyEl.value)
    const nodes = new Map<string, { id: string; name: string; symbolSize: number; category: number }>()
    const links = ov.value.top_flows.map(flow => {
      for (const ip of [flow.src_ip, flow.dst_ip]) {
        if (!nodes.has(ip)) nodes.set(ip, { id: ip, name: ip, symbolSize: 22, category: 0 })
      }
      const source = nodes.get(flow.src_ip)!
      const target = nodes.get(flow.dst_ip)!
      source.symbolSize = Math.min(48, source.symbolSize + Math.log10(flow.pkt_count + 1) * 2)
      target.symbolSize = Math.min(48, target.symbolSize + Math.log10(flow.pkt_count + 1) * 2)
      return { source: flow.src_ip, target: flow.dst_ip, value: flow.pkt_count, flowId:flow.flow_id, lineStyle: { width: Math.max(1, Math.min(7, Math.log10(flow.byte_count + 1))) } }
    })
    topologyChart.setOption({
      tooltip: { renderMode: 'richText', formatter: (p: any) => p.dataType === 'edge' ? `${p.data.source} ↔ ${p.data.target}\nPackets: ${p.data.value}` : p.data.name },
      animationDuration: 500,
      series: [{ type: 'graph', layout: 'force', roam: true, draggable: true, data: [...nodes.values()], links,
        categories: [{ name: 'Network endpoint' }], edgeSymbol: ['none', 'none'],
        label: { show: true, color: ink, fontSize: 10, position: 'right' },
        lineStyle: { color: '#6389ed', opacity: .55, curveness: .12 },
        force: { repulsion: 260, edgeLength: [90, 180], gravity: .12 }
      }]
    })
    topologyChart.on('click',(p:any)=>{if(p.dataType==='edge'&&p.data?.flowId>0)emit('inspect-flow',p.data.flowId);else if(p.dataType==='node'&&p.data?.name)emit('filter-packets',{ip:p.data.name})})
  } else {
    topologyChart?.dispose()
    topologyChart = undefined
  }
  if (timelineEl.value && alertItems.value.length) {
    timelineChart?.dispose()
    timelineChart = init(timelineEl.value)
    const sorted = [...alertItems.value].sort((a,b) => a.first_ts_us - b.first_ts_us)
    timelineChart.setOption({
      grid: { left: 70, right: 24, top: 22, bottom: 42 },
      tooltip: { trigger: 'item', renderMode: 'richText', formatter: (p: any) => `${p.data.name}\n${fmtTs(p.data.value[0])}\nEvents: ${p.data.value[2]}` },
      xAxis: { type: 'value', name: '相对时间', axisLabel: { color: muted, formatter: (v: number) => fmtTs(v) }, splitLine: { lineStyle: { color: border } } },
      yAxis: { type: 'category', data: ['低危', '中危', '高危'], axisLabel: { color: muted }, splitLine: { show: false } },
      series: [{ type: 'scatter', symbolSize: (v: number[]) => Math.max(10, Math.min(34, 8 + Math.sqrt(v[2]) * 3)),
        data: sorted.map(a => ({ name: a.rule_name, alertId:a.alert_id, value: [a.first_ts_us, a.severity === 'high' ? '高危' : a.severity === 'medium' ? '中危' : '低危', a.event_count], itemStyle: { color: a.severity === 'high' ? '#f16c75' : a.severity === 'medium' ? '#f2b45c' : '#39c58a' } }))
      }]
    })
    timelineChart.on('click',(p:any)=>{if(p.data?.alertId!==undefined)emit('open-alert',p.data.alertId)})
  } else {
    timelineChart?.dispose()
    timelineChart = undefined
  }
  if (protoEl.value) {
    protoChart?.dispose()
    protoChart = init(protoEl.value)
    const items = ov.value.proto_dist.filter(p => p.count > 0)
    protoChart.setOption({
      tooltip: { trigger: 'item', renderMode:'richText', formatter: '{b}: {c} ({d}%)' }, color:['#7199fa','#28b5a3','#e8b254','#b69cf8','#ed8795','#8ea0b8'],
      series: [{
        type: 'pie',
        radius: ['42%', '68%'],
        data: items.map(p => ({
          name: p.name || protoName(p.proto),
          value: p.count, proto:p.proto,
        })),
        label: { color: ink, fontSize: 11, formatter:'{d}%' },
      }],
    })
    protoChart.on('click',(p:any)=>{if(p.data?.proto>0)emit('filter-packets',{proto:String(p.data.proto)})})
  }
}

function onResize() {
  // ECharts 6 graph view transforms are singular in a display:none container.
  if (!canRender()) return
  if (!trendChart) { renderCharts(); return }
  trendChart?.resize()
  protoChart?.resize()
  topologyChart?.resize()
  timelineChart?.resize()
}

let loadVersion = 0

async function load() {
  const version = ++loadVersion
  error.value = ''
  try {
    const [o, t, alerts] = await Promise.all([api.overview(props.taskId), api.getTask(props.taskId), api.alerts(props.taskId)])
    if (version !== loadVersion) return
    disposeCharts()
    ov.value = {...o,proto_dist:o.proto_dist??[],time_buckets:o.time_buckets??[],top_flows:o.top_flows??[],top_srcs:o.top_srcs??[],top_dsts:o.top_dsts??[]}
    taskSkipped.value = t.packet_skipped
    alertItems.value = alerts.items??[]
    await nextTick()
    if (version === loadVersion) renderCharts()
  } catch (e) {
    if (version !== loadVersion) return
    error.value = e instanceof Error ? e.message : String(e)
  }
}

watch(theme, () => { disposeCharts(); renderCharts() }, { flush: 'post' })
watch(() => props.taskId, load)
// The overview is kept mounted but hidden with v-show. A theme switch while
// hidden disposes its canvases; wait until layout is visible before recreating.
let chartObserver: ResizeObserver | undefined
watch(trendEl, (el, previous) => {
  if (previous) chartObserver?.unobserve(previous)
  if (el) {
    chartObserver ??= new ResizeObserver(onResize)
    chartObserver.observe(el)
  }
}, { flush: 'post' })
watch(() => props.active, async active => {
  if (active) { await nextTick(); onResize() }
}, { flush: 'post' })
onMounted(() => {
  load()
  window.addEventListener('resize', onResize)
})
onBeforeUnmount(() => {
  loadVersion++
  window.removeEventListener('resize', onResize)
  chartObserver?.disconnect()
  disposeCharts()
})
</script>

<style scoped>
.cards{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:.7rem;margin-bottom:.85rem}
.card .label{display:flex;justify-content:space-between;gap:.4rem;align-items:center;color:var(--text-dim);font-size:.74rem}
.metric-unit{font:600 .58rem var(--mono);letter-spacing:.08em;color:var(--text-dim)}
.card .value{font-size:clamp(1.25rem,2vw,1.65rem);font-weight:700;letter-spacing:-.025em;margin:.28rem 0;font-variant-numeric:tabular-nums}
.charts{display:grid;grid-template-columns:minmax(0,3fr) minmax(260px,2fr);gap:.75rem;margin-bottom:.85rem}
.visuals{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:.75rem;margin-bottom:.85rem}
.chart{height:260px;min-width:0}
.section-head{display:flex;align-items:flex-start;justify-content:space-between;gap:.8rem;margin-bottom:.35rem}
.section-head h2{margin-bottom:.25rem}
.chart-tag{color:var(--accent);font-size:.62rem;letter-spacing:.1em;border:1px solid var(--border);border-radius:999px;padding:.22rem .5rem;white-space:nowrap}
.topology-chart{height:290px}
.timeline-empty{height:260px;display:grid;place-items:center;color:var(--text-dim);font-size:.82rem}
.tops{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:.75rem}
.tops .panel{min-width:0;overflow-x:auto}
.tops table{min-width:480px}
@media(max-width:1000px){.cards{grid-template-columns:repeat(2,minmax(0,1fr))}.charts,.visuals,.tops{grid-template-columns:1fr}}
@media(max-width:600px){.cards{gap:.5rem}.card .value{font-size:1.25rem}.chart{height:225px}.topology-chart{height:250px}.section-head{flex-wrap:wrap}.tops table{min-width:460px}}
</style>
<style scoped>.charts>.panel,.visuals>.panel{min-width:0}.protocol-legend{display:flex;gap:.3rem;flex-wrap:wrap;justify-content:center}.protocol-legend button{color:var(--text);background:var(--panel-2);border:1px solid var(--border);font-size:.75rem}.protocol-legend strong{color:var(--accent);margin-left:.25rem}.proto-chart{height:225px}.metric-unit,.chart-tag{display:none}.card .label{font-size:.8rem}.tops .panel{overflow:auto}.tops h2{position:sticky;left:0}</style>