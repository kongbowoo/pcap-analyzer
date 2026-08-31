<template>
  <section>
    <div class="cards" v-if="ov">
      <div class="panel card">
        <p class="label">数据包总数</p>
        <p class="value">{{ ov.packet_total.toLocaleString() }}</p>
        <p class="muted">跳过 {{ taskSkipped }}</p>
      </div>
      <div class="panel card">
        <p class="label">字节总数</p>
        <p class="value">{{ fmtBytes(ov.byte_total) }}</p>
      </div>
      <div class="panel card">
        <p class="label">会话总数</p>
        <p class="value">{{ ov.flow_count.toLocaleString() }}</p>
      </div>
      <div class="panel card">
        <p class="label">抓包时长</p>
        <p class="value">{{ duration }}</p>
        <p class="muted">{{ fmtTs(ov.first_ts_us) }} ~ {{ fmtTs(ov.last_ts_us) }}</p>
      </div>
    </div>
    <p v-if="error" class="error-text">{{ error }}</p>

    <div class="charts" v-if="ov">
      <div class="panel">
        <h2>时间趋势</h2>
        <div ref="trendEl" class="chart"></div>
      </div>
      <div class="panel">
        <h2>协议分布</h2>
        <div ref="protoEl" class="chart"></div>
      </div>
    </div>

    <div class="tops" v-if="ov">
      <div class="panel">
        <h2>Top 会话</h2>
        <table>
          <thead><tr><th>源</th><th>目的</th><th>协议</th><th class="num">包数</th><th class="num">字节</th></tr></thead>
          <tbody>
            <tr v-for="f in ov.top_flows" :key="f.flow_id">
              <td class="mono">{{ f.src_ip }}:{{ f.src_port }}</td>
              <td class="mono">{{ f.dst_ip }}:{{ f.dst_port }}</td>
              <td>{{ protoName(f.proto) }}</td>
              <td class="num">{{ f.pkt_count }}</td>
              <td class="num">{{ fmtBytes(f.byte_count) }}</td>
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
              <td class="mono">{{ e.endpoint }}</td>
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
              <td class="mono">{{ e.endpoint }}</td>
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
import * as echarts from 'echarts'
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { api, fmtBytes, fmtTs, protoName, type Overview } from '../api'

const props = defineProps<{ taskId: string }>()

const ov = ref<Overview | null>(null)
const taskSkipped = ref(0)
const error = ref('')
const trendEl = ref<HTMLElement>()
const protoEl = ref<HTMLElement>()

let trendChart: echarts.ECharts | undefined
let protoChart: echarts.ECharts | undefined

const duration = computed(() => {
  if (!ov.value || ov.value.last_ts_us <= ov.value.first_ts_us) return '-'
  return fmtTs(ov.value.last_ts_us - ov.value.first_ts_us)
})

function renderCharts() {
  if (!ov.value) return
  if (trendEl.value) {
    trendChart?.dispose()
    trendChart = echarts.init(trendEl.value)
    const b = ov.value.time_buckets
    trendChart.setOption({
      grid: { left: 50, right: 20, top: 30, bottom: 40 },
      tooltip: { trigger: 'axis' },
      xAxis: {
        type: 'category',
        data: b.map(x => fmtTs(x.bucket_us)),
        axisLabel: { color: '#8b97ad' },
      },
      yAxis: [
        { type: 'value', name: '包数', axisLabel: { color: '#8b97ad' }, splitLine: { lineStyle: { color: '#2a3550' } } },
        { type: 'value', name: '字节', axisLabel: { color: '#8b97ad' }, splitLine: { show: false } },
      ],
      series: [
        {
          name: '包数', type: 'line', smooth: true, showSymbol: false,
          data: b.map(x => x.count), lineStyle: { color: '#4a6cf7' }, areaStyle: { color: 'rgba(74,108,247,0.15)' },
        },
        {
          name: '字节', type: 'line', smooth: true, showSymbol: false, yAxisIndex: 1,
          data: b.map(x => x.bytes), lineStyle: { color: '#30a46c' },
        },
      ],
    })
  }
  if (protoEl.value) {
    protoChart?.dispose()
    protoChart = echarts.init(protoEl.value)
    const items = ov.value.proto_dist.filter(p => p.count > 0)
    protoChart.setOption({
      tooltip: { trigger: 'item', formatter: '{b}: {c} ({d}%)' },
      series: [{
        type: 'pie',
        radius: ['42%', '68%'],
        data: items.map(p => ({
          name: p.name || protoName(p.proto),
          value: p.count,
        })),
        label: { color: '#dfe6f3' },
      }],
    })
  }
}

function onResize() {
  trendChart?.resize()
  protoChart?.resize()
}

async function load() {
  error.value = ''
  try {
    const [o, t] = await Promise.all([api.overview(props.taskId), api.getTask(props.taskId)])
    ov.value = o
    taskSkipped.value = t.packet_skipped
    renderCharts()
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  }
}

watch(() => props.taskId, load)
onMounted(() => {
  load()
  window.addEventListener('resize', onResize)
})
onBeforeUnmount(() => {
  window.removeEventListener('resize', onResize)
  trendChart?.dispose()
  protoChart?.dispose()
})
</script>

<style scoped>
.cards {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
  gap: 1rem;
  margin-bottom: 1.2rem;
}
.card .label { color: var(--text-dim); font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.04em; }
.card .value { font-size: 1.7rem; font-weight: 600; margin: 0.2rem 0; font-variant-numeric: tabular-nums; }
.charts { display: grid; grid-template-columns: 3fr 2fr; gap: 1rem; margin-bottom: 1.2rem; }
.chart { height: 280px; }
.tops { display: grid; grid-template-columns: 1fr 1fr; gap: 1rem; }
@media (max-width: 900px) {
  .charts, .tops { grid-template-columns: 1fr; }
}
</style>
