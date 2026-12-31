<template>
  <section class="report">
    <div class="panel report-tools">
      <div class="toolbar"><h2>报告预览与导出</h2><button @click="download('html')">下载 HTML 报告</button><button class="ghost" @click="download('json')">下载 JSON 报告</button><a :href="previewUrl" target="_blank" rel="noopener" class="link-button">新窗口预览 ↗</a><button class="ghost" :disabled="!report" @click="print">打印 / 保存 PDF</button></div>
      <p class="muted">HTML 用于归档；JSON 保留完整结构化数据。打印为下方摘要，不包含完整证据内容。</p>
    </div>
    <p v-if="error" class="error-text" role="alert">{{error}} <button class="ghost" @click="load">重试</button></p>
    <p v-else-if="!report" class="empty-state">正在生成报告摘要…</p>
    <article v-else class="panel report-document" aria-label="报告摘要">
      <header class="document-head"><h2>PCAP 流量分析报告</h2><p class="mono">{{report.task.filename}}</p><p class="muted">上传时间：{{new Date(report.task.upload_time*1000).toLocaleString()}} · 文件大小 {{fmtBytes(report.task.size_bytes)}} · 跳过 {{report.task.packet_skipped}} 包</p></header>
      <h3>流量统计摘要</h3><div class="metric-grid document-metrics"><div class="metric"><span class="muted">数据包总数</span><strong>{{report.overview.packet_total.toLocaleString()}}</strong></div><div class="metric"><span class="muted">流量规模</span><strong>{{fmtBytes(report.overview.byte_total)}}</strong></div><div class="metric"><span class="muted">会话数</span><strong>{{report.overview.flow_count.toLocaleString()}}</strong></div><div class="metric"><span class="muted">规则告警</span><strong>{{report.alerts.length}}</strong></div></div>
      <h3>协议分布</h3><div v-for="p in report.overview.proto_dist??[]" :key="p.proto" class="protocol-row"><span>{{p.name||protoName(p.proto)}}</span><div class="bar"><div :style="{width:(p.count/Math.max(1,report.overview.packet_total)*100)+'%'}"></div></div><span class="tabular">{{p.count.toLocaleString()}} 包 · {{fmtBytes(p.bytes)}}</span></div>
      <p v-if="!report.overview.proto_dist?.length" class="muted">无协议统计</p>
      <h3>安全检测结果</h3><div class="toolbar severity"><span v-for="level in ['high','medium','low']" :key="level" class="badge" :class="'sev-'+level">{{level==='high'?'高危':level==='medium'?'中危':'低危'}} {{report.alerts.filter(a=>a.severity===level).length}}</span></div>
      <div v-if="report.alerts.length" class="scroll-table"><table><thead><tr><th>检测规则</th><th>严重级</th><th>事件数</th><th>时间范围</th></tr></thead><tbody><tr v-for="a in report.alerts" :key="a.alert_id"><td>{{a.rule_name}}</td><td>{{a.severity}}</td><td class="num">{{a.event_count}}</td><td>{{fmtTs(a.first_ts_us)}} – {{fmtTs(a.last_ts_us)}}</td></tr></tbody></table></div><p v-else class="muted">当前抓包无规则告警。此结果不构成无风险证明。</p>
      <h3>主要会话</h3><div class="scroll-table"><table><thead><tr><th>源端点</th><th>目的端点</th><th>协议</th><th class="num">数据包</th><th class="num">字节</th></tr></thead><tbody><tr v-for="f in report.overview.top_flows??[]" :key="f.flow_id"><td class="mono">{{f.src_ip}} : {{f.src_port}}</td><td class="mono">{{f.dst_ip}} : {{f.dst_port}}</td><td>{{protoName(f.proto)}}</td><td class="num">{{f.pkt_count}}</td><td class="num">{{fmtBytes(f.byte_count)}}</td></tr></tbody></table></div>
    </article>
  </section>
</template>
<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { api, fmtBytes, fmtTs, protoName } from '../api'
const props=defineProps<{taskId:string}>()
const previewUrl=computed(()=>api.reportUrl(props.taskId,'html'))
const report=ref<Awaited<ReturnType<typeof api.report>>>(),error=ref('')
let version=0
async function load(){const v=++version;error.value='';report.value=undefined;try{const r=await api.report(props.taskId);if(v===version)report.value=r}catch(e){if(v===version)error.value=e instanceof Error?e.message:String(e)}}
function download(format:'html'|'json'){const a=document.createElement('a');a.href=api.reportUrl(props.taskId,format);a.download='analysis-report-'+props.taskId.slice(0,8)+'.'+format;a.click()}
function print(){window.print()}
watch(()=>props.taskId,load);onMounted(load)
</script>
<style scoped>
.report{display:grid;gap:.75rem}.report-tools .muted{margin-top:.6rem}.report-document{padding:1.3rem;max-width:1100px;width:100%;margin-inline:auto}.document-head{border-bottom:1px solid var(--border);padding-bottom:1rem;overflow-wrap:anywhere}.document-head h2{font-size:1.3rem}.document-head .muted{margin-top:.5rem}.document-metrics{background:var(--panel-2);padding:.8rem;border-radius:6px}.report-document h3{margin:1.1rem 0 .6rem;font-size:.88rem}.protocol-row{display:grid;grid-template-columns:85px minmax(0,1fr) minmax(120px,auto);gap:.65rem;align-items:center;padding:.4rem 0;font-size:.81rem}.bar{height:8px;border-radius:9px;overflow:hidden;background:var(--panel-2)}.bar>div{height:100%;background:var(--accent)}.severity{margin-bottom:.7rem}
@media(max-width:760px){.report-document{padding:.8rem}.report-tools .toolbar h2{width:100%}.protocol-row{grid-template-columns:65px minmax(0,1fr) minmax(100px,auto);gap:.35rem;font-size:.72rem}}
</style>
