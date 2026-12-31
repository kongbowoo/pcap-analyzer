<template>
  <section class="flows">
    <div class="panel">
      <div class="toolbar"><h2>会话列表</h2><input v-model="search" aria-label="搜索当前页会话" placeholder="搜索当前页 IP / 端口 / ID" /><select v-model="protocol" aria-label="当前页协议"><option value="">全部协议</option><option v-for="p in protocols" :key="p" :value="p">{{protoName(p)}}</option></select><button class="ghost" @click="load">刷新</button></div>
      <p class="muted caption">搜索与协议筛选作用于当前页；点击会话编号查看观测时序。</p>
      <div class="scroll-table table-wrap"><table class="flow-table">
        <thead><tr><th>会话</th><th>源端点</th><th>目的端点</th><th>协议</th><th class="num">包数</th><th class="num">字节</th><th>时间范围</th><th>取证</th></tr></thead>
        <tbody><tr v-for="f in filtered" :key="f.flow_id" :class="{'selected-row':selected?.flow_id===f.flow_id}" @click="select(f)">
          <td><button class="link-button mono" :aria-pressed="selected?.flow_id===f.flow_id" @click.stop="select(f)">#{{f.flow_id}}</button></td><td class="mono">{{endpoint(f.src_ip,f.src_port)}}</td><td class="mono">{{endpoint(f.dst_ip,f.dst_port)}}</td><td>{{protoName(f.proto)}}</td><td class="num">{{f.pkt_count.toLocaleString()}}</td><td class="num">{{fmtBytes(f.byte_count)}}</td><td class="mono">{{fmtTs(f.first_ts_us)}} – {{fmtTs(f.last_ts_us)}}</td><td><button class="ghost" @click.stop="$emit('inspect-flow',f.flow_id)">查看报文</button></td>
        </tr></tbody></table>
        <p v-if="!filtered.length" class="empty-state">{{loading?'正在读取会话…':'当前页无匹配会话'}}</p>
      </div>
      <p v-if="error" class="error-text" role="alert">{{error}}</p>
      <div class="pager"><button class="ghost" :disabled="loading||offset===0" @click="page(-1)">上一页</button><span class="muted">第 {{offset/limit+1}} 页 · {{filtered.length}} / {{flows.length}} 会话</span><button class="ghost" :disabled="loading||flows.length<limit" @click="page(1)">下一页</button></div>
    </div>
    <div v-if="selected" class="panel flow-detail">
      <div class="toolbar"><h2>会话 #{{selected.flow_id}} · {{protoName(selected.proto)}}</h2><button class="ghost" @click="$emit('inspect-flow',selected.flow_id)">检索全部关联报文</button><button class="ghost" @click="selected=undefined; timelineVersion++">关闭</button></div>
      <div class="metric-grid flow-metrics"><div class="metric"><span class="muted">数据包</span><strong>{{selected.pkt_count.toLocaleString()}}</strong></div><div class="metric"><span class="muted">字节</span><strong>{{fmtBytes(selected.byte_count)}}</strong></div><div class="metric"><span class="muted">持续时间</span><strong>{{fmtTs(Math.max(0,selected.last_ts_us-selected.first_ts_us))}}</strong></div></div>
      <h3>协议交互时序</h3><p class="muted caption">按捕获顺序展示实际数据包方向和相对时间；展开报文读取已解码协议字段，不推断未捕获的握手。</p>
      <div class="sequence scroll-table"><div class="sequence-head"><span>时间 / 编号</span><strong>{{endpoint(selected.src_ip,selected.src_port)}}</strong><strong>{{endpoint(selected.dst_ip,selected.dst_port)}}</strong><span>协议 / 长度</span></div>
        <div v-for="p in timeline" :key="p.seq" class="sequence-row">
          <button class="link-button mono" @click="$emit('jump-packet',p.seq)">{{fmtTs(p.ts_offset_us)}} · #{{p.seq}}</button>
          <div class="direction" :class="{reverse:reverse(p),unknown:!knownDirection(p)}"><span>{{!knownDirection(p)?'方向未匹配':reverse(p)?'←':'→'}}</span></div>
          <button class="link-button" :aria-expanded="decoded?.seq===p.seq" @click="decode(p.seq)">{{p.proto}} · {{p.length}} B</button>
        </div>
      </div>
      <p v-if="timelineError" class="error-text" role="alert">{{timelineError}}</p><p v-if="!timeline.length" class="empty-state">{{timelineBusy?'读取时序中…':'没有索引报文'}}</p>
      <div v-if="decoded" class="decoded"><h3>#{{decoded.seq}} 协议字段</h3><div v-for="layer in decoded.layers" :key="layer.name" class="layer"><strong>{{layer.name}}</strong><span v-for="(value,key) in layer.fields" :key="key" class="mono">{{key}}={{value}}</span></div><button class="ghost" @click="$emit('jump-packet',decoded.seq)">查看原始报文</button></div>
      <div class="pager"><button class="ghost" :disabled="timelineBusy||timelineOffset===0" @click="timelinePage(-1)">上一组</button><span class="muted">{{timelineTotal?timelineOffset+1:0}}–{{Math.min(timelineOffset+timelineLimit,timelineTotal)}} / {{timelineTotal}} 包</span><button class="ghost" :disabled="timelineBusy||timelineOffset+timelineLimit>=timelineTotal" @click="timelinePage(1)">下一组</button></div>
    </div>
  </section>
</template>
<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { api, fmtBytes, fmtTs, protoName, type FlowRow, type PacketListItem, type PacketDetail } from '../api'
const props=defineProps<{taskId:string}>()
defineEmits<{'inspect-flow':[id:number];'jump-packet':[seq:number]}>()
const flows=ref<FlowRow[]>([]), offset=ref(0), limit=100, error=ref(''),loading=ref(false), search=ref(''),protocol=ref('')
const protocols=computed(()=>[...new Set(flows.value.map(f=>f.proto))])
const filtered=computed(()=>flows.value.filter(f=>(!protocol.value||Number(protocol.value)===f.proto)&&[f.flow_id,f.src_ip,f.dst_ip,f.src_port,f.dst_port].some(v=>String(v).toLowerCase().includes(search.value.toLowerCase().trim()))))
const selected=ref<FlowRow>(),timeline=ref<PacketListItem[]>([]),timelineError=ref(''),timelineBusy=ref(false),timelineOffset=ref(0),timelineTotal=ref(0),timelineLimit=50,decoded=ref<PacketDetail>()
let version=0,timelineVersion=0,decodeVersion=0
const endpoint=(ip:string,port:number)=>port?(ip.includes(':')?'['+ip+']':ip)+':'+port:ip||'—'
function reverse(p:PacketListItem){return !!selected.value&&p.src_ip===selected.value.dst_ip&&p.src_port===selected.value.dst_port}
function knownDirection(p:PacketListItem){return reverse(p)||(p.src_ip===selected.value?.src_ip&&p.src_port===selected.value?.src_port)}
async function load(){const v=++version;loading.value=true;error.value='';try{const r=await api.flows(props.taskId,limit,offset.value);if(v===version)flows.value=r??[]}catch(e){if(v===version){flows.value=[];error.value=e instanceof Error?e.message:String(e)}}finally{if(v===version)loading.value=false}}
function page(dir:number){offset.value=Math.max(0,offset.value+dir*limit);protocol.value='';load()}
function select(f:FlowRow){selected.value=f;timelineOffset.value=0;loadTimeline()}
async function loadTimeline(){if(!selected.value)return;const v=++timelineVersion;decodeVersion++;decoded.value=undefined;timelineBusy.value=true;timeline.value=[];timelineError.value='';try{const r=await api.packets(props.taskId,{flow_id:selected.value.flow_id,limit:timelineLimit,offset:timelineOffset.value});if(v===timelineVersion){timeline.value=r.items??[];timelineTotal.value=r.total}}catch(e){if(v===timelineVersion)timelineError.value=e instanceof Error?e.message:String(e)}finally{if(v===timelineVersion)timelineBusy.value=false}}
function timelinePage(dir:number){timelineOffset.value=Math.max(0,timelineOffset.value+dir*timelineLimit);loadTimeline()}
async function decode(seq:number){const v=++decodeVersion;if(decoded.value?.seq===seq){decoded.value=undefined;return}decoded.value=undefined;try{const d=await api.packetDetail(props.taskId,seq);if(v===decodeVersion)decoded.value=d}catch(e){if(v===decodeVersion)timelineError.value=e instanceof Error?e.message:String(e)}}
watch(()=>props.taskId,()=>{selected.value=undefined;timelineVersion++;decodeVersion++;offset.value=0;search.value='';protocol.value='';load()})
onMounted(load)
</script>
<style scoped>
.flows{display:grid;gap:.75rem}.caption{margin:.5rem 0}.table-wrap{max-height:45vh}.flow-table{min-width:850px}.flow-table tr{cursor:pointer}.pager{display:flex;justify-content:center;gap:.7rem;align-items:center;margin-top:.65rem}.flow-metrics{margin:.7rem 0;padding:.7rem;background:var(--panel-2);border-radius:6px}.sequence{border:1px solid var(--border);border-radius:6px;max-height:440px}.sequence-head,.sequence-row{display:grid;grid-template-columns:140px minmax(155px,1fr) minmax(155px,1fr) 125px;min-width:590px;align-items:center;gap:.4rem;padding:.35rem .55rem;border-bottom:1px solid var(--border)}.sequence-head{background:var(--panel-2);font:.75rem var(--mono);position:sticky;top:0;z-index:1}.sequence-head strong{overflow-wrap:anywhere;text-align:center}.direction{grid-column:2/4;border-bottom:1px solid var(--accent);color:var(--accent);display:flex;justify-content:flex-end;height:19px;font-size:1.15rem;align-items:center;margin:0 15%}.direction.reverse{justify-content:flex-start;color:var(--ok);border-color:var(--ok)}.direction.unknown{justify-content:center;font-size:.7rem;border-style:dashed;color:var(--text-dim)}.decoded{margin-top:.7rem;border:1px solid var(--border);padding:.8rem;border-radius:6px}.layer{display:flex;gap:.6rem;flex-wrap:wrap;padding:.45rem 0;border-bottom:1px solid var(--border);overflow-wrap:anywhere}.layer strong{color:var(--accent)}
@media(max-width:760px){.pager button{min-height:44px}.toolbar h2{width:100%}}
</style>

<style scoped>
@media(max-width:760px){
 .sequence-head,.sequence-row{min-width:0;grid-template-columns:minmax(66px,1fr) minmax(0,1.35fr) minmax(0,1.35fr) minmax(58px,.9fr);gap:.25rem;padding:.3rem}
 .sequence-head{font-size:.65rem;line-height:1.45}.sequence-head strong{overflow-wrap:anywhere;min-width:0;font-size:.65rem}
 .sequence-row .link-button{min-width:0;font-size:.67rem;overflow-wrap:anywhere;white-space:normal;padding:.2rem;line-height:1.4}
 .direction{margin:0 .15rem;min-width:0}
}
</style>
