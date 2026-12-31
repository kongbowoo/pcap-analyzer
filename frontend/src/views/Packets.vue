<template>
  <section class="packets">
    <form class="panel filters" @submit.prevent="applyFilter">
      <div class="toolbar">
        <label>协议<select v-model="draft.proto" aria-label="协议筛选"><option value="">全部协议</option><option v-if="draft.proto && !protocols.some(p=>p.value===draft.proto)" :value="draft.proto">{{protoName(draft.proto)}}</option><option v-for="p in protocols" :key="p.value" :value="p.value">{{p.label}}</option></select></label>
        <label>端点 IP<input v-model="draft.ip" placeholder="精确 IP 地址" aria-label="IP 地址" /></label>
        <label>端口<input v-model="draft.port" type="number" min="1" max="65535" placeholder="1–65535" aria-label="端口" class="port"/></label>
        <button type="button" class="ghost" :aria-expanded="advanced" @click="advanced=!advanced">高级筛选 {{advanced?'▴':'▾'}}</button>
        <button type="submit">筛选</button><button class="ghost" type="button" @click="resetFilter">重置</button>
        <span class="muted result" role="status">{{loading?'查询中…':'共 '+total.toLocaleString()+' 包'}}</span>
      </div>
      <div v-if="advanced" class="toolbar advanced">
        <label>端口关键字<input v-model="draft.keyword" placeholder="数字端口" inputmode="numeric"/></label>
        <label>开始时间 (s)<input v-model="draft.after" type="number" min="0" step="any" placeholder="不限"/></label>
        <label>结束时间 (s)<input v-model="draft.before" type="number" min="0" step="any" placeholder="不限"/></label>
        <span class="muted">相对抓包起点 · 条件同时满足 · IP/端口匹配任一方向</span>
      </div>
      <div v-if="chips.length" class="chips"><span v-for="chip in chips" :key="chip" class="badge">{{chip}}</span><button v-if="applied.flow_id" type="button" class="link-button" @click="clearFlow">清除会话过滤</button></div>
      <p v-if="error" class="error-text" role="alert">{{error}}</p>
    </form>
    <div class="panel packet-list">
      <div class="toolbar pane-heading"><h2>数据包列表</h2><label class="height-control muted">列表高度 <input v-model.number="listHeight" type="range" min="180" max="560" step="20" aria-label="调整数据包列表高度"/></label><span class="muted">{{selectedSeq===undefined?'未选择报文':'已选 #'+selectedSeq}}</span></div>
      <div class="scroll-table table-wrap" :style="{'--list-height':listHeight+'px'}">
        <table class="packet-table"><thead><tr><th class="num">编号</th><th class="num">相对时间</th><th>源地址</th><th class="num">源端口</th><th>目的地址</th><th class="num">目的端口</th><th>协议</th><th class="num">长度 (B)</th><th class="num">会话</th></tr></thead>
        <tbody><tr v-for="p in items" :key="p.seq" :class="{'selected-row':p.seq===selectedSeq}" @click="selectedSeq=p.seq">
          <td class="num"><button class="link-button mono" :aria-pressed="p.seq===selectedSeq" @click.stop="selectedSeq=p.seq">#{{p.seq}}</button></td><td class="num mono">{{fmtTs(p.ts_offset_us)}}</td><td class="mono">{{p.src_ip}}</td><td class="num">{{p.src_port||'—'}}</td><td class="mono">{{p.dst_ip}}</td><td class="num">{{p.dst_port||'—'}}</td><td><span class="protocol">{{p.proto}}</span></td><td class="num">{{p.length}}</td><td class="num">{{p.flow_id||'—'}}</td>
        </tr></tbody></table>
        <p v-if="!items.length" class="empty-state">{{loading?'正在读取数据包…':'无匹配数据包'}}</p>
      </div>
      <div class="pager"><button class="ghost" :disabled="loading||offset===0" @click="page(-1)">上一页</button><span class="muted tabular">{{total?offset+1:0}}–{{Math.min(offset+limit,total)}} / {{total}}</span><button class="ghost" :disabled="loading||offset+limit>=total" @click="page(1)">下一页</button></div>
    </div>
    <PacketDetail :task-id="taskId" :seq="selectedSeq" @close="selectedSeq=undefined" @inspect-flow="filterByFlow"/>
  </section>
</template>
<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { api, fmtTs, protoName, type PacketListItem } from '../api'
import { emptyCriteria, packetQuery, type PacketCriteria } from '../filters'
import PacketDetail from '../components/PacketDetail.vue'
const props=defineProps<{taskId:string; jumpSeq?:number; jumpFlow?:number; jumpFilter?:Partial<PacketCriteria>}>()
const emit=defineEmits<{'clear-jump':[];'clear-flow':[];'clear-filter':[]}>()
const protocols=[{value:'6',label:'TCP'},{value:'17',label:'UDP'},{value:'1',label:'ICMP'},{value:'58',label:'ICMPv6'},{value:'255',label:'ARP'}]
const draft=ref(emptyCriteria()), applied=ref(emptyCriteria())
const items=ref<PacketListItem[]>([]), total=ref(0), offset=ref(0), limit=100
const selectedSeq=ref<number>(), loading=ref(false), error=ref(''), advanced=ref(false), listHeight=ref(290)
const chips=computed(()=>{const c=applied.value;return [c.proto&&protoName(c.proto),c.ip&&'IP '+c.ip,c.port!==''&&'端口 '+c.port,c.keyword&&'关键字 '+c.keyword,c.flow_id&&'会话 #'+c.flow_id,c.after!==''&&'≥ '+c.after+'s',c.before!==''&&'≤ '+c.before+'s'].filter((v):v is string=>typeof v==="string" && v.length>0)})
let version=0
async function load(preserveSelection=false){
  const id=++version;loading.value=true;error.value='';items.value=[];total.value=0
  if(!preserveSelection)selectedSeq.value=undefined
  try{
    const result=await api.packets(props.taskId,{...packetQuery(applied.value),limit,offset:offset.value})
    if(id!==version)return
    items.value=result.items??[];total.value=result.total
  }catch(e){if(id===version)error.value=e instanceof Error?e.message:String(e)}
  finally{if(id===version)loading.value=false}
}
function applyFilter(){
  try{packetQuery(draft.value)}catch(e){error.value=String((e as Error).message);return}
  applied.value={...draft.value};offset.value=0;load()
}
function resetFilter(){draft.value=emptyCriteria();applyFilter()}
function clearFlow(){draft.value={...applied.value,flow_id:undefined};applyFilter()}
function page(dir:number){offset.value=Math.max(0,offset.value+dir*limit);load()}
function filterByFlow(id:number){draft.value={...emptyCriteria(),flow_id:id};applyFilter()}
watch(()=>props.taskId,resetFilter)
watch(()=>props.jumpFlow,id=>{if(id===undefined)return;filterByFlow(id);emit('clear-flow')})
watch(()=>props.jumpFilter,filter=>{if(!filter)return;draft.value={...emptyCriteria(),...filter};applyFilter();emit('clear-filter')})
watch(()=>props.jumpSeq,seq=>{if(seq===undefined)return;draft.value=emptyCriteria();applied.value=emptyCriteria();offset.value=Math.floor(Math.max(0,seq)/limit)*limit;selectedSeq.value=seq;load(true);emit('clear-jump')})
onMounted(()=>load())
</script>
<style scoped>
.packets{display:grid;gap:.7rem;min-width:0}.filters{padding:.7rem}.filters label{display:flex;flex-direction:column;gap:.25rem;font-size:.72rem;color:var(--text-dim);min-width:0}.filters .toolbar{align-items:flex-end}.filters .port{width:100px}.result{margin-left:auto;align-self:center}.advanced,.chips{margin-top:.65rem;padding-top:.65rem;border-top:1px solid var(--border)}.chips{display:flex;gap:.4rem;flex-wrap:wrap}.chips .badge{background:var(--accent-soft);color:var(--text)}
.packet-list{padding:0;overflow:hidden}.pane-heading{padding:.5rem .75rem;border-bottom:1px solid var(--border)}.height-control{display:flex;align-items:center;gap:.4rem}.height-control input{width:100px;padding:0;accent-color:var(--accent)}.table-wrap{max-height:var(--list-height);min-height:100px}.packet-table{min-width:850px}.packet-table tr{cursor:pointer}.protocol{display:inline-flex;color:var(--accent);font-weight:600}.pager{display:flex;gap:.8rem;justify-content:center;align-items:center;padding:.5rem;border-top:1px solid var(--border)}
@media(max-width:760px){.filters .toolbar{display:grid;grid-template-columns:1fr 1fr}.filters input,.filters select{width:100%;min-width:0}.filters label:nth-child(2){grid-column:auto}.result{grid-column:1/-1;justify-self:start;margin:0}.height-control{display:none}.table-wrap{max-height:38vh}.pager button{min-height:44px}.pane-heading{gap:.4rem}.packet-table .link-button{min-height:36px}}
</style>
<style scoped>@media(max-width:760px){.filters .port{width:100%}}</style>