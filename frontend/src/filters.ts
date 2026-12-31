// A single typed query model for packet filters and cross-view navigation.
// Time fields are relative seconds; the existing API expects microseconds.
export interface PacketCriteria {
  proto: string; ip: string; port: string | number; keyword: string;
  flow_id: number | undefined; after: string | number; before: string | number
}
export const emptyCriteria = (): PacketCriteria => ({proto:'',ip:'',port:'',keyword:'',flow_id:undefined,after:'',before:''})
export function packetQuery(c: PacketCriteria): Record<string,string|number|undefined> {
  const port = (value: string | number, label: string) => {
    const text=String(value).trim()
    if (!text) return undefined
    if (!/^\d+$/.test(text) || Number(text) < 1 || Number(text) > 65535) throw new Error(label + '应为 1–65535 的整数')
    return Number(value)
  }
  const time = (value: string | number) => {
    if (String(value).trim()==='') return undefined
    const n=Number(value)
    if (!Number.isFinite(n) || n < 0 || !Number.isSafeInteger(Math.round(n*1e6))) throw new Error('时间应为非负秒数')
    return Math.round(n*1e6)
  }
  const after=time(c.after), before=time(c.before)
  if (before===0) throw new Error('结束时间应大于 0 秒')
  if (after!==undefined && before!==undefined && after>before) throw new Error('开始时间不能晚于结束时间')
  return {proto:c.proto, ip:c.ip.trim(), port:port(c.port,'端口'), keyword:port(c.keyword,'端口关键字'), flow_id:c.flow_id, after, before}
}
