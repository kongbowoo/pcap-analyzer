export interface Task {
  id: string
  filename: string
  size_bytes: number
  upload_time: number
  status: 'queued' | 'running' | 'completed' | 'failed'
  progress: number
  stage: string
  packet_total: number
  packet_skipped: number
  parse_duration_ms: number
  error_message?: string
}

export interface PacketListItem {
  seq: number
  ts_offset_us: number
  src_ip: string
  dst_ip: string
  src_port: number
  dst_port: number
  proto: string
  length: number
  flow_id: number
}

export interface PacketListResp {
  total: number
  limit: number
  offset: number
  items: PacketListItem[]
}

export interface ByteRange { offset: number; length: number }

export interface PacketLayer {
  name: string
  fields: Record<string, string>
  ranges?: Record<string, ByteRange>
}

export interface PacketDetail {
  seq: number
  ts_offset_us: number
  src_ip: string
  dst_ip: string
  src_port: number
  dst_port: number
  proto: string
  length: number
  orig_len: number
  flow_id: number
  layers: PacketLayer[]
  hex_dump: string
  bytes_hex?: string
  captured_bytes?: number
}

export interface FlowRow {
  flow_id: number
  src_ip: string
  dst_ip: string
  src_port: number
  dst_port: number
  proto: number
  pkt_count: number
  byte_count: number
  first_ts_us: number
  last_ts_us: number
}

export interface ProtoCount { proto: number; count: number; bytes: number; name: string }
export interface TimeBucket { bucket_us: number; count: number; bytes: number }
export interface EndpointCount { endpoint: string; count: number; bytes: number }

export interface Overview {
  packet_total: number
  byte_total: number
  first_ts_us: number
  last_ts_us: number
  flow_count: number
  proto_dist: ProtoCount[]
  time_buckets: TimeBucket[]
  top_flows: FlowRow[]
  top_srcs: EndpointCount[]
  top_dsts: EndpointCount[]
}

export interface Alert {
  alert_id: number
  rule_name: string
  category: string
  severity: string
  first_ts_us: number
  last_ts_us: number
  event_count: number
  entities: Record<string, string>
  evidence: {
    description?: string
    packet_seqs?: number[]
    stats?: Record<string, unknown>
  }
}

export interface AlertDetail {
  alert: Alert
  events: { seq: number; ts_offset_us: number; detail: unknown }[]
  evidence_packets: PacketListItem[]
}

export class ApiError extends Error {
  code: string
  status: number
  constructor(code: string, message: string, status: number) {
    super(message)
    this.code = code
    this.status = status
  }
}

async function handle<T>(resp: Response): Promise<T> {
  if (!resp.ok) {
    let code = 'HTTP_' + resp.status
    let msg = resp.statusText
    try {
      const body = await resp.json()
      if (body.error) code = body.error
      if (body.message) msg = body.message
    } catch { /* 非 JSON 响应体 */ }
    if (code === 'AUTH_REQUIRED') window.dispatchEvent(new Event('pcap:session-expired'))
    throw new ApiError(code, msg, resp.status)
  }
  return resp.json() as Promise<T>
}

export interface User { username: string }
function postJSON<T>(path: string, body: unknown): Promise<T> {
  return fetch(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }).then(r => handle<T>(r))
}
export const api = {
  me: () => fetch('/api/auth/me').then(r => handle<User>(r)),
  register: (username: string, password: string) => postJSON<User>('/api/auth/register', { username, password }),
  login: (username: string, password: string) => postJSON<User>('/api/auth/login', { username, password }),
  logout: () => postJSON<{ok: boolean}>('/api/auth/logout', {}),
  changePassword: (old_password: string, new_password: string) => postJSON<{ok: boolean}>('/api/auth/password', { old_password, new_password }),
  listTasks: () => fetch('/api/tasks').then(r => handle<Task[]>(r)),

  getTask: (id: string) => fetch(`/api/tasks/${id}`).then(r => handle<Task>(r)),

  upload: async (file: File): Promise<Task> => {
    const form = new FormData()
    form.append('file', file)
    const resp = await fetch('/api/tasks', { method: 'POST', body: form })
    return handle<Task>(resp)
  },

  deleteTask: (id: string) =>
    fetch(`/api/tasks/${id}`, { method: 'DELETE' }).then(r => handle<{ deleted: boolean }>(r)),

  overview: (id: string) => fetch(`/api/tasks/${id}/overview`).then(r => handle<Overview>(r)),

  packets: (id: string, filter: Record<string, string | number | undefined>) => {
    const q = new URLSearchParams()
    for (const [k, v] of Object.entries(filter)) {
      if (v !== undefined && v !== '') q.set(k, String(v))
    }
    return fetch(`/api/tasks/${id}/packets?${q}`).then(r => handle<PacketListResp>(r))
  },

  packetDetail: (id: string, seq: number) =>
    fetch(`/api/tasks/${id}/packets/${seq}`).then(r => handle<PacketDetail>(r)),

  flows: (id: string, limit = 100, offset = 0) =>
    fetch(`/api/tasks/${id}/flows?limit=${limit}&offset=${offset}`).then(r => handle<FlowRow[]>(r)),

  alerts: (id: string, category?: string, severity?: string) => {
    const q = new URLSearchParams()
    if (category) q.set('category', category)
    if (severity) q.set('severity', severity)
    return fetch(`/api/tasks/${id}/alerts?${q}`).then(r => handle<{ total: number; items: Alert[] }>(r))
  },

  alertDetail: (id: string, alertId: number) =>
    fetch(`/api/tasks/${id}/alerts/${alertId}`).then(r => handle<AlertDetail>(r)),

  report: (id: string) => fetch(`/api/tasks/${id}/report?format=json`).then(r=>handle<{task:Task;overview:Overview;alerts:Alert[]}>(r)),
  reportUrl: (id: string, format: 'html' | 'json') => `/api/tasks/${id}/report?format=${format}`,
}

export function protoName(p: number | string): string {
  const n = typeof p === 'string' ? p : String(p)
  const names: Record<string, string> = { '1': 'ICMP', '6': 'TCP', '17': 'UDP', '58': 'ICMPv6', '255': 'ARP' }
  return names[n] ?? `Proto-${n}`
}

export function fmtBytes(n: number): string {
  if (n >= 1 << 30) return (n / (1 << 30)).toFixed(2) + ' GB'
  if (n >= 1 << 20) return (n / (1 << 20)).toFixed(2) + ' MB'
  if (n >= 1 << 10) return (n / (1 << 10)).toFixed(2) + ' KB'
  return n + ' B'
}

export function fmtTs(us: number): string {
  return (us / 1e6).toFixed(3) + 's'
}
