export const clients = ['codex', 'claude', 'pi', 'omp', 'antigravity'] as const
export type Client = string
export const names: Record<string, string> = {
  codex: 'Codex',
  claude: 'Claude Code',
  pi: 'Pi',
  omp: 'OMP',
  antigravity: 'Antigravity',
}
export const subtitles: Record<string, string> = {
  codex: 'Codex 桌面端',
  claude: 'Claude Code CLI',
  pi: 'Pi Coding Agent CLI',
  omp: 'oh-my-pi CLI',
  antigravity: 'Antigravity IDE / Agent',
}
export const checks = {coverage: '模型路径', chat_upload: '聊天附件发送前检测与阻断', dual_layer: '进程内双层检查', egress: '外部工具网络出口'}
export type Check = {ready: boolean; reason: string}
export type Counts = Record<'requests' | 'allowed' | 'denied', number | null>
export interface Process extends Counts {
  tools_allowed: number | null
  tools_denied: number | null
  pid: number | null
  version: string
  state: string
  detail: string
  attached: boolean
  attached_at: string
  experimental: boolean
  model_verified: boolean
  chat_upload_verified?: boolean
  dual_layer_verified?: boolean
}
export interface Service {
  name: Client
  display_name?: string
  subtitle?: string
  runtime_kind?: string
  status: string
  running: boolean
  enabled: boolean
  experimental: boolean
  supervisor_pid: number | null
  updated_at: string
  restart_attempts: number
  retry_in_seconds: number
  recovery_error: string
  coverage: Check
  chat_upload?: Check
  dual_layer?: Check
  egress: Check
  processes: Process[]
}
export interface Snapshot {
  status: string
  pid: number | null
  updated_at: string
  services: Record<string, Service>
}
export type Entry = Process & {client: Client; id: string}

export function snapshotClients(data: Snapshot | undefined): Client[] {
  if (!data?.services || typeof data.services !== 'object') return []
  return Object.keys(data.services)
}
export function clientName(data: Snapshot | undefined, client: Client): string {
  const fromSnap = data?.services?.[client]?.display_name
  if (typeof fromSnap === 'string' && fromSnap) return fromSnap
  return Object.hasOwn(names, client) ? names[client] : client
}
export function clientSubtitle(data: Snapshot | undefined, client: Client): string {
  const fromSnap = data?.services?.[client]?.subtitle
  if (typeof fromSnap === 'string' && fromSnap) return fromSnap
  return Object.hasOwn(subtitles, client) ? subtitles[client] : clientName(data, client)
}

export function message(data: Snapshot) {
  switch (data.status) {
    case 'STALE': return '心跳已过期。下方为历史快照，当前防护状态未确认。'
    case 'UNKNOWN': return '尚未读取到有效状态。请确认统一守护已启动。'
    case 'STOP_INCOMPLETE': return '部分守护未能正常停止，请在本机核对实际状态。'
    case 'STOPPED': return '统一守护已停止。下方仅显示最后一次快照。'
    case 'STOPPING': return '统一守护正在停止，当前防护状态无法确认。'
  }
  const activeClients = snapshotClients(data)
  const codex = data.services.codex
  if (codex?.status === 'ATTENTION' && codex.processes?.some(p => p.state === 'RESTART_REQUIRED')) {
    return 'Codex 守护 DLL 版本冲突。请保存工作并重启 Codex，确认防护状态后再发送文件。'
  }
  if (activeClients.some(client => data.services[client]?.recovery_error)) return '客户端守护恢复异常，请查看防护验收。'
  const disabled = activeClients.filter(client => data.services[client]?.status === 'DISABLED')
  if (disabled.length > 0 && disabled.length === activeClients.length) {
    return activeClients.length === 2 ? '两个客户端的防护都已关闭。' : '所有客户端的防护都已关闭。'
  }
  if (disabled.length === 1) return clientName(data, disabled[0]) + ' 防护已关闭。'
  if (disabled.length > 1) return disabled.map(c => clientName(data, c)).join('、') + ' 防护未启用。'
}

export type Tone = 'good' | 'warn' | 'bad' | 'neutral'
const states: Record<string, [string, Tone]> = {
  RUNNING: ['守护运行中', 'good'], STOPPED: ['已停止', 'neutral'], STOPPING: ['停止中', 'warn'],
  STOP_INCOMPLETE: ['停止未完成', 'bad'], DISABLED: ['已关闭', 'neutral'],
  STALE: ['心跳过期', 'warn'], UNKNOWN: ['状态未知', 'neutral'], OFFLINE: ['离线', 'bad'],
  STARTING: ['启动中', 'neutral'], ATTACHING: ['接入中', 'neutral'], ADAPTING: ['适配中', 'neutral'],
  WATCHING: ['等待进程', 'neutral'], PROTECTED: ['已防护', 'good'], ATTENTION: ['需关注', 'warn'],
  DISCOVERED: ['已发现', 'neutral'], OUT_OF_SCOPE: ['范围外', 'neutral'],
  FAILED: ['接入失败', 'bad'], FAILED_CLOSED: ['异常阻断', 'bad'], UNSUPPORTED_VERSION: ['版本不支持', 'bad'],
  RESTART_REQUIRED: ['需要重启', 'bad'],
  WAITING_ACCEPTANCE: ['等待验收', 'warn'], ATTACH_DISABLED: ['接入已禁用', 'neutral'],
  HOOK_READY_LIMITED: ['部分防护', 'warn'],
}
export function status(code: string) {
  const [label, tone] = Object.hasOwn(states, code) ? states[code] : states.UNKNOWN
  return {label, tone}
}
export function readFilters(query = '', knownClients?: readonly string[]) {
  const params = new URLSearchParams(query)
  const client = params.get('client') ?? ''
  const stats = params.get('stats') ?? ''
  const state = params.get('state') ?? ''
  const allowed = new Set([...Object.keys(names), ...(knownClients ?? [])])
  return {
    client: allowed.has(client) ? client : '',
    stats: allowed.has(stats) ? stats : '',
    state: Object.hasOwn(states, state) ? state : '',
  }
}
export type Filters = ReturnType<typeof readFilters>

// Only enumerated filters go in the fragment. Never save the PID search text.
export function filterLink(filters: Filters, patch: Partial<Filters>) {
  const params = new URLSearchParams()
  for (const [key, value] of Object.entries({...filters, ...patch})) {
    if (value) params.set(key, value)
  }
  return params.size ? '#overview?' + params : '#overview'
}
const number = new Intl.NumberFormat('zh-CN')
const stamp = new Intl.DateTimeFormat('zh-CN', {dateStyle: 'short', timeStyle: 'medium', hour12: false})
export const count = (n: number | null) => n == null ? '—' : number.format(n)
export const time = (s: string) => Number.isNaN(Date.parse(s)) ? '—' : stamp.format(new Date(s))

export function processes(snapshot: Snapshot): Entry[] {
  return snapshotClients(snapshot).flatMap(client => (snapshot.services[client]?.processes ?? []).map((p, i) => ({
    ...p, client, id: [client, p.pid ?? 'missing-' + i, p.version, p.attached_at].join(':'),
  })))
}

// Never turn missing counters, partial observations or inconsistent totals into a rate.
export function totals(rows: Counts[]) {
  function sum(key: keyof Counts) {
    let total = 0
    for (const row of rows) {
      const value = row[key]
      if (value === null) return null
      total += value
    }
    return total
  }
  const requests = sum('requests'), allowed = sum('allowed'), denied = sum('denied')
  const valid = requests !== null && allowed !== null && denied !== null && allowed + denied <= requests
  return {requests, allowed, denied, pending: valid ? requests - allowed - denied : null}
}

export interface Change {at: string; subject: string; before: string; after: string}
export function changes(before: Snapshot | undefined, next: Snapshot): Change[] {
  const result: Change[] = []
  function compare(subject: string, from: string | undefined, after: string) {
    if (from !== after) result.push({at: next.updated_at, subject, before: from || '', after})
  }
  compare('统一守护', before?.status, next.status)
  for (const client of snapshotClients(next)) {
    const service = next.services[client]
    const previous = before?.services?.[client]
    const label = clientName(next, client)
    compare(label, previous?.status, service.status)
    if (before?.status !== 'RUNNING' || next.status !== 'RUNNING') continue
    const prior = new Map((previous?.processes ?? []).map(p => [p.pid, p.state]))
    const subject = (pid: number) => label + ' / PID ' + pid
    for (const row of service.processes ?? []) {
      if (row.pid === null) continue
      compare(subject(row.pid), prior.get(row.pid), row.state)
      prior.delete(row.pid)
    }
    for (const [pid, state] of prior) {
      if (pid !== null) compare(subject(pid), state, '')
    }
  }
  return result
}
