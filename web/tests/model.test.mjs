import {test} from 'node:test'
import assert from 'node:assert/strict'
import {changes, count, filterLink, message, processes, readFilters, status, time, totals} from '../src/model.ts'

test('shareable filters preserve independent scopes and drop arbitrary values', () => {
  const filters = readFilters('stats=claude&client=codex&state=PROTECTED&pid=123')
  assert.equal(filterLink(filters, {client: '', state: ''}), '#overview?stats=claude')
  assert.equal(filterLink(readFilters('client=constructor&state=invalid'), {}), '#overview')
})

const row = {pid: 123, state: 'PROTECTED', requests: 28, allowed: 24, denied: 3}
function snapshot(processes = [row], status = 'RUNNING') {
  return {status, updated_at: '2026-01-01T10:00:00', services: {
    codex: {status: 'PROTECTED', processes},
    claude: {status: 'WATCHING', processes: []},
  }}
}

test('limited and unfamiliar states never inherit the protected label', () => {
  assert.equal(status('HOOK_READY_LIMITED').tone, 'warn')
  assert.equal(status('PROTECTED').tone, 'good')
  for (const key of ['OFFLINE', 'STALE', 'WATCHING', 'UNKNOWN', '__proto__', 'constructor']) {
    assert.notEqual(status(key).tone, 'good')
  }
})
test('Codex version conflicts surface only as live restart alerts', () => {
  const data = snapshot([{...row, state: 'RESTART_REQUIRED'}])
  data.services.codex.status = 'ATTENTION'
  assert.deepEqual(status('RESTART_REQUIRED'), {label: '需要重启', tone: 'bad'})
  assert.equal(readFilters('state=RESTART_REQUIRED').state, 'RESTART_REQUIRED')
  assert.match(message(data), /重启 Codex/)
  data.services.codex.status = 'OFFLINE'
  assert.equal(message(data), undefined)
  assert.match(message({...data, status: 'STALE'}), /历史快照/)
})
test('a pending shutdown is not a confirmed disabled service', () => {
  const data = snapshot()
  data.services.claude = {status: 'STOPPING', enabled: false}
  assert.equal(message(data), undefined)
  data.services.claude.status = 'DISABLED'
  assert.match(message(data), /Claude Code 防护已关闭/)
  assert.match(message({...data, status: 'STALE'}), /历史快照/)
})
test('invalid time and missing counters are distinct from zero', () => {
  assert.equal(count(null), '—')
  assert.equal(count(0), '0')
  assert.equal(time(''), '—')
  assert.equal(time('broken'), '—')
})
test('aggregate requests independently without inventing missing or negative counts', () => {
  assert.deepEqual(totals([row, row]), {requests: 56, allowed: 48, denied: 6, pending: 2})
  assert.deepEqual(totals([]), {requests: 0, allowed: 0, denied: 0, pending: 0})
  assert.deepEqual(totals([row, {...row, requests: null}]), {requests: null, allowed: 48, denied: 6, pending: null})
  assert.equal(totals([{...row, denied: 30}]).pending, null)
  assert.equal(totals([{...row, allowed: null}]).pending, null)
})
test('process selection tracks the client and its current attachment', () => {
  const data = snapshot()
  data.services.claude.processes = [row]
  const [a, b] = processes(data)
  assert.notEqual(a.id, b.id)
  assert.equal(b.client, 'claude')
  assert.notEqual(a.id, processes(snapshot([{...row, attached_at: '2026-02-01T10:10:00'}]))[0].id)
})
test('capture initial service states, then only changes, ignoring counter updates', () => {
  const first = snapshot()
  assert.deepEqual(changes(undefined, first).map(e => e.subject), ['统一守护', 'Codex', 'Claude Code'])
  assert.deepEqual(changes(first, snapshot([{...row, requests: 80}])), [])
  const next = snapshot([{...row, state: 'HOOK_READY_LIMITED'}])
  assert.deepEqual(changes(first, next), [{subject: 'Codex / PID 123',
    before: 'PROTECTED', after: 'HOOK_READY_LIMITED', at: next.updated_at}])
  assert.equal(changes(first, snapshot([]))[0].after, '')
  assert.equal(changes(snapshot([]), next)[0].before, '')
})
test('stale snapshots do not turn every missing PID into a process exit', () => {
  const stale = snapshot([], 'STALE')
  stale.services.codex.status = stale.services.claude.status = 'STALE'
  const diff = changes(snapshot(), stale)
  assert.equal(diff.length, 3)
  assert.ok(diff.every(e => e.after === 'STALE'))
  assert.ok(changes(stale, snapshot()).every(e => !e.subject.includes('PID')))
})

test('multi-client snapshots support pi, omp, antigravity and custom clients dynamically', () => {
  const multi = {
    status: 'RUNNING',
    updated_at: '2026-01-01T10:00:00',
    services: {
      codex: {status: 'PROTECTED', processes: [row]},
      claude: {status: 'WATCHING', processes: []},
      pi: {status: 'HOOK_READY_LIMITED', display_name: 'Pi', processes: [{...row, pid: 777, state: 'HOOK_READY_LIMITED'}]},
      omp: {status: 'DISABLED', display_name: 'OMP', processes: []},
      antigravity: {status: 'ATTENTION', display_name: 'Antigravity', processes: []},
      myagent: {status: 'WATCHING', display_name: 'My Custom Agent', processes: []},
    },
  }
  assert.equal(readFilters('client=pi&stats=omp').client, 'pi')
  assert.equal(readFilters('client=myagent', ['myagent']).client, 'myagent')
  assert.equal(readFilters('client=constructor', ['myagent']).client, '')
  const rows = processes(multi)
  assert.deepEqual(rows.map(r => r.client), ['codex', 'pi'])
  assert.match(message(multi), /OMP 防护已关闭/)
  assert.deepEqual(
    changes(undefined, multi).map(e => e.subject),
    ['统一守护', 'Codex', 'Claude Code', 'Pi', 'OMP', 'Antigravity', 'My Custom Agent'],
  )
})
