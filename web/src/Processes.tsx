import {useState, type ReactNode} from 'react'
import {ArrowDown, ArrowUp, ArrowUpDown, ChevronRight, ListFilter, Search} from 'lucide-react'
import {clientName, count, filterLink, status, time, type Entry, type Filters, type Snapshot} from './model.ts'
import {Badge, ClientLogo, ClientSelect, Dialog, Select} from './shared.tsx'

const columns = {pid: 'PID', requests: '请求数', allowed: '放行', denied: '拒绝'}
type Column = keyof typeof columns

function ProcessDetail({row, data}: {row?: Entry; data?: Snapshot}) {
  if (!row) return <p role="status">此进程的记录已更新或移除，请关闭窗口后查看最新列表。</p>
  return <>
    <div className="identity"><ClientLogo client={row.client}/>{clientName(data, row.client)} <Badge code={row.state}/></div>
    <dl>
      <dt>进程 PID</dt><dd>{row.pid ?? '—'}</dd>
      <dt>版本</dt><dd>{row.version || '—'}</dd>
      <dt>实际状态</dt><dd>{row.state}</dd>
      <dt>接入时间</dt><dd>{row.attached ? time(row.attached_at) : '未确认接管'}</dd>
      <dt>模型路径</dt><dd>{row.model_verified ? '已验收' : '未确认'}</dd>
      {'chat_upload_verified' in row && <><dt>聊天附件</dt><dd>{row.chat_upload_verified ? '已验收' : '未确认'}</dd></>}
      {'dual_layer_verified' in row && <><dt>进程内双层检查</dt><dd>{row.dual_layer_verified ? '已验收' : '未确认'}</dd></>}
      <dt>请求 / 放行 / 拒绝</dt><dd>{[row.requests, row.allowed, row.denied].map(count).join(' / ')}</dd>
    </dl>
    {row.experimental && <p>此进程处于实验采证模式。</p>}
    {row.detail && <p>{row.detail}</p>}
    <h3>工具启动前检查</h3>
    <p>以下为快照中的累计判定次数。工具运行后的网络发送需单独验收。</p>
    <dl>
      <dt>允许启动</dt><dd>{count(row.tools_allowed)}</dd>
      <dt>拒绝启动</dt><dd>{count(row.tools_denied)}</dd>
    </dl>
  </>
}

function Cell({title, children}: {title: string; children: ReactNode}) {
  return <td data-label={title}>{children}</td>
}

export function Processes({rows, filters, data}: {rows: Entry[]; filters: Filters; data?: Snapshot}) {
  const [query, setQuery] = useState('')
  const {client, state} = filters
  function apply(patch: Partial<Filters>) {
    location.hash = filterLink(filters, patch)
  }
  const [selected, setSelected] = useState('')
  const [order, setOrder] = useState<{key: Column; descending: boolean}>()
  const states = new Set(rows.map(row => row.state))
  if (state) states.add(state)
  const search = query.trim().toLowerCase()
  const matches = rows.filter(row =>
    (!client || row.client === client) && (!state || row.state === state) &&
    (!search || [clientName(data, row.client), row.pid, row.version].join(' ').toLowerCase().includes(search)))
  if (order) matches.sort((a, b) => {
    const x = a[order.key], y = b[order.key]
    if (x === null || y === null) return Number(x === null) - Number(y === null)
    return order.descending ? y - x : x - y
  })
  function clear() {
    apply({client: '', state: ''})
    setQuery('')
  }
  function sortable(key: Column) {
    const active = key === order?.key
    const Icon = !active ? ArrowUpDown : order.descending ? ArrowDown : ArrowUp
    return <th scope="col" aria-sort={active ? order.descending ? 'descending' : 'ascending' : undefined}>
      <button onClick={() => setOrder({key, descending: !active || !order.descending})}>
        {columns[key]}<Icon aria-hidden="true" size={14}/>
      </button>
    </th>
  }
  return <section className="surface processes">
    <header>
      <div className="list-title">
        <h2>进程列表 <span className="size" aria-live="polite">{count(matches.length)}</span></h2>
        <div className="small-sort">
          <Select name="order" label="进程排序" value={order ? order.key + (order.descending ? '-' : '+') : ''}
            onChange={key => setOrder(key ? {key: key.slice(0, -1) as Column, descending: key.endsWith('-')} : undefined)}>
            <option value="">默认排序</option>
            {Object.entries(columns).flatMap(([key, label]) => [
              <option key={key + '-'} value={key + '-'}>{label}降序</option>,
              <option key={key + '+'} value={key + '+'}>{label}升序</option>,
            ])}
          </Select>
        </div>
      </div>
      <div className="filters">
        <div className="search"><Search size={16} aria-hidden="true"/>
          <input type="search" name="process" aria-label="搜索客户端、PID 或版本"
            autoComplete="off" spellCheck={false} placeholder="搜索 PID 或版本…" value={query}
            onChange={e => setQuery(e.target.value)}/>
        </div>
        <ClientSelect scope="进程" value={client} change={client => apply({client})} data={data}/>
        <Select name="state" label="进程状态" value={state} onChange={state => apply({state})}>
          <option value="">全部状态</option>
          {[...states].map(code => <option key={code} value={code}>{status(code).label}</option>)}
        </Select>
      </div>
    </header>
    {matches.length ? <table aria-label="进程列表">
      <thead><tr><th scope="col">客户端</th>{sortable('pid')}<th scope="col">防护状态</th>
        <th scope="col">版本</th><th scope="col">接入时间</th>
        {sortable('requests')}{sortable('allowed')}{sortable('denied')}<th scope="col">操作</th>
      </tr></thead>
      <tbody>{matches.map(row => <tr key={row.id}>
        <td><span className="identity"><ClientLogo client={row.client}/>{clientName(data, row.client)}</span></td>
        <Cell title="PID">{row.pid ?? '—'}</Cell>
        <td><Badge code={row.state}/></td>
        <Cell title="版本">{row.version || '—'}</Cell>
        <Cell title="接入时间">{time(row.attached_at)}</Cell>
        <Cell title="请求数">{count(row.requests)}</Cell>
        <Cell title="放行">{count(row.allowed)}</Cell>
        <Cell title="拒绝">{count(row.denied)}</Cell>
        <td><button className="action" onClick={() => setSelected(row.id)}
          aria-label={`查看 ${clientName(data, row.client)} ${row.pid ?? ''} 进程详情`}>
          详情<ChevronRight size={15} aria-hidden="true"/></button></td>
      </tr>)}</tbody>
    </table> : <div className="empty" role="status"><ListFilter size={24} aria-hidden="true"/>
      {client || search || state ? <>没有匹配的进程<button className="action" onClick={clear}>清除筛选</button></> :
        '暂无进程记录，请确认守护和客户端已启动。'}
    </div>}
    {selected && <Dialog title="进程详情" close={() => setSelected('')}>
      <ProcessDetail row={rows.find(row => row.id === selected)} data={data}/>
    </Dialog>}
  </section>
}
