import {count, filterLink, totals, type Entry, type Filters, type Snapshot} from './model.ts'
import {ClientSelect} from './shared.tsx'

const metrics = [
  ['allowed', '放行'], ['denied', '拒绝'], ['pending', '待确认'],
] as const
const percent = new Intl.NumberFormat('zh-CN', {style: 'percent', maximumFractionDigits: 1})

export function Statistics({rows, filters, data}: {rows: Entry[]; filters: Filters; data?: Snapshot}) {
  const client = filters.stats
  const selected = client ? rows.filter(row => row.client === client) : rows
  const counts = totals(selected)
  const total = counts.requests
  const complete = counts.pending !== null && total !== null && total > 0
  const arcs = metrics.map(([key, label]) => ({
    key, label, value: counts[key], fraction: complete ? counts[key]! / total : 0,
  }))
  return <section className="surface stats">
    <header>
      <h2>请求统计</h2>
      <span className="stats-note">
        {selected.length === 0 ? '暂无进程可统计' : counts.pending === null ? '计数不完整或不一致，无法计算占比' :
          '按快照中的 ' + count(selected.length) + ' 个进程汇总'}
      </span>
      <ClientSelect scope="统计" value={client} change={stats => { location.hash = filterLink(filters, {stats}) }} data={data}/>
    </header>
    <div className="distribution">
      <div className="donut">
        <svg viewBox="0 0 160 160" aria-hidden="true">
          <circle cx="80" cy="80" r="70" className="track"/>
          {arcs.map(({key, fraction}, i) => {
            if (!fraction) return null
            const start = arcs.slice(0, i).reduce((sum, arc) => sum + arc.fraction, 0)
            const gap = fraction < 1 ? Math.min(0.65, fraction * 20) : 0
            return <circle key={key} cx="80" cy="80" r="70" pathLength="100" className={key}
              strokeDasharray={`${fraction * 100 - gap} 100`} strokeDashoffset={-start * 100 - gap / 2}/>
          })}
        </svg>
        <div className="sum">请求总量<strong>{count(total)}</strong></div>
      </div>
      <ul>
        {arcs.map(({key, label, value, fraction}) =>
          <li key={key}>
            <span className="legend"><i className={'swatch ' + key}/>{label}</span>
            <strong>{count(value)}</strong><span className="percent">{complete ? percent.format(fraction) : '—'}</span>
          </li>)}
      </ul>
    </div>
  </section>
}
