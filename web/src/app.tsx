import {useEffect, useState, useSyncExternalStore} from 'react'
import {createRoot} from 'react-dom/client'
import {
  CircleHelp, Clock3, History as HistoryIcon, LayoutDashboard, Monitor, Moon,
  RefreshCw, ShieldCheck, Sun, TriangleAlert, WifiOff,
} from 'lucide-react'
import {Acceptance, Help, History} from './Details.tsx'
import {Statistics} from './Statistics.tsx'
import {Processes} from './Processes.tsx'
import {Badge} from './shared.tsx'
import {message, processes, readFilters, snapshotClients, time} from './model.ts'
import {useMonitor} from './use-monitor.ts'
import './style.css'

const routes = {
  overview: {title: '防护总览', icon: LayoutDashboard},
  checks: {title: '防护验收', icon: ShieldCheck},
  history: {title: '状态记录', icon: HistoryIcon},
}
function followRoute(update: () => void) {
  window.addEventListener('hashchange', update)
  return () => window.removeEventListener('hashchange', update)
}
function Header({page, help}: {page: string; help: () => void}) {
  const [dark, setDark] = useState(() => {
    try { return localStorage.getItem('theme') === 'dark' } catch { return false }
  })
  useEffect(() => {
    document.documentElement.classList.toggle('dark', dark)
    document.querySelector('meta[name=theme-color]')?.setAttribute('content', dark ? '#101920' : '#f5f7f9')
    try { localStorage.setItem('theme', dark ? 'dark' : 'light') } catch { /* Storage is optional. */ }
  }, [dark])
  const theme = dark ? '切换浅色模式' : '切换深色模式'
  const ThemeIcon = dark ? Sun : Moon
  return <header className="top"><div className="frame">
    <a className="brand" href="#overview"><img src="/mark.svg" alt="" width="34" height="34"/>Transpect Trace</a>
    <nav aria-label="主导航">{Object.entries(routes).map(([key, {title, icon: Icon}]) =>
      <a key={key} href={'#' + key} aria-current={page === key ? 'page' : undefined}>
        <Icon aria-hidden="true" size={18}/>{title}
      </a>)}
    </nav>
    <div className="tools">
      <span><Monitor aria-hidden="true" size={17}/>本机只读</span>
      <button className="icon" onClick={() => setDark(!dark)} aria-label={theme} title={theme}><ThemeIcon aria-hidden="true" size={19}/></button>
      <button className="icon" onClick={help} aria-label="监视说明" title="监视说明"><CircleHelp aria-hidden="true" size={20}/></button>
    </div>
  </div></header>
}

function App() {
  const hash = useSyncExternalStore(followRoute, () => window.location.hash)
  const [path, query] = hash.slice(1).split('?')
  const [route, focus] = path.split('/')
  const page = Object.hasOwn(routes, route) ? route as keyof typeof routes : 'overview'
  const title = routes[page].title
  useEffect(() => {
    document.title = title + ' | Transpect Trace'
    if (location.hash !== '#main') window.scrollTo(0, 0)
  }, [title, focus])
  const [help, setHelp] = useState(false)
  const {data, history, error, refresh, automatic, toggleAutomatic, notice} = useMonitor()
  const filters = readFilters(query, snapshotClients(data))
  const rows = data ? processes(data) : []
  const note = data && (message(data) || (!automatic && '已暂停自动刷新，以下为上次读取的快照。'))
  return <>
    <a className="skip" href="#main" onClick={e => {
      e.preventDefault()
      document.getElementById('main')?.focus()
    }}>跳到主要内容</a>
    <Header page={page} help={() => setHelp(true)}/>
    <main id="main" tabIndex={-1} className="frame">
      <div className="toolbar">
        <div className="page-title"><h1>{title}</h1>
          <span role="status">{data && (automatic ? <Badge code={data.status}/> : <span className="badge warn">刷新已暂停</span>)}</span>
        </div>
        <div className="refresh">
          {data && <span className="heartbeat"><Clock3 aria-hidden="true" size={15}/>最近心跳 <time>{time(data.updated_at)}</time></span>}
          <button className="auto" role="switch" aria-checked={automatic} disabled={!data} onClick={toggleAutomatic}>
            <span className="switch"/>自动刷新
          </button>
          <button className="reload" aria-label="刷新" onClick={refresh}><RefreshCw size={15} aria-hidden="true"/>
            <span aria-live="polite">{notice || '刷新'}</span>
          </button>
        </div>
      </div>
      {error ? <section className="surface empty" role="alert">
        <WifiOff size={32} aria-hidden="true"/><h2>无法连接本机监视平台</h2>
        <p>请确认平台正在运行。若守护已重启，请用 <code>.\guard-service.bat watch</code> 重新打开。</p>
        <button className="action" onClick={refresh}>重试</button>
      </section> : !data ? <div className="skeleton" role="status" aria-busy="true">正在读取守护状态…</div> : <>
        {note && <div className="alert" role="status">
          <TriangleAlert size={17} aria-hidden="true"/><span>{note}</span>
          <button onClick={() => setHelp(true)}>查看说明</button>
        </div>}
        {page === 'overview' && <>
          <Statistics rows={rows} filters={filters} data={data}/>
          <Processes rows={rows} filters={filters} data={data}/>
        </>}
        {page === 'checks' && <Acceptance data={data} focus={focus}/>}
        {page === 'history' && <History items={history}/>}
      </>}
    </main>
    {help && <Help close={() => setHelp(false)}/>}
  </>
}

createRoot(document.getElementById('root')!).render(<App/>)
