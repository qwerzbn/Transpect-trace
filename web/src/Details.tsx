import {ArrowRight, CheckCircle2, CircleDashed} from 'lucide-react'
import {checks, clientName, clientSubtitle, count, snapshotClients, time, type Snapshot, type Change} from './model.ts'
import {Badge, ClientLogo, Dialog} from './shared.tsx'

const reasons: Record<string, string> = {
  VM_CONFIG_MISSING: '尚未配置虚拟机',
  WFP_NOT_ATTESTED: '网络过滤未验收',
  VM_ACCEPTANCE_PENDING: '虚拟机等待验收',
}
export function Acceptance({data, focus}: {data: Snapshot; focus?: string}) {
  const keys = Object.keys(checks) as (keyof typeof checks)[]
  return <>
    <p>聊天窗口直传附件、工具启动前检查和工具运行后的网络发送分别验收。看到附件路径只能确认文件引用，不能证明发送前已拦截。</p>
    <div className="check-grid">
      {snapshotClients(data).map(client => {
        const s = data.services[client]
        return <section key={client} className={'surface client ' + (focus === client ? 'highlight' : '')}>
          <header><h2 className="identity"><ClientLogo client={client}/>{clientName(data, client)}</h2>
            <Badge code={s.status}/>
          </header>
          <dl>
            <dt>客户端</dt><dd>{clientSubtitle(data, client)}</dd>
            <dt>守护 PID</dt><dd>{s.supervisor_pid ?? '—'}</dd>
            <dt>最近心跳</dt><dd>{time(s.updated_at)}</dd>
            <dt>实际状态</dt><dd>{s.status}</dd>
            <dt>恢复尝试</dt><dd>{count(s.restart_attempts)} 次</dd>
          </dl>
          {s.experimental && <p>处于实验采证模式，不能作为正式验收。</p>}
          {s.recovery_error && <p>恢复异常　{s.recovery_error}
            {s.retry_in_seconds > 0 && `（${count(s.retry_in_seconds)} 秒后重试）`}</p>}
          {keys.map(key => {
            const check = s[key]
            if (!check) return null
            const Icon = check.ready ? CheckCircle2 : CircleDashed
            return <div className={'check ' + (key === focus ? 'highlight' : '')} key={key}>
              <Icon className={check.ready ? 'good' : 'neutral'} size={20} aria-hidden="true"/>
              <div><h3>{checks[key]}</h3>
                {check.reason && check.reason !== '已验收' && <div>
                  {Object.hasOwn(reasons, check.reason) ? reasons[check.reason] : check.reason}
                </div>}
              </div>
              <strong className={check.ready ? 'good' : 'neutral'}>{check.ready ? '已验收' : '未确认'}</strong>
            </div>
          })}
        </section>
      })}
    </div>
    {focus && <a className="action" href="#overview">返回防护总览</a>}
  </>
}

export function History({items}: {items: Change[]}) {
  return <section className="surface history">
    <header><h2>本次会话</h2><span>记录首次读取和后续状态变化，最多保留 100 条。重新加载页面后清空。</span></header>
    <ol>{items.map(({at, subject, before, after}, i) =>
      <li key={at + subject + i}>
        <time>{time(at)}</time><strong>{subject}</strong>
        <span className="change">{before && <><Badge code={before}/><ArrowRight size={16} aria-label="变为"/></>}
          {after ? <Badge code={after}/> : '已移出列表'}
        </span>
      </li>)}</ol>
  </section>
}

export function Help({close}: {close: () => void}) {
  return <Dialog title="监视说明" close={close}>
    <h3>在本机查看</h3>
    <p>页面只读，每 2 秒读取一次本机守护快照。关闭标签页不会停止守护。暂停刷新后，页面仅保留上一次读取的状态。</p>
    <h3>核对防护范围</h3>
    <p>“守护运行中”仅代表统一守护心跳正常。“部分防护”表示当前无法确认该进程受到完整保护。例如，模型请求已通过检查，但外部工具发送的数据可能绕过检查。请按 PID 打开“详情”查看原因，再到“防护验收”核对各项结果。</p>
    <h3>如何理解统计</h3>
    <p>请求数来自快照所列进程的累计计数，不含工具启动前的判定次数。待确认为请求总量减去放行和拒绝，缺失的计数显示为“—”。进程退出后，汇总可能减少。</p>
    <h3>常用命令</h3>
    <p>在项目根目录打开 PowerShell，按需要运行以下命令。</p>
    <dl className="commands">
      <dt>启动守护</dt><dd><code>.\guard-service.bat</code></dd>
      <dt>查看状态</dt><dd><code>.\guard-service.bat status</code></dd>
      <dt>打开平台</dt><dd><code>.\guard-service.bat watch</code></dd>
      <dt>停止守护</dt><dd><code>.\guard-service.bat stop</code></dd>
    </dl>
  </Dialog>
}
