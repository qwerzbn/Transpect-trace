import {useEffect, useRef, type ReactNode} from 'react'
import {ChevronDown, X} from 'lucide-react'
import {clientName, clients, snapshotClients, status, type Client, type Snapshot} from './model.ts'

export function Badge({code}: {code: string}) {
  const {label, tone} = status(code)
  return <span title={code} className={'badge ' + tone}><i className="dot"/>{label}</span>
}

export function ClientLogo({client}: {client: Client}) {
  if (client === 'codex') return (
    <svg viewBox="0 0 36 36" aria-hidden="true" className="logo">
      <rect x="1" y="1" width="34" height="34" rx="10" fill="#1e2b39"/>
      <path d="m9 12 6.5 6L9 24m9-1h9" fill="none" stroke="#fff" strokeWidth="2.6" strokeLinecap="round" strokeLinejoin="round"/>
    </svg>
  )
  if (client === 'claude') return <svg viewBox="0 0 36 36" aria-hidden="true" className="logo">
    {Array.from({length: 12}, (_, i) =>
      <path key={i} d="m16 18 .4-16 3.4-.5L20 18Z" fill="#d96e46" transform={`rotate(${i * 30 + 8} 18 18)`}/>)}
  </svg>
  if (client === 'pi') return (
    <svg viewBox="0 0 36 36" aria-hidden="true" className="logo">
      <rect x="1" y="1" width="34" height="34" rx="10" fill="#2b5b84"/>
      <path d="M9 12h18M14 12v13M22 12v10c0 2 1 3 3 3" fill="none" stroke="#fff" strokeWidth="2.6" strokeLinecap="round" strokeLinejoin="round"/>
    </svg>
  )
  if (client === 'omp') return (
    <svg viewBox="0 0 36 36" aria-hidden="true" className="logo">
      <rect x="1" y="1" width="34" height="34" rx="10" fill="#0f766e"/>
      <path d="M10 24h5l-2-3a7 7 0 1 1 10 0l-2 3h5" fill="none" stroke="#fff" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round"/>
    </svg>
  )
  if (client === 'antigravity') return (
    <svg viewBox="0 0 36 36" aria-hidden="true" className="logo">
      <rect x="1" y="1" width="34" height="34" rx="10" fill="#4f46e5"/>
      <path d="M18 8 27 26h-4.5L18 16.5 13.5 26H9L18 8Z" fill="#fff"/>
    </svg>
  )
  return (
    <svg viewBox="0 0 36 36" aria-hidden="true" className="logo">
      <rect x="1" y="1" width="34" height="34" rx="10" fill="#475569"/>
      <circle cx="18" cy="18" r="7" fill="none" stroke="#fff" strokeWidth="2.4"/>
      <circle cx="18" cy="18" r="2.2" fill="#fff"/>
    </svg>
  )
}

export function Select({name, label, value, onChange, children}: {
  name: string; label: string; value: string; onChange: (s: string) => void; children: ReactNode
}) {
  return <div className="select">
    <select name={name} aria-label={label} value={value} onChange={e => onChange(e.target.value)}>
      {children}
    </select>
    <ChevronDown size={15} aria-hidden="true"/>
  </div>
}

export function ClientSelect({scope, value, change, data}: {
  scope: string; value: string; change: (s: string) => void; data?: Snapshot
}) {
  const list = data ? snapshotClients(data) : [...clients]
  return <Select name="client" label={scope + '客户端'} value={value} onChange={change}>
    <option value="">全部客户端</option>
    {list.map(c => <option key={c} value={c}>{clientName(data, c)}</option>)}
  </Select>
}

export function Dialog({title, close, children}: {title: string; close: () => void; children: ReactNode}) {
  const ref = useRef<HTMLDialogElement>(null)
  useEffect(() => {
    const el = ref.current!
    el.showModal()
    return () => el.close()
  }, [])
  return <dialog ref={ref} aria-labelledby="dialog-title" onClose={close}
    onClick={e => { if (e.target === e.currentTarget) e.currentTarget.close() }}>
    <div className="dialog-body">
      <header><h2 id="dialog-title">{title}</h2>
        <button className="icon" aria-label="关闭" onClick={() => ref.current?.close()}><X aria-hidden="true" size={20}/></button>
      </header>
      {children}
    </div>
  </dialog>
}
