import {useCallback, useEffect, useRef, useState} from 'react'
import {changes, type Change, type Snapshot} from './model.ts'

interface View {
  data?: Snapshot
  error?: boolean
  history: Change[]
}

export function useMonitor() {
  const [view, setView] = useState<View>({history: []})
  const [automatic, setAutomatic] = useState(true)
  const [notice, setNotice] = useState('')
  const pending = useRef<AbortController | null>(null)
  const refresh = useCallback(async (manual = false) => {
    if (pending.current) {
      if (!manual) return
      pending.current.abort()
    }
    const controller = new AbortController()
    pending.current = controller
    const timeout = window.setTimeout(() => controller.abort(), 4500)
    if (manual) setNotice('正在刷新…')
    try {
      const response = await fetch('/api/snapshot', {signal: controller.signal, cache: 'no-store'})
      if (!response.ok) throw new Error()
      const data: Snapshot = await response.json()
      if (!data.services?.codex || !data.services?.claude) throw new Error()
      if (pending.current !== controller) return
      setView(last => {
        const delta = changes(last.data, data)
        return {data, history: delta.length ? delta.concat(last.history).slice(0, 100) : last.history}
      })
      if (manual) setNotice('已刷新')
    } catch {
      if (pending.current !== controller) return
      setView(last => ({history: last.history, error: true}))
      setNotice('')
    } finally {
      window.clearTimeout(timeout)
      if (pending.current === controller) pending.current = null
    }
  }, [])
  useEffect(() => {
    if (notice === '已刷新') {
      const id = window.setTimeout(() => setNotice(''), 1400)
      return () => window.clearTimeout(id)
    }
  }, [notice])
  useEffect(() => {
    if (!automatic) return
    const update = () => { if (!document.hidden) void refresh() }
    update()
    const timer = window.setInterval(update, 2000)
    document.addEventListener('visibilitychange', update)
    return () => {
      document.removeEventListener('visibilitychange', update)
      window.clearInterval(timer)
      pending.current?.abort()
      pending.current = null
    }
  }, [automatic, refresh])
  function toggleAutomatic() {
    setNotice('')
    setAutomatic(current => !current)
  }
  return {...view, automatic, toggleAutomatic, notice, refresh: () => refresh(true)}
}
