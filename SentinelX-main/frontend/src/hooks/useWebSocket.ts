import { useEffect, useRef } from 'react'
import { useStore } from '../store'
import type { AgentMessage } from '../types'

export function useWebSocket() {
  const { addMessage, addHistory, setConnected, setAgents, setKpi } = useStore()
  const wsRef = useRef<WebSocket | null>(null)

  useEffect(() => {
    const connect = () => {
      const ws = new WebSocket(`ws://${location.hostname}:8000/ws`)
      wsRef.current = ws

      ws.onopen = () => setConnected(true)

      ws.onclose = () => {
        setConnected(false)
        setTimeout(connect, 3000)
      }

      ws.onmessage = (e) => {
        const raw = JSON.parse(e.data)
        // history packet sent on connect
        if (raw.type === 'history') {
          addHistory(raw.data as AgentMessage[])
        } else {
          addMessage(raw as AgentMessage)
        }
      }
    }

    connect()

    // poll agents + stats every 3s
    const poll = setInterval(async () => {
      try {
        const [agentsRes, statsRes] = await Promise.all([
          fetch('http://localhost:8000/api/agents'),
          fetch('http://localhost:8000/api/stats'),
        ])
        const agents = await agentsRes.json()
        const stats = await statsRes.json()
        setAgents(agents)
        setKpi({
          total: stats.total,
          critical: stats.critical,
          high: stats.high,
          medium: stats.medium,
          low: stats.low,
        })
      } catch {}
    }, 3000)

    return () => {
      wsRef.current?.close()
      clearInterval(poll)
    }
  }, [])
}
