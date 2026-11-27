import { create } from 'zustand'
import type { AgentMessage, AgentStatus, KpiStats } from '../types'

interface Store {
  messages: AgentMessage[]
  agents: AgentStatus[]
  connected: boolean
  kpi: KpiStats
  addMessage: (msg: AgentMessage) => void
  addHistory: (msgs: AgentMessage[]) => void
  setAgents: (agents: AgentStatus[]) => void
  setConnected: (v: boolean) => void
  setKpi: (kpi: KpiStats) => void
}

export const useStore = create<Store>((set) => ({
  messages: [],
  agents: [],
  connected: false,
  kpi: { total: 0, critical: 0, high: 0, medium: 0, low: 0 },

  addMessage: (msg) =>
    set((s) => {
      const messages = [msg, ...s.messages].slice(0, 300)
      const kpi = { ...s.kpi }
      kpi.total++
      kpi[msg.severity] = (kpi[msg.severity] || 0) + 1
      return { messages, kpi }
    }),

  addHistory: (msgs) =>
    set((s) => {
      const existing = new Set(s.messages.map((m) => m.id))
      const fresh = msgs.filter((m) => !existing.has(m.id))
      const merged = [...fresh, ...s.messages].slice(0, 300)
      const kpi = { total: 0, critical: 0, high: 0, medium: 0, low: 0 }
      merged.forEach((m) => {
        kpi.total++
        kpi[m.severity] = (kpi[m.severity] || 0) + 1
      })
      return { messages: merged, kpi }
    }),

  setAgents: (agents) => set({ agents }),
  setConnected: (connected) => set({ connected }),
  setKpi: (kpi) => set({ kpi }),
}))
