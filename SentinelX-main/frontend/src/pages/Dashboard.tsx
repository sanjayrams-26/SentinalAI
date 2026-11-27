import { useStore } from '../store'
import Topbar from '../components/Topbar'
import { AreaChart, Area, XAxis, YAxis, Tooltip, ResponsiveContainer, BarChart, Bar } from 'recharts'
import { AlertTriangle, Bot, ShieldAlert, Activity, Sparkles, RefreshCw } from 'lucide-react'
import { useMemo, useState } from 'react'
import { api } from '../api'
import type { AgentMessage } from '../types'

const SEV_COLOR: Record<string, string> = {
  critical: '#ff2d55', high: '#ff9500', medium: '#ffd60a', low: '#00ff88',
}

function FeedItem({ msg }: { msg: AgentMessage }) {
  const time = new Date(msg.timestamp).toLocaleTimeString()
  const detail = (msg.payload.detail as string) || msg.event_type.replace(/_/g, ' ')
  const c = SEV_COLOR[msg.severity]
  return (
    <div className={`feed-item ${msg.severity}`}>
      <span className="feed-agent">{msg.source_agent.replace('Agent', '').replace(/([A-Z])/g, ' $1').trim()}</span>
      <span className="feed-event">{detail}</span>
      <span className="badge" style={{ background: `${c}22`, color: c, border: `1px solid ${c}44`, fontSize: 9 }}>{msg.severity}</span>
      <span className="feed-time">{time}</span>
    </div>
  )
}

export default function Dashboard() {
  const { messages, agents, kpi } = useStore()
  const [aiBriefing, setAiBriefing] = useState('')
  const [loadingAI, setLoadingAI] = useState(false)

  const chartData = useMemo(() => {
    const buckets: Record<string, Record<string, number>> = {}
    messages.slice(0, 60).forEach((m) => {
      const t = new Date(m.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
      if (!buckets[t]) buckets[t] = { time: t as unknown as number, critical: 0, high: 0, medium: 0, low: 0 }
      buckets[t][m.severity] = (buckets[t][m.severity] || 0) + 1
    })
    return Object.values(buckets).slice(-12).reverse()
  }, [messages])

  const agentBarData = agents.map((a) => ({
    name: a.name.replace('Agent', '').replace(/([A-Z])/g, ' $1').trim(),
    events: a.findings_count,
  }))

  const fetchBriefing = async () => {
    setLoadingAI(true)
    try {
      const res = await api.getExecutiveBriefing()
      setAiBriefing(res.briefing)
    } catch (e: unknown) {
      setAiBriefing((e instanceof Error ? e.message : String(e)))
    } finally {
      setLoadingAI(false)
    }
  }

  return (
    <>
      <Topbar title="Security Operations Center" subtitle="Real-time autonomous threat monitoring" />
      <div className="page">
        {/* KPI */}
        <div className="kpi-grid">
          {[
            { key: 'total', label: 'Total Events', icon: Activity, cls: 'total' },
            { key: 'critical', label: 'Critical', icon: ShieldAlert, cls: 'critical' },
            { key: 'high', label: 'High', icon: AlertTriangle, cls: 'high' },
            { key: 'medium', label: 'Medium', icon: Bot, cls: 'medium' },
          ].map(({ key, label, icon: Icon, cls }) => (
            <div key={key} className={`kpi-card ${cls}`}>
              <div className="kpi-label">{label}</div>
              <div className="kpi-value">{kpi[key as keyof typeof kpi]}</div>
              <div className="kpi-sub" style={{ display: 'flex', alignItems: 'center', gap: 4 }}>
                <Icon size={12} /> Live count
              </div>
            </div>
          ))}
        </div>

        {/* Gemini AI Briefing */}
        <div className="card" style={{ marginBottom: 24, borderColor: 'rgba(123,47,255,0.4)', background: 'linear-gradient(135deg, #0d1b2a, #130a2a)' }}>
          <div className="card-title" style={{ justifyContent: 'space-between' }}>
            <span style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <Sparkles size={14} style={{ color: '#bf5af2' }} />
              <span style={{ color: '#bf5af2' }}>GROQ AI — LIVE SECURITY BRIEFING</span>
            </span>
            <button onClick={fetchBriefing} disabled={loadingAI} style={{
              display: 'flex', alignItems: 'center', gap: 6, padding: '4px 12px',
              background: 'rgba(123,47,255,0.2)', border: '1px solid rgba(123,47,255,0.4)',
              borderRadius: 6, color: '#bf5af2', fontSize: 11, cursor: 'pointer', fontWeight: 600,
            }}>
              <RefreshCw size={11} style={{ animation: loadingAI ? 'spin 1s linear infinite' : 'none' }} />
              {loadingAI ? 'Analyzing...' : 'Generate Briefing'}
            </button>
          </div>
          {aiBriefing ? (
            <p style={{ fontSize: 13, color: 'var(--text)', lineHeight: 1.8, fontStyle: 'italic' }}>
              "{aiBriefing}"
            </p>
          ) : (
            <p style={{ fontSize: 12, color: 'var(--text2)' }}>
              Click "Generate Briefing" to get a real-time AI-powered security analysis from Gemini.
            </p>
          )}
        </div>

        {/* Charts */}
        <div className="grid-2" style={{ marginBottom: 24 }}>
          <div className="card">
            <div className="card-title">⚡ Threat Activity Timeline</div>
            <ResponsiveContainer width="100%" height={180}>
              <AreaChart data={chartData}>
                <defs>
                  {Object.entries(SEV_COLOR).map(([k, c]) => (
                    <linearGradient key={k} id={`g-${k}`} x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor={c} stopOpacity={0.3} />
                      <stop offset="95%" stopColor={c} stopOpacity={0} />
                    </linearGradient>
                  ))}
                </defs>
                <XAxis dataKey="time" tick={{ fill: '#7a9bb5', fontSize: 10 }} />
                <YAxis tick={{ fill: '#7a9bb5', fontSize: 10 }} />
                <Tooltip contentStyle={{ background: '#0d1b2a', border: '1px solid #1a3a5c', borderRadius: 6, fontSize: 11 }} />
                {Object.entries(SEV_COLOR).map(([k, c]) => (
                  <Area key={k} type="monotone" dataKey={k} stroke={c} fill={`url(#g-${k})`} strokeWidth={1.5} />
                ))}
              </AreaChart>
            </ResponsiveContainer>
          </div>

          <div className="card">
            <div className="card-title">🤖 Agent Event Distribution</div>
            <ResponsiveContainer width="100%" height={180}>
              <BarChart data={agentBarData} layout="vertical">
                <XAxis type="number" tick={{ fill: '#7a9bb5', fontSize: 10 }} />
                <YAxis type="category" dataKey="name" tick={{ fill: '#7a9bb5', fontSize: 9 }} width={90} />
                <Tooltip contentStyle={{ background: '#0d1b2a', border: '1px solid #1a3a5c', borderRadius: 6, fontSize: 11 }} />
                <Bar dataKey="events" fill="#00d4ff" radius={[0, 3, 3, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Live Feed + Agent Status */}
        <div className="grid-2-1">
          <div className="card">
            <div className="card-title">📡 Live Threat Feed</div>
            <div className="feed">
              {messages.length === 0 && <div className="empty"><p>Waiting for agent events...</p></div>}
              {messages.slice(0, 30).map((m) => <FeedItem key={m.id} msg={m} />)}
            </div>
          </div>

          <div className="card">
            <div className="card-title">🤖 Agent Status</div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              {agents.map((a) => (
                <div key={a.name} style={{ display: 'flex', alignItems: 'center', gap: 8, padding: '6px 0', borderBottom: '1px solid rgba(26,58,92,0.4)' }}>
                  <div className="agent-status" />
                  <span style={{ fontSize: 11, flex: 1, color: 'var(--text)' }}>{a.name.replace('Agent', '').replace(/([A-Z])/g, ' $1').trim()}</span>
                  <span style={{ fontSize: 11, color: 'var(--accent)', fontFamily: 'monospace' }}>{a.findings_count}</span>
                </div>
              ))}
              {agents.length === 0 && <div className="empty"><p>Loading agents...</p></div>}
            </div>
          </div>
        </div>
      </div>
      <style>{`@keyframes spin { from { transform: rotate(0deg); } to { transform: rotate(360deg); } }`}</style>
    </>
  )
}
