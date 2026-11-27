import { useEffect, useState } from 'react'
import Topbar from '../components/Topbar'
import { api } from '../api'
import { Sparkles, RefreshCw } from 'lucide-react'
import type { AgentMessage } from '../types'
import { useStore } from '../store'

const SEV_COLOR: Record<string, string> = {
  critical: '#ff2d55', high: '#ff9500', medium: '#ffd60a', low: '#00ff88',
}

function Row({ msg, onAnalyze }: { msg: AgentMessage; onAnalyze: (msg: AgentMessage) => void }) {
  const time = new Date(msg.timestamp).toLocaleTimeString()
  const detail = (msg.payload.detail as string) || msg.event_type.replace(/_/g, ' ')
  const c = SEV_COLOR[msg.severity]
  return (
    <tr>
      <td style={{ fontFamily: 'monospace', fontSize: 11, color: 'var(--text2)' }}>{time}</td>
      <td><span style={{ fontSize: 11, color: 'var(--accent)', fontWeight: 600 }}>
        {msg.source_agent.replace('Agent', '').replace(/([A-Z])/g, ' $1').trim()}
      </span></td>
      <td style={{ fontFamily: 'monospace', fontSize: 11, color: 'var(--text2)' }}>{msg.event_type.replace(/_/g, ' ')}</td>
      <td style={{ maxWidth: 280, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', fontSize: 12 }}>{detail}</td>
      <td><span className="badge" style={{ background: `${c}22`, color: c, border: `1px solid ${c}44` }}>{msg.severity}</span></td>
      <td>
        <button onClick={() => onAnalyze(msg)} style={{
          display: 'flex', alignItems: 'center', gap: 4, padding: '3px 8px',
          background: 'rgba(123,47,255,0.15)', border: '1px solid rgba(123,47,255,0.3)',
          borderRadius: 4, color: '#bf5af2', fontSize: 10, cursor: 'pointer',
        }}>
          <Sparkles size={10} /> AI
        </button>
      </td>
    </tr>
  )
}

export default function Threats() {
  const messages = useStore((s) => s.messages)
  const [filter, setFilter] = useState<string>('all')
  const [selected, setSelected] = useState<AgentMessage | null>(null)
  const [analysis, setAnalysis] = useState('')
  const [loading, setLoading] = useState(false)

  const filtered = filter === 'all' ? messages : messages.filter((m) => m.severity === filter)

  const counts = messages.reduce((acc, m) => {
    acc[m.severity] = (acc[m.severity] || 0) + 1
    return acc
  }, {} as Record<string, number>)

  const handleAnalyze = async (msg: AgentMessage) => {
    setSelected(msg)
    setAnalysis('')
    setLoading(true)
    try {
      const res = await api.analyzeThreat({
        event_type: msg.event_type,
        detail: (msg.payload.detail as string) || '',
        severity: msg.severity,
        source_agent: msg.source_agent,
      })
      setAnalysis(res.analysis)
    } catch (e: unknown) {
      setAnalysis(e instanceof Error ? e.message : String(e))
    } finally {
      setLoading(false)
    }
  }

  return (
    <>
      <Topbar title="Threat Intelligence Feed" subtitle="All detected threats — click AI to analyze any event" />
      <div className="page">
        {/* Severity filter + counts */}
        <div className="kpi-grid" style={{ marginBottom: 24 }}>
          {(['critical', 'high', 'medium', 'low'] as const).map((s) => (
            <div key={s} className={`kpi-card ${s}`} onClick={() => setFilter(filter === s ? 'all' : s)}
              style={{ cursor: 'pointer', outline: filter === s ? `2px solid ${SEV_COLOR[s]}` : 'none' }}>
              <div className="kpi-label">{s}</div>
              <div className="kpi-value">{counts[s] || 0}</div>
              <div className="kpi-sub">{filter === s ? '✓ filtered' : 'click to filter'}</div>
            </div>
          ))}
        </div>

        {/* AI Analysis Panel */}
        {selected && (
          <div className="card" style={{ marginBottom: 24, borderColor: 'rgba(123,47,255,0.4)', background: 'linear-gradient(135deg, #0d1b2a, #130a2a)' }}>
            <div className="card-title" style={{ color: '#bf5af2' }}>
              <Sparkles size={14} /> GROQ AI THREAT ANALYSIS
              <button onClick={() => setSelected(null)} style={{ marginLeft: 'auto', background: 'none', border: 'none', color: 'var(--text2)', cursor: 'pointer', fontSize: 16 }}>×</button>
            </div>
            <div style={{ marginBottom: 10, padding: '8px 12px', background: 'var(--bg3)', borderRadius: 6, fontSize: 12 }}>
              <span style={{ color: 'var(--text2)' }}>Event: </span>
              <span style={{ color: 'var(--accent)' }}>{selected.event_type.replace(/_/g, ' ')}</span>
              <span style={{ color: 'var(--text2)', marginLeft: 12 }}>Severity: </span>
              <span style={{ color: SEV_COLOR[selected.severity] }}>{selected.severity.toUpperCase()}</span>
            </div>
            {loading ? (
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, color: '#bf5af2', fontSize: 13 }}>
                <RefreshCw size={14} style={{ animation: 'spin 1s linear infinite' }} /> Gemini is analyzing...
              </div>
            ) : (
              <p style={{ fontSize: 13, color: 'var(--text)', lineHeight: 1.8 }}>{analysis}</p>
            )}
          </div>
        )}

        <div className="card">
          <div className="card-title">
            🔴 Threat Events ({filtered.length})
            {filter !== 'all' && (
              <button onClick={() => setFilter('all')} style={{ marginLeft: 8, padding: '2px 8px', background: 'rgba(255,255,255,0.05)', border: '1px solid var(--border)', borderRadius: 4, color: 'var(--text2)', fontSize: 10, cursor: 'pointer' }}>
                Clear filter
              </button>
            )}
          </div>
          {filtered.length === 0 ? (
            <div className="empty"><p>No threats detected yet. Agents are scanning...</p></div>
          ) : (
            <div style={{ overflowX: 'auto' }}>
              <table className="data-table">
                <thead>
                  <tr><th>Time</th><th>Agent</th><th>Event Type</th><th>Detail</th><th>Severity</th><th>AI</th></tr>
                </thead>
                <tbody>
                  {filtered.map((m) => <Row key={m.id} msg={m} onAnalyze={handleAnalyze} />)}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
      <style>{`@keyframes spin { from { transform: rotate(0deg); } to { transform: rotate(360deg); } }`}</style>
    </>
  )
}
