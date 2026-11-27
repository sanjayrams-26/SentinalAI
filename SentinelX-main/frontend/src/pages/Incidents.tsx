import { useEffect, useState } from 'react'
import Topbar from '../components/Topbar'
import { api } from '../api'
import { Sparkles, RefreshCw } from 'lucide-react'
import type { Incident } from '../types'

const STAGE_COLOR = {
  detection: '#ff2d55', analysis: '#ff9500', response: '#ffd60a', resolved: '#00ff88',
}

export default function Incidents() {
  const [incidents, setIncidents] = useState<Incident[]>([])
  const [selected, setSelected] = useState<Incident | null>(null)
  const [narrative, setNarrative] = useState('')
  const [loading, setLoading] = useState(false)

  useEffect(() => {
    const load = async () => {
      try {
        const data = await api.getIncidents() as Incident[]
        setIncidents(data)
      } catch {}
    }
    load()
    const t = setInterval(load, 5000)
    return () => clearInterval(t)
  }, [])

  const stageCounts = incidents.reduce((acc, inc) => {
    acc[inc.stage] = (acc[inc.stage] || 0) + 1
    return acc
  }, {} as Record<string, number>)

  const handleExplain = async (inc: Incident) => {
    setSelected(inc)
    setNarrative('')
    setLoading(true)
    try {
      const res = await api.explainIncident(inc.id, [inc.message_id])
      setNarrative(res.narrative)
    } catch (e: unknown) {
      setNarrative(e instanceof Error ? e.message : String(e))
    } finally {
      setLoading(false)
    }
  }

  return (
    <>
      <Topbar title="Incident Management" subtitle="Active incident lifecycle — AI-powered forensic analysis" />
      <div className="page">
        <div className="kpi-grid" style={{ marginBottom: 24 }}>
          {(['detection', 'analysis', 'response', 'resolved'] as const).map((s) => {
            const c = STAGE_COLOR[s]
            return (
              <div key={s} className="kpi-card" style={{ borderTop: `2px solid ${c}` }}>
                <div className="kpi-label">{s}</div>
                <div className="kpi-value" style={{ color: c }}>{stageCounts[s] || 0}</div>
              </div>
            )
          })}
        </div>

        {/* AI Narrative Panel */}
        {selected && (
          <div className="card" style={{ marginBottom: 24, borderColor: 'rgba(123,47,255,0.4)', background: 'linear-gradient(135deg, #0d1b2a, #130a2a)' }}>
            <div className="card-title" style={{ color: '#bf5af2' }}>
              <Sparkles size={14} /> GROQ AI — INCIDENT FORENSIC NARRATIVE · {selected.id}
              <button onClick={() => setSelected(null)} style={{ marginLeft: 'auto', background: 'none', border: 'none', color: 'var(--text2)', cursor: 'pointer', fontSize: 16 }}>×</button>
            </div>
            {loading ? (
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, color: '#bf5af2', fontSize: 13 }}>
                <RefreshCw size={14} style={{ animation: 'spin 1s linear infinite' }} /> Reconstructing attack timeline...
              </div>
            ) : (
              <p style={{ fontSize: 13, color: 'var(--text)', lineHeight: 1.8 }}>{narrative}</p>
            )}
          </div>
        )}

        <div className="card">
          <div className="card-title">🚨 Active Incidents ({incidents.length})</div>
          {incidents.length === 0 ? (
            <div className="empty"><p>No high/critical incidents yet.</p></div>
          ) : (
            <table className="data-table">
              <thead>
                <tr><th>ID</th><th>Time</th><th>Agent</th><th>Event</th><th>Detail</th><th>Stage</th><th>Severity</th><th>AI</th></tr>
              </thead>
              <tbody>
                {incidents.map((inc) => {
                  const sc = STAGE_COLOR[inc.stage]
                  const svc = inc.severity === 'critical' ? '#ff2d55' : '#ff9500'
                  return (
                    <tr key={inc.id}>
                      <td style={{ fontFamily: 'monospace', fontSize: 11, color: 'var(--accent)' }}>{inc.id}</td>
                      <td style={{ fontFamily: 'monospace', fontSize: 11, color: 'var(--text2)' }}>{new Date(inc.timestamp).toLocaleTimeString()}</td>
                      <td style={{ fontSize: 11 }}>{inc.source_agent.replace('Agent', '').replace(/([A-Z])/g, ' $1').trim()}</td>
                      <td style={{ fontFamily: 'monospace', fontSize: 11, color: 'var(--text2)' }}>{inc.event_type.replace(/_/g, ' ')}</td>
                      <td style={{ fontSize: 11, maxWidth: 220, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{inc.detail || '—'}</td>
                      <td><span className="badge" style={{ background: `${sc}22`, color: sc, border: `1px solid ${sc}44` }}>{inc.stage}</span></td>
                      <td><span className="badge" style={{ background: `${svc}22`, color: svc, border: `1px solid ${svc}44` }}>{inc.severity}</span></td>
                      <td>
                        <button onClick={() => handleExplain(inc)} style={{
                          display: 'flex', alignItems: 'center', gap: 4, padding: '3px 8px',
                          background: 'rgba(123,47,255,0.15)', border: '1px solid rgba(123,47,255,0.3)',
                          borderRadius: 4, color: '#bf5af2', fontSize: 10, cursor: 'pointer',
                        }}>
                          <Sparkles size={10} /> Explain
                        </button>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          )}
        </div>
      </div>
      <style>{`@keyframes spin { from { transform: rotate(0deg); } to { transform: rotate(360deg); } }`}</style>
    </>
  )
}
