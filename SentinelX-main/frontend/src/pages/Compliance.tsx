import { useEffect, useState, useMemo } from 'react'
import Topbar from '../components/Topbar'
import { api } from '../api'
import { Sparkles, RefreshCw } from 'lucide-react'
import { RadarChart, Radar, PolarGrid, PolarAngleAxis, ResponsiveContainer, Tooltip } from 'recharts'
import type { ComplianceScore } from '../types'

export default function Compliance() {
  const [scores, setScores] = useState<ComplianceScore[]>([])
  const [violations, setViolations] = useState<unknown[]>([])
  const [advice, setAdvice] = useState<Record<string, string>>({})
  const [loadingAdvice, setLoadingAdvice] = useState<string | null>(null)

  useEffect(() => {
    const load = async () => {
      try {
        const [s, v] = await Promise.all([api.getComplianceScores(), api.getComplianceViolations()])
        setScores(s as ComplianceScore[])
        setViolations(v as unknown[])
      } catch {}
    }
    load()
    const t = setInterval(load, 8000)
    return () => clearInterval(t)
  }, [])

  const radarData = scores.map((s) => ({ subject: s.framework.split(' ')[0], score: s.score }))

  const handleAdvice = async (fw: ComplianceScore) => {
    setLoadingAdvice(fw.framework)
    try {
      const res = await api.getComplianceAdvice(fw.framework, fw.score, violations.length)
      setAdvice((prev) => ({ ...prev, [fw.framework]: res.advice }))
    } catch (e: unknown) {
      setAdvice((prev) => ({ ...prev, [fw.framework]: e instanceof Error ? e.message : String(e) }))
    } finally {
      setLoadingAdvice(null)
    }
  }

  return (
    <>
      <Topbar title="Compliance & Audit" subtitle="ISO 27001 · GDPR · NIST · SOC 2 · PCI-DSS · HIPAA" />
      <div className="page">
        <div className="compliance-grid">
          {scores.map((f) => {
            const color = f.score >= 85 ? '#00ff88' : f.score >= 70 ? '#ffd60a' : '#ff2d55'
            const isLoading = loadingAdvice === f.framework
            return (
              <div key={f.framework} className="compliance-card">
                <div className="compliance-name">{f.framework}</div>
                <div className="compliance-score" style={{ color }}>{f.score}%</div>
                <div className="compliance-sub">{f.checks} checks · {f.status.replace('_', ' ')}</div>
                <div className="progress-bar" style={{ marginTop: 12 }}>
                  <div className="progress-fill" style={{ width: `${f.score}%`, background: `linear-gradient(90deg, ${color}88, ${color})` }} />
                </div>
                <div style={{ marginTop: 8, fontSize: 11, color }}>
                  {f.score >= 85 ? '✓ Compliant' : f.score >= 70 ? '⚠ Needs Review' : '✗ Non-Compliant'}
                </div>
                <button onClick={() => handleAdvice(f)} disabled={isLoading} style={{
                  marginTop: 10, width: '100%', display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 6,
                  padding: '6px', background: 'rgba(123,47,255,0.15)', border: '1px solid rgba(123,47,255,0.3)',
                  borderRadius: 6, color: '#bf5af2', fontSize: 11, cursor: 'pointer',
                }}>
                  {isLoading
                    ? <><RefreshCw size={11} style={{ animation: 'spin 1s linear infinite' }} /> Analyzing...</>
                    : <><Sparkles size={11} /> AI Advice</>}
                </button>
                {advice[f.framework] && (
                  <p style={{ marginTop: 8, fontSize: 11, color: 'var(--text)', lineHeight: 1.6, textAlign: 'left', fontStyle: 'italic' }}>
                    {advice[f.framework]}
                  </p>
                )}
              </div>
            )
          })}
        </div>

        <div className="grid-2">
          <div className="card">
            <div className="card-title">📊 Compliance Radar</div>
            <ResponsiveContainer width="100%" height={240}>
              <RadarChart data={radarData}>
                <PolarGrid stroke="#1a3a5c" />
                <PolarAngleAxis dataKey="subject" tick={{ fill: '#7a9bb5', fontSize: 11 }} />
                <Radar dataKey="score" stroke="#00d4ff" fill="#00d4ff" fillOpacity={0.15} strokeWidth={2} />
                <Tooltip contentStyle={{ background: '#0d1b2a', border: '1px solid #1a3a5c', borderRadius: 6, fontSize: 11 }} />
              </RadarChart>
            </ResponsiveContainer>
          </div>

          <div className="card">
            <div className="card-title">⚠ Compliance Violations ({violations.length})</div>
            <div className="feed" style={{ maxHeight: 240 }}>
              {violations.length === 0 ? (
                <div className="empty"><p>No violations logged yet.</p></div>
              ) : (violations as Array<{ id: string; payload: Record<string, string>; timestamp: string }>).slice(0, 15).map((m, i) => (
                <div key={i} className="feed-item medium">
                  <span className="feed-agent">{m.payload?.violation_id || `VIO-${i}`}</span>
                  <span className="feed-event">{(m.payload?.related_event || '').replace(/_/g, ' ')}</span>
                  <span className="feed-time">{new Date(m.timestamp).toLocaleTimeString()}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
      <style>{`@keyframes spin { from { transform: rotate(0deg); } to { transform: rotate(360deg); } }`}</style>
    </>
  )
}
