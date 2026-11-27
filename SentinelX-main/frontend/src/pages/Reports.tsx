import { useEffect, useState } from 'react'
import Topbar from '../components/Topbar'
import { api } from '../api'
import { Sparkles, RefreshCw } from 'lucide-react'
import { useStore } from '../store'
import type { LatestReport } from '../types'

export default function Reports() {
  const { agents } = useStore()
  const [report, setReport] = useState<LatestReport | null>(null)
  const [briefing, setBriefing] = useState('')
  const [loadingBriefing, setLoadingBriefing] = useState(false)

  useEffect(() => {
    const load = async () => {
      try {
        const r = await api.getLatestReport() as LatestReport
        setReport(r)
      } catch {}
    }
    load()
    const t = setInterval(load, 10000)
    return () => clearInterval(t)
  }, [])

  const fetchBriefing = async () => {
    setLoadingBriefing(true)
    try {
      const res = await api.getExecutiveBriefing()
      setBriefing(res.briefing)
    } catch (e: unknown) {
      setBriefing(e instanceof Error ? e.message : String(e))
    } finally {
      setLoadingBriefing(false)
    }
  }

  const riskColor = !report ? '#7a9bb5'
    : report.risk_score > 75 ? '#ff2d55'
    : report.risk_score > 50 ? '#ff9500'
    : report.risk_score > 25 ? '#ffd60a' : '#00ff88'

  const topAgents = [...agents].sort((a, b) => b.findings_count - a.findings_count).slice(0, 5)
  const now = new Date().toLocaleString()

  return (
    <>
      <Topbar title="Executive Security Report" subtitle="AI-generated risk summary and recommendations" />
      <div className="page">
        <div className="grid-2-1" style={{ marginBottom: 24 }}>
          <div className="card">
            <div className="card-title">📋 Executive Summary</div>
            <div className="report-section">
              <h3>Overview</h3>
              <div className="report-row"><span>Report Generated</span><span>{now}</span></div>
              <div className="report-row"><span>Total Events</span><span style={{ color: 'var(--accent)', fontFamily: 'monospace' }}>{report?.total_events ?? 0}</span></div>
              <div className="report-row"><span>Critical</span><span style={{ color: '#ff2d55', fontFamily: 'monospace' }}>{report?.by_severity?.critical ?? 0}</span></div>
              <div className="report-row"><span>High</span><span style={{ color: '#ff9500', fontFamily: 'monospace' }}>{report?.by_severity?.high ?? 0}</span></div>
              <div className="report-row"><span>Medium</span><span style={{ color: '#ffd60a', fontFamily: 'monospace' }}>{report?.by_severity?.medium ?? 0}</span></div>
              <div className="report-row"><span>Low</span><span style={{ color: '#00ff88', fontFamily: 'monospace' }}>{report?.by_severity?.low ?? 0}</span></div>
              <div className="report-row"><span>Active Agents</span><span style={{ color: 'var(--accent)', fontFamily: 'monospace' }}>{agents.length} / 10</span></div>
            </div>

            <div className="report-section">
              <h3>Top Active Agents</h3>
              {topAgents.map((a) => (
                <div key={a.name} className="report-row">
                  <span>{a.name.replace('Agent', '').replace(/([A-Z])/g, ' $1').trim()}</span>
                  <span style={{ color: 'var(--accent)', fontFamily: 'monospace' }}>{a.findings_count} events</span>
                </div>
              ))}
            </div>

            {/* Gemini AI Briefing */}
            <div className="report-section">
              <h3 style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <Sparkles size={13} style={{ color: '#bf5af2' }} />
                <span style={{ color: '#bf5af2' }}>GROQ AI EXECUTIVE BRIEFING</span>
              </h3>
              <button onClick={fetchBriefing} disabled={loadingBriefing} style={{
                display: 'flex', alignItems: 'center', gap: 6, padding: '6px 14px', marginBottom: 12,
                background: 'rgba(123,47,255,0.2)', border: '1px solid rgba(123,47,255,0.4)',
                borderRadius: 6, color: '#bf5af2', fontSize: 11, cursor: 'pointer', fontWeight: 600,
              }}>
                <RefreshCw size={11} style={{ animation: loadingBriefing ? 'spin 1s linear infinite' : 'none' }} />
                {loadingBriefing ? 'Generating...' : 'Generate AI Briefing'}
              </button>
              {briefing ? (
                <p style={{ fontSize: 13, color: 'var(--text)', lineHeight: 1.8, padding: 12, background: 'var(--bg3)', borderRadius: 6, border: '1px solid rgba(123,47,255,0.2)', fontStyle: 'italic' }}>
                  "{briefing}"
                </p>
              ) : (
                <p style={{ fontSize: 12, color: 'var(--text2)' }}>Click above to generate a Gemini-powered board-level security briefing.</p>
              )}
            </div>
          </div>

          <div className="card" style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center' }}>
            <div className="card-title" style={{ alignSelf: 'flex-start' }}>🎯 Risk Score</div>
            <div className="risk-gauge">
              <div style={{
                width: 160, height: 160, borderRadius: '50%',
                border: `6px solid ${riskColor}`,
                boxShadow: `0 0 40px ${riskColor}44`,
                display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center',
                background: `${riskColor}08`,
              }}>
                <div className="risk-number" style={{ color: riskColor }}>{report?.risk_score ?? 0}</div>
                <div style={{ fontSize: 10, color: 'var(--text2)', letterSpacing: 1 }}>/ 100</div>
              </div>
              <div className="risk-label" style={{ color: riskColor }}>{report?.risk_level ?? 'LOADING'}</div>
              <div style={{ fontSize: 11, color: 'var(--text2)', marginTop: 8, textAlign: 'center' }}>Organization Risk Posture</div>
            </div>

            <div style={{ width: '100%', marginTop: 16 }}>
              {[
                { label: 'Threat Coverage', val: 94 },
                { label: 'Response Rate', val: 87 },
                { label: 'Detection Speed', val: 91 },
              ].map(({ label, val }) => (
                <div key={label} style={{ marginBottom: 10 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11, marginBottom: 4 }}>
                    <span style={{ color: 'var(--text2)' }}>{label}</span>
                    <span style={{ color: 'var(--accent)', fontFamily: 'monospace' }}>{val}%</span>
                  </div>
                  <div className="progress-bar">
                    <div className="progress-fill" style={{ width: `${val}%`, background: 'linear-gradient(90deg, #00d4ff88, #00d4ff)' }} />
                  </div>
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
