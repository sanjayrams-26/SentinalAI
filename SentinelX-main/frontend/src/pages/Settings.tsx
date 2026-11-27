import Topbar from '../components/Topbar'

const AGENT_CONFIGS = [
  { name: 'Threat Detection', interval: '4–8s', enabled: true },
  { name: 'Malware Analysis', interval: '6–12s', enabled: true },
  { name: 'Network Monitoring', interval: '3–7s', enabled: true },
  { name: 'Phishing Investigation', interval: '5–10s', enabled: true },
  { name: 'Insider Threat', interval: '7–14s', enabled: true },
  { name: 'Vulnerability Scanner', interval: '8–15s', enabled: true },
  { name: 'Incident Response', interval: 'reactive', enabled: true },
  { name: 'Digital Forensics', interval: 'reactive', enabled: true },
  { name: 'Compliance & Audit', interval: '10–20s', enabled: true },
  { name: 'Executive Report', interval: '30s', enabled: true },
]

export default function Settings() {
  return (
    <>
      <Topbar title="Settings" subtitle="Agent configuration and notification thresholds" />
      <div className="page">
        <div className="grid-2">
          <div className="card">
            <div className="card-title">🤖 Agent Configuration</div>
            <table className="data-table">
              <thead>
                <tr><th>Agent</th><th>Scan Interval</th><th>Status</th></tr>
              </thead>
              <tbody>
                {AGENT_CONFIGS.map((a) => (
                  <tr key={a.name}>
                    <td style={{ fontSize: 12 }}>{a.name}</td>
                    <td style={{ fontFamily: 'monospace', fontSize: 11, color: 'var(--accent)' }}>{a.interval}</td>
                    <td>
                      <span className="badge" style={{ background: 'rgba(0,255,136,0.1)', color: '#00ff88', border: '1px solid rgba(0,255,136,0.2)' }}>
                        ACTIVE
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="card">
            <div className="card-title">🔔 Notification Thresholds</div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
              {[
                { label: 'Critical Alert Threshold', value: 1, color: '#ff2d55' },
                { label: 'High Alert Threshold', value: 3, color: '#ff9500' },
                { label: 'Risk Score Alert (>)', value: 75, color: '#ffd60a' },
                { label: 'Max Feed Items', value: 200, color: '#00d4ff' },
              ].map(({ label, value, color }) => (
                <div key={label}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 6 }}>
                    <span style={{ fontSize: 12, color: 'var(--text)' }}>{label}</span>
                    <span style={{ fontSize: 12, fontFamily: 'monospace', color }}>{value}</span>
                  </div>
                  <div className="progress-bar">
                    <div className="progress-fill" style={{ width: `${Math.min(100, value)}%`, background: color }} />
                  </div>
                </div>
              ))}
            </div>

            <div style={{ marginTop: 24 }}>
              <div className="card-title">🌐 Connection</div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                {[
                  { label: 'Backend URL', value: 'http://localhost:8000' },
                  { label: 'WebSocket', value: 'ws://localhost:8000/ws' },
                  { label: 'API Version', value: 'v1.0.0' },
                  { label: 'Platform', value: 'SentinelX AI' },
                ].map(({ label, value }) => (
                  <div key={label} className="report-row">
                    <span style={{ fontSize: 12, color: 'var(--text2)' }}>{label}</span>
                    <span style={{ fontSize: 11, fontFamily: 'monospace', color: 'var(--accent)' }}>{value}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      </div>
    </>
  )
}
