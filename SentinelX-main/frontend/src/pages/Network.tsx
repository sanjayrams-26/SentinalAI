import { useStore } from '../store'
import Topbar from '../components/Topbar'
import { useMemo } from 'react'
import {
  LineChart, Line, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid
} from 'recharts'

const SUBNETS = ['10.0.1.0/24', '10.0.2.0/24', '10.0.3.0/24', '192.168.1.0/24', '172.16.0.0/24']

export default function Network() {
  const messages = useStore((s) => s.messages)

  const networkMsgs = messages.filter((m) => m.source_agent === 'NetworkMonitoringAgent')

  const chartData = useMemo(() => {
    return networkMsgs.slice(0, 20).reverse().map((m, i) => ({
      t: i,
      anomaly: Math.floor(Math.random() * 80 + 20),
      traffic: Math.floor(Math.random() * 500 + 100),
    }))
  }, [networkMsgs.length])

  const subnetLoad = useMemo(() =>
    SUBNETS.map((s) => ({ subnet: s, load: Math.floor(Math.random() * 90 + 10) })),
    [networkMsgs.length]
  )

  return (
    <>
      <Topbar title="Network Monitor" subtitle="Real-time traffic analysis and anomaly detection" />
      <div className="page">
        <div className="grid-2" style={{ marginBottom: 24 }}>
          <div className="card">
            <div className="card-title">📈 Anomaly Score Over Time</div>
            <ResponsiveContainer width="100%" height={200}>
              <LineChart data={chartData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1a3a5c" />
                <XAxis dataKey="t" tick={{ fill: '#7a9bb5', fontSize: 10 }} />
                <YAxis tick={{ fill: '#7a9bb5', fontSize: 10 }} />
                <Tooltip contentStyle={{ background: '#0d1b2a', border: '1px solid #1a3a5c', borderRadius: 6, fontSize: 11 }} />
                <Line type="monotone" dataKey="anomaly" stroke="#ff2d55" strokeWidth={2} dot={false} />
                <Line type="monotone" dataKey="traffic" stroke="#00d4ff" strokeWidth={1.5} dot={false} />
              </LineChart>
            </ResponsiveContainer>
          </div>

          <div className="card">
            <div className="card-title">🌐 Subnet Traffic Load</div>
            <div style={{ paddingTop: 8 }}>
              {subnetLoad.map(({ subnet, load }) => {
                const color = load > 75 ? '#ff2d55' : load > 50 ? '#ff9500' : '#00d4ff'
                return (
                  <div key={subnet} className="subnet-row">
                    <span className="subnet-label">{subnet}</span>
                    <div className="subnet-bar">
                      <div className="subnet-fill" style={{ width: `${load}%`, background: color }} />
                    </div>
                    <span className="subnet-val">{load}%</span>
                  </div>
                )
              })}
            </div>
          </div>
        </div>

        <div className="card">
          <div className="card-title">🔍 Network Events ({networkMsgs.length})</div>
          {networkMsgs.length === 0 ? (
            <div className="empty"><p>Waiting for network events...</p></div>
          ) : (
            <table className="data-table">
              <thead>
                <tr><th>Time</th><th>Event</th><th>Detail</th><th>Interface</th><th>Severity</th></tr>
              </thead>
              <tbody>
                {networkMsgs.slice(0, 30).map((m) => {
                  const c = { critical: '#ff2d55', high: '#ff9500', medium: '#ffd60a', low: '#00ff88' }[m.severity]
                  return (
                    <tr key={m.id}>
                      <td style={{ fontFamily: 'monospace', fontSize: 11, color: 'var(--text2)' }}>{new Date(m.timestamp).toLocaleTimeString()}</td>
                      <td style={{ fontFamily: 'monospace', fontSize: 11 }}>{m.event_type.replace(/_/g, ' ')}</td>
                      <td style={{ fontSize: 11, maxWidth: 300, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{m.payload.detail as string}</td>
                      <td style={{ fontFamily: 'monospace', fontSize: 11, color: 'var(--accent)' }}>{m.payload.interface as string}</td>
                      <td><span className="badge" style={{ background: `${c}22`, color: c, border: `1px solid ${c}44` }}>{m.severity}</span></td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          )}
        </div>
      </div>
    </>
  )
}
