import { useStore } from '../store'
import Topbar from '../components/Topbar'
import {
  ShieldAlert, Bug, Network, Mail, UserX,
  ScanSearch, Siren, Search, ClipboardCheck, FileBarChart2
} from 'lucide-react'

const AGENT_META: Record<string, { icon: React.ElementType; desc: string; color: string }> = {
  ThreatDetectionAgent:    { icon: ShieldAlert,     desc: 'Detects suspicious IPs, ports, and intrusion patterns in real time.', color: '#ff2d55' },
  MalwareAnalysisAgent:    { icon: Bug,             desc: 'Classifies malicious files by hash, type, and behavior signature.', color: '#ff9500' },
  NetworkMonitoringAgent:  { icon: Network,         desc: 'Monitors traffic anomalies, DDoS spikes, and lateral movement.', color: '#00d4ff' },
  PhishingInvestigationAgent: { icon: Mail,         desc: 'Detects phishing emails, malicious URLs, and credential harvesting.', color: '#ffd60a' },
  InsiderThreatAgent:      { icon: UserX,           desc: 'Identifies risky employee behavior and policy violations.', color: '#ff6b9d' },
  VulnerabilityScannerAgent: { icon: ScanSearch,    desc: 'Finds CVEs, misconfigurations, and outdated software.', color: '#bf5af2' },
  IncidentResponseAgent:   { icon: Siren,           desc: 'Auto-isolates threats and executes remediation playbooks.', color: '#ff3b30' },
  DigitalForensicsAgent:   { icon: Search,          desc: 'Reconstructs attack timelines and identifies threat actors.', color: '#30d158' },
  ComplianceAuditAgent:    { icon: ClipboardCheck,  desc: 'Monitors ISO 27001, GDPR, NIST, and SOC 2 compliance gaps.', color: '#64d2ff' },
  ExecutiveReportAgent:    { icon: FileBarChart2,   desc: 'Generates risk scores and executive security summaries.', color: '#ffd60a' },
}

export default function Agents() {
  const agents = useStore((s) => s.agents)
  const messages = useStore((s) => s.messages)

  return (
    <>
      <Topbar title="AI Agent Workforce" subtitle="10 specialized agents running autonomously" />
      <div className="page">
        <div className="agent-grid" style={{ gridTemplateColumns: 'repeat(2, 1fr)' }}>
          {Object.entries(AGENT_META).map(([name, meta]) => {
            const Icon = meta.icon
            const status = agents.find((a) => a.name === name)
            const lastMsg = messages.find((m) => m.source_agent === name)
            const confidence = status ? Math.min(99, 70 + Math.floor(status.findings_count * 1.5)) : 0

            return (
              <div key={name} className="card" style={{ borderLeft: `3px solid ${meta.color}` }}>
                <div style={{ display: 'flex', alignItems: 'flex-start', gap: 14 }}>
                  <div style={{
                    width: 44, height: 44, borderRadius: 10, flexShrink: 0,
                    background: `${meta.color}18`, border: `1px solid ${meta.color}44`,
                    display: 'flex', alignItems: 'center', justifyContent: 'center', color: meta.color
                  }}>
                    <Icon size={20} />
                  </div>
                  <div style={{ flex: 1, minWidth: 0 }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 4 }}>
                      <span style={{ fontSize: 13, fontWeight: 700, color: 'var(--text)' }}>
                        {name.replace('Agent', '').replace(/([A-Z])/g, ' $1').trim()}
                      </span>
                      <div className="agent-status" />
                      <span style={{ fontSize: 10, color: 'var(--green)', marginLeft: 'auto' }}>ACTIVE</span>
                    </div>
                    <p style={{ fontSize: 11, color: 'var(--text2)', marginBottom: 10, lineHeight: 1.5 }}>{meta.desc}</p>

                    <div style={{ display: 'flex', gap: 16, marginBottom: 8 }}>
                      <div>
                        <div style={{ fontSize: 10, color: 'var(--text2)' }}>Events</div>
                        <div style={{ fontSize: 18, fontWeight: 800, fontFamily: 'monospace', color: meta.color }}>
                          {status?.findings_count ?? 0}
                        </div>
                      </div>
                      <div>
                        <div style={{ fontSize: 10, color: 'var(--text2)' }}>Confidence</div>
                        <div style={{ fontSize: 18, fontWeight: 800, fontFamily: 'monospace', color: 'var(--accent)' }}>
                          {confidence}%
                        </div>
                      </div>
                      <div style={{ flex: 1 }}>
                        <div style={{ fontSize: 10, color: 'var(--text2)', marginBottom: 4 }}>Last Event</div>
                        <div style={{ fontSize: 10, color: 'var(--text)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                          {lastMsg ? lastMsg.event_type.replace(/_/g, ' ') : 'Scanning...'}
                        </div>
                      </div>
                    </div>

                    <div className="progress-bar">
                      <div className="progress-fill" style={{ width: `${confidence}%`, background: `linear-gradient(90deg, ${meta.color}88, ${meta.color})` }} />
                    </div>
                  </div>
                </div>
              </div>
            )
          })}
        </div>
      </div>
    </>
  )
}
