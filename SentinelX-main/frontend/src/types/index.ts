export type Severity = 'low' | 'medium' | 'high' | 'critical'

export interface AgentMessage {
  id: string
  source_agent: string
  target_agent: string | null
  event_type: string
  payload: Record<string, unknown>
  severity: Severity
  timestamp: string
}

export interface AgentStatus {
  name: string
  running: boolean
  findings_count: number
}

export interface KpiStats {
  total: number
  critical: number
  high: number
  medium: number
  low: number
}

export interface Incident {
  id: string
  severity: Severity
  event_type: string
  source_agent: string
  detail: string
  timestamp: string
  stage: 'detection' | 'analysis' | 'response' | 'resolved'
  message_id: string
}

export interface ComplianceScore {
  framework: string
  score: number
  checks: number
  status: 'compliant' | 'review' | 'non_compliant'
}

export interface LatestReport {
  risk_score: number
  risk_level: string
  recommendation: string
  total_events: number
  by_severity: Record<string, number>
  timestamp: string | null
}

export interface ThreatStats {
  by_severity: Record<string, number>
  by_agent: Record<string, number>
  by_type: Record<string, number>
  total: number
}
