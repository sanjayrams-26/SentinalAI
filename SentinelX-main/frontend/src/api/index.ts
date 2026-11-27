const BASE = 'http://localhost:8000'

async function get<T>(path: string): Promise<T> {
  try {
    const res = await fetch(`${BASE}${path}`)
    if (!res.ok) {
      const text = await res.text()
      throw new Error(`Server error ${res.status}: ${text.slice(0, 200)}`)
    }
    return res.json()
  } catch (e: unknown) {
    const msg = e instanceof Error ? e.message : String(e)
    if (msg.includes('fetch') || msg.includes('Failed') || msg.includes('NetworkError') || msg.includes('ECONNREFUSED')) {
      throw new Error('Backend is not running. Start it with: uvicorn main:app --reload --port 8000')
    }
    throw e
  }
}

async function post<T>(path: string, body: unknown): Promise<T> {
  try {
    const res = await fetch(`${BASE}${path}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    })
    if (!res.ok) {
      const text = await res.text()
      throw new Error(`Server error ${res.status}: ${text.slice(0, 200)}`)
    }
    return res.json()
  } catch (e: unknown) {
    const msg = e instanceof Error ? e.message : String(e)
    if (msg.includes('fetch') || msg.includes('Failed') || msg.includes('NetworkError') || msg.includes('ECONNREFUSED')) {
      throw new Error('Backend is not running. Start it with: uvicorn main:app --reload --port 8000')
    }
    throw e
  }
}

export const api = {
  // agents
  getAgents: () => get('/api/agents'),
  getAgent: (name: string) => get(`/api/agents/${name}`),

  // threats
  getThreats: (severity?: string) =>
    get(`/api/threats${severity ? `?severity=${severity}` : ''}`),
  getThreatStats: () => get('/api/threats/stats'),

  // incidents
  getIncidents: () => get('/api/incidents'),

  // network
  getNetworkEvents: () => get('/api/network/events'),
  getNetworkStats: () => get('/api/network/stats'),

  // compliance
  getComplianceScores: () => get('/api/compliance/scores'),
  getComplianceViolations: () => get('/api/compliance/violations'),

  // reports
  getStats: () => get('/api/stats'),
  getLatestReport: () => get('/api/reports/latest'),

  // gemini AI
  analyzeThreat: (body: { event_type: string; detail: string; severity: string; source_agent: string }) =>
    post<{ analysis: string }>('/api/ai/analyze-threat', body),

  getExecutiveBriefing: () =>
    get<{ briefing: string; stats: Record<string, unknown> }>('/api/ai/executive-briefing'),

  explainIncident: (incident_id: string, event_ids: string[]) =>
    post<{ narrative: string }>('/api/ai/explain-incident', { incident_id, event_ids }),

  getComplianceAdvice: (framework: string, score: number, violations: number) =>
    post<{ advice: string }>('/api/ai/compliance-advice', { framework, score, violations }),
}
