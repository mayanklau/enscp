import axios from 'axios'

const BASE = import.meta.env.VITE_API_URL || ''

const api = axios.create({ baseURL: `${BASE}/api/v1`, timeout: 90_000 })

export const chatAPI = {
  send: (message, sessionId, history = [], forceDomain = null) =>
    api.post('/chat/', { message, session_id: sessionId, history, force_domain: forceDomain }),

  stream: (message, sessionId, onToken, onDone) => {
    const es = new EventSource(`${BASE}/api/v1/chat/stream?message=${encodeURIComponent(message)}&session_id=${sessionId}`)
    es.onmessage = (e) => {
      if (e.data === '[DONE]') { es.close(); onDone?.() }
      else onToken(e.data)
    }
    es.onerror = () => { es.close(); onDone?.() }
    return () => es.close()
  },
}

export const alertsAPI = {
  list: (params = {}) => api.get('/alerts/', { params }),
  triage: (alertId, userId = 'analyst') => api.post(`/alerts/${alertId}/triage`, { user_id: userId }),
}

export const agentsAPI = {
  list: () => api.get('/agents/'),
  health: (domain) => api.get(`/agents/${domain}/health`),
}

export const complianceAPI = {
  scores: () => api.get('/compliance/scores'),
  frameworks: () => api.get('/compliance/frameworks'),
  report: (framework, domains) => api.post('/compliance/report', null, { params: { framework, domains } }),
}

export const approvalsAPI = {
  listPending: (domain) => api.get('/approvals/', { params: domain ? { agent_domain: domain } : {} }),
  get: (id) => api.get(`/approvals/${id}`),
  approve: (id, approverId, totpToken) => api.post(`/approvals/${id}/approve`, { approver_id: approverId, totp_token: totpToken }),
  reject: (id, rejecterId, reason) => api.post(`/approvals/${id}/reject`, { rejecter_id: rejecterId, reason }),
}

export const auditAPI = {
  query: (params = {}) => api.get('/audit/', { params }),
}

export default api
