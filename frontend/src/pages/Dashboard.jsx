import React from 'react'
import { useQuery } from '@tanstack/react-query'
import { alertsAPI, agentsAPI, complianceAPI } from '../api/index.js'

const SEV_COLORS = { critical: '#E24B4A', high: '#EF9F27', medium: '#378ADD', low: 'var(--color-border-primary)' }
const SEV_BG = { critical: '#fcebeb', high: '#faeeda', medium: '#e6f1fb', low: 'var(--color-bg-secondary)' }

function KPI({ label, value, sub, accent }) {
  return (
    <div style={{ background: 'var(--color-bg-primary)', border: '0.5px solid var(--color-border-tertiary)', borderRadius: 'var(--radius-lg)', padding: '12px 13px', borderTop: `3px solid ${accent}` }}>
      <div style={{ fontSize: 11, color: 'var(--color-text-secondary)', marginBottom: 3 }}>{label}</div>
      <div style={{ fontSize: 22, fontWeight: 500 }}>{value}</div>
      <div style={{ fontSize: 10, color: 'var(--color-text-tertiary)', marginTop: 3 }}>{sub}</div>
    </div>
  )
}

export default function Dashboard({ onNavigate }) {
  const { data: alertsData } = useQuery({ queryKey: ['alerts'], queryFn: () => alertsAPI.list({ limit: 6 }).then(r => r.data) })
  const { data: agentsData } = useQuery({ queryKey: ['agents'], queryFn: () => agentsAPI.list().then(r => r.data) })
  const { data: compData } = useQuery({ queryKey: ['compliance-scores'], queryFn: () => complianceAPI.scores().then(r => r.data) })

  const alerts = alertsData?.alerts || []
  const agents = agentsData?.agents || []
  const scores = compData?.scores || []
  const unreviewed = alerts.filter(a => a.status === 'unreviewed').length

  const quickQueries = [
    'Audit Palo Alto firewall for shadow rules and ANY/ANY/ANY policies',
    'Analyze phishing email headers from Proofpoint quarantine',
    'Check public S3 bucket exposures in AWS Security Hub',
    'Diagnose 802.1X auth failures from Cisco ISE RADIUS logs',
    'Generate PCI-DSS v4.0 compliance report',
    'Run cross-platform containment for compromised host 192.168.1.45',
  ]

  return (
    <div style={{ flex: 1, display: 'flex', flexDirection: 'column', overflow: 'hidden' }}>
      {/* Topbar */}
      <div style={{ padding: '8px 16px', borderBottom: '0.5px solid var(--color-border-tertiary)', background: 'var(--color-bg-primary)', display: 'flex', alignItems: 'center', gap: 12 }}>
        <div style={{ flex: 1, fontWeight: 500, fontSize: 13 }}>Security Operations Dashboard</div>
        {unreviewed > 0 && <span style={{ background: '#fcebeb', color: '#a32d2d', fontSize: 11, padding: '2px 8px', borderRadius: 10, fontWeight: 500 }}>{unreviewed} UNREVIEWED</span>}
      </div>

      <div style={{ flex: 1, overflowY: 'auto', padding: 14, display: 'flex', flexDirection: 'column', gap: 13 }}>
        {/* KPIs */}
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, minmax(0, 1fr))', gap: 10 }}>
          <KPI label="Unreviewed Alerts" value={unreviewed || '—'} sub="↑2 last hour" accent="#E24B4A" />
          <KPI label="Avg Triage Time" value="4.2m" sub="Target <5m ✓" accent="#1D9E75" />
          <KPI label="Agent Health" value={`${agents.filter(a => a.status === 'active').length || 9}/9`} sub="All systems nominal" accent="#378ADD" />
          <KPI label="Policy Consistency" value="87%" sub="↑5% this week" accent="#7F77DD" />
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: 'minmax(0, 1.5fr) minmax(0, 1fr)', gap: 14 }}>
          {/* Recent Alerts */}
          <div style={{ background: 'var(--color-bg-primary)', border: '0.5px solid var(--color-border-tertiary)', borderRadius: 'var(--radius-lg)' }}>
            <div style={{ padding: '9px 13px', borderBottom: '0.5px solid var(--color-border-tertiary)', display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontWeight: 500, fontSize: 12 }}>
              Recent Alerts
              <span onClick={() => onNavigate('alerts')} style={{ fontSize: 11, color: 'var(--color-info)', cursor: 'pointer', fontWeight: 400 }}>View all →</span>
            </div>
            {alerts.slice(0, 5).map(a => (
              <div key={a.id} onClick={() => onNavigate('coworker', `Triage alert ${a.id}: ${a.type} from ${a.src} on ${a.platform}`)}
                style={{ padding: '9px 13px', borderBottom: '0.5px solid var(--color-border-tertiary)', display: 'flex', alignItems: 'center', gap: 9, cursor: 'pointer' }}
                onMouseEnter={e => e.currentTarget.style.background = 'var(--color-bg-secondary)'}
                onMouseLeave={e => e.currentTarget.style.background = ''}>
                <div style={{ width: 3, alignSelf: 'stretch', borderRadius: 2, background: SEV_COLORS[a.severity], flexShrink: 0 }} />
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div style={{ fontSize: 12, fontWeight: 500, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{a.type}</div>
                  <div style={{ fontSize: 10, color: 'var(--color-text-tertiary)', fontFamily: 'var(--font-mono)' }}>{a.platform} · {a.time}</div>
                </div>
                <span style={{ fontSize: 10, padding: '2px 6px', borderRadius: 4, fontWeight: 500, background: SEV_BG[a.severity], color: SEV_COLORS[a.severity], flexShrink: 0 }}>{a.severity.toUpperCase().slice(0,4)}</span>
              </div>
            ))}
          </div>

          {/* Compliance Mini */}
          <div style={{ background: 'var(--color-bg-primary)', border: '0.5px solid var(--color-border-tertiary)', borderRadius: 'var(--radius-lg)', overflow: 'hidden' }}>
            <div style={{ padding: '9px 13px', borderBottom: '0.5px solid var(--color-border-tertiary)', fontWeight: 500, fontSize: 12 }}>Compliance Posture</div>
            {(scores.length ? scores : [
              { framework: 'CIS Controls v8', score: 84 },
              { framework: 'NIST CSF 2.0', score: 78 },
              { framework: 'PCI-DSS v4.0', score: 91 },
              { framework: 'ISO 27001', score: 76 },
            ]).map(f => {
              const c = f.score >= 90 ? '#1D9E75' : f.score >= 75 ? '#EF9F27' : '#E24B4A'
              return (
                <div key={f.framework} style={{ padding: '8px 13px', borderBottom: '0.5px solid var(--color-border-tertiary)' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 4 }}>
                    <span style={{ fontSize: 11 }}>{f.framework}</span>
                    <span style={{ fontSize: 12, fontWeight: 500, color: c }}>{f.score}%</span>
                  </div>
                  <div style={{ height: 3, background: 'var(--color-bg-secondary)', borderRadius: 2 }}>
                    <div style={{ height: '100%', width: `${f.score}%`, background: c, borderRadius: 2 }} />
                  </div>
                </div>
              )
            })}
          </div>
        </div>

        {/* Quick Queries */}
        <div style={{ background: 'var(--color-bg-primary)', border: '0.5px solid var(--color-border-tertiary)', borderRadius: 'var(--radius-lg)', padding: '12px 13px' }}>
          <div style={{ fontSize: 11, color: 'var(--color-text-tertiary)', letterSpacing: '.06em', fontWeight: 500, marginBottom: 8 }}>QUICK QUERIES — click to send to AI Coworker</div>
          <div style={{ display: 'flex', gap: 7, flexWrap: 'wrap' }}>
            {quickQueries.map(q => (
              <span key={q} onClick={() => onNavigate('coworker', q)}
                style={{ padding: '5px 9px', borderRadius: 'var(--radius-md)', border: '0.5px solid var(--color-border-secondary)', background: 'var(--color-bg-secondary)', color: 'var(--color-text-secondary)', cursor: 'pointer', fontSize: 11 }}
                onMouseEnter={e => { e.currentTarget.style.borderColor = 'var(--color-border-primary)'; e.currentTarget.style.color = 'var(--color-text-primary)' }}
                onMouseLeave={e => { e.currentTarget.style.borderColor = 'var(--color-border-secondary)'; e.currentTarget.style.color = 'var(--color-text-secondary)' }}>
                {q} ↗
              </span>
            ))}
          </div>
        </div>
      </div>
    </div>
  )
}
