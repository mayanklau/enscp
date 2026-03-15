import React, { useState } from 'react'
import { useQuery, useMutation } from '@tanstack/react-query'
import { complianceAPI, approvalsAPI } from '../api/index.js'

export function Compliance({ onNavigate }) {
  const { data: scoresData } = useQuery({ queryKey: ['compliance-scores'], queryFn: () => complianceAPI.scores().then(r => r.data) })
  const scores = scoresData?.scores || [
    { framework: 'CIS Controls v8', score: 84, controls_total: 153, controls_passing: 129, gaps: 3 },
    { framework: 'NIST CSF 2.0', score: 78, controls_total: 108, controls_passing: 84, gaps: 5 },
    { framework: 'PCI-DSS v4.0', score: 91, controls_total: 64, controls_passing: 58, gaps: 1 },
    { framework: 'ISO/IEC 27001:2022', score: 76, controls_total: 93, controls_passing: 71, gaps: 4 },
  ]
  const evidence = [
    { item: 'Firewall ruleset export (PAN-OS)', status: 'complete', upd: '2h ago' },
    { item: 'Email gateway quarantine policy', status: 'complete', upd: '4h ago' },
    { item: 'NAC authorization policy (ISE)', status: 'pending', upd: 'Never' },
    { item: 'Cloud security posture (AWS SH)', status: 'complete', upd: '30m ago' },
    { item: 'SSL/TLS configuration audit (F5)', status: 'in-progress', upd: 'Running...' },
    { item: 'SIEM log retention verification', status: 'complete', upd: '1d ago' },
  ]
  const statusColor = { complete: '#1D9E75', 'in-progress': '#EF9F27', pending: 'var(--color-border-primary)' }

  return (
    <div style={{ flex: 1, display: 'flex', flexDirection: 'column', overflow: 'hidden' }}>
      <div style={{ padding: '8px 16px', borderBottom: '0.5px solid var(--color-border-tertiary)', background: 'var(--color-bg-primary)', fontWeight: 500, fontSize: 13 }}>Compliance & Audit</div>
      <div style={{ flex: 1, overflowY: 'auto', padding: 14, display: 'flex', flexDirection: 'column', gap: 13 }}>
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, minmax(0,1fr))', gap: 12 }}>
          {scores.map(f => {
            const c = f.score >= 90 ? '#1D9E75' : f.score >= 75 ? '#EF9F27' : '#E24B4A'
            return (
              <div key={f.framework} style={{ background: 'var(--color-bg-primary)', border: '0.5px solid var(--color-border-tertiary)', borderRadius: 'var(--radius-lg)', padding: '13px 15px' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: 8 }}>
                  <div>
                    <div style={{ fontWeight: 500, fontSize: 13 }}>{f.framework}</div>
                    <div style={{ fontSize: 11, color: 'var(--color-text-tertiary)', marginTop: 2 }}>{f.controls_passing}/{f.controls_total} controls passing</div>
                  </div>
                  <div style={{ fontSize: 22, fontWeight: 500, color: c }}>{f.score}%</div>
                </div>
                <div style={{ height: 4, background: 'var(--color-bg-secondary)', borderRadius: 2 }}>
                  <div style={{ height: '100%', width: `${f.score}%`, background: c, borderRadius: 2 }} />
                </div>
                {f.gaps > 0 && <div style={{ marginTop: 6, fontSize: 11, color: '#a32d2d' }}>{f.gaps} critical control gap{f.gaps > 1 ? 's' : ''}</div>}
              </div>
            )
          })}
        </div>
        <div style={{ background: 'var(--color-bg-primary)', border: '0.5px solid var(--color-border-tertiary)', borderRadius: 'var(--radius-lg)', padding: '13px 15px' }}>
          <div style={{ fontWeight: 500, fontSize: 12, marginBottom: 9 }}>Evidence Collection — Continuous Audit</div>
          {evidence.map(e => (
            <div key={e.item} style={{ display: 'flex', alignItems: 'center', gap: 9, padding: '7px 0', borderBottom: '0.5px solid var(--color-border-tertiary)' }}>
              <div style={{ width: 6, height: 6, borderRadius: '50%', background: statusColor[e.status], flexShrink: 0 }} />
              <span style={{ flex: 1, fontSize: 12 }}>{e.item}</span>
              <span style={{ fontSize: 10, color: 'var(--color-text-tertiary)', fontFamily: 'var(--font-mono)' }}>{e.upd}</span>
              <span style={{ fontSize: 10, color: statusColor[e.status], textTransform: 'capitalize' }}>{e.status}</span>
            </div>
          ))}
          <button onClick={() => onNavigate('coworker', 'Generate full PCI-DSS v4.0 compliance evidence package across all network security platforms')}
            style={{ marginTop: 10, padding: '7px 12px', borderRadius: 'var(--radius-md)', border: '0.5px solid var(--color-border-secondary)', background: 'var(--color-bg-secondary)', color: 'var(--color-text-primary)', cursor: 'pointer', fontSize: 12, width: '100%' }}>
            Generate Full Compliance Report ↗
          </button>
        </div>
      </div>
    </div>
  )
}

export default Compliance

export function Approvals() {
  const [totp, setTotp] = useState('')
  const { data, refetch } = useQuery({ queryKey: ['approvals'], queryFn: () => approvalsAPI.listPending().then(r => r.data), refetchInterval: 10_000 })
  const pending = data?.pending || []

  const approve = async (id) => {
    try { await approvalsAPI.approve(id, 'analyst', totp); refetch() }
    catch (e) { alert(e.response?.data?.detail || 'Approval failed') }
  }
  const reject = async (id) => {
    const reason = prompt('Rejection reason:')
    if (reason) { await approvalsAPI.reject(id, 'analyst', reason); refetch() }
  }

  return (
    <div style={{ flex: 1, display: 'flex', flexDirection: 'column', overflow: 'hidden' }}>
      <div style={{ padding: '8px 16px', borderBottom: '0.5px solid var(--color-border-tertiary)', background: 'var(--color-bg-primary)', fontWeight: 500, fontSize: 13 }}>Pending Approvals</div>
      <div style={{ flex: 1, overflowY: 'auto', padding: 14, display: 'flex', flexDirection: 'column', gap: 10 }}>
        {pending.length === 0 ? (
          <div style={{ color: 'var(--color-text-tertiary)', textAlign: 'center', padding: 40, fontSize: 13 }}>No pending approvals</div>
        ) : pending.map(a => (
          <div key={a.approval_id} style={{ background: 'var(--color-bg-primary)', border: '0.5px solid var(--color-border-tertiary)', borderRadius: 'var(--radius-lg)', padding: 14 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 8 }}>
              <div>
                <div style={{ fontWeight: 500, fontSize: 13 }}>{a.tool_name}</div>
                <div style={{ fontSize: 11, color: 'var(--color-text-secondary)', marginTop: 2 }}>{a.agent_domain} · {a.created_at?.slice(11, 16)}</div>
              </div>
              <span style={{ fontSize: 10, padding: '2px 7px', borderRadius: 10, background: '#faeeda', color: '#633806', fontWeight: 500 }}>{a.risk_level?.toUpperCase()}</span>
            </div>
            <div style={{ fontSize: 12, marginBottom: 8 }}>{a.action_description}</div>
            {a.dry_run_output && (
              <pre style={{ fontSize: 10, background: 'var(--color-bg-secondary)', padding: '8px 10px', borderRadius: 5, overflowX: 'auto', marginBottom: 10, border: '0.5px solid var(--color-border-tertiary)', whiteSpace: 'pre-wrap' }}>{a.dry_run_output}</pre>
            )}
            <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
              {a.risk_level === 'execute' && (
                <input value={totp} onChange={e => setTotp(e.target.value)} placeholder="TOTP token"
                  style={{ padding: '5px 8px', borderRadius: 'var(--radius-md)', border: '0.5px solid var(--color-border-secondary)', background: 'var(--color-bg-secondary)', color: 'var(--color-text-primary)', fontSize: 12, width: 120, outline: 'none' }} />
              )}
              <button onClick={() => approve(a.approval_id)} style={{ padding: '5px 12px', borderRadius: 'var(--radius-md)', border: 'none', background: '#1D9E75', color: 'white', cursor: 'pointer', fontSize: 11, fontWeight: 500 }}>Approve</button>
              <button onClick={() => reject(a.approval_id)} style={{ padding: '5px 12px', borderRadius: 'var(--radius-md)', border: '0.5px solid #E24B4A', background: 'transparent', color: '#E24B4A', cursor: 'pointer', fontSize: 11 }}>Reject</button>
            </div>
          </div>
        ))}
      </div>
    </div>
  )
}
