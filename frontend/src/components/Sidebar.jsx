import React from 'react'
import { useQuery } from '@tanstack/react-query'
import { agentsAPI, alertsAPI } from '../api/index.js'

const NAV = [
  { id: 'dashboard', icon: '▦', label: 'Dashboard' },
  { id: 'coworker', icon: '◈', label: 'AI Coworker' },
  { id: 'alerts', icon: '◉', label: 'Alert Queue' },
  { id: 'compliance', icon: '◎', label: 'Compliance' },
  { id: 'approvals', icon: '◐', label: 'Approvals' },
]

const s = {
  sidebar: { width: 200, minWidth: 200, borderRight: '0.5px solid var(--color-border-tertiary)', display: 'flex', flexDirection: 'column', background: 'var(--color-bg-primary)', flexShrink: 0 },
  logo: { padding: '11px 12px', borderBottom: '0.5px solid var(--color-border-tertiary)', display: 'flex', alignItems: 'center', gap: 8 },
  logoBadge: { width: 24, height: 24, background: '#E24B4A', borderRadius: 4, display: 'flex', alignItems: 'center', justifyContent: 'center', flexShrink: 0 },
  navBtn: (active) => ({ display: 'flex', alignItems: 'center', gap: 8, padding: '8px 11px', border: 'none', cursor: 'pointer', textAlign: 'left', width: '100%', background: active ? 'var(--color-bg-secondary)' : 'transparent', color: active ? 'var(--color-text-primary)' : 'var(--color-text-secondary)', borderLeft: `2px solid ${active ? '#E24B4A' : 'transparent'}`, fontSize: 12, transition: 'background .1s' }),
  badge: { fontSize: 10, background: '#E24B4A', color: 'white', borderRadius: 10, padding: '1px 5px', fontWeight: 500, marginLeft: 'auto' },
  sectionLabel: { padding: '7px 12px 3px', fontSize: 10, color: 'var(--color-text-tertiary)', letterSpacing: '.08em', fontWeight: 500 },
  agentRow: { display: 'flex', alignItems: 'center', gap: 6, padding: '4px 12px' },
  dot: (ok) => ({ width: 6, height: 6, borderRadius: '50%', background: ok ? '#1D9E75' : '#EF9F27', flexShrink: 0 }),
  footer: { padding: '8px 12px', borderTop: '0.5px solid var(--color-border-tertiary)', fontSize: 10, color: 'var(--color-text-tertiary)' },
}

export default function Sidebar({ activeView, onNavigate }) {
  const { data: agentsData } = useQuery({ queryKey: ['agents'], queryFn: () => agentsAPI.list().then(r => r.data), refetchInterval: 30_000 })
  const { data: alertsData } = useQuery({ queryKey: ['alerts-count'], queryFn: () => alertsAPI.list({ status: 'unreviewed' }).then(r => r.data) })

  const agents = agentsData?.agents || []
  const unreviewedCount = alertsData?.total || 0

  return (
    <div style={s.sidebar}>
      <div style={s.logo}>
        <div style={s.logoBadge}>
          <svg width="14" height="14" viewBox="0 0 14 14" fill="none">
            <path d="M7 1L13 4.5V9.5L7 13L1 9.5V4.5L7 1Z" fill="white" opacity=".9"/>
            <path d="M7 4L10 6V8.5L7 10.5L4 8.5V6L7 4Z" fill="#E24B4A"/>
          </svg>
        </div>
        <div>
          <div style={{ fontWeight: 500, fontSize: 12, letterSpacing: '.05em' }}>ENSCP</div>
          <div style={{ fontSize: 10, color: 'var(--color-text-tertiary)' }}>v1.0 · On-Premises</div>
        </div>
      </div>

      {NAV.map(n => (
        <button key={n.id} style={s.navBtn(activeView === n.id)} onClick={() => onNavigate(n.id)}>
          <span style={{ width: 18, textAlign: 'center', fontSize: 13 }}>{n.icon}</span>
          <span style={{ flex: 1 }}>{n.label}</span>
          {n.id === 'alerts' && unreviewedCount > 0 && <span style={s.badge}>{unreviewedCount}</span>}
        </button>
      ))}

      <div style={{ height: 1, background: 'var(--color-border-tertiary)', margin: '4px 0' }} />
      <div style={s.sectionLabel}>DOMAIN AGENTS</div>

      <div style={{ overflowY: 'auto', flex: 1 }}>
        {agents.length === 0
          ? ['Firewall', 'Email GW', 'Cloud Sec', 'NAC/ISE', 'NDR/IDS', 'SOC L1'].map(n => (
              <div key={n} style={s.agentRow}>
                <div style={s.dot(true)} />
                <span style={{ fontSize: 11, color: 'var(--color-text-secondary)', flex: 1 }}>{n}</span>
                <span style={{ fontSize: 9, color: '#1D9E75', letterSpacing: '.05em' }}>OK</span>
              </div>
            ))
          : agents.map(a => (
              <div key={a.domain} style={s.agentRow}>
                <div style={s.dot(a.status === 'active')} />
                <span style={{ fontSize: 11, color: 'var(--color-text-secondary)', flex: 1, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{a.name}</span>
                <span style={{ fontSize: 9, color: a.status === 'active' ? '#1D9E75' : '#EF9F27', letterSpacing: '.05em' }}>{a.status === 'active' ? 'OK' : 'DEG'}</span>
              </div>
            ))
        }
      </div>

      <div style={s.footer}>MoE Router · Qdrant · vLLM</div>
    </div>
  )
}
