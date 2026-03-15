import React, { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { alertsAPI } from '../api/index.js'

const SEV = { critical: { bar: '#E24B4A', bg: '#fcebeb', txt: '#a32d2d' }, high: { bar: '#EF9F27', bg: '#faeeda', txt: '#633806' }, medium: { bar: '#378ADD', bg: '#e6f1fb', txt: '#185fa5' }, low: { bar: 'var(--color-border-primary)', bg: 'var(--color-bg-secondary)', txt: 'var(--color-text-secondary)' } }
const STAT_COLORS = { unreviewed: '#E24B4A', triaged: '#EF9F27', assigned: '#378ADD', closed: '#1D9E75' }
const FILTERS = ['all', 'critical', 'high', 'medium', 'low', 'unreviewed', 'triaged', 'closed']

export default function Alerts({ onNavigate }) {
  const [filter, setFilter] = useState('all')
  const qc = useQueryClient()

  const { data } = useQuery({
    queryKey: ['alerts', filter],
    queryFn: () => {
      const params = {}
      if (['critical','high','medium','low'].includes(filter)) params.severity = filter
      if (['unreviewed','triaged','assigned','closed'].includes(filter)) params.status = filter
      return alertsAPI.list(params).then(r => r.data)
    },
    refetchInterval: 15_000,
  })

  const triage = useMutation({
    mutationFn: (alertId) => alertsAPI.triage(alertId).then(r => r.data),
    onSuccess: (result, alertId) => {
      qc.invalidateQueries(['alerts'])
      onNavigate('coworker')
    },
  })

  const alerts = data?.alerts || []

  return (
    <div style={{ flex: 1, display: 'flex', flexDirection: 'column', overflow: 'hidden' }}>
      <div style={{ padding: '8px 16px', borderBottom: '0.5px solid var(--color-border-tertiary)', background: 'var(--color-bg-primary)', fontWeight: 500, fontSize: 13 }}>Alert Queue</div>
      <div style={{ flex: 1, overflowY: 'auto', padding: 14, display: 'flex', flexDirection: 'column', gap: 10 }}>
        <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
          {FILTERS.map(f => (
            <button key={f} onClick={() => setFilter(f)}
              style={{ padding: '4px 9px', borderRadius: 'var(--radius-md)', border: '0.5px solid var(--color-border-secondary)', background: filter === f ? 'var(--color-bg-secondary)' : 'transparent', color: filter === f ? 'var(--color-text-primary)' : 'var(--color-text-secondary)', cursor: 'pointer', fontSize: 11, fontWeight: filter === f ? 500 : 400 }}>
              {f}
            </button>
          ))}
        </div>
        <div style={{ background: 'var(--color-bg-primary)', border: '0.5px solid var(--color-border-tertiary)', borderRadius: 'var(--radius-lg)', overflow: 'hidden' }}>
          <div style={{ display: 'grid', gridTemplateColumns: '60px 65px 1fr 140px 80px 80px', padding: '7px 13px', fontSize: 10, color: 'var(--color-text-tertiary)', letterSpacing: '.06em', fontWeight: 500, borderBottom: '0.5px solid var(--color-border-tertiary)' }}>
            <span>ID</span><span>SEV</span><span>TYPE</span><span>PLATFORM</span><span>STATUS</span><span>ACTION</span>
          </div>
          {alerts.map(a => {
            const sv = SEV[a.severity] || SEV.low
            return (
              <div key={a.id} style={{ display: 'grid', gridTemplateColumns: '60px 65px 1fr 140px 80px 80px', padding: '9px 13px', borderBottom: '0.5px solid var(--color-border-tertiary)', alignItems: 'center' }}
                onMouseEnter={e => e.currentTarget.style.background = 'var(--color-bg-secondary)'}
                onMouseLeave={e => e.currentTarget.style.background = ''}>
                <span style={{ fontSize: 11, fontFamily: 'var(--font-mono)' }}>{a.id}</span>
                <span><span style={{ fontSize: 10, padding: '2px 6px', borderRadius: 4, fontWeight: 500, background: sv.bg, color: sv.txt }}>{a.severity.slice(0,4).toUpperCase()}</span></span>
                <div><div style={{ fontSize: 12, fontWeight: 500, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{a.type}</div><div style={{ fontSize: 10, color: 'var(--color-text-tertiary)' }}>{a.platform} · {a.time}</div></div>
                <span style={{ fontSize: 11, color: 'var(--color-text-secondary)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{a.platform}</span>
                <span style={{ fontSize: 10, color: STAT_COLORS[a.status] || 'var(--color-text-secondary)' }}>{a.status}</span>
                <button onClick={() => triage.mutate(a.id)}
                  style={{ padding: '4px 8px', borderRadius: 'var(--radius-md)', border: `0.5px solid ${sv.bar}`, color: sv.bar, background: 'transparent', cursor: 'pointer', fontSize: 10, fontWeight: 500 }}>
                  Triage ↗
                </button>
              </div>
            )
          })}
          {alerts.length === 0 && <div style={{ padding: '20px 13px', color: 'var(--color-text-tertiary)', fontSize: 12, textAlign: 'center' }}>No alerts matching filter</div>}
        </div>
      </div>
    </div>
  )
}
