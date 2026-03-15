import React, { useState } from 'react'
import Sidebar from './components/Sidebar.jsx'
import Dashboard from './pages/Dashboard.jsx'
import Coworker from './pages/Coworker.jsx'
import Alerts from './pages/Alerts.jsx'
import Compliance from './pages/Compliance.jsx'
import Approvals from './pages/Approvals.jsx'

const VIEWS = { dashboard: Dashboard, coworker: Coworker, alerts: Alerts, compliance: Compliance, approvals: Approvals }

export default function App() {
  const [view, setView] = useState('dashboard')
  const [pendingMessage, setPendingMessage] = useState(null)

  const navigateTo = (v, msg = null) => {
    setView(v)
    if (msg) setPendingMessage(msg)
  }

  const View = VIEWS[view] || Dashboard
  return (
    <div style={{ display: 'flex', height: '100vh', background: 'var(--color-bg-tertiary)', overflow: 'hidden' }}>
      <Sidebar activeView={view} onNavigate={navigateTo} />
      <View onNavigate={navigateTo} pendingMessage={pendingMessage} clearPendingMessage={() => setPendingMessage(null)} />
    </div>
  )
}
