import React, { useState, useEffect, useRef } from 'react'
import ReactMarkdown from 'react-markdown'
import remarkGfm from 'remark-gfm'
import { chatAPI } from '../api/index.js'

const AGENT_COLORS = {
  firewall: '#E24B4A', email_gateway: '#378ADD', proxy_web_gw: '#639922',
  casb: '#5DCAA5', cloud_security: '#7F77DD', load_balancer: '#D85A30',
  nac_ise: '#1D9E75', ndr_ids: '#EF9F27', soc_l1: '#D4537E',
  orchestrator: '#533AB7', system: '#888780',
}

const AGENT_NAMES = {
  firewall: 'Firewall Agent', email_gateway: 'Email GW Agent', proxy_web_gw: 'Proxy/Web GW',
  casb: 'CASB Agent', cloud_security: 'Cloud Security', load_balancer: 'LB/WAF Agent',
  nac_ise: 'NAC/ISE Agent', ndr_ids: 'NDR/IDS Agent', soc_l1: 'SOC L1 Agent',
  orchestrator: 'Multi-Domain Orchestrator', system: 'ENSCP System',
}

function now() { return new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) }

export default function Coworker({ pendingMessage, clearPendingMessage }) {
  const [messages, setMessages] = useState([{
    role: 'assistant', agent: 'system', ts: now(),
    content: '**ENSCP Online.** MoE Router ready — all domain agents active.\n\nAsk me anything about your security environment. I\'ll route your query to the right domain agent automatically.\n\nExamples:\n- `Audit PAN-OS firewall for shadow rules`\n- `Analyze phishing headers from Proofpoint`\n- `Run cross-platform containment for 192.168.1.45`',
  }])
  const [input, setInput] = useState('')
  const [loading, setLoading] = useState(false)
  const [sessionId] = useState(() => crypto.randomUUID())
  const [routerInfo, setRouterInfo] = useState(null)
  const bottomRef = useRef(null)
  const textareaRef = useRef(null)

  useEffect(() => { bottomRef.current?.scrollIntoView({ behavior: 'smooth' }) }, [messages, loading])

  useEffect(() => {
    if (pendingMessage) {
      setInput(pendingMessage)
      clearPendingMessage()
      setTimeout(() => send(pendingMessage), 100)
    }
  }, [pendingMessage])

  const send = async (text) => {
    const msg = (text || input).trim()
    if (!msg || loading) return
    setInput('')

    const history = messages.filter(m => m.role !== 'system').slice(-10).map(m => ({ role: m.role, content: m.content }))
    setMessages(prev => [...prev, { role: 'user', content: msg, ts: now() }])
    setLoading(true)

    try {
      const { data } = await chatAPI.send(msg, sessionId, history)
      setRouterInfo({ domain: data.agent_domain, confidence: data.router_confidence, reasoning: data.router_reasoning })
      setMessages(prev => [...prev, {
        role: 'assistant',
        agent: data.agent_domain,
        content: data.content,
        ts: now(),
        latency: data.latency_ms,
        approval_ids: data.approval_ids,
        rag_sources: data.rag_sources?.filter(Boolean),
        tool_calls: data.tool_calls,
      }])
    } catch (e) {
      const errMsg = e.response?.data?.detail || e.message || 'Connection error'
      setMessages(prev => [...prev, { role: 'assistant', agent: 'system', content: `**Error:** ${errMsg}`, ts: now() }])
    }
    setLoading(false)
  }

  const s = {
    wrap: { flex: 1, display: 'flex', flexDirection: 'column', overflow: 'hidden' },
    topbar: { padding: '8px 16px', borderBottom: '0.5px solid var(--color-border-tertiary)', background: 'var(--color-bg-primary)', display: 'flex', alignItems: 'center', gap: 10 },
    msgs: { flex: 1, overflowY: 'auto', padding: '14px 16px', display: 'flex', flexDirection: 'column', gap: 12 },
    inputWrap: { margin: '0 16px 14px', background: 'var(--color-bg-primary)', border: '0.5px solid var(--color-border-secondary)', borderRadius: 'var(--radius-lg)', padding: '10px 12px', display: 'flex', gap: 8, alignItems: 'flex-end' },
    textarea: { flex: 1, resize: 'none', border: 'none', outline: 'none', background: 'transparent', fontFamily: 'var(--font-sans)', fontSize: 13, color: 'var(--color-text-primary)', minHeight: 38, maxHeight: 120, lineHeight: 1.5 },
    sendBtn: (ready) => ({ padding: '7px 14px', borderRadius: 'var(--radius-md)', border: 'none', fontWeight: 500, fontSize: 12, cursor: ready ? 'pointer' : 'default', background: ready ? '#E24B4A' : 'var(--color-bg-secondary)', color: ready ? 'white' : 'var(--color-text-tertiary)' }),
  }

  return (
    <div style={s.wrap}>
      <div style={s.topbar}>
        <div style={{ flex: 1, fontWeight: 500, fontSize: 13 }}>AI Coworker — ENSCP Domain Agents</div>
        {routerInfo && (
          <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            <div style={{ width: 7, height: 7, borderRadius: '50%', background: AGENT_COLORS[routerInfo.domain] || '#888' }} />
            <span style={{ fontSize: 11, color: 'var(--color-text-secondary)', fontFamily: 'var(--font-mono)' }}>
              {AGENT_NAMES[routerInfo.domain]} · {Math.round(routerInfo.confidence * 100)}% confidence
            </span>
          </div>
        )}
      </div>

      <div style={s.msgs}>
        {messages.map((m, i) => (
          <div key={i} style={{ display: 'flex', flexDirection: 'column', alignItems: m.role === 'user' ? 'flex-end' : 'flex-start', gap: 3 }}>
            {m.role === 'assistant' && (
              <div style={{ display: 'flex', gap: 5, alignItems: 'center', paddingLeft: 3 }}>
                <div style={{ width: 7, height: 7, borderRadius: '50%', background: AGENT_COLORS[m.agent] || '#888' }} />
                <span style={{ fontSize: 10, color: 'var(--color-text-tertiary)', fontFamily: 'var(--font-mono)', textTransform: 'uppercase', letterSpacing: '.05em' }}>
                  {AGENT_NAMES[m.agent] || 'Agent'} · {m.ts}{m.latency ? ` · ${Math.round(m.latency)}ms` : ''}
                </span>
              </div>
            )}
            <div style={{
              maxWidth: '88%', borderRadius: 'var(--radius-lg)', padding: '9px 12px', fontSize: 13, lineHeight: 1.65,
              background: m.role === 'user' ? '#e6f1fb' : 'var(--color-bg-primary)',
              border: m.role === 'user' ? '0.5px solid rgba(24,95,165,0.3)' : '0.5px solid var(--color-border-tertiary)',
              color: m.role === 'user' ? '#185fa5' : 'var(--color-text-primary)',
            }}>
              {m.role === 'user' ? m.content : (
                <ReactMarkdown remarkPlugins={[remarkGfm]}
                  components={{
                    code: ({ inline, children }) => inline
                      ? <code style={{ fontFamily: 'var(--font-mono)', fontSize: 11, background: 'var(--color-bg-secondary)', padding: '1px 4px', borderRadius: 3 }}>{children}</code>
                      : <pre style={{ fontFamily: 'var(--font-mono)', fontSize: 11, background: 'var(--color-bg-secondary)', padding: '8px 10px', borderRadius: 5, overflowX: 'auto', margin: '6px 0', border: '0.5px solid var(--color-border-tertiary)' }}><code>{children}</code></pre>,
                    p: ({ children }) => <p style={{ margin: '4px 0' }}>{children}</p>,
                    ul: ({ children }) => <ul style={{ paddingLeft: 18, margin: '4px 0' }}>{children}</ul>,
                    ol: ({ children }) => <ol style={{ paddingLeft: 18, margin: '4px 0' }}>{children}</ol>,
                    strong: ({ children }) => <strong style={{ fontWeight: 600 }}>{children}</strong>,
                  }}>
                  {m.content}
                </ReactMarkdown>
              )}
              {m.approval_ids?.length > 0 && (
                <div style={{ marginTop: 8, padding: '6px 8px', background: '#faeeda', borderRadius: 5, fontSize: 11, color: '#633806' }}>
                  ⚠ {m.approval_ids.length} change(s) pending approval — review in Approvals tab
                </div>
              )}
              {m.rag_sources?.length > 0 && (
                <div style={{ marginTop: 6, fontSize: 10, color: 'var(--color-text-tertiary)' }}>
                  Sources: {m.rag_sources.slice(0, 3).join(' · ')}
                </div>
              )}
            </div>
          </div>
        ))}

        {loading && (
          <div style={{ display: 'flex', gap: 4, alignItems: 'center', padding: '4px 0' }}>
            {[0, 0.2, 0.4].map((d, i) => (
              <div key={i} style={{ width: 6, height: 6, borderRadius: '50%', background: '#E24B4A', animation: `pulse 1.2s ${d}s ease-in-out infinite` }} />
            ))}
            <span style={{ fontSize: 11, color: 'var(--color-text-tertiary)', marginLeft: 6 }}>Routing to domain agent...</span>
          </div>
        )}
        <div ref={bottomRef} />
      </div>

      <div style={s.inputWrap}>
        <textarea ref={textareaRef} style={s.textarea} value={input} rows={2}
          placeholder="Ask any security question... (Enter to send, Shift+Enter for new line)"
          onChange={e => setInput(e.target.value)}
          onKeyDown={e => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); send() } }} />
        <button style={s.sendBtn(!!input.trim() && !loading)} onClick={() => send()} disabled={!input.trim() || loading}>
          {loading ? '···' : 'Send'}
        </button>
      </div>

      <style>{`@keyframes pulse { 0%,80%,100%{opacity:.2} 40%{opacity:1} }`}</style>
    </div>
  )
}
