# ENSCP API Reference

Base URL: `http://localhost:8000/api/v1`  
Interactive docs: `http://localhost:8000/docs` (Swagger UI)

---

## Authentication

All endpoints require a Bearer token in production. In development mode, authentication is disabled.

```bash
Authorization: Bearer <jwt-token>
```

---

## Chat

### POST /chat/
Send a query to the AI coworker. The MoE router automatically routes to the correct domain agent.

**Request:**
```json
{
  "message": "Audit PAN-OS firewall for shadow rules",
  "session_id": "optional-uuid-for-conversation-continuity",
  "user_id": "analyst-001",
  "history": [],
  "force_domain": null,
  "stream": false
}
```

**Response:**
```json
{
  "session_id": "abc-123",
  "content": "**[FIREWALL AGENT]** Analyzing PAN-OS ruleset...",
  "agent_domain": "firewall",
  "router_confidence": 0.97,
  "router_reasoning": "Query mentions PAN-OS shadow rules — firewall domain",
  "tool_calls": [
    {
      "tool": "analyze_ruleset_for_issues",
      "args": {"vendor": "panos"},
      "result": {"findings": [...], "critical_count": 2},
      "risk_level": "read"
    }
  ],
  "approval_ids": [],
  "rag_sources": ["PAN-OS 11.x Admin Guide — Security Policy"],
  "latency_ms": 4231.5,
  "mitre_ttps": []
}
```

**Force domain routing** (useful for testing):
```json
{ "message": "...", "force_domain": "firewall" }
```

Valid `force_domain` values: `firewall`, `email_gateway`, `proxy_web_gw`, `casb`, `cloud_security`, `load_balancer`, `nac_ise`, `ndr_ids`, `soc_l1`, `orchestrator`

### POST /chat/stream
Streaming variant. Returns Server-Sent Events.

```javascript
const es = new EventSource('/api/v1/chat/stream?message=...')
es.onmessage = (e) => {
  if (e.data === '[DONE]') return
  process.stdout.write(e.data)
}
```

---

## Alerts

### GET /alerts/
```
GET /alerts/?status=unreviewed&severity=critical&limit=50
```
Returns paginated alert list.

### POST /alerts/{alert_id}/triage
Trigger AI triage for a specific alert. Routes through SOC L1 agent with full enrichment.

---

## Agents

### GET /agents/
Returns all 9 domain agents with status, model, and vendor info.

### GET /agents/{domain}/health
```
GET /agents/firewall/health
→ {"domain": "firewall", "status": "active", "model": "Phi-4 14B", "lora_rank": "r=16"}
```

---

## Approvals

### GET /approvals/
List all pending change approval requests.
```
GET /approvals/?agent_domain=firewall
```

### POST /approvals/{id}/approve
Approve a pending change. EXECUTE-level changes require valid TOTP token.
```json
{
  "approver_id": "security-architect-001",
  "totp_token": "123456"
}
```

### POST /approvals/{id}/reject
```json
{
  "rejecter_id": "security-architect-001",
  "reason": "Destination zone is too broad — needs clarification"
}
```

### GET /approvals/totp/provision
Returns TOTP provisioning URI for authenticator app setup.

---

## Compliance

### GET /compliance/scores
Returns compliance scores per framework (CIS, NIST, PCI-DSS, ISO 27001).

### POST /compliance/report
Generate a compliance evidence report via the orchestrator.
```
POST /compliance/report?framework=PCI-DSS%20v4.0&domains=firewall,email_gateway,cloud_security
```

---

## Audit

### GET /audit/
Query the immutable audit log.
```
GET /audit/?event_type=tool.execute.approved&from_ts=2025-01-01T00:00:00Z&size=100
```

Supported event types:
- `query.received`, `intent.routed`, `agent.invoked`, `agent.response`
- `tool.read`, `tool.write.dryrun`, `tool.execute.requested`
- `tool.execute.approved`, `tool.execute.rejected`, `tool.execute.complete`
- `approval.created`, `approval.granted`, `approval.denied`
- `compliance.report.generated`, `feedback.submitted`

---

## SOAR Integration

ENSCP exposes webhook endpoints for SOAR platforms:

```
POST /api/v1/webhooks/splunk-soar   — Splunk SOAR playbook action
POST /api/v1/webhooks/xsoar         — Palo Alto XSOAR integration
POST /api/v1/webhooks/tines         — Tines webhook action
```

Example Splunk SOAR payload:
```json
{
  "action": "triage_alert",
  "artifact": {
    "cef": {
      "sourceAddress": "192.168.1.45",
      "destinationAddress": "10.0.1.5",
      "deviceVendor": "Darktrace",
      "name": "Lateral Movement Detected"
    }
  }
}
```
