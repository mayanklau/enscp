"""Alerts API"""
import uuid
from fastapi import APIRouter, Query
from pydantic import BaseModel
from typing import Optional
from app.core.audit import AuditLogger, AuditEventType

router = APIRouter()


class AlertTriageRequest(BaseModel):
    user_id: Optional[str] = "analyst"


@router.get("/")
async def list_alerts(
    status: Optional[str] = None,
    severity: Optional[str] = None,
    platform: Optional[str] = None,
    limit: int = Query(50, le=200),
    offset: int = 0,
):
    """List security alerts. In production, pulls from SIEM integration."""
    # Demo alerts — replace with SIEM connector in production
    alerts = [
        {"id": "ALT-4421", "severity": "critical", "type": "Lateral Movement Detected", "src": "192.168.1.45", "dst": "DC-PROD-01", "platform": "Darktrace", "agent": "ndr_ids", "time": "2m ago", "status": "unreviewed", "ttps": ["T1021", "T1078"]},
        {"id": "ALT-4420", "severity": "high", "type": "Phishing Email — BEC Pattern", "src": "spoof@paypa1.com", "dst": "finance@corp.com", "platform": "Proofpoint", "agent": "email_gateway", "time": "5m ago", "status": "unreviewed", "ttps": ["T1566.001"]},
        {"id": "ALT-4419", "severity": "high", "type": "Public S3 Bucket Exposure", "src": "s3://corp-data-eu-1", "dst": "0.0.0.0/0", "platform": "AWS Security Hub", "agent": "cloud_security", "time": "12m ago", "status": "triaged", "ttps": ["T1530"]},
        {"id": "ALT-4418", "severity": "medium", "type": "802.1X Auth Failure (×47)", "src": "BYOD-MacBook-7F2A", "dst": "CORP-WLAN-EAST", "platform": "Cisco ISE", "agent": "nac_ise", "time": "18m ago", "status": "triaged", "ttps": []},
        {"id": "ALT-4417", "severity": "medium", "type": "SSL Cert Expiry in 7 Days", "src": "api.corp.com:443", "dst": "F5 VS prod-api-01", "platform": "F5 BIG-IP", "agent": "load_balancer", "time": "45m ago", "status": "assigned", "ttps": []},
        {"id": "ALT-4416", "severity": "low", "type": "Shadow Firewall Rule #847", "src": "DMZ→CORP ANY:ANY", "dst": "Rule overlap", "platform": "Palo Alto PAN-OS", "agent": "firewall", "time": "1h ago", "status": "assigned", "ttps": []},
        {"id": "ALT-4415", "severity": "low", "type": "DMARC Policy: None", "src": "corp-subsidiary.com", "dst": "External", "platform": "Proofpoint", "agent": "email_gateway", "time": "2h ago", "status": "closed", "ttps": []},
    ]
    if status:
        alerts = [a for a in alerts if a["status"] == status]
    if severity:
        alerts = [a for a in alerts if a["severity"] == severity]
    if platform:
        alerts = [a for a in alerts if platform.lower() in a["platform"].lower()]
    return {"total": len(alerts), "alerts": alerts[offset:offset+limit]}


@router.post("/{alert_id}/triage")
async def triage_alert(alert_id: str, req: AlertTriageRequest):
    """Trigger AI triage for a specific alert."""
    from app.api.v1.chat import chat, ChatRequest
    # Construct a triage prompt and route through the chat endpoint
    prompt = f"Triage security alert {alert_id}. Provide: severity assessment, MITRE ATT&CK mapping, containment steps, and escalation recommendation."
    chat_req = ChatRequest(message=prompt, user_id=req.user_id, session_id=str(uuid.uuid4()))
    return await chat(chat_req)
