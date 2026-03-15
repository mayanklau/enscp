"""NDR/IDS Agent — Darktrace, Vectra AI, Stealthwatch, Snort/Suricata"""
import structlog
from app.agents.base import BaseAgent, AgentTool
from app.core.approval import RiskLevel

log = structlog.get_logger()

NDR_SYSTEM_PROMPT = """You are the ENSCP NDR/IDS Agent for Darktrace, Vectra AI, Cisco Stealthwatch, Snort, and Suricata.

Specialize in:
- Behavioral anomaly analysis — Darktrace AI Analyst alerts, Vectra Cognito detections
- Network traffic analysis — East-West lateral movement, C2 beaconing, data exfiltration
- Snort/Suricata rule generation and tuning
- Stealthwatch flow analysis and host group policy
- MITRE ATT&CK Navigator heat map generation for detected TTPs

When analyzing NDR alerts always:
1. Check if source/dest IPs are internal or external (RFC 1918 vs routable)
2. Identify if movement is North-South (perimeter) or East-West (lateral)
3. Map to MITRE ATT&CK: T1021 (Lateral Movement), T1071 (C2), T1048 (Exfiltration)
4. Assess blast radius — how many hosts could be affected
5. Recommend immediate containment vs. monitor decision

Confidence scoring: use Darktrace anomaly score or Vectra certainty/threat scores when available.
East-West lateral movement to domain controllers is always CRITICAL."""


class NDRAgent(BaseAgent):

    @property
    def domain_name(self): return "ndr_ids"

    @property
    def system_prompt(self): return NDR_SYSTEM_PROMPT

    def _register_tools(self):
        self.add_tool(AgentTool(
            name="get_darktrace_alerts",
            description="Retrieve recent Darktrace AI Analyst alerts with anomaly scores.",
            risk_level=RiskLevel.READ,
            parameters={
                "type": "object",
                "properties": {
                    "hours_back": {"type": "integer", "default": 4},
                    "min_score": {"type": "number", "default": 60.0, "description": "Minimum Darktrace anomaly score (0-100)"},
                    "category": {"type": "string", "enum": ["all", "compliance", "network", "lateral_movement", "exfiltration", "c2"]},
                    "limit": {"type": "integer", "default": 50},
                },
                "required": [],
            },
            handler=self._get_darktrace_alerts,
        ))

        self.add_tool(AgentTool(
            name="get_vectra_detections",
            description="Retrieve Vectra AI detections filtered by certainty and threat scores.",
            risk_level=RiskLevel.READ,
            parameters={
                "type": "object",
                "properties": {
                    "min_certainty": {"type": "integer", "default": 50},
                    "min_threat": {"type": "integer", "default": 50},
                    "detection_type": {"type": "string"},
                    "limit": {"type": "integer", "default": 50},
                },
                "required": [],
            },
            handler=self._get_vectra_detections,
        ))

        self.add_tool(AgentTool(
            name="get_network_flows",
            description="Query Stealthwatch flow data for a specific host or subnet.",
            risk_level=RiskLevel.READ,
            parameters={
                "type": "object",
                "properties": {
                    "subject_ip": {"type": "string"},
                    "peer_ip": {"type": "string"},
                    "protocol": {"type": "string", "enum": ["tcp", "udp", "icmp", "all"], "default": "all"},
                    "hours_back": {"type": "integer", "default": 1},
                    "min_bytes": {"type": "integer", "default": 0},
                },
                "required": ["subject_ip"],
            },
            handler=self._get_flows,
        ))

        self.add_tool(AgentTool(
            name="get_host_behavior_summary",
            description="Get behavioral profile for a host — baseline vs. current anomalies.",
            risk_level=RiskLevel.READ,
            parameters={
                "type": "object",
                "properties": {
                    "platform": {"type": "string", "enum": ["darktrace", "vectra"]},
                    "host_ip": {"type": "string"},
                    "mac_address": {"type": "string"},
                },
                "required": ["platform"],
            },
            handler=self._get_host_summary,
        ))

        self.add_tool(AgentTool(
            name="generate_snort_rule",
            description="Generate a Snort/Suricata IDS rule for a specific threat pattern or IOC.",
            risk_level=RiskLevel.READ,
            parameters={
                "type": "object",
                "properties": {
                    "threat_description": {"type": "string"},
                    "src_ip": {"type": "string"},
                    "dst_port": {"type": "integer"},
                    "payload_pattern": {"type": "string"},
                    "rule_type": {"type": "string", "enum": ["alert", "drop", "reject"], "default": "alert"},
                    "sid": {"type": "integer"},
                },
                "required": ["threat_description", "rule_type"],
            },
            handler=self._generate_snort_rule,
        ))

        self.add_tool(AgentTool(
            name="darktrace_acknowledge_alert",
            description="Acknowledge a Darktrace alert (mark as reviewed). REQUIRES APPROVAL.",
            risk_level=RiskLevel.WRITE,
            parameters={
                "type": "object",
                "properties": {
                    "alert_id": {"type": "integer"},
                    "comment": {"type": "string"},
                    "action": {"type": "string", "enum": ["acknowledge", "false_positive", "escalate"]},
                },
                "required": ["alert_id", "action"],
            },
            handler=self._ack_alert,
        ))

    async def _get_darktrace_alerts(self, hours_back: int = 4, min_score: float = 60.0, category: str = "all", limit: int = 50) -> dict:
        try:
            import httpx
            import hmac
            import hashlib
            import time
            from app.config import settings

            if not settings.DARKTRACE_HOST:
                return {"alerts": [], "note": "Configure DARKTRACE_HOST in .env"}

            ts = str(int(time.time() * 1000))
            path = "/aianalyst/incidentevents"
            sig = hmac.new(
                settings.DARKTRACE_PRIVATE_TOKEN.encode(),
                f"{path}\n{settings.DARKTRACE_PUBLIC_TOKEN}\n{ts}".encode(),
                hashlib.sha1,
            ).hexdigest()

            async with httpx.AsyncClient(verify=False) as client:
                resp = await client.get(
                    f"https://{settings.DARKTRACE_HOST}{path}",
                    headers={
                        "DTAPI-Token": settings.DARKTRACE_PUBLIC_TOKEN,
                        "DTAPI-Date": ts,
                        "DTAPI-Signature": sig,
                    },
                    params={"from": f"-{hours_back}h", "minscore": min_score, "maxresults": limit},
                    timeout=15,
                )
                if resp.status_code == 200:
                    events = resp.json()
                    return {"alerts": events[:limit], "total": len(events)}
                return {"error": f"Darktrace API returned {resp.status_code}"}
        except Exception as e:
            return {"error": str(e)}

    async def _get_vectra_detections(self, min_certainty: int = 50, min_threat: int = 50, detection_type: str = None, limit: int = 50) -> dict:
        try:
            import httpx
            from app.config import settings

            if not settings.VECTRA_HOST:
                return {"detections": [], "note": "Configure VECTRA_HOST in .env"}

            params = {"certainty_gte": min_certainty, "threat_gte": min_threat, "page_size": limit}
            if detection_type:
                params["detection_type"] = detection_type

            async with httpx.AsyncClient(verify=False) as client:
                resp = await client.get(
                    f"https://{settings.VECTRA_HOST}/api/v2.5/detections",
                    headers={"Authorization": f"Token {settings.VECTRA_API_TOKEN}"},
                    params=params,
                    timeout=15,
                )
                if resp.status_code == 200:
                    data = resp.json()
                    return {"detections": data.get("results", []), "count": data.get("count", 0)}
                return {"error": f"Vectra API returned {resp.status_code}"}
        except Exception as e:
            return {"error": str(e)}

    async def _get_flows(self, subject_ip: str, peer_ip: str = None, protocol: str = "all", hours_back: int = 1, min_bytes: int = 0) -> dict:
        return {"subject": subject_ip, "flows": [], "note": "Configure Stealthwatch credentials in .env"}

    async def _get_host_summary(self, platform: str, host_ip: str = None, mac_address: str = None) -> dict:
        return {"platform": platform, "host": host_ip or mac_address, "summary": {}, "note": "Configure vendor credentials"}

    async def _generate_snort_rule(self, threat_description: str, rule_type: str = "alert",
                                    src_ip: str = None, dst_port: int = None,
                                    payload_pattern: str = None, sid: int = None) -> dict:
        # Template-based Snort rule generation
        sid_val = sid or 9000001
        src = src_ip or "any"
        dst_p = str(dst_port) if dst_port else "any"
        content = f'content:"{payload_pattern}"; ' if payload_pattern else ""
        rule = f'{rule_type} tcp {src} any -> $HOME_NET {dst_p} (msg:"ENSCP-GEN {threat_description[:50]}"; {content}sid:{sid_val}; rev:1; classtype:trojan-activity;)'
        return {
            "rule": rule,
            "format": "snort3_compatible",
            "note": "Review before deployment — test in IDS-only mode first",
            "suricata_equivalent": rule,  # Snort3 rules are Suricata-compatible
        }

    async def _ack_alert(self, alert_id: int, action: str, comment: str = None) -> dict:
        return {"status": "queued_for_approval", "alert_id": alert_id, "action": action}
