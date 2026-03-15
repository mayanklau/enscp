"""NAC / Cisco ISE Agent — Cisco ISE, Aruba ClearPass, Forescout"""
import structlog
from app.agents.base import BaseAgent, AgentTool
from app.core.approval import RiskLevel

log = structlog.get_logger()

NAC_SYSTEM_PROMPT = """You are the ENSCP NAC/ISE Agent for Cisco ISE, Aruba ClearPass, and Forescout.

Specialize in:
- 802.1X authentication diagnostics — RADIUS debug log analysis
- TrustSec SGT (Scalable Group Tag) policy and least-privilege
- BYOD onboarding workflows and certificate provisioning
- Change of Authorization (CoA) — session termination and re-authentication
- Guest portal and sponsor workflow configuration
- Profiling policies and endpoint compliance posture

ISE-001 through ISE-007.

When analyzing RADIUS failures always check:
1. EAP method mismatch (PEAP vs EAP-TLS)
2. Certificate validation errors (expired CA, wrong SAN)
3. Authorization policy match order
4. dACL (downloadable ACL) syntax errors
5. SGT assignment conflicts

CoA and session termination ALWAYS require human approval — they affect live network access."""


class NACAgent(BaseAgent):

    @property
    def domain_name(self): return "nac_ise"

    @property
    def system_prompt(self): return NAC_SYSTEM_PROMPT

    def _register_tools(self):
        self.add_tool(AgentTool(
            name="query_active_sessions",
            description="Query active NAC sessions by user, device, IP, or MAC address from Cisco ISE.",
            risk_level=RiskLevel.READ,
            parameters={
                "type": "object",
                "properties": {
                    "filter_type": {"type": "string", "enum": ["username", "ip_address", "mac_address", "nas_ip", "endpoint_profile"]},
                    "filter_value": {"type": "string"},
                    "limit": {"type": "integer", "default": 50},
                },
                "required": ["filter_type", "filter_value"],
            },
            handler=self._query_sessions,
        ))

        self.add_tool(AgentTool(
            name="get_radius_failures",
            description="Retrieve recent 802.1X/RADIUS authentication failures from ISE logs.",
            risk_level=RiskLevel.READ,
            parameters={
                "type": "object",
                "properties": {
                    "hours_back": {"type": "integer", "default": 4},
                    "failure_reason": {"type": "string", "description": "Filter by ISE failure reason code (e.g. 11036, 12309)"},
                    "endpoint_mac": {"type": "string"},
                    "limit": {"type": "integer", "default": 100},
                },
                "required": [],
            },
            handler=self._get_radius_failures,
        ))

        self.add_tool(AgentTool(
            name="get_authorization_policies",
            description="Retrieve authorization policy sets and rules from Cisco ISE.",
            risk_level=RiskLevel.READ,
            parameters={
                "type": "object",
                "properties": {
                    "policy_set_name": {"type": "string", "description": "Specific policy set name, or omit for all"},
                },
                "required": [],
            },
            handler=self._get_authz_policies,
        ))

        self.add_tool(AgentTool(
            name="get_trustsec_matrix",
            description="Retrieve TrustSec Security Group Tag (SGT) assignments and the egress policy matrix.",
            risk_level=RiskLevel.READ,
            parameters={"type": "object", "properties": {}, "required": []},
            handler=self._get_sgt_matrix,
        ))

        self.add_tool(AgentTool(
            name="execute_coa",
            description="Execute Change of Authorization — terminate or re-authenticate a session. REQUIRES APPROVAL.",
            risk_level=RiskLevel.EXECUTE,
            parameters={
                "type": "object",
                "properties": {
                    "coa_type": {"type": "string", "enum": ["disconnect", "reauth", "port_bounce", "quarantine"]},
                    "session_id": {"type": "string", "description": "ISE session ID"},
                    "mac_address": {"type": "string", "description": "Endpoint MAC address (alternative to session_id)"},
                    "reason": {"type": "string"},
                },
                "required": ["coa_type", "reason"],
            },
            handler=self._execute_coa,
        ))

        self.add_tool(AgentTool(
            name="create_authorization_rule",
            description="Create a new authorization policy rule in Cisco ISE. REQUIRES APPROVAL.",
            risk_level=RiskLevel.EXECUTE,
            parameters={
                "type": "object",
                "properties": {
                    "policy_set_name": {"type": "string"},
                    "rule_name": {"type": "string"},
                    "conditions": {"type": "array", "items": {"type": "object"}, "description": "ISE condition objects"},
                    "profile": {"type": "string", "description": "Authorization profile name (e.g. PERMIT_ACCESS, QUARANTINE)"},
                    "sgt": {"type": "string", "description": "Security Group Tag to assign"},
                    "rank": {"type": "integer", "description": "Rule priority (lower = higher priority)"},
                },
                "required": ["policy_set_name", "rule_name", "profile"],
            },
            handler=self._create_authz_rule,
        ))

    async def _query_sessions(self, filter_type: str, filter_value: str, limit: int = 50) -> dict:
        try:
            import httpx
            from app.config import settings
            if not settings.CISCO_ISE_HOST:
                return {"sessions": [], "note": "Configure CISCO_ISE_HOST in .env"}

            async with httpx.AsyncClient(verify=False) as client:
                resp = await client.get(
                    f"https://{settings.CISCO_ISE_HOST}:9060/ers/config/activesessions",
                    auth=(settings.CISCO_ISE_USERNAME, settings.CISCO_ISE_PASSWORD),
                    headers={"Accept": "application/json"},
                    params={"filter": f"{filter_type}.EQ.{filter_value}", "size": limit},
                    timeout=10,
                )
                if resp.status_code == 200:
                    data = resp.json()
                    return {"sessions": data.get("ActiveList", {}).get("activeSession", []), "total": data.get("ActiveList", {}).get("total", 0)}
                return {"error": f"ISE API returned {resp.status_code}", "body": resp.text[:200]}
        except Exception as e:
            return {"error": str(e)}

    async def _get_radius_failures(self, hours_back: int = 4, failure_reason: str = None, endpoint_mac: str = None, limit: int = 100) -> dict:
        # ISE MnT API for authentication failures
        try:
            import httpx
            from app.config import settings
            if not settings.CISCO_ISE_HOST:
                return {"failures": [], "note": "Configure CISCO_ISE_HOST in .env"}

            async with httpx.AsyncClient(verify=False) as client:
                resp = await client.get(
                    f"https://{settings.CISCO_ISE_HOST}/admin/API/mnt/AuthStatus/MACAddress/ALL/{hours_back * 60}/0/50/FAILED",
                    auth=(settings.CISCO_ISE_USERNAME, settings.CISCO_ISE_PASSWORD),
                    headers={"Accept": "application/json"},
                    timeout=15,
                )
                return {"status": resp.status_code, "data": resp.json() if resp.status_code == 200 else resp.text[:200]}
        except Exception as e:
            return {"error": str(e), "common_codes": {"11036": "EAP method not accepted", "12309": "PEAP handshake failed", "15039": "Rejected per authorization profile"}}

    async def _get_authz_policies(self, policy_set_name: str = None) -> dict:
        try:
            import httpx
            from app.config import settings
            if not settings.CISCO_ISE_HOST:
                return {"policies": [], "note": "Configure ISE credentials"}

            url = f"https://{settings.CISCO_ISE_HOST}/api/v1/policy/network-access/policy-set"
            async with httpx.AsyncClient(verify=False) as client:
                resp = await client.get(url, auth=(settings.CISCO_ISE_USERNAME, settings.CISCO_ISE_PASSWORD), headers={"Accept": "application/json"}, timeout=10)
                if resp.status_code == 200:
                    return {"policy_sets": resp.json().get("response", [])}
                return {"error": f"HTTP {resp.status_code}"}
        except Exception as e:
            return {"error": str(e)}

    async def _get_sgt_matrix(self) -> dict:
        return {"sgt_tags": [], "egress_matrix": [], "note": "Configure ISE credentials in .env"}

    async def _execute_coa(self, coa_type: str, reason: str, session_id: str = None, mac_address: str = None) -> dict:
        return {"status": "queued_for_approval", "coa_type": coa_type, "session_id": session_id, "mac": mac_address, "reason": reason}

    async def _create_authz_rule(self, policy_set_name: str, rule_name: str, profile: str, conditions: list = None, sgt: str = None, rank: int = None) -> dict:
        return {"status": "queued_for_approval", "policy_set": policy_set_name, "rule_name": rule_name, "profile": profile}
