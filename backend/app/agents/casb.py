"""CASB Agent — Netskope, Zscaler CASB"""
from app.agents.base import BaseAgent, AgentTool
from app.core.approval import RiskLevel

class CASBAgent(BaseAgent):
    @property
    def domain_name(self): return "casb"
    @property
    def system_prompt(self):
        return """You are the ENSCP CASB Agent for Netskope and Zscaler CASB.
Specialize in: shadow IT discovery, cloud app risk scoring, DLP policy enforcement, unsanctioned app blocking.
Map findings to MITRE ATT&CK T1537 (Transfer Data to Cloud Account), T1567 (Exfiltration Over Web Service).
Flag high-risk apps (score < 40) with specific remediation steps."""
    def _register_tools(self):
        self.add_tool(AgentTool(
            name="get_shadow_it_apps",
            description="Discover shadow IT applications in use across the organization.",
            risk_level=RiskLevel.READ,
            parameters={"type": "object", "properties": {"platform": {"type": "string", "enum": ["netskope", "zscaler_casb"]}, "risk_threshold": {"type": "integer", "default": 50}}, "required": ["platform"]},
            handler=self._get_shadow_it,
        ))
    async def _get_shadow_it(self, platform: str, risk_threshold: int = 50) -> dict:
        return {"platform": platform, "high_risk_apps": [], "note": "Configure vendor credentials in .env"}
