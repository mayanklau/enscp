"""
Proxy/Web Gateway Agent — Zscaler ZIA, Symantec WSS
"""
import structlog
from app.agents.base import BaseAgent, AgentTool
from app.core.approval import RiskLevel

log = structlog.get_logger()


class ProxyAgent(BaseAgent):
    @property
    def domain_name(self): return "proxy_web_gw"

    @property
    def system_prompt(self):
        return """You are the ENSCP Proxy/Web Gateway Agent for Zscaler ZIA and Symantec WSS.
Specialize in URL filtering policies, SSL inspection, user authentication, PAC files, and web DLP.
Always map to MITRE ATT&CK T1071 (Application Layer Protocol) when relevant.
Flag SSL inspection bypass lists as high-risk — they create visibility gaps."""

    def _register_tools(self):
        self.add_tool(AgentTool(
            name="get_url_categories",
            description="Retrieve URL category policies from Zscaler ZIA or Symantec WSS.",
            risk_level=RiskLevel.READ,
            parameters={"type": "object", "properties": {"platform": {"type": "string", "enum": ["zscaler_zia", "symantec_wss"]}}, "required": ["platform"]},
            handler=self._get_url_categories,
        ))
        self.add_tool(AgentTool(
            name="get_ssl_bypass_list",
            description="Retrieve SSL inspection bypass list — domains excluded from decryption.",
            risk_level=RiskLevel.READ,
            parameters={"type": "object", "properties": {"platform": {"type": "string", "enum": ["zscaler_zia", "symantec_wss"]}}, "required": ["platform"]},
            handler=self._get_ssl_bypass,
        ))

    async def _get_url_categories(self, platform: str) -> dict:
        return {"platform": platform, "categories": [], "note": "Configure vendor credentials in .env"}

    async def _get_ssl_bypass(self, platform: str) -> dict:
        return {"platform": platform, "bypass_domains": [], "warning": "Review bypass list for C2 domains"}
