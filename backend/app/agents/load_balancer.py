"""Load Balancer / WAF Agent — F5 BIG-IP, Citrix ADC"""
from app.agents.base import BaseAgent, AgentTool
from app.core.approval import RiskLevel

class LoadBalancerAgent(BaseAgent):
    @property
    def domain_name(self): return "load_balancer"
    @property
    def system_prompt(self):
        return """You are the ENSCP LB/WAF Agent for F5 BIG-IP LTM/ASM and Citrix ADC.
Specialize in: WAF rule analysis, SSL/TLS configuration, OWASP Top 10 protection, DDoS mitigation, iRules.
LB-001 through LB-005. Flag weak TLS < 1.2, expired certificates, missing HSTS as CRITICAL.
Generate iRule code when custom F5 logic is needed."""
    def _register_tools(self):
        self.add_tool(AgentTool(
            name="get_ssl_cert_inventory",
            description="Retrieve SSL/TLS certificate inventory from F5 BIG-IP including expiry dates.",
            risk_level=RiskLevel.READ,
            parameters={"type": "object", "properties": {"platform": {"type": "string", "enum": ["f5", "citrix_adc"]}}, "required": ["platform"]},
            handler=self._get_certs,
        ))
    async def _get_certs(self, platform: str) -> dict:
        return {"platform": platform, "certificates": [], "note": "Configure F5 credentials in .env"}
