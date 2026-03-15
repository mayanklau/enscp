"""
Agent Registry — maps domain names to agent classes.
All 9 domain agents + orchestrator.
"""
from app.agents.base import BaseAgent
from app.agents.firewall import FirewallAgent
from app.agents.email_gateway import EmailGatewayAgent

# Lazy imports for remaining agents to avoid circular deps
def _lazy_import_agents():
    from app.agents.proxy import ProxyAgent
    from app.agents.casb import CASBAgent
    from app.agents.cloud import CloudSecurityAgent
    from app.agents.load_balancer import LoadBalancerAgent
    from app.agents.nac import NACAgent
    from app.agents.ndr import NDRAgent
    from app.agents.soc_l1 import SOCL1Agent
    return ProxyAgent, CASBAgent, CloudSecurityAgent, LoadBalancerAgent, NACAgent, NDRAgent, SOCL1Agent

_agent_instances: dict[str, BaseAgent] = {}


def get_agent(domain: str) -> BaseAgent:
    """Get or create agent instance for a domain."""
    if domain not in _agent_instances:
        ProxyAgent, CASBAgent, CloudSecurityAgent, LoadBalancerAgent, NACAgent, NDRAgent, SOCL1Agent = _lazy_import_agents()

        registry = {
            "firewall": FirewallAgent,
            "email_gateway": EmailGatewayAgent,
            "proxy_web_gw": ProxyAgent,
            "casb": CASBAgent,
            "cloud_security": CloudSecurityAgent,
            "load_balancer": LoadBalancerAgent,
            "nac_ise": NACAgent,
            "ndr_ids": NDRAgent,
            "soc_l1": SOCL1Agent,
        }

        agent_class = registry.get(domain, SOCL1Agent)
        _agent_instances[domain] = agent_class()

    return _agent_instances[domain]


AGENT_METADATA = {
    "firewall": {
        "name": "Firewall Agent",
        "model": "Phi-4 14B",
        "lora_rank": "r=16",
        "vendors": ["Palo Alto PAN-OS", "FortiOS", "Check Point", "Cisco FTD"],
        "training_examples": "3,000-5,000",
        "rag_collections": 6,
    },
    "email_gateway": {
        "name": "Email GW Agent",
        "model": "Phi-4 14B",
        "lora_rank": "r=16",
        "vendors": ["Proofpoint", "Mimecast", "Cisco ESA", "EOP"],
        "training_examples": "2,000-3,000",
        "rag_collections": 7,
    },
    "proxy_web_gw": {
        "name": "Proxy/Web GW Agent",
        "model": "Phi-4 14B",
        "lora_rank": "r=8",
        "vendors": ["Zscaler ZIA", "Symantec WSS"],
        "training_examples": "500-700",
        "rag_collections": 5,
    },
    "casb": {
        "name": "CASB Agent",
        "model": "Phi-4 14B",
        "lora_rank": "r=8",
        "vendors": ["Netskope", "Zscaler CASB"],
        "training_examples": "500-700",
        "rag_collections": 4,
    },
    "cloud_security": {
        "name": "Cloud Security Agent",
        "model": "Phi-4 14B",
        "lora_rank": "r=12",
        "vendors": ["AWS Security Hub", "Azure Defender", "GCP SCC"],
        "training_examples": "1,500-2,500",
        "rag_collections": 6,
    },
    "load_balancer": {
        "name": "LB/WAF Agent",
        "model": "Phi-4 14B",
        "lora_rank": "r=8",
        "vendors": ["F5 BIG-IP", "Citrix ADC", "AWS ALB"],
        "training_examples": "500-700",
        "rag_collections": 4,
    },
    "nac_ise": {
        "name": "NAC/ISE Agent",
        "model": "Phi-4 14B",
        "lora_rank": "r=16",
        "vendors": ["Cisco ISE", "Aruba ClearPass", "Forescout"],
        "training_examples": "2,000-3,000",
        "rag_collections": 5,
    },
    "ndr_ids": {
        "name": "NDR/IDS Agent",
        "model": "Phi-4 14B",
        "lora_rank": "r=16",
        "vendors": ["Darktrace", "Vectra AI", "Stealthwatch"],
        "training_examples": "2,000-3,000",
        "rag_collections": 5,
    },
    "soc_l1": {
        "name": "SOC L1 Agent",
        "model": "Phi-4 14B",
        "lora_rank": "r=16",
        "vendors": ["Cross-platform", "SIEM", "VT", "AbuseIPDB"],
        "training_examples": "5,000+",
        "rag_collections": 8,
    },
}
