"""
MoE Intent Router — Phi-3.5 Mini classifier
Routes natural language queries to the correct domain agent.
Target: < 500ms latency, ≥ 95% accuracy.
"""
import json
import time
import structlog
from enum import Enum
from typing import Optional
from openai import AsyncOpenAI

from app.config import settings
from app.core.audit import AuditLogger, AuditEventType

log = structlog.get_logger()


class AgentDomain(str, Enum):
    FIREWALL = "firewall"
    EMAIL_GATEWAY = "email_gateway"
    PROXY_WEB_GW = "proxy_web_gw"
    CASB = "casb"
    CLOUD_SECURITY = "cloud_security"
    LOAD_BALANCER = "load_balancer"
    NAC_ISE = "nac_ise"
    NDR_IDS = "ndr_ids"
    SOC_L1 = "soc_l1"
    ORCHESTRATOR = "orchestrator"  # Multi-domain


ROUTER_SYSTEM_PROMPT = """You are an intent classification router for an enterprise network security platform.
Classify the user's query into exactly ONE domain. Respond with valid JSON only.

Domains:
- firewall: Palo Alto PAN-OS, FortiOS, Check Point, Cisco FTD, firewall rules, NAT, zones, App-ID
- email_gateway: Proofpoint, Mimecast, Cisco ESA, phishing, DMARC/DKIM/SPF, BEC, email headers
- proxy_web_gw: Zscaler ZIA, Symantec WSS, URL filtering, SSL inspection, web policy
- casb: Netskope, Zscaler CASB, shadow IT, cloud app discovery, DLP
- cloud_security: AWS Security Hub, Azure Defender, GCP SCC, IAM, S3 buckets, cloud misconfig
- load_balancer: F5 BIG-IP, Citrix ADC, WAF rules, SSL/TLS, OWASP, DDoS, health checks
- nac_ise: Cisco ISE, Aruba ClearPass, 802.1X, RADIUS, CoA, TrustSec, BYOD, NAC
- ndr_ids: Darktrace, Vectra AI, Stealthwatch, Snort, Suricata, lateral movement, anomaly detection
- soc_l1: General alert triage, IOC enrichment, escalation decisions, cross-platform correlation
- orchestrator: Tasks explicitly requiring multiple platforms simultaneously, blast radius analysis, full containment workflows

Respond ONLY with JSON: {"domain": "<domain>", "confidence": <0.0-1.0>, "reasoning": "<brief>"}"""


class IntentRouter:
    """Lightweight MoE router using Phi-3.5 Mini."""

    def __init__(self):
        self._client: Optional[AsyncOpenAI] = None
        self._audit = AuditLogger.get_instance()

    def _get_client(self) -> AsyncOpenAI:
        if not self._client:
            self._client = AsyncOpenAI(
                base_url=settings.llm_base_url,
                api_key="ollama",  # Ollama doesn't need real key
                timeout=10.0,
            )
        return self._client

    async def route(
        self,
        query: str,
        session_id: str = "",
        user_id: str = "",
    ) -> tuple[AgentDomain, float, str]:
        """
        Route query to the appropriate domain agent.
        Returns (domain, confidence, reasoning).
        """
        start = time.perf_counter()

        try:
            response = await self._get_client().chat.completions.create(
                model=settings.ROUTER_MODEL,
                messages=[
                    {"role": "system", "content": ROUTER_SYSTEM_PROMPT},
                    {"role": "user", "content": query[:1000]},  # Cap input for latency
                ],
                max_tokens=128,
                temperature=0.0,
            )

            raw = response.choices[0].message.content.strip()
            # Strip markdown code fences if present
            if raw.startswith("```"):
                raw = raw.split("```")[1]
                if raw.startswith("json"):
                    raw = raw[4:]
            parsed = json.loads(raw)

            domain = AgentDomain(parsed["domain"])
            confidence = float(parsed.get("confidence", 0.85))
            reasoning = parsed.get("reasoning", "")

        except (json.JSONDecodeError, KeyError, ValueError) as e:
            log.warning("router.parse_error", error=str(e), falling_back="soc_l1")
            domain = AgentDomain.SOC_L1
            confidence = 0.5
            reasoning = "Fallback to SOC L1 due to router parse error"

        latency_ms = (time.perf_counter() - start) * 1000

        log.info(
            "router.decision",
            domain=domain,
            confidence=confidence,
            latency_ms=round(latency_ms, 1),
            session_id=session_id,
        )

        await self._audit.log(
            event_type=AuditEventType.INTENT_ROUTED,
            user_id=user_id,
            session_id=session_id,
            details={
                "query_preview": query[:100],
                "domain": domain.value,
                "confidence": confidence,
                "latency_ms": round(latency_ms, 1),
                "reasoning": reasoning,
            },
        )

        return domain, confidence, reasoning


# Singleton
_router: Optional[IntentRouter] = None


def get_router() -> IntentRouter:
    global _router
    if not _router:
        _router = IntentRouter()
    return _router
