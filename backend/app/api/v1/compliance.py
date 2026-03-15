"""Compliance report generation API"""
from fastapi import APIRouter, Query
from typing import Optional
from app.api.v1.chat import chat, ChatRequest
import uuid

router = APIRouter()

FRAMEWORKS = ["CIS Controls v8", "NIST CSF 2.0", "PCI-DSS v4.0", "ISO/IEC 27001:2022", "SOC 2 Type II", "NIST SP 800-53 Rev 5"]

@router.get("/frameworks")
async def list_frameworks():
    return {"frameworks": FRAMEWORKS}

@router.post("/report")
async def generate_report(
    framework: str = Query("PCI-DSS v4.0"),
    domains: Optional[str] = Query(None, description="Comma-separated domain list, or 'all'"),
    user_id: str = "analyst",
):
    """Generate a compliance evidence report across security platforms."""
    domain_list = domains.split(",") if domains and domains != "all" else ["firewall", "email_gateway", "cloud_security", "nac_ise"]
    prompt = f"Generate a {framework} compliance evidence report covering these security domains: {', '.join(domain_list)}. For each domain, list applicable controls, current compliance status, and identified gaps."
    req = ChatRequest(message=prompt, user_id=user_id, session_id=str(uuid.uuid4()), force_domain="orchestrator")
    result = await chat(req)
    return {"framework": framework, "domains": domain_list, "report": result.content, "session_id": result.session_id}

@router.get("/scores")
async def get_compliance_scores():
    """Get compliance scores per framework (cached/pre-computed in production)."""
    return {
        "scores": [
            {"framework": "CIS Controls v8", "score": 84, "controls_total": 153, "controls_passing": 129, "gaps": 3},
            {"framework": "NIST CSF 2.0", "score": 78, "controls_total": 108, "controls_passing": 84, "gaps": 5},
            {"framework": "PCI-DSS v4.0", "score": 91, "controls_total": 64, "controls_passing": 58, "gaps": 1},
            {"framework": "ISO/IEC 27001:2022", "score": 76, "controls_total": 93, "controls_passing": 71, "gaps": 4},
        ]
    }
