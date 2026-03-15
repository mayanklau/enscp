"""Check Point Management API Connector (R81.x)"""
import httpx
import structlog
from app.config import settings

log = structlog.get_logger()

_session_id: str = ""


async def _login() -> str:
    global _session_id
    if _session_id:
        return _session_id
    if not settings.CHECKPOINT_HOST:
        return ""
    try:
        async with httpx.AsyncClient(verify=False, timeout=15) as client:
            resp = await client.post(
                f"https://{settings.CHECKPOINT_HOST}/web_api/login",
                json={"api-key": settings.CHECKPOINT_API_KEY},
                headers={"Content-Type": "application/json"},
            )
            if resp.status_code == 200:
                _session_id = resp.json().get("sid", "")
                return _session_id
    except Exception as e:
        log.error("checkpoint.login.failed", error=str(e))
    return ""


async def get_access_policy(policy_package: str = None) -> dict:
    if not settings.CHECKPOINT_HOST:
        return {"rules": [], "note": "CHECKPOINT_HOST not configured"}
    sid = await _login()
    if not sid:
        return {"error": "Could not authenticate to Check Point management"}
    try:
        async with httpx.AsyncClient(verify=False, timeout=15) as client:
            body = {"limit": 500, "use-object-dictionary": True}
            if policy_package:
                body["package"] = policy_package
            resp = await client.post(
                f"https://{settings.CHECKPOINT_HOST}/web_api/show-access-rulebase",
                headers={"X-chkp-sid": sid, "Content-Type": "application/json"},
                json=body,
            )
            if resp.status_code == 200:
                data = resp.json()
                rules = data.get("rulebase", [])
                return {"rules": rules, "total": data.get("total", len(rules))}
            return {"error": f"Check Point API HTTP {resp.status_code}"}
    except Exception as e:
        return {"error": str(e)}
