"""FortiOS REST API Connector"""
import httpx
import structlog
from app.config import settings

log = structlog.get_logger()


async def get_firewall_policy(vdom: str = "root") -> dict:
    if not settings.FORTIOS_HOST:
        return {"rules": [], "note": "FORTIOS_HOST not configured"}
    try:
        async with httpx.AsyncClient(verify=False, timeout=15) as client:
            resp = await client.get(
                f"https://{settings.FORTIOS_HOST}/api/v2/cmdb/firewall/policy",
                headers={"Authorization": f"Bearer {settings.FORTIOS_API_KEY}"},
                params={"vdom": vdom},
            )
            if resp.status_code == 200:
                rules_raw = resp.json().get("results", [])
                rules = [
                    {
                        "name": r.get("name", ""),
                        "policyid": r.get("policyid"),
                        "action": r.get("action", "deny"),
                        "source": [s.get("name") for s in r.get("srcaddr", [])],
                        "destination": [d.get("name") for d in r.get("dstaddr", [])],
                        "application": [a.get("name") for a in r.get("application", [])],
                        "service": [s.get("name") for s in r.get("service", [])],
                        "logtraffic": r.get("logtraffic", "disable"),
                        "status": r.get("status", "enable"),
                        "utm_status": r.get("utm-status", "disable"),
                        "profile_group": r.get("profile-protocol-options", ""),
                    }
                    for r in rules_raw
                ]
                return {"vdom": vdom, "total_rules": len(rules), "rules": rules}
            return {"error": f"FortiOS HTTP {resp.status_code}"}
    except Exception as e:
        return {"error": str(e)}
