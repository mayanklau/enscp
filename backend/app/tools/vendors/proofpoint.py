"""Proofpoint TAP/TRAP REST API Connector"""
import hmac, hashlib, time
import httpx
import structlog
from app.config import settings

log = structlog.get_logger()


def _headers() -> dict:
    return {}  # Proofpoint TAP uses HTTP Basic Auth


async def get_clicks(time_window: str = "24h", threat_type: str = "all") -> dict:
    if not settings.PROOFPOINT_PRINCIPAL:
        return {"clicks": [], "note": "Configure PROOFPOINT_PRINCIPAL in .env"}
    endpoint = "clicks/all" if threat_type == "all" else f"clicks/{threat_type}"
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            resp = await client.get(
                f"{settings.PROOFPOINT_BASE_URL}/v2/siem/{endpoint}",
                auth=(settings.PROOFPOINT_PRINCIPAL, settings.PROOFPOINT_SECRET),
                params={"format": "json", "sinceSeconds": _window_to_seconds(time_window)},
            )
            if resp.status_code == 200:
                data = resp.json()
                return {
                    "clicks_blocked": data.get("clicksBlocked", []),
                    "clicks_permitted": data.get("clicksPermitted", []),
                    "total": len(data.get("clicksBlocked", [])) + len(data.get("clicksPermitted", [])),
                }
            return {"error": f"Proofpoint HTTP {resp.status_code}"}
    except Exception as e:
        return {"error": str(e)}


async def get_quarantine(hours_back: int = 24, sender: str = None) -> dict:
    if not settings.PROOFPOINT_PRINCIPAL:
        return {"messages": [], "note": "Configure PROOFPOINT_PRINCIPAL in .env"}
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            params = {"format": "json", "sinceSeconds": hours_back * 3600}
            if sender:
                params["sender"] = sender
            resp = await client.get(
                f"{settings.PROOFPOINT_BASE_URL}/v2/quarantine/messages",
                auth=(settings.PROOFPOINT_PRINCIPAL, settings.PROOFPOINT_SECRET),
                params=params,
            )
            if resp.status_code == 200:
                return resp.json()
            return {"error": f"Proofpoint HTTP {resp.status_code}"}
    except Exception as e:
        return {"error": str(e)}


def _window_to_seconds(window: str) -> int:
    mapping = {"1h": 3600, "6h": 21600, "24h": 86400, "7d": 604800}
    return mapping.get(window, 86400)
