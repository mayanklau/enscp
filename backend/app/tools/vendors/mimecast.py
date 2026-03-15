"""Mimecast API Connector"""
import base64, hashlib, hmac, uuid, time
import httpx
import structlog
from app.config import settings

log = structlog.get_logger()


def _mimecast_headers(uri: str, data_to_sign: str) -> dict:
    """Generate Mimecast HMAC authentication headers."""
    request_id = str(uuid.uuid4())
    hdr_date = time.strftime("%a, %d %b %Y %H:%M:%S UTC", time.gmtime())
    data_to_sign_str = f"{hdr_date}:{request_id}:{uri}:{settings.MIMECAST_APP_KEY}"
    hmac_sha1 = hmac.new(
        base64.b64decode(settings.MIMECAST_SECRET_KEY),
        data_to_sign_str.encode("utf-8"),
        hashlib.sha1,
    ).digest()
    signature = base64.b64encode(hmac_sha1).decode()
    return {
        "Authorization": f"MC {settings.MIMECAST_ACCESS_KEY}:{settings.MIMECAST_APP_ID}:{signature}",
        "x-mc-app-id": settings.MIMECAST_APP_ID,
        "x-mc-date": hdr_date,
        "x-mc-req-id": request_id,
        "Content-Type": "application/json",
    }


async def get_held_messages(hours_back: int = 24) -> dict:
    if not settings.MIMECAST_ACCESS_KEY:
        return {"messages": [], "note": "Configure Mimecast credentials in .env"}
    uri = "/api/gateway/get-hold-message-list"
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            resp = await client.post(
                f"{settings.MIMECAST_BASE_URL}{uri}",
                headers=_mimecast_headers(uri, ""),
                json={"data": [{"admin": True}]},
            )
            if resp.status_code == 200:
                return {"messages": resp.json().get("data", []), "total": len(resp.json().get("data", []))}
            return {"error": f"Mimecast HTTP {resp.status_code}"}
    except Exception as e:
        return {"error": str(e)}
