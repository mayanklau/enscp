"""Audit Log Query API — read-only, immutable records."""
from fastapi import APIRouter, Query
from typing import Optional
from app.core.audit import AuditLogger

router = APIRouter()


@router.get("/")
async def query_audit(
    user_id: Optional[str] = None,
    session_id: Optional[str] = None,
    event_type: Optional[str] = None,
    from_ts: Optional[str] = None,
    to_ts: Optional[str] = None,
    size: int = Query(50, le=500),
    from_: int = Query(0, alias="from"),
):
    """Query the immutable audit log with filters."""
    audit = AuditLogger.get_instance()
    return await audit.query(
        user_id=user_id,
        session_id=session_id,
        event_type=event_type,
        from_ts=from_ts,
        to_ts=to_ts,
        size=size,
        from_=from_,
    )
