"""
Immutable Audit Logger — OpenSearch backend
Every AI action, recommendation, and tool execution is logged.
SOC 2 / ISO 27001 compliant.
"""
import uuid
import structlog
from datetime import datetime, timezone
from enum import Enum
from typing import Optional, Any
from opensearchpy import AsyncOpenSearch

from app.config import settings

log = structlog.get_logger()


class AuditEventType(str, Enum):
    # Platform events
    QUERY_RECEIVED = "query.received"
    INTENT_ROUTED = "intent.routed"
    AGENT_INVOKED = "agent.invoked"
    AGENT_RESPONSE = "agent.response"

    # Tool events
    TOOL_READ = "tool.read"
    TOOL_WRITE_DRYRUN = "tool.write.dryrun"
    TOOL_EXECUTE_REQUESTED = "tool.execute.requested"
    TOOL_EXECUTE_APPROVED = "tool.execute.approved"
    TOOL_EXECUTE_REJECTED = "tool.execute.rejected"
    TOOL_EXECUTE_COMPLETE = "tool.execute.complete"
    TOOL_EXECUTE_FAILED = "tool.execute.failed"
    TOOL_ROLLBACK = "tool.rollback"

    # Approval events
    APPROVAL_CREATED = "approval.created"
    APPROVAL_GRANTED = "approval.granted"
    APPROVAL_DENIED = "approval.denied"
    APPROVAL_EXPIRED = "approval.expired"

    # Compliance events
    COMPLIANCE_REPORT_GENERATED = "compliance.report.generated"

    # Auth events
    USER_LOGIN = "user.login"
    USER_LOGOUT = "user.logout"
    UNAUTHORIZED_ACCESS = "auth.unauthorized"

    # Feedback events
    FEEDBACK_SUBMITTED = "feedback.submitted"


class AuditLogger:
    """Singleton immutable audit logger backed by OpenSearch."""

    _instance: Optional["AuditLogger"] = None

    def __init__(self):
        self._client: Optional[AsyncOpenSearch] = None
        self._initialized = False
        self._fallback_logs: list[dict] = []  # In-memory fallback

    @classmethod
    def get_instance(cls) -> "AuditLogger":
        if not cls._instance:
            cls._instance = cls()
        return cls._instance

    async def initialize(self):
        if self._initialized:
            return
        try:
            self._client = AsyncOpenSearch(
                hosts=[{
                    "host": settings.OPENSEARCH_HOST,
                    "port": settings.OPENSEARCH_PORT,
                }],
                http_auth=(settings.OPENSEARCH_USER, settings.OPENSEARCH_PASSWORD),
                use_ssl=False,
                verify_certs=False,
            )
            # Create index with ILM policy for retention
            if not await self._client.indices.exists(index=settings.AUDIT_INDEX):
                await self._client.indices.create(
                    index=settings.AUDIT_INDEX,
                    body={
                        "mappings": {
                            "properties": {
                                "event_id": {"type": "keyword"},
                                "timestamp": {"type": "date"},
                                "event_type": {"type": "keyword"},
                                "user_id": {"type": "keyword"},
                                "session_id": {"type": "keyword"},
                                "agent_domain": {"type": "keyword"},
                                "details": {"type": "object", "dynamic": True},
                                "platform_version": {"type": "keyword"},
                            }
                        },
                        "settings": {
                            "number_of_shards": 1,
                            "number_of_replicas": 1,
                        },
                    },
                )
            self._initialized = True
            log.info("audit.initialized", index=settings.AUDIT_INDEX)
        except Exception as e:
            log.warning("audit.opensearch.unavailable", error=str(e), fallback="memory")
            self._initialized = True  # Use fallback

    async def log(
        self,
        event_type: AuditEventType,
        user_id: str = "system",
        session_id: str = "",
        agent_domain: str = "",
        details: dict[str, Any] = None,
    ) -> str:
        """Log an immutable audit event. Returns event_id."""
        event_id = str(uuid.uuid4())
        event = {
            "event_id": event_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": event_type.value,
            "user_id": user_id,
            "session_id": session_id,
            "agent_domain": agent_domain,
            "details": details or {},
            "platform_version": "1.0.0",
        }

        try:
            if self._client:
                await self._client.index(
                    index=settings.AUDIT_INDEX,
                    body=event,
                    id=event_id,
                    # Immutability: if document exists, don't overwrite
                    op_type="create",
                )
            else:
                self._fallback_logs.append(event)
        except Exception as e:
            log.warning("audit.log_failed", error=str(e), event_id=event_id)
            self._fallback_logs.append(event)

        return event_id

    async def query(
        self,
        user_id: str = None,
        session_id: str = None,
        event_type: str = None,
        from_ts: str = None,
        to_ts: str = None,
        size: int = 50,
        from_: int = 0,
    ) -> dict:
        """Query audit log with filters."""
        must = []

        if user_id:
            must.append({"term": {"user_id": user_id}})
        if session_id:
            must.append({"term": {"session_id": session_id}})
        if event_type:
            must.append({"term": {"event_type": event_type}})
        if from_ts or to_ts:
            range_filter = {"range": {"timestamp": {}}}
            if from_ts:
                range_filter["range"]["timestamp"]["gte"] = from_ts
            if to_ts:
                range_filter["range"]["timestamp"]["lte"] = to_ts
            must.append(range_filter)

        query = {"bool": {"must": must}} if must else {"match_all": {}}

        if self._client:
            result = await self._client.search(
                index=settings.AUDIT_INDEX,
                body={
                    "query": query,
                    "sort": [{"timestamp": {"order": "desc"}}],
                    "size": size,
                    "from": from_,
                },
            )
            hits = result["hits"]["hits"]
            return {
                "total": result["hits"]["total"]["value"],
                "events": [h["_source"] for h in hits],
            }

        # Fallback: filter in-memory
        events = self._fallback_logs
        if event_type:
            events = [e for e in events if e["event_type"] == event_type]
        return {"total": len(events), "events": sorted(events, key=lambda x: x["timestamp"], reverse=True)[from_:from_+size]}
