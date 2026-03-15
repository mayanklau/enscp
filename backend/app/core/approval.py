"""
Human Approval Gateway
Every write/execute tool call requires human approval with TOTP token.
FR-006: No production change executes without approval token.
"""
import uuid
import pyotp
import structlog
from datetime import datetime, timezone, timedelta
from typing import Optional
from enum import Enum

import redis.asyncio as aioredis

from app.config import settings
from app.core.audit import AuditLogger, AuditEventType

log = structlog.get_logger()

APPROVAL_TTL_SECONDS = 3600  # 1 hour to approve/reject


class ApprovalStatus(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXPIRED = "expired"
    AUTO_APPROVED = "auto_approved"  # Read-only tools


class RiskLevel(str, Enum):
    READ = "read"        # Auto-approved, no action needed
    DRAFT = "draft"      # Dry-run only, no production impact
    WRITE = "write"      # Schema validation + dry-run required
    EXECUTE = "execute"  # Full human approval + TOTP required


class ApprovalRequest:
    def __init__(
        self,
        tool_name: str,
        agent_domain: str,
        action_description: str,
        payload: dict,
        dry_run_output: str,
        risk_level: RiskLevel,
        user_id: str,
        session_id: str,
    ):
        self.approval_id = str(uuid.uuid4())
        self.tool_name = tool_name
        self.agent_domain = agent_domain
        self.action_description = action_description
        self.payload = payload
        self.dry_run_output = dry_run_output
        self.risk_level = risk_level
        self.user_id = user_id
        self.session_id = session_id
        self.status = ApprovalStatus.PENDING
        self.created_at = datetime.now(timezone.utc).isoformat()
        self.expires_at = (datetime.now(timezone.utc) + timedelta(seconds=APPROVAL_TTL_SECONDS)).isoformat()
        self.approved_by: Optional[str] = None
        self.approved_at: Optional[str] = None
        self.rejection_reason: Optional[str] = None
        self.rollback_snapshot: Optional[dict] = None

    def to_dict(self) -> dict:
        return {
            "approval_id": self.approval_id,
            "tool_name": self.tool_name,
            "agent_domain": self.agent_domain,
            "action_description": self.action_description,
            "payload": self.payload,
            "dry_run_output": self.dry_run_output,
            "risk_level": self.risk_level.value,
            "user_id": self.user_id,
            "session_id": self.session_id,
            "status": self.status.value,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "approved_by": self.approved_by,
            "approved_at": self.approved_at,
            "rejection_reason": self.rejection_reason,
        }


class ApprovalGateway:
    """Redis-backed approval workflow with TOTP verification."""

    _instance: Optional["ApprovalGateway"] = None

    def __init__(self):
        self._redis: Optional[aioredis.Redis] = None
        self._totp_secret = pyotp.random_base32()
        self._audit = AuditLogger.get_instance()

    @classmethod
    def get_instance(cls) -> "ApprovalGateway":
        if not cls._instance:
            cls._instance = cls()
        return cls._instance

    async def _get_redis(self) -> aioredis.Redis:
        if not self._redis:
            self._redis = await aioredis.from_url(settings.REDIS_URL)
        return self._redis

    async def submit(self, request: ApprovalRequest) -> str:
        """Submit a change for approval. Returns approval_id."""
        r = await self._get_redis()

        # Auto-approve read-only operations
        if request.risk_level == RiskLevel.READ:
            request.status = ApprovalStatus.AUTO_APPROVED
            request.approved_by = "system"
            request.approved_at = datetime.now(timezone.utc).isoformat()

        import json
        await r.setex(
            f"approval:{request.approval_id}",
            APPROVAL_TTL_SECONDS,
            json.dumps(request.to_dict()),
        )

        await self._audit.log(
            event_type=AuditEventType.APPROVAL_CREATED,
            user_id=request.user_id,
            session_id=request.session_id,
            agent_domain=request.agent_domain,
            details={
                "approval_id": request.approval_id,
                "tool_name": request.tool_name,
                "risk_level": request.risk_level.value,
                "action": request.action_description,
            },
        )

        log.info(
            "approval.submitted",
            approval_id=request.approval_id,
            tool=request.tool_name,
            risk=request.risk_level,
            status=request.status,
        )

        return request.approval_id

    async def get(self, approval_id: str) -> Optional[dict]:
        """Get approval request by ID."""
        import json
        r = await self._get_redis()
        data = await r.get(f"approval:{approval_id}")
        if not data:
            return None
        result = json.loads(data)
        # Check expiry
        expires = datetime.fromisoformat(result["expires_at"])
        if datetime.now(timezone.utc) > expires and result["status"] == ApprovalStatus.PENDING:
            result["status"] = ApprovalStatus.EXPIRED.value
        return result

    async def approve(
        self,
        approval_id: str,
        approver_id: str,
        totp_token: str,
    ) -> tuple[bool, str]:
        """
        Approve a pending change request.
        Returns (success, message).
        Requires valid TOTP token for EXECUTE-level changes.
        """
        import json
        approval = await self.get(approval_id)

        if not approval:
            return False, "Approval request not found or expired"

        if approval["status"] != ApprovalStatus.PENDING.value:
            return False, f"Approval is already {approval['status']}"

        # Validate TOTP for EXECUTE-level changes
        if approval["risk_level"] == RiskLevel.EXECUTE.value:
            totp = pyotp.TOTP(self._totp_secret)
            if not totp.verify(totp_token, valid_window=1):
                await self._audit.log(
                    event_type=AuditEventType.UNAUTHORIZED_ACCESS,
                    user_id=approver_id,
                    details={"reason": "invalid_totp", "approval_id": approval_id},
                )
                return False, "Invalid TOTP token — approval denied"

        approval["status"] = ApprovalStatus.APPROVED.value
        approval["approved_by"] = approver_id
        approval["approved_at"] = datetime.now(timezone.utc).isoformat()

        r = await self._get_redis()
        await r.setex(
            f"approval:{approval_id}",
            APPROVAL_TTL_SECONDS,
            json.dumps(approval),
        )

        await self._audit.log(
            event_type=AuditEventType.APPROVAL_GRANTED,
            user_id=approver_id,
            agent_domain=approval.get("agent_domain", ""),
            details={
                "approval_id": approval_id,
                "tool_name": approval["tool_name"],
                "action": approval["action_description"],
            },
        )

        log.info("approval.granted", approval_id=approval_id, approver=approver_id)
        return True, "Approved"

    async def reject(
        self,
        approval_id: str,
        rejecter_id: str,
        reason: str,
    ) -> tuple[bool, str]:
        """Reject a pending change request."""
        import json
        approval = await self.get(approval_id)
        if not approval:
            return False, "Not found"

        approval["status"] = ApprovalStatus.REJECTED.value
        approval["rejection_reason"] = reason
        approval["approved_by"] = rejecter_id
        approval["approved_at"] = datetime.now(timezone.utc).isoformat()

        r = await self._get_redis()
        await r.setex(f"approval:{approval_id}", APPROVAL_TTL_SECONDS, json.dumps(approval))

        await self._audit.log(
            event_type=AuditEventType.APPROVAL_DENIED,
            user_id=rejecter_id,
            details={"approval_id": approval_id, "reason": reason},
        )

        return True, "Rejected"

    async def list_pending(self, agent_domain: str = None) -> list[dict]:
        """List all pending approval requests."""
        import json
        r = await self._get_redis()
        keys = await r.keys("approval:*")
        results = []
        for key in keys:
            data = await r.get(key)
            if data:
                approval = json.loads(data)
                if approval["status"] == ApprovalStatus.PENDING.value:
                    if not agent_domain or approval.get("agent_domain") == agent_domain:
                        results.append(approval)
        return sorted(results, key=lambda x: x["created_at"], reverse=True)

    def get_totp_uri(self, account_name: str = "ENSCP Admin") -> str:
        """Get TOTP provisioning URI for authenticator app."""
        totp = pyotp.TOTP(self._totp_secret)
        return totp.provisioning_uri(name=account_name, issuer_name="ENSCP")
