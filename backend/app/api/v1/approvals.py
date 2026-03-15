"""Human Approval Gateway API"""
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from typing import Optional
from app.core.approval import ApprovalGateway

router = APIRouter()


class ApproveRequest(BaseModel):
    approver_id: str
    totp_token: Optional[str] = ""


class RejectRequest(BaseModel):
    rejecter_id: str
    reason: str


@router.get("/")
async def list_pending(agent_domain: Optional[str] = None):
    gateway = ApprovalGateway.get_instance()
    pending = await gateway.list_pending(agent_domain=agent_domain)
    return {"pending": pending, "total": len(pending)}


@router.get("/{approval_id}")
async def get_approval(approval_id: str):
    gateway = ApprovalGateway.get_instance()
    approval = await gateway.get(approval_id)
    if not approval:
        raise HTTPException(status_code=404, detail="Approval request not found")
    return approval


@router.post("/{approval_id}/approve")
async def approve(approval_id: str, req: ApproveRequest):
    gateway = ApprovalGateway.get_instance()
    success, message = await gateway.approve(approval_id, req.approver_id, req.totp_token)
    if not success:
        raise HTTPException(status_code=400, detail=message)
    return {"status": "approved", "approval_id": approval_id, "message": message}


@router.post("/{approval_id}/reject")
async def reject(approval_id: str, req: RejectRequest):
    gateway = ApprovalGateway.get_instance()
    success, message = await gateway.reject(approval_id, req.rejecter_id, req.reason)
    if not success:
        raise HTTPException(status_code=400, detail=message)
    return {"status": "rejected", "approval_id": approval_id}


@router.get("/totp/provision")
async def get_totp_uri():
    """Get TOTP provisioning URI for authenticator app setup."""
    gateway = ApprovalGateway.get_instance()
    return {"provisioning_uri": gateway.get_totp_uri(), "note": "Scan with Google Authenticator or Authy"}
