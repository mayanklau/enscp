"""Chat API — main entry point for all AI coworker queries."""
import uuid
import structlog
from fastapi import APIRouter, HTTPException, Depends
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from typing import Optional

from app.core.router import get_router, AgentDomain
from app.core.orchestrator import get_orchestrator
from app.core.audit import AuditLogger, AuditEventType
from app.agents import get_agent

log = structlog.get_logger()
router = APIRouter()


class ChatRequest(BaseModel):
    message: str
    session_id: Optional[str] = None
    user_id: Optional[str] = "analyst"
    history: Optional[list[dict]] = []
    force_domain: Optional[str] = None  # Override routing for testing
    stream: Optional[bool] = False


class ChatResponse(BaseModel):
    session_id: str
    content: str
    agent_domain: str
    router_confidence: float
    router_reasoning: str
    tool_calls: list
    approval_ids: list
    rag_sources: list
    latency_ms: float
    mitre_ttps: list


@router.post("/", response_model=ChatResponse)
async def chat(req: ChatRequest):
    """
    Main chat endpoint. Routes to appropriate domain agent via MoE router.
    Multi-domain tasks are handled by the orchestrator.
    """
    session_id = req.session_id or str(uuid.uuid4())
    audit = AuditLogger.get_instance()

    await audit.log(
        event_type=AuditEventType.QUERY_RECEIVED,
        user_id=req.user_id,
        session_id=session_id,
        details={"query_preview": req.message[:100]},
    )

    # Route the query
    if req.force_domain:
        domain = AgentDomain(req.force_domain)
        confidence = 1.0
        reasoning = "Forced routing"
    else:
        intent_router = get_router()
        domain, confidence, reasoning = await intent_router.route(
            query=req.message,
            session_id=session_id,
            user_id=req.user_id,
        )

    # Multi-domain → orchestrator
    if domain == AgentDomain.ORCHESTRATOR:
        orchestrator = get_orchestrator()
        result = await orchestrator.run(
            task=req.message,
            session_id=session_id,
            user_id=req.user_id,
        )
        return ChatResponse(
            session_id=session_id,
            content=result["summary"],
            agent_domain="orchestrator",
            router_confidence=confidence,
            router_reasoning=reasoning,
            tool_calls=[step for step in result.get("results", [])],
            approval_ids=result.get("pending_approvals", []),
            rag_sources=[],
            latency_ms=0,
            mitre_ttps=[],
        )

    # Single domain → domain agent
    agent = get_agent(domain.value)
    response = await agent.run(
        query=req.message,
        session_id=session_id,
        user_id=req.user_id,
        history=req.history,
        router_confidence=confidence,
    )

    return ChatResponse(
        session_id=session_id,
        content=response.content,
        agent_domain=response.agent_domain,
        router_confidence=confidence,
        router_reasoning=reasoning,
        tool_calls=response.tool_calls,
        approval_ids=response.approval_ids,
        rag_sources=[d.get("source", "") for d in response.rag_docs],
        latency_ms=response.latency_ms,
        mitre_ttps=response.mitre_ttps,
    )


@router.post("/stream")
async def chat_stream(req: ChatRequest):
    """Streaming chat for real-time UI token output."""
    domain_str = req.force_domain or "soc_l1"
    agent = get_agent(domain_str)

    async def generate():
        async for token in agent.stream(
            query=req.message,
            session_id=req.session_id or str(uuid.uuid4()),
            user_id=req.user_id or "analyst",
        ):
            yield f"data: {token}\n\n"
        yield "data: [DONE]\n\n"

    return StreamingResponse(generate(), media_type="text/event-stream")
