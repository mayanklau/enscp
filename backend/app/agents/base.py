"""
BaseAgent — shared pipeline for all domain agents.
Provides: RAG retrieval, LLM inference, tool execution, audit logging.
"""
import time
import uuid
import structlog
from abc import ABC, abstractmethod
from typing import Optional, AsyncIterator
from openai import AsyncOpenAI

from app.config import settings
from app.core.rag import RAGEngine
from app.core.audit import AuditLogger, AuditEventType
from app.core.approval import ApprovalGateway, RiskLevel, ApprovalRequest

log = structlog.get_logger()


class AgentTool:
    """Descriptor for an agent tool."""
    def __init__(
        self,
        name: str,
        description: str,
        risk_level: RiskLevel,
        parameters: dict,  # JSON Schema
        handler,  # Callable
    ):
        self.name = name
        self.description = description
        self.risk_level = risk_level
        self.parameters = parameters
        self.handler = handler

    def to_openai_tool(self) -> dict:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": self.parameters,
            },
        }


class AgentResponse:
    def __init__(
        self,
        content: str,
        agent_domain: str,
        session_id: str,
        tool_calls: list[dict] = None,
        approval_ids: list[str] = None,
        rag_docs: list[dict] = None,
        latency_ms: float = 0,
        confidence: float = 1.0,
        mitre_ttps: list[str] = None,
    ):
        self.content = content
        self.agent_domain = agent_domain
        self.session_id = session_id
        self.tool_calls = tool_calls or []
        self.approval_ids = approval_ids or []
        self.rag_docs = rag_docs or []
        self.latency_ms = latency_ms
        self.confidence = confidence
        self.mitre_ttps = mitre_ttps or []

    def to_dict(self) -> dict:
        return {
            "content": self.content,
            "agent_domain": self.agent_domain,
            "session_id": self.session_id,
            "tool_calls": self.tool_calls,
            "approval_ids": self.approval_ids,
            "rag_sources": [d.get("source") for d in self.rag_docs],
            "latency_ms": round(self.latency_ms, 1),
            "confidence": self.confidence,
            "mitre_ttps": self.mitre_ttps,
        }


class BaseAgent(ABC):
    """
    Abstract base class for all ENSCP domain agents.
    Subclasses implement: domain_name, system_prompt, tools.
    """

    def __init__(self):
        self._llm_client: Optional[AsyncOpenAI] = None
        self._rag = RAGEngine.get_instance()
        self._audit = AuditLogger.get_instance()
        self._approval = ApprovalGateway.get_instance()
        self._tools: dict[str, AgentTool] = {}
        self._register_tools()

    @property
    @abstractmethod
    def domain_name(self) -> str:
        """e.g. 'firewall', 'email_gateway'"""
        ...

    @property
    @abstractmethod
    def system_prompt(self) -> str:
        """Domain-specific system prompt with vendor context."""
        ...

    @abstractmethod
    def _register_tools(self):
        """Register all tools available to this agent."""
        ...

    def _get_llm(self) -> AsyncOpenAI:
        if not self._llm_client:
            self._llm_client = AsyncOpenAI(
                base_url=settings.llm_base_url,
                api_key="ollama",
                timeout=settings.LLM_TIMEOUT,
            )
        return self._llm_client

    def add_tool(self, tool: AgentTool):
        self._tools[tool.name] = tool

    async def run(
        self,
        query: str,
        session_id: str = "",
        user_id: str = "",
        history: list[dict] = None,
        router_confidence: float = 1.0,
    ) -> AgentResponse:
        """
        Full agent pipeline:
        1. RAG retrieval
        2. Build message with context
        3. LLM inference with tool calling
        4. Handle tool calls (with approval gate)
        5. Return response
        """
        start = time.perf_counter()
        session_id = session_id or str(uuid.uuid4())
        history = history or []

        await self._audit.log(
            event_type=AuditEventType.AGENT_INVOKED,
            user_id=user_id,
            session_id=session_id,
            agent_domain=self.domain_name,
            details={"query_preview": query[:100], "router_confidence": router_confidence},
        )

        # 1. RAG retrieval
        rag_docs = await self._rag.retrieve(query=query, domain=self.domain_name)
        rag_context = self._rag.format_context(rag_docs)

        # 2. Build messages
        messages = [{"role": "system", "content": self.system_prompt}]

        if rag_context:
            messages.append({
                "role": "system",
                "content": rag_context,
            })

        for h in history[-10:]:  # Last 10 turns
            messages.append({"role": h["role"], "content": h["content"]})

        messages.append({"role": "user", "content": query})

        # 3. LLM call with tool calling
        tools = [t.to_openai_tool() for t in self._tools.values()]
        tool_calls_executed = []
        approval_ids = []

        response = await self._get_llm().chat.completions.create(
            model=settings.AGENT_MODEL,
            messages=messages,
            tools=tools if tools else None,
            tool_choice="auto" if tools else None,
            max_tokens=settings.LLM_MAX_TOKENS,
            temperature=settings.LLM_TEMPERATURE,
        )

        choice = response.choices[0]
        final_content = choice.message.content or ""

        # 4. Handle tool calls
        if choice.finish_reason == "tool_calls" and choice.message.tool_calls:
            tool_messages = [choice.message]

            for tc in choice.message.tool_calls:
                import json
                tool_name = tc.function.name
                tool_args = json.loads(tc.function.arguments)

                tool = self._tools.get(tool_name)
                if not tool:
                    tool_result = {"error": f"Unknown tool: {tool_name}"}
                else:
                    tool_result = await self._execute_tool(
                        tool=tool,
                        args=tool_args,
                        user_id=user_id,
                        session_id=session_id,
                    )
                    if "approval_id" in tool_result:
                        approval_ids.append(tool_result["approval_id"])

                tool_calls_executed.append({
                    "tool": tool_name,
                    "args": tool_args,
                    "result": tool_result,
                    "risk_level": tool.risk_level.value if tool else "unknown",
                })

                tool_messages.append({
                    "role": "tool",
                    "tool_call_id": tc.id,
                    "content": json.dumps(tool_result),
                })

            # Follow-up LLM call with tool results
            messages.extend(tool_messages)
            follow_up = await self._get_llm().chat.completions.create(
                model=settings.AGENT_MODEL,
                messages=messages,
                max_tokens=settings.LLM_MAX_TOKENS,
                temperature=settings.LLM_TEMPERATURE,
            )
            final_content = follow_up.choices[0].message.content or ""

        latency_ms = (time.perf_counter() - start) * 1000

        await self._audit.log(
            event_type=AuditEventType.AGENT_RESPONSE,
            user_id=user_id,
            session_id=session_id,
            agent_domain=self.domain_name,
            details={
                "latency_ms": round(latency_ms, 1),
                "tools_called": [t["tool"] for t in tool_calls_executed],
                "rag_docs_retrieved": len(rag_docs),
                "approval_ids": approval_ids,
            },
        )

        return AgentResponse(
            content=final_content,
            agent_domain=self.domain_name,
            session_id=session_id,
            tool_calls=tool_calls_executed,
            approval_ids=approval_ids,
            rag_docs=rag_docs,
            latency_ms=latency_ms,
        )

    async def _execute_tool(
        self,
        tool: AgentTool,
        args: dict,
        user_id: str,
        session_id: str,
    ) -> dict:
        """Execute a tool with appropriate approval gating."""
        await self._audit.log(
            event_type=AuditEventType.TOOL_READ if tool.risk_level == RiskLevel.READ else AuditEventType.TOOL_EXECUTE_REQUESTED,
            user_id=user_id,
            session_id=session_id,
            agent_domain=self.domain_name,
            details={"tool": tool.name, "risk_level": tool.risk_level.value, "args": args},
        )

        if tool.risk_level == RiskLevel.READ:
            # Execute immediately
            try:
                result = await tool.handler(**args)
                await self._audit.log(
                    event_type=AuditEventType.TOOL_EXECUTE_COMPLETE,
                    user_id=user_id,
                    session_id=session_id,
                    agent_domain=self.domain_name,
                    details={"tool": tool.name, "success": True},
                )
                return result
            except Exception as e:
                log.error("tool.execute.failed", tool=tool.name, error=str(e))
                return {"error": str(e)}

        elif tool.risk_level in (RiskLevel.WRITE, RiskLevel.EXECUTE):
            # Run dry-run first
            dry_run_output = await self._run_dry_run(tool, args)

            # Create approval request
            request = ApprovalRequest(
                tool_name=tool.name,
                agent_domain=self.domain_name,
                action_description=f"Execute {tool.name} with args: {args}",
                payload=args,
                dry_run_output=dry_run_output,
                risk_level=tool.risk_level,
                user_id=user_id,
                session_id=session_id,
            )
            approval_id = await self._approval.submit(request)

            return {
                "status": "pending_approval",
                "approval_id": approval_id,
                "dry_run_output": dry_run_output,
                "message": f"Change requires human approval. Approval ID: {approval_id}",
            }

        return {"error": f"Unknown risk level: {tool.risk_level}"}

    async def _run_dry_run(self, tool: AgentTool, args: dict) -> str:
        """Simulate tool execution and return expected output."""
        # Each vendor tool should implement a _dry_run variant
        # Default: return structured preview
        import json
        return f"[DRY-RUN] Would execute {tool.name} with:\n{json.dumps(args, indent=2)}\n\nNo changes have been made."

    async def stream(
        self,
        query: str,
        session_id: str = "",
        user_id: str = "",
    ) -> AsyncIterator[str]:
        """Streaming variant for real-time UI updates."""
        rag_docs = await self._rag.retrieve(query=query, domain=self.domain_name)
        rag_context = self._rag.format_context(rag_docs)

        messages = [
            {"role": "system", "content": self.system_prompt},
        ]
        if rag_context:
            messages.append({"role": "system", "content": rag_context})
        messages.append({"role": "user", "content": query})

        async with await self._get_llm().chat.completions.create(
            model=settings.AGENT_MODEL,
            messages=messages,
            max_tokens=settings.LLM_MAX_TOKENS,
            temperature=settings.LLM_TEMPERATURE,
            stream=True,
        ) as stream:
            async for chunk in stream:
                if chunk.choices and chunk.choices[0].delta.content:
                    yield chunk.choices[0].delta.content
