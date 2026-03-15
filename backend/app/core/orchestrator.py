"""
Multi-Domain Orchestrator — Phi-4 14B
MDO-001 through MDO-006: cross-platform workflows, containment, blast radius, rollback.
"""
import asyncio
import structlog
import uuid
from typing import Optional
from openai import AsyncOpenAI

from app.config import settings
from app.core.rag import RAGEngine
from app.core.audit import AuditLogger, AuditEventType
from app.agents import get_agent, AGENT_METADATA

log = structlog.get_logger()

ORCHESTRATOR_PROMPT = """You are the ENSCP Multi-Domain Orchestrator — you coordinate cross-platform security workflows.

You have access to ALL domain agents. Use them in sequence or parallel as needed.

Workflow types you handle:
1. **Compromised Host Containment**: Firewall block → NAC CoA (isolate) → Email block → Cloud session revoke
2. **Threat Actor Infrastructure Block**: Firewall (IP/domain) + Proxy (URL block) + Email (sender block) + DNS block
3. **Cross-Platform Policy Consistency Report**: Compare policies across all platforms for gaps
4. **Blast Radius Analysis**: Assess impact of a proposed policy change across all platforms
5. **Incident Response Playbook**: Step-by-step multi-platform IR with rollback checkpoints

For containment workflows, ALWAYS follow this order:
1. Gather intel (SOC L1 enrichment)
2. Assess scope (NDR flow analysis)
3. Block at perimeter (Firewall)
4. Isolate endpoint (NAC CoA)
5. Revoke credentials/sessions (Cloud + Email)
6. Document in ITSM

Return a structured execution plan with:
- Step number and agent responsible
- Action description and risk level
- Dependencies between steps
- Rollback procedure for each step
- Estimated completion time"""


class MultiDomainOrchestrator:
    """Coordinates multi-agent workflows for cross-platform security tasks."""

    def __init__(self):
        self._llm: Optional[AsyncOpenAI] = None
        self._rag = RAGEngine.get_instance()
        self._audit = AuditLogger.get_instance()

    def _get_llm(self) -> AsyncOpenAI:
        if not self._llm:
            self._llm = AsyncOpenAI(
                base_url=settings.llm_base_url,
                api_key="ollama",
                timeout=90.0,
            )
        return self._llm

    async def run(
        self,
        task: str,
        session_id: str = "",
        user_id: str = "",
    ) -> dict:
        """
        Plan and execute a multi-domain workflow.
        Returns structured execution result with per-agent outputs.
        """
        session_id = session_id or str(uuid.uuid4())

        await self._audit.log(
            event_type=AuditEventType.AGENT_INVOKED,
            user_id=user_id,
            session_id=session_id,
            agent_domain="orchestrator",
            details={"task_preview": task[:100]},
        )

        # Step 1: Plan the workflow
        plan = await self._plan_workflow(task, session_id)

        # Step 2: Execute each step
        results = []
        rollback_stack = []

        for step in plan.get("steps", []):
            agent_domain = step.get("agent")
            action = step.get("action")
            depends_on = step.get("depends_on", [])

            # Check dependencies
            failed_deps = [r for r in results if r["step"] in depends_on and r.get("status") == "failed"]
            if failed_deps:
                results.append({
                    "step": step["step"],
                    "agent": agent_domain,
                    "status": "skipped",
                    "reason": f"Dependency failed: {[d['step'] for d in failed_deps]}",
                })
                continue

            try:
                agent = get_agent(agent_domain)
                response = await agent.run(
                    query=action,
                    session_id=session_id,
                    user_id=user_id,
                )
                step_result = {
                    "step": step["step"],
                    "agent": agent_domain,
                    "action": action,
                    "status": "complete",
                    "response": response.content[:500],
                    "approval_ids": response.approval_ids,
                    "tools_called": [t["tool"] for t in response.tool_calls],
                }
                results.append(step_result)

                if step.get("rollback_action"):
                    rollback_stack.append({
                        "step": step["step"],
                        "agent": agent_domain,
                        "rollback": step["rollback_action"],
                    })

            except Exception as e:
                log.error("orchestrator.step.failed", step=step.get("step"), error=str(e))
                results.append({
                    "step": step["step"],
                    "agent": agent_domain,
                    "status": "failed",
                    "error": str(e),
                })

                if step.get("abort_on_failure", False):
                    log.warning("orchestrator.aborting", reason="abort_on_failure step failed")
                    break

        # Step 3: Generate summary
        summary = await self._generate_summary(task, results)

        await self._audit.log(
            event_type=AuditEventType.AGENT_RESPONSE,
            user_id=user_id,
            session_id=session_id,
            agent_domain="orchestrator",
            details={
                "steps_total": len(plan.get("steps", [])),
                "steps_complete": sum(1 for r in results if r["status"] == "complete"),
                "steps_failed": sum(1 for r in results if r["status"] == "failed"),
                "pending_approvals": sum(len(r.get("approval_ids", [])) for r in results),
            },
        )

        return {
            "session_id": session_id,
            "task": task,
            "plan": plan,
            "results": results,
            "summary": summary,
            "rollback_stack": rollback_stack,
            "pending_approvals": [
                aid for r in results for aid in r.get("approval_ids", [])
            ],
        }

    async def _plan_workflow(self, task: str, session_id: str) -> dict:
        """Use LLM to decompose task into ordered steps."""
        # Get relevant RAG context
        rag_docs = await self._rag.retrieve(query=task, domain="soc_l1", top_k=4)
        rag_ctx = self._rag.format_context(rag_docs)

        available_agents = list(AGENT_METADATA.keys())

        messages = [
            {"role": "system", "content": ORCHESTRATOR_PROMPT + f"\n\nAvailable agents: {available_agents}"},
        ]
        if rag_ctx:
            messages.append({"role": "system", "content": rag_ctx})

        messages.append({
            "role": "user",
            "content": f"""Create an execution plan for this security task. Return ONLY valid JSON.

Task: {task}

JSON format:
{{
  "workflow_type": "containment|block|consistency_check|blast_radius|ir_playbook",
  "estimated_time_seconds": 60,
  "parallel_possible": false,
  "steps": [
    {{
      "step": 1,
      "agent": "soc_l1",
      "action": "Enrich IOCs for 192.168.1.45 — check reputation, MISP, previous alerts",
      "risk_level": "read",
      "depends_on": [],
      "abort_on_failure": false,
      "rollback_action": null
    }}
  ]
}}""",
        })

        import json
        try:
            resp = await self._get_llm().chat.completions.create(
                model=settings.AGENT_MODEL,
                messages=messages,
                max_tokens=1500,
                temperature=0.0,
            )
            raw = resp.choices[0].message.content.strip()
            if raw.startswith("```"):
                raw = raw.split("```")[1]
                if raw.startswith("json"):
                    raw = raw[4:]
            return json.loads(raw)
        except Exception as e:
            log.error("orchestrator.plan_failed", error=str(e))
            # Fallback: single-step SOC L1 triage
            return {
                "workflow_type": "general",
                "estimated_time_seconds": 30,
                "steps": [{"step": 1, "agent": "soc_l1", "action": task, "risk_level": "read", "depends_on": [], "abort_on_failure": False, "rollback_action": None}],
            }

    async def _generate_summary(self, task: str, results: list) -> str:
        complete = [r for r in results if r["status"] == "complete"]
        failed = [r for r in results if r["status"] == "failed"]
        pending = [r for r in results if r.get("approval_ids")]

        lines = [
            f"**Orchestration Complete** — {len(complete)}/{len(results)} steps succeeded",
        ]
        if failed:
            lines.append(f"**Failed steps**: {[r['step'] for r in failed]}")
        if pending:
            all_ids = [aid for r in pending for aid in r.get("approval_ids", [])]
            lines.append(f"**Pending approvals**: {len(all_ids)} change(s) awaiting human sign-off")
        return "\n".join(lines)


_orchestrator: Optional[MultiDomainOrchestrator] = None


def get_orchestrator() -> MultiDomainOrchestrator:
    global _orchestrator
    if not _orchestrator:
        _orchestrator = MultiDomainOrchestrator()
    return _orchestrator
