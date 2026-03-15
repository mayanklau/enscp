"""Agents status API"""
from fastapi import APIRouter
from app.agents import AGENT_METADATA

router = APIRouter()

@router.get("/")
async def list_agents():
    agents = []
    for domain, meta in AGENT_METADATA.items():
        agents.append({
            "domain": domain,
            "name": meta["name"],
            "model": meta["model"],
            "lora_rank": meta["lora_rank"],
            "vendors": meta["vendors"],
            "status": "active",
            "training_examples": meta["training_examples"],
            "rag_collections": meta["rag_collections"],
        })
    return {"agents": agents, "total": len(agents)}

@router.get("/{domain}/health")
async def agent_health(domain: str):
    meta = AGENT_METADATA.get(domain)
    if not meta:
        from fastapi import HTTPException
        raise HTTPException(status_code=404, detail=f"Agent '{domain}' not found")
    return {"domain": domain, "status": "active", "model": meta["model"], "lora_rank": meta["lora_rank"]}
