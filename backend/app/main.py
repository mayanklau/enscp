import structlog
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from prometheus_fastapi_instrumentator import Instrumentator

from app.config import settings
from app.core.audit import AuditLogger
from app.core.rag import RAGEngine
from app.models.db import init_db
from app.api.v1 import chat, alerts, agents, compliance, approvals, audit

log = structlog.get_logger()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup / shutdown lifecycle."""
    log.info("enscp.startup", env=settings.APP_ENV)

    # Initialize database
    await init_db()
    log.info("enscp.db.ready")

    # Initialize RAG engine (connects to Qdrant)
    await RAGEngine.get_instance().initialize()
    log.info("enscp.rag.ready")

    # Initialize audit logger
    await AuditLogger.get_instance().initialize()
    log.info("enscp.audit.ready")

    log.info("enscp.online", agents=9, router="phi3.5:mini", model="phi4")
    yield

    log.info("enscp.shutdown")


app = FastAPI(
    title="ENSCP — Enterprise Network Security Coworker Platform",
    description="AI-powered SOC assistant with domain-specialized SLM agents",
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
)

# CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Prometheus metrics
Instrumentator().instrument(app).expose(app, endpoint="/metrics")

# API Routes
app.include_router(chat.router,       prefix="/api/v1/chat",       tags=["Chat"])
app.include_router(alerts.router,     prefix="/api/v1/alerts",     tags=["Alerts"])
app.include_router(agents.router,     prefix="/api/v1/agents",     tags=["Agents"])
app.include_router(compliance.router, prefix="/api/v1/compliance", tags=["Compliance"])
app.include_router(approvals.router,  prefix="/api/v1/approvals",  tags=["Approvals"])
app.include_router(audit.router,      prefix="/api/v1/audit",      tags=["Audit"])


@app.get("/health", tags=["Health"])
async def health():
    return {"status": "ok", "version": "1.0.0", "env": settings.APP_ENV}
