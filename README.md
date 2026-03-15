# ENSCP — Enterprise Network Security Coworker Platform

> AI-powered, on-premises SOC assistant built on Small Language Models (SLMs) with a Mixture-of-Experts routing architecture.

## Overview

ENSCP deploys 9 domain-specialized fine-tuned agents (Phi-4 14B via QLoRA) across every major enterprise network security platform — firewalls, email gateways, CASB, NAC, cloud security, load balancers, and NDR — unified behind a natural language interface with a Phi-3.5 Mini intent router.

**100% on-premises. No sensitive data leaves your perimeter.**

```
User Query → Intent Router (Phi-3.5 Mini) → Domain Agent (Phi-4 14B + LoRA)
                                          ↓
                              RAG (ChromaDB) + Vendor API Tools
                                          ↓
                          Safety Validator → Human Approval Gate → Execute
```

## Architecture

```
enscp/
├── backend/          # FastAPI + Celery — core platform
│   └── app/
│       ├── core/     # Router, orchestrator, RAG, audit, approval
│       ├── agents/   # 9 domain agents + base class
│       ├── tools/    # Vendor API connectors (12 vendors)
│       ├── integrations/ # SIEM, SOAR, ITSM connectors
│       └── api/      # REST API v1
├── frontend/         # React + Vite SOC interface
├── training/         # QLoRA fine-tuning + synthetic data gen
├── infra/            # Docker, Kubernetes, Helm, Terraform
└── docs/             # Architecture, deployment, API reference
```

## Quick Start

### Prerequisites
- Docker & Docker Compose
- NVIDIA GPU with 24GB+ VRAM (for inference)
- Python 3.11+
- Node.js 20+

### 1. Clone & Configure

```bash
git clone https://github.com/your-org/enscp.git
cd enscp
cp .env.example .env
# Edit .env — set OLLAMA_HOST, DB credentials, vendor API keys
```

### 2. Pull Models (Ollama)

```bash
# Install Ollama: https://ollama.ai
ollama pull phi4          # Primary agent model (14B)
ollama pull phi3.5:mini   # Intent router (3.8B)
```

### 3. Start Platform (Development)

```bash
docker compose -f docker-compose.dev.yml up -d
```

Services:
- `http://localhost:5173` — ENSCP Web UI
- `http://localhost:8000` — Backend API
- `http://localhost:8000/docs` — API docs (Swagger)
- `http://localhost:6333` — Qdrant vector DB
- `http://localhost:5555` — Celery Flower (task monitor)

### 4. Ingest RAG Knowledge Base

```bash
cd training/rag_ingest
pip install -r requirements.txt
python ingest.py --source all
```

### 5. Production Deployment

See [docs/deployment.md](docs/deployment.md) for Kubernetes/Helm deployment.

## Domain Agents

| Agent | Base Model | LoRA Rank | Vendors Supported |
|-------|-----------|-----------|-------------------|
| Firewall | Phi-4 14B | r=16 | Palo Alto PAN-OS, FortiOS, Check Point, Cisco FTD |
| Email GW | Phi-4 14B | r=16 | Proofpoint, Mimecast, Cisco ESA |
| Proxy/Web GW | Phi-4 14B | r=8 | Zscaler ZIA, Symantec WSS |
| CASB | Phi-4 14B | r=8 | Netskope, Zscaler CASB |
| Cloud Security | Phi-4 14B | r=12 | AWS Security Hub, Azure Defender, GCP SCC |
| LB/WAF | Phi-4 14B | r=8 | F5 BIG-IP, Citrix ADC |
| NAC/ISE | Phi-4 14B | r=16 | Cisco ISE, Aruba ClearPass |
| NDR/IDS | Phi-4 14B | r=16 | Darktrace, Vectra AI, Stealthwatch |
| SOC L1 | Phi-4 14B | r=16 | Cross-platform triage |

## Training

```bash
cd training

# Generate synthetic training data (Claude API)
python synthetic_data/generator.py --agent firewall --count 3000

# Fine-tune a domain agent
python fine_tune/train.py --config fine_tune/configs/firewall_agent.yaml

# Evaluate before promotion
python fine_tune/evaluate.py --agent firewall --checkpoint ./checkpoints/firewall_v2
```

## API Reference

See [docs/api-reference.md](docs/api-reference.md) or `/docs` on the running server.

Key endpoints:
- `POST /api/v1/chat` — Send query to AI coworker
- `GET /api/v1/alerts` — List security alerts
- `POST /api/v1/alerts/{id}/triage` — Trigger AI triage
- `GET /api/v1/agents` — Agent health/status
- `POST /api/v1/approvals/{id}/approve` — Approve pending change
- `GET /api/v1/compliance/report` — Generate compliance report
- `GET /api/v1/audit` — Query audit log

## Security Notes

- All vendor API credentials stored in HashiCorp Vault (or `.env` for dev)
- Every configuration change requires: schema validation → dry-run → human approval token
- All AI actions logged to tamper-evident OpenSearch audit store
- Inter-service communication via mTLS in production
- RBAC enforced at API gateway level

## License

Internal — Confidential. See LICENSE.
