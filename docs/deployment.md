# ENSCP Deployment Guide

## Table of Contents
1. [Prerequisites](#prerequisites)
2. [Development Setup](#development-setup)
3. [Production — On-Premises (Recommended)](#production--on-premises)
4. [Production — Kubernetes](#production--kubernetes)
5. [Production — Cloud (AWS)](#production--cloud-aws)
6. [Model Setup](#model-setup)
7. [RAG Knowledge Base](#rag-knowledge-base)
8. [Training Domain Agents](#training-domain-agents)

---

## Prerequisites

### Hardware (Minimum — Medium Enterprise SOC)
| Component | Spec | Purpose |
|-----------|------|---------|
| GPU Server ×2 | 2× NVIDIA A10G 24GB (or A100 80GB) | Phi-4 14B inference |
| CPU Server ×2 | 32-core, 256GB RAM | FastAPI, Celery, services |
| NAS Storage | 20TB NVMe RAID-10 | Model weights, vector DB, audit logs |
| Training GPU | 1× NVIDIA A100 40GB (or 2× RTX 4090) | QLoRA fine-tuning |

### Software
- Docker 24+ and Docker Compose v2
- Python 3.11+
- Node.js 20+
- Ollama (for local model serving in dev)
- kubectl + Helm (for K8s production)

---

## Development Setup

### 1. Clone and configure
```bash
git clone https://github.com/your-org/enscp.git
cd enscp
cp .env.example .env
# Edit .env — at minimum set ANTHROPIC_API_KEY for synthetic data generation
```

### 2. Install Ollama and pull models
```bash
# Install Ollama: https://ollama.ai/download
curl -fsSL https://ollama.com/install.sh | sh

# Pull models (requires ~20GB disk)
ollama pull phi4              # 14B — primary agent model
ollama pull phi3.5:mini       # 3.8B — intent router
```

### 3. Start all services
```bash
docker compose -f docker-compose.dev.yml up -d

# Watch logs
docker compose -f docker-compose.dev.yml logs -f backend worker
```

### 4. Verify platform is up
```bash
curl http://localhost:8000/health
# → {"status": "ok", "version": "1.0.0", "env": "development"}

curl http://localhost:8000/api/v1/agents/
# → Lists all 9 domain agents
```

### 5. Ingest RAG knowledge base
```bash
cd training/rag_ingest
pip install -r requirements.txt  # if running outside Docker
python ingest.py --source all
```

### 6. Open the UI
Navigate to `http://localhost:5173`

---

## Production — On-Premises

### 1. Install NVIDIA drivers + container toolkit
```bash
# NVIDIA driver
sudo apt install -y nvidia-driver-545
sudo reboot

# NVIDIA container toolkit
curl -fsSL https://nvidia.github.io/libnvidia-container/gpgkey | sudo gpg --dearmor -o /usr/share/keyrings/nvidia-container-toolkit-keyring.gpg
sudo apt install -y nvidia-container-toolkit
sudo nvidia-ctk runtime configure --runtime=docker
sudo systemctl restart docker
```

### 2. Build production images
```bash
docker build -t enscp/backend:latest -f backend/Dockerfile.prod ./backend
docker build -t enscp/frontend:latest -f frontend/Dockerfile.prod ./frontend
```

### 3. Configure production .env
```bash
cp .env.example .env.prod
# Set all vendor credentials, production DB URLs, Vault config
APP_ENV=production
VAULT_ENABLED=true
VAULT_ADDR=https://vault.corp.local:8200
```

### 4. Deploy with Docker Compose (single-node)
```bash
docker compose -f docker-compose.prod.yml up -d
```

---

## Production — Kubernetes

### 1. Create namespace and secrets
```bash
kubectl create namespace enscp

kubectl create secret generic enscp-secrets \
  --from-env-file=.env.prod \
  -n enscp
```

### 2. Apply manifests
```bash
kubectl apply -f infra/k8s/deployments/ -n enscp
kubectl apply -f infra/k8s/services/ -n enscp
```

### 3. Deploy with Helm (recommended)
```bash
helm install enscp ./infra/helm/enscp \
  --namespace enscp \
  --values infra/helm/enscp/values.prod.yaml
```

### 4. Verify
```bash
kubectl get pods -n enscp
kubectl logs -n enscp -l app=enscp-backend -f
```

---

## Production — Cloud (AWS)

### 1. Initialize Terraform
```bash
cd infra/terraform/aws
terraform init
terraform plan -var="environment=production"
terraform apply
```

### 2. Configure EKS (if using managed K8s)
```bash
aws eks update-kubeconfig --region us-east-1 --name enscp-production
kubectl apply -f infra/k8s/ -n enscp
```

See Section 14 of the PRD for detailed cost breakdown (~$14.7k/month full cloud, ~$4.9k/month reserved instances).

---

## Model Setup

### Phi-4 14B via Ollama
```bash
ollama pull phi4
ollama pull phi3.5:mini

# Test inference
ollama run phi4 "You are a firewall expert. Explain shadow rules."
```

### vLLM (Production — Higher Throughput)
```bash
# Install vLLM
pip install vllm

# Start vLLM server for Phi-4
python -m vllm.entrypoints.openai.api_server \
  --model microsoft/Phi-4 \
  --tensor-parallel-size 2 \
  --gpu-memory-utilization 0.9 \
  --max-model-len 4096 \
  --port 8001

# Update .env
VLLM_BASE_URL=http://localhost:8001
APP_ENV=production  # triggers vLLM over Ollama
```

### Loading Fine-Tuned LoRA Adapters
```bash
# After training, adapters are at training/fine_tune/checkpoints/<domain>/final_adapter/
# To load with vLLM:
python -m vllm.entrypoints.openai.api_server \
  --model microsoft/Phi-4 \
  --enable-lora \
  --lora-modules firewall=./checkpoints/firewall/final_adapter \
               email=./checkpoints/email_gateway/final_adapter
```

---

## RAG Knowledge Base

### Ingest all sources
```bash
cd training/rag_ingest

# All sources
python ingest.py --source all

# Individual sources
python ingest.py --source mitre     # MITRE ATT&CK Enterprise
python ingest.py --source cis       # CIS Controls v8
python ingest.py --source panos     # Palo Alto PAN-OS docs
python ingest.py --source email     # Email security standards
```

### Add custom vendor documentation
```bash
# Place PDFs/markdown in training/rag_ingest/docs/
# Then run ingest with custom domain:
python ingest.py --source custom --domain firewall --path ./docs/my-vendor-guide.pdf
```

---

## Training Domain Agents

### 1. Generate synthetic training data
```bash
cd training

# Set your Anthropic API key
export ANTHROPIC_API_KEY=sk-ant-...

# Generate data for one agent
python synthetic_data/generator.py --agent firewall --count 3000

# Generate for all agents (takes ~30-60 min, costs ~$50-100 in API calls)
python synthetic_data/generator.py --agent all --count 2000
```

### 2. Fine-tune with QLoRA
```bash
# Install training dependencies
pip install unsloth trl peft accelerate bitsandbytes mlflow

# Train firewall agent
python fine_tune/train.py --config fine_tune/configs/firewall_agent.yaml

# Train SOC L1 agent (most training examples)
python fine_tune/train.py --config fine_tune/configs/soc_l1_agent.yaml

# Resume from checkpoint
python fine_tune/train.py --config fine_tune/configs/firewall_agent.yaml --resume-from-checkpoint
```

### 3. Evaluate before promotion
```bash
python fine_tune/evaluate.py --agent firewall --checkpoint ./checkpoints/firewall/final_adapter
# Must pass: recall >= 90%, hallucination_rate = 0%, schema_pass = 100%
```

### 4. Promote to production
```bash
# Copy adapter to served location
cp -r checkpoints/firewall/final_adapter /mnt/models/adapters/firewall/

# Reload vLLM with new adapter (zero-downtime)
curl -X POST http://localhost:8001/v1/load_lora_adapter \
  -d '{"lora_name": "firewall", "lora_path": "/mnt/models/adapters/firewall/"}'
```

---

## Vendor API Configuration

Configure credentials in `.env` (dev) or HashiCorp Vault (prod):

| Vendor | Required Variables |
|--------|--------------------|
| Palo Alto PAN-OS | `PANOS_HOST`, `PANOS_API_KEY` |
| Fortinet FortiOS | `FORTIOS_HOST`, `FORTIOS_API_KEY` |
| Check Point | `CHECKPOINT_HOST`, `CHECKPOINT_API_KEY` |
| Proofpoint TAP | `PROOFPOINT_PRINCIPAL`, `PROOFPOINT_SECRET` |
| Mimecast | `MIMECAST_ACCESS_KEY`, `MIMECAST_SECRET_KEY`, etc. |
| Cisco ISE | `CISCO_ISE_HOST`, `CISCO_ISE_USERNAME`, `CISCO_ISE_PASSWORD` |
| AWS | `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_REGION` |
| Darktrace | `DARKTRACE_HOST`, `DARKTRACE_PUBLIC_TOKEN`, `DARKTRACE_PRIVATE_TOKEN` |
| Vectra AI | `VECTRA_HOST`, `VECTRA_API_TOKEN` |

Start with read-only API credentials. Expand to write/execute only after validating dry-run behavior.

---

## TOTP Setup for Change Approvals

Execute-level changes (firewall rules, CoA, bucket remediation) require TOTP verification:

```bash
# Get provisioning URI
curl http://localhost:8000/api/v1/approvals/totp/provision

# Scan the QR code with Google Authenticator or Authy
# Then approve a pending change:
curl -X POST http://localhost:8000/api/v1/approvals/{approval_id}/approve \
  -H "Content-Type: application/json" \
  -d '{"approver_id": "your-user-id", "totp_token": "123456"}'
```
