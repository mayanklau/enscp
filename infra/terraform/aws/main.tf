terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
  backend "s3" {
    bucket = "enscp-terraform-state"
    key    = "prod/terraform.tfstate"
    region = "us-east-1"
  }
}

provider "aws" {
  region = var.aws_region
}

variable "aws_region"    { default = "us-east-1" }
variable "environment"   { default = "production" }
variable "vpc_cidr"      { default = "10.100.0.0/16" }

# ── VPC ─────────────────────────────────────────────────────────────
resource "aws_vpc" "enscp" {
  cidr_block           = var.vpc_cidr
  enable_dns_hostnames = true
  tags = { Name = "enscp-${var.environment}" }
}

resource "aws_subnet" "private" {
  count             = 2
  vpc_id            = aws_vpc.enscp.id
  cidr_block        = cidrsubnet(var.vpc_cidr, 8, count.index)
  availability_zone = data.aws_availability_zones.available.names[count.index]
  tags = { Name = "enscp-private-${count.index}" }
}

data "aws_availability_zones" "available" {}

# ── Security Group ───────────────────────────────────────────────────
resource "aws_security_group" "enscp" {
  name   = "enscp-${var.environment}"
  vpc_id = aws_vpc.enscp.id

  ingress {
    from_port   = 8000
    to_port     = 8000
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
    description = "Backend API — internal only"
  }
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
    description = "HTTPS — internal only"
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
  tags = { Name = "enscp-${var.environment}" }
}

# ── RDS PostgreSQL ───────────────────────────────────────────────────
resource "aws_db_instance" "enscp" {
  identifier             = "enscp-${var.environment}"
  engine                 = "postgres"
  engine_version         = "16.2"
  instance_class         = "db.r6g.2xlarge"
  allocated_storage      = 100
  storage_encrypted      = true
  db_name                = "enscp"
  username               = "enscp"
  password               = random_password.db.result
  multi_az               = true
  skip_final_snapshot    = false
  final_snapshot_identifier = "enscp-final-${formatdate("YYYYMMDD", timestamp())}"
  backup_retention_period = 30
  deletion_protection    = true
  vpc_security_group_ids = [aws_security_group.enscp.id]
  tags = { Name = "enscp-${var.environment}" }
}

resource "random_password" "db" {
  length  = 32
  special = true
}

# ── ElastiCache Redis ────────────────────────────────────────────────
resource "aws_elasticache_replication_group" "enscp" {
  replication_group_id = "enscp-${var.environment}"
  description          = "ENSCP Redis — Celery broker + cache"
  node_type            = "cache.r6g.large"
  num_cache_clusters   = 2
  automatic_failover_enabled = true
  at_rest_encryption_enabled = true
  transit_encryption_enabled = true
  tags = { Name = "enscp-${var.environment}" }
}

# ── GPU Inference Nodes (g5.12xlarge — 4x A10G) ──────────────────────
resource "aws_instance" "inference" {
  count                  = 2
  ami                    = data.aws_ami.amazon_linux_gpu.id
  instance_type          = "g5.12xlarge"
  subnet_id              = aws_subnet.private[0].id
  vpc_security_group_ids = [aws_security_group.enscp.id]
  ebs_optimized          = true

  root_block_device {
    volume_size = 200
    volume_type = "gp3"
    encrypted   = true
  }

  user_data = base64encode(<<-EOF
    #!/bin/bash
    curl -fsSL https://ollama.com/install.sh | sh
    systemctl enable ollama
    systemctl start ollama
    sleep 10
    ollama pull phi4
    ollama pull phi3.5:mini
  EOF
  )

  tags = { Name = "enscp-inference-${count.index}" }
}

data "aws_ami" "amazon_linux_gpu" {
  most_recent = true
  owners      = ["amazon"]
  filter {
    name   = "name"
    values = ["Deep Learning Base OSS Nvidia Driver GPU AMI (Amazon Linux 2) *"]
  }
}

# ── OpenSearch (Audit Logs) ──────────────────────────────────────────
resource "aws_opensearch_domain" "audit" {
  domain_name    = "enscp-audit-${var.environment}"
  engine_version = "OpenSearch_2.11"

  cluster_config {
    instance_type  = "r6g.large.search"
    instance_count = 3
    zone_awareness_enabled = true
  }

  encrypt_at_rest      { enabled = true }
  node_to_node_encryption { enabled = true }
  domain_endpoint_options { enforce_https = true }

  ebs_options {
    ebs_enabled = true
    volume_size = 100
    volume_type = "gp3"
  }

  tags = { Name = "enscp-audit-${var.environment}" }
}

# ── S3 — Model Weights + Training Data ──────────────────────────────
resource "aws_s3_bucket" "models" {
  bucket = "enscp-models-${var.environment}-${data.aws_caller_identity.current.account_id}"
  tags   = { Name = "enscp-models" }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "models" {
  bucket = aws_s3_bucket.models.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "aws:kms"
    }
  }
}

resource "aws_s3_bucket_versioning" "models" {
  bucket = aws_s3_bucket.models.id
  versioning_configuration { status = "Enabled" }
}

data "aws_caller_identity" "current" {}

# ── Outputs ──────────────────────────────────────────────────────────
output "rds_endpoint"        { value = aws_db_instance.enscp.endpoint }
output "redis_endpoint"      { value = aws_elasticache_replication_group.enscp.primary_endpoint_address }
output "opensearch_endpoint" { value = aws_opensearch_domain.audit.endpoint }
output "models_bucket"       { value = aws_s3_bucket.models.id }
output "inference_ips"       { value = aws_instance.inference[*].private_ip }
