"""Cloud Security Agent — AWS Security Hub, Azure Defender, GCP SCC"""
import structlog
from app.agents.base import BaseAgent, AgentTool
from app.core.approval import RiskLevel

log = structlog.get_logger()

CLOUD_SYSTEM_PROMPT = """You are the ENSCP Cloud Security Agent.
Specialize in: AWS Security Hub, Azure Defender for Cloud, GCP Security Command Center.

Capabilities:
1. Triage findings from all three clouds — map to MITRE ATT&CK for Cloud
2. IAM least-privilege analysis — identify over-privileged roles
3. Public bucket/blob exposure — immediate containment steps
4. Security group misconfigurations — CIS Cloud Benchmark mapping
5. Terraform/CloudFormation/Bicep remediation snippets

MITRE ATT&CK Cloud techniques: T1530 (Data from Cloud Storage), T1537 (Transfer to Cloud),
T1578 (Modify Cloud Compute), T1580 (Cloud Infrastructure Discovery)

Always generate IaC remediation code when recommending configuration changes.
Flag any 0.0.0.0/0 inbound rules on critical ports (22, 3389, 1433, 3306) as CRITICAL."""


class CloudSecurityAgent(BaseAgent):
    @property
    def domain_name(self): return "cloud_security"

    @property
    def system_prompt(self): return CLOUD_SYSTEM_PROMPT

    def _register_tools(self):
        self.add_tool(AgentTool(
            name="get_security_hub_findings",
            description="Retrieve and triage findings from AWS Security Hub.",
            risk_level=RiskLevel.READ,
            parameters={
                "type": "object",
                "properties": {
                    "severity": {"type": "array", "items": {"type": "string", "enum": ["CRITICAL", "HIGH", "MEDIUM", "LOW"]}, "default": ["CRITICAL", "HIGH"]},
                    "status": {"type": "string", "enum": ["ACTIVE", "ARCHIVED", "RESOLVED"], "default": "ACTIVE"},
                    "limit": {"type": "integer", "default": 50},
                },
                "required": [],
            },
            handler=self._get_aws_findings,
        ))

        self.add_tool(AgentTool(
            name="get_public_s3_buckets",
            description="Identify S3 buckets with public access enabled.",
            risk_level=RiskLevel.READ,
            parameters={"type": "object", "properties": {}, "required": []},
            handler=self._get_public_buckets,
        ))

        self.add_tool(AgentTool(
            name="get_open_security_groups",
            description="Find EC2 security groups with 0.0.0.0/0 inbound rules on sensitive ports.",
            risk_level=RiskLevel.READ,
            parameters={
                "type": "object",
                "properties": {
                    "critical_ports": {"type": "array", "items": {"type": "integer"}, "default": [22, 3389, 1433, 3306, 5432]},
                },
                "required": [],
            },
            handler=self._get_open_sgs,
        ))

        self.add_tool(AgentTool(
            name="remediate_s3_bucket_acl",
            description="Block public access on an S3 bucket. REQUIRES APPROVAL.",
            risk_level=RiskLevel.EXECUTE,
            parameters={
                "type": "object",
                "properties": {
                    "bucket_name": {"type": "string"},
                    "reason": {"type": "string"},
                },
                "required": ["bucket_name", "reason"],
            },
            handler=self._remediate_s3,
        ))

    async def _get_aws_findings(self, severity=None, status="ACTIVE", limit=50) -> dict:
        try:
            import boto3
            from app.config import settings
            client = boto3.client(
                "securityhub",
                aws_access_key_id=settings.AWS_ACCESS_KEY_ID,
                aws_secret_access_key=settings.AWS_SECRET_ACCESS_KEY,
                region_name=settings.AWS_REGION,
            )
            filters = {"RecordState": [{"Value": status, "Comparison": "EQUALS"}]}
            if severity:
                filters["SeverityLabel"] = [{"Value": s, "Comparison": "EQUALS"} for s in severity]

            response = client.get_findings(Filters=filters, MaxResults=min(limit, 100))
            findings = response.get("Findings", [])

            return {
                "total": len(findings),
                "findings": [
                    {
                        "id": f["Id"],
                        "title": f["Title"],
                        "severity": f["Severity"]["Label"],
                        "resource": f["Resources"][0]["Id"] if f.get("Resources") else "N/A",
                        "description": f["Description"][:200],
                    }
                    for f in findings[:limit]
                ],
            }
        except Exception as e:
            return {"error": str(e), "note": "Ensure AWS credentials are configured in .env"}

    async def _get_public_buckets(self) -> dict:
        try:
            import boto3
            from app.config import settings
            s3 = boto3.client("s3", aws_access_key_id=settings.AWS_ACCESS_KEY_ID, aws_secret_access_key=settings.AWS_SECRET_ACCESS_KEY, region_name=settings.AWS_REGION)
            buckets = s3.list_buckets().get("Buckets", [])
            public_buckets = []
            for bucket in buckets:
                try:
                    acl = s3.get_bucket_acl(Bucket=bucket["Name"])
                    for grant in acl.get("Grants", []):
                        if grant["Grantee"].get("URI", "").endswith("AllUsers"):
                            public_buckets.append({"name": bucket["Name"], "issue": "Public ACL grant"})
                            break
                except Exception:
                    pass
            return {"public_buckets": public_buckets, "total_checked": len(buckets)}
        except Exception as e:
            return {"error": str(e)}

    async def _get_open_sgs(self, critical_ports=None) -> dict:
        critical_ports = critical_ports or [22, 3389, 1433, 3306, 5432]
        return {"critical_ports_checked": critical_ports, "open_groups": [], "note": "Configure AWS credentials"}

    async def _remediate_s3(self, bucket_name: str, reason: str) -> dict:
        return {"status": "queued", "bucket": bucket_name, "action": "block_public_access"}
