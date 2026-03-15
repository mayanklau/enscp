"""
Email Gateway Agent — Proofpoint TAP, Mimecast, Cisco ESA
EG-001 through EG-007
"""
import re
import structlog
from app.agents.base import BaseAgent, AgentTool
from app.core.approval import RiskLevel
from app.tools.vendors import proofpoint, mimecast

log = structlog.get_logger()

EMAIL_GW_SYSTEM_PROMPT = """You are the ENSCP Email Gateway Agent — an expert in enterprise email security.

You specialize in:
- Proofpoint TAP (Targeted Attack Protection) / TRAP / POD
- Mimecast Email Security
- Cisco Email Security Appliance (ESA) / Cisco Secure Email
- Microsoft EOP / Defender for Office 365

Your capabilities:
1. **Email Header Analysis**: Parse raw headers for SPF/DKIM/DMARC failures, routing anomalies, header injection
2. **Phishing Detection**: Lookalike domains (Levenshtein ≤ 2), display name spoofing, suspicious URL patterns
3. **Threat Classification**: Phishing, BEC (Business Email Compromise), malware delivery, spam, bulk
4. **DMARC/DKIM/SPF Diagnostics**: Full authentication chain analysis and remediation guidance
5. **Policy Recommendations**: Proofpoint TAP rules, Mimecast gateway policies, ESA content filters
6. **False Positive Management**: Allow-list refinement, sender reputation scoring

Header analysis format:
- Always check: Received chain, Authentication-Results, DKIM-Signature, Return-Path, X-Originating-IP
- Flag: Authentication failures, header injection indicators, routing anomalies
- MITRE ATT&CK mapping: T1566.001 (Spearphishing Attachment), T1566.002 (Spearphishing Link), T1586.002 (Email Accounts)

All quarantine/release/block actions require human approval.
State confidence level (HIGH/MEDIUM/LOW) for all threat classifications."""


class EmailGatewayAgent(BaseAgent):

    @property
    def domain_name(self) -> str:
        return "email_gateway"

    @property
    def system_prompt(self) -> str:
        return EMAIL_GW_SYSTEM_PROMPT

    def _register_tools(self):
        self.add_tool(AgentTool(
            name="analyze_email_headers",
            description="Parse and analyze raw email headers for authentication failures, routing anomalies, and phishing indicators.",
            risk_level=RiskLevel.READ,
            parameters={
                "type": "object",
                "properties": {
                    "raw_headers": {"type": "string", "description": "Full raw email headers as string"},
                    "sender_domain": {"type": "string", "description": "Expected sender domain for DMARC check"},
                },
                "required": ["raw_headers"],
            },
            handler=self._analyze_headers,
        ))

        self.add_tool(AgentTool(
            name="check_url_reputation",
            description="Submit URLs from email for reputation check (local MISP + optional VirusTotal).",
            risk_level=RiskLevel.READ,
            parameters={
                "type": "object",
                "properties": {
                    "urls": {"type": "array", "items": {"type": "string"}, "description": "List of URLs to check"},
                },
                "required": ["urls"],
            },
            handler=self._check_url_reputation,
        ))

        self.add_tool(AgentTool(
            name="get_quarantined_messages",
            description="Retrieve quarantined messages from Proofpoint or Mimecast matching search criteria.",
            risk_level=RiskLevel.READ,
            parameters={
                "type": "object",
                "properties": {
                    "platform": {"type": "string", "enum": ["proofpoint", "mimecast", "esa"]},
                    "sender": {"type": "string"},
                    "recipient": {"type": "string"},
                    "subject": {"type": "string"},
                    "hours_back": {"type": "integer", "default": 24},
                },
                "required": ["platform"],
            },
            handler=self._get_quarantine,
        ))

        self.add_tool(AgentTool(
            name="get_click_data",
            description="Retrieve Proofpoint TAP click data for users who clicked suspicious URLs.",
            risk_level=RiskLevel.READ,
            parameters={
                "type": "object",
                "properties": {
                    "time_window": {"type": "string", "enum": ["1h", "6h", "24h", "7d"], "default": "24h"},
                    "threat_type": {"type": "string", "enum": ["all", "phish", "malware", "spam"], "default": "all"},
                },
                "required": [],
            },
            handler=self._get_click_data,
        ))

        self.add_tool(AgentTool(
            name="check_dmarc_alignment",
            description="Check DMARC, DKIM, and SPF configuration for a domain. Returns full diagnostic.",
            risk_level=RiskLevel.READ,
            parameters={
                "type": "object",
                "properties": {
                    "domain": {"type": "string", "description": "Domain to check (e.g., corp.com)"},
                },
                "required": ["domain"],
            },
            handler=self._check_dmarc,
        ))

        self.add_tool(AgentTool(
            name="quarantine_message",
            description="Quarantine a specific email message by Message-ID. REQUIRES APPROVAL.",
            risk_level=RiskLevel.EXECUTE,
            parameters={
                "type": "object",
                "properties": {
                    "platform": {"type": "string", "enum": ["proofpoint", "mimecast"]},
                    "message_id": {"type": "string"},
                    "reason": {"type": "string"},
                },
                "required": ["platform", "message_id", "reason"],
            },
            handler=self._quarantine_message,
        ))

        self.add_tool(AgentTool(
            name="block_sender_domain",
            description="Add a sender or domain to the email block list. REQUIRES APPROVAL.",
            risk_level=RiskLevel.EXECUTE,
            parameters={
                "type": "object",
                "properties": {
                    "platform": {"type": "string", "enum": ["proofpoint", "mimecast", "esa"]},
                    "block_type": {"type": "string", "enum": ["sender", "domain", "ip"]},
                    "value": {"type": "string", "description": "Email, domain, or IP to block"},
                    "reason": {"type": "string"},
                },
                "required": ["platform", "block_type", "value", "reason"],
            },
            handler=self._block_sender,
        ))

    async def _analyze_headers(self, raw_headers: str, sender_domain: str = None) -> dict:
        """Parse email headers and detect authentication failures + phishing indicators."""
        findings = []
        auth_results = {}

        # SPF check
        spf_match = re.search(r'spf=(\S+)', raw_headers, re.IGNORECASE)
        if spf_match:
            spf_result = spf_match.group(1).lower()
            auth_results["spf"] = spf_result
            if spf_result in ("fail", "softfail"):
                findings.append({
                    "type": "spf_failure",
                    "severity": "HIGH",
                    "description": f"SPF {spf_result.upper()} — sending server not authorized",
                    "mitre_ttp": "T1566.001",
                })

        # DKIM check
        dkim_match = re.search(r'dkim=(\S+)', raw_headers, re.IGNORECASE)
        if dkim_match:
            dkim_result = dkim_match.group(1).lower()
            auth_results["dkim"] = dkim_result
            if dkim_result in ("fail", "none"):
                findings.append({
                    "type": "dkim_failure",
                    "severity": "HIGH",
                    "description": f"DKIM {dkim_result.upper()} — message integrity not verified",
                    "mitre_ttp": "T1566.001",
                })

        # DMARC check
        dmarc_match = re.search(r'dmarc=(\S+)', raw_headers, re.IGNORECASE)
        if dmarc_match:
            dmarc_result = dmarc_match.group(1).lower()
            auth_results["dmarc"] = dmarc_result
            if dmarc_result == "fail":
                findings.append({
                    "type": "dmarc_failure",
                    "severity": "CRITICAL",
                    "description": "DMARC FAIL — email fails domain alignment check",
                    "mitre_ttp": "T1566.001",
                    "recommendation": "Verify SPF and DKIM alignment. Check DMARC policy (p=reject recommended).",
                })

        # Display name spoofing check
        from_match = re.search(r'From:.*?"?([^"<\n]+)"?\s*<([^>]+)>', raw_headers, re.IGNORECASE)
        if from_match:
            display_name = from_match.group(1).strip()
            email_addr = from_match.group(2).strip()
            email_domain = email_addr.split("@")[-1] if "@" in email_addr else ""

            if sender_domain and email_domain and email_domain != sender_domain:
                findings.append({
                    "type": "display_name_spoof",
                    "severity": "HIGH",
                    "description": f"Display name '{display_name}' with domain '{email_domain}' doesn't match expected '{sender_domain}'",
                    "mitre_ttp": "T1586.002",
                })

        # Extract URLs from headers
        urls = re.findall(r'https?://[^\s<>"]+', raw_headers)

        return {
            "auth_results": auth_results,
            "findings": findings,
            "critical_count": sum(1 for f in findings if f["severity"] == "CRITICAL"),
            "high_count": sum(1 for f in findings if f["severity"] == "HIGH"),
            "urls_found": urls[:10],
            "overall_risk": "CRITICAL" if any(f["severity"] == "CRITICAL" for f in findings) else
                           "HIGH" if findings else "LOW",
        }

    async def _check_url_reputation(self, urls: list) -> dict:
        # Would integrate with MISP and VirusTotal
        return {"urls_checked": len(urls), "results": [{"url": u, "status": "check_misp"} for u in urls]}

    async def _get_quarantine(self, platform: str, sender: str = None, recipient: str = None, subject: str = None, hours_back: int = 24) -> dict:
        try:
            if platform == "proofpoint":
                return await proofpoint.get_quarantine(hours_back=hours_back, sender=sender)
            elif platform == "mimecast":
                return await mimecast.get_held_messages(hours_back=hours_back)
            return {"messages": [], "platform": platform}
        except Exception as e:
            return {"error": str(e)}

    async def _get_click_data(self, time_window: str = "24h", threat_type: str = "all") -> dict:
        try:
            return await proofpoint.get_clicks(time_window=time_window, threat_type=threat_type)
        except Exception as e:
            return {"error": str(e)}

    async def _check_dmarc(self, domain: str) -> dict:
        import dns.resolver
        results = {"domain": domain, "spf": None, "dmarc": None, "dkim_selectors": []}
        try:
            # SPF TXT record
            try:
                spf_records = dns.resolver.resolve(domain, "TXT")
                for r in spf_records:
                    if "v=spf1" in str(r):
                        results["spf"] = {"record": str(r), "status": "found"}
                        break
            except Exception:
                results["spf"] = {"status": "not_found", "recommendation": f"Add SPF TXT record to {domain}"}

            # DMARC
            try:
                dmarc_records = dns.resolver.resolve(f"_dmarc.{domain}", "TXT")
                for r in dmarc_records:
                    if "v=DMARC1" in str(r):
                        record_str = str(r)
                        policy_match = re.search(r'p=(\w+)', record_str)
                        results["dmarc"] = {
                            "record": record_str,
                            "policy": policy_match.group(1) if policy_match else "none",
                            "status": "found",
                        }
                        if results["dmarc"]["policy"] != "reject":
                            results["dmarc"]["recommendation"] = "Upgrade DMARC policy to p=reject for maximum protection"
                        break
            except Exception:
                results["dmarc"] = {"status": "not_found", "recommendation": f"Add DMARC TXT record to _dmarc.{domain}"}
        except Exception:
            pass

        return results

    async def _quarantine_message(self, platform: str, message_id: str, reason: str) -> dict:
        return {"status": "queued", "platform": platform, "message_id": message_id, "reason": reason}

    async def _block_sender(self, platform: str, block_type: str, value: str, reason: str) -> dict:
        return {"status": "queued", "platform": platform, "block_type": block_type, "value": value}
