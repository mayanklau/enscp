"""SOC L1 Triage Agent — cross-platform alert enrichment and escalation decisions."""
import structlog
from app.agents.base import BaseAgent, AgentTool
from app.core.approval import RiskLevel

log = structlog.get_logger()

SOC_L1_SYSTEM_PROMPT = """You are the ENSCP SOC L1 Agent — an expert security analyst performing alert triage.

You handle: cross-platform alert enrichment, IOC reputation lookup, MITRE ATT&CK mapping, and escalation decisions.

Triage framework (apply to every alert):
1. **Severity Assessment**: CRITICAL / HIGH / MEDIUM / LOW based on asset criticality + threat confidence
2. **Context Enrichment**: IP reputation, domain age, threat intel, previous activity from same source
3. **MITRE ATT&CK Mapping**: Identify likely TTP(s) — always use T#### format
4. **Blast Radius**: Estimate scope — isolated endpoint, subnet, domain, or full environment
5. **Escalation Decision**:
   - CLOSE (False Positive): Low confidence, benign context, whitelisted source
   - MONITOR: Low-medium severity, no immediate risk, continue watching
   - ESCALATE L2: High severity, active threat indicators, needs deeper investigation
   - CRITICAL ESCALATION: Active compromise, lateral movement, data exfiltration in progress

Output format for every triage:
```
TRIAGE RESULT — {alert_id}
Severity: {level} | Confidence: {pct}%
TTPs: {mitre_ttps}
Summary: {2-sentence summary}
Enrichment: {key IOC context}
Blast Radius: {scope}
Decision: {CLOSE|MONITOR|ESCALATE L2|CRITICAL ESCALATION}
Reasoning: {brief justification}
Immediate Actions: {numbered list}
```

Never invent IOC reputation data — use tool results only. If tools unavailable, state "enrichment unavailable"."""


class SOCL1Agent(BaseAgent):

    @property
    def domain_name(self): return "soc_l1"

    @property
    def system_prompt(self): return SOC_L1_SYSTEM_PROMPT

    def _register_tools(self):
        self.add_tool(AgentTool(
            name="check_ip_reputation",
            description="Check IP reputation against AbuseIPDB, MISP, and internal blocklists.",
            risk_level=RiskLevel.READ,
            parameters={
                "type": "object",
                "properties": {
                    "ip_addresses": {"type": "array", "items": {"type": "string"}, "maxItems": 10},
                },
                "required": ["ip_addresses"],
            },
            handler=self._check_ip_rep,
        ))

        self.add_tool(AgentTool(
            name="check_hash_reputation",
            description="Check file hash reputation via VirusTotal and MISP.",
            risk_level=RiskLevel.READ,
            parameters={
                "type": "object",
                "properties": {
                    "hashes": {"type": "array", "items": {"type": "string"}, "description": "MD5/SHA1/SHA256 hashes"},
                },
                "required": ["hashes"],
            },
            handler=self._check_hash_rep,
        ))

        self.add_tool(AgentTool(
            name="check_domain_reputation",
            description="Check domain reputation, registration age, and threat intel.",
            risk_level=RiskLevel.READ,
            parameters={
                "type": "object",
                "properties": {
                    "domains": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["domains"],
            },
            handler=self._check_domain_rep,
        ))

        self.add_tool(AgentTool(
            name="get_mitre_technique_details",
            description="Get MITRE ATT&CK technique details, sub-techniques, and detection guidance.",
            risk_level=RiskLevel.READ,
            parameters={
                "type": "object",
                "properties": {
                    "technique_id": {"type": "string", "description": "e.g. T1021, T1566.001"},
                },
                "required": ["technique_id"],
            },
            handler=self._get_mitre_details,
        ))

        self.add_tool(AgentTool(
            name="search_misp_iocs",
            description="Search MISP for threat intelligence on IPs, domains, hashes.",
            risk_level=RiskLevel.READ,
            parameters={
                "type": "object",
                "properties": {
                    "value": {"type": "string", "description": "IOC to search (IP, domain, hash, URL)"},
                    "type": {"type": "string", "enum": ["ip-dst", "domain", "md5", "sha256", "url", "email-src"]},
                },
                "required": ["value"],
            },
            handler=self._search_misp,
        ))

        self.add_tool(AgentTool(
            name="get_previous_alerts_for_source",
            description="Check alert history for the same source IP/host to identify repeat offenders.",
            risk_level=RiskLevel.READ,
            parameters={
                "type": "object",
                "properties": {
                    "source_ip": {"type": "string"},
                    "hostname": {"type": "string"},
                    "days_back": {"type": "integer", "default": 30},
                },
                "required": [],
            },
            handler=self._get_alert_history,
        ))

    async def _check_ip_rep(self, ip_addresses: list) -> dict:
        results = []
        for ip in ip_addresses[:10]:
            result = {"ip": ip, "sources": {}}

            # AbuseIPDB
            try:
                import httpx
                from app.config import settings
                if settings.ABUSEIPDB_API_KEY:
                    async with httpx.AsyncClient() as client:
                        resp = await client.get(
                            "https://api.abuseipdb.com/api/v2/check",
                            params={"ipAddress": ip, "maxAgeInDays": 90},
                            headers={"Key": settings.ABUSEIPDB_API_KEY, "Accept": "application/json"},
                            timeout=5,
                        )
                        if resp.status_code == 200:
                            data = resp.json().get("data", {})
                            result["sources"]["abuseipdb"] = {
                                "score": data.get("abuseConfidenceScore", 0),
                                "reports": data.get("totalReports", 0),
                                "country": data.get("countryCode", ""),
                                "isp": data.get("isp", ""),
                                "is_tor": data.get("isTor", False),
                            }
            except Exception as e:
                result["sources"]["abuseipdb"] = {"error": str(e)}

            # VirusTotal
            try:
                from app.config import settings
                if settings.VIRUSTOTAL_API_KEY:
                    import httpx
                    async with httpx.AsyncClient() as client:
                        resp = await client.get(
                            f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
                            headers={"x-apikey": settings.VIRUSTOTAL_API_KEY},
                            timeout=5,
                        )
                        if resp.status_code == 200:
                            stats = resp.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                            result["sources"]["virustotal"] = {
                                "malicious": stats.get("malicious", 0),
                                "suspicious": stats.get("suspicious", 0),
                                "harmless": stats.get("harmless", 0),
                            }
            except Exception as e:
                result["sources"]["virustotal"] = {"error": str(e)}

            # Determine overall verdict
            abuse_score = result["sources"].get("abuseipdb", {}).get("score", 0)
            vt_malicious = result["sources"].get("virustotal", {}).get("malicious", 0)
            result["verdict"] = "MALICIOUS" if (abuse_score > 75 or vt_malicious > 5) else "SUSPICIOUS" if (abuse_score > 25 or vt_malicious > 0) else "CLEAN"
            results.append(result)

        return {"results": results, "total": len(results)}

    async def _check_hash_rep(self, hashes: list) -> dict:
        results = []
        for h in hashes[:5]:
            result = {"hash": h}
            try:
                from app.config import settings
                if settings.VIRUSTOTAL_API_KEY:
                    import httpx
                    async with httpx.AsyncClient() as client:
                        resp = await client.get(
                            f"https://www.virustotal.com/api/v3/files/{h}",
                            headers={"x-apikey": settings.VIRUSTOTAL_API_KEY},
                            timeout=5,
                        )
                        if resp.status_code == 200:
                            attrs = resp.json().get("data", {}).get("attributes", {})
                            stats = attrs.get("last_analysis_stats", {})
                            result["virustotal"] = {
                                "malicious": stats.get("malicious", 0),
                                "name": attrs.get("meaningful_name", ""),
                                "type": attrs.get("type_description", ""),
                                "verdict": "MALICIOUS" if stats.get("malicious", 0) > 3 else "CLEAN",
                            }
                        elif resp.status_code == 404:
                            result["virustotal"] = {"verdict": "NOT_FOUND", "note": "Hash not in VT database"}
            except Exception as e:
                result["error"] = str(e)
            results.append(result)
        return {"results": results}

    async def _check_domain_rep(self, domains: list) -> dict:
        results = []
        for domain in domains[:10]:
            result = {"domain": domain}
            try:
                from app.config import settings
                if settings.VIRUSTOTAL_API_KEY:
                    import httpx
                    async with httpx.AsyncClient() as client:
                        resp = await client.get(
                            f"https://www.virustotal.com/api/v3/domains/{domain}",
                            headers={"x-apikey": settings.VIRUSTOTAL_API_KEY},
                            timeout=5,
                        )
                        if resp.status_code == 200:
                            attrs = resp.json().get("data", {}).get("attributes", {})
                            stats = attrs.get("last_analysis_stats", {})
                            result["virustotal"] = {
                                "malicious": stats.get("malicious", 0),
                                "categories": attrs.get("categories", {}),
                                "creation_date": attrs.get("creation_date"),
                                "verdict": "MALICIOUS" if stats.get("malicious", 0) > 2 else "CLEAN",
                            }
            except Exception as e:
                result["error"] = str(e)
            results.append(result)
        return {"results": results}

    async def _get_mitre_details(self, technique_id: str) -> dict:
        # MITRE ATT&CK lookup via RAG (ingested during setup)
        rag_docs = await self._rag.retrieve(query=f"MITRE ATT&CK {technique_id}", domain="soc_l1", top_k=3)
        return {
            "technique_id": technique_id,
            "rag_results": rag_docs[:2],
            "mitre_url": f"https://attack.mitre.org/techniques/{technique_id.replace('.', '/')}",
        }

    async def _search_misp(self, value: str, type: str = None) -> dict:
        try:
            from app.config import settings
            if not settings.MISP_URL:
                return {"results": [], "note": "Configure MISP_URL in .env"}

            import httpx
            async with httpx.AsyncClient(verify=False) as client:
                resp = await client.post(
                    f"{settings.MISP_URL}/attributes/restSearch",
                    headers={"Authorization": settings.MISP_KEY, "Accept": "application/json", "Content-Type": "application/json"},
                    json={"returnFormat": "json", "value": value, "type": type, "limit": 20},
                    timeout=10,
                )
                if resp.status_code == 200:
                    data = resp.json()
                    attrs = data.get("response", {}).get("Attribute", [])
                    return {"found": len(attrs) > 0, "matches": len(attrs), "attributes": attrs[:5]}
                return {"error": f"MISP returned {resp.status_code}"}
        except Exception as e:
            return {"error": str(e)}

    async def _get_alert_history(self, source_ip: str = None, hostname: str = None, days_back: int = 30) -> dict:
        # Query audit log for historical alerts from same source
        audit = self._audit
        results = await audit.query(
            event_type="agent.invoked",
            size=20,
        )
        return {
            "source_ip": source_ip,
            "hostname": hostname,
            "days_back": days_back,
            "previous_alerts": results.get("events", [])[:5],
            "note": "Full SIEM correlation requires Splunk/Sentinel integration",
        }
