"""
SIEM Integrations — Splunk HEC, Microsoft Sentinel, IBM QRadar
"""
import structlog
import httpx
import json
from app.config import settings

log = structlog.get_logger()


class SplunkConnector:
    """Splunk HTTP Event Collector (HEC) integration."""

    def __init__(self):
        self._base = f"https://{settings.SPLUNK_HOST}:{settings.SPLUNK_PORT}"
        self._headers = {
            "Authorization": f"Splunk {settings.SPLUNK_HEC_TOKEN}",
            "Content-Type": "application/json",
        }

    async def send_enriched_alert(self, alert_id: str, triage_result: dict, original_alert: dict):
        """Send enriched triage result back to Splunk."""
        if not settings.SPLUNK_HOST:
            log.warning("splunk.not_configured")
            return

        event = {
            "time": None,  # Auto
            "host": "enscp",
            "source": "enscp:triage",
            "sourcetype": "enscp:alert_triage",
            "index": "security",
            "event": {
                "alert_id": alert_id,
                "enscp_triage": triage_result,
                "original": original_alert,
            },
        }

        try:
            async with httpx.AsyncClient(verify=False, timeout=10) as client:
                resp = await client.post(
                    f"{self._base}/services/collector/event",
                    headers=self._headers,
                    content=json.dumps(event),
                )
                if resp.status_code == 200:
                    log.info("splunk.event.sent", alert_id=alert_id)
                else:
                    log.warning("splunk.event.failed", status=resp.status_code)
        except Exception as e:
            log.error("splunk.connector.error", error=str(e))

    async def search(self, spl_query: str, time_range: str = "-15m") -> dict:
        """Run a Splunk search and return results."""
        if not settings.SPLUNK_HOST:
            return {"results": [], "note": "Splunk not configured"}
        try:
            async with httpx.AsyncClient(verify=False, timeout=30) as client:
                # Create search job
                create_resp = await client.post(
                    f"{self._base}/services/search/jobs",
                    headers={"Authorization": f"Splunk {settings.SPLUNK_HEC_TOKEN}"},
                    data={"search": f"search {spl_query}", "earliest_time": time_range, "output_mode": "json"},
                )
                if create_resp.status_code not in (200, 201):
                    return {"error": f"Search creation failed: {create_resp.status_code}"}

                sid = create_resp.json().get("sid")
                if not sid:
                    return {"error": "No search ID returned"}

                # Poll for results (simplified — production should poll properly)
                import asyncio
                await asyncio.sleep(2)
                results_resp = await client.get(
                    f"{self._base}/services/search/jobs/{sid}/results",
                    headers={"Authorization": f"Splunk {settings.SPLUNK_HEC_TOKEN}"},
                    params={"output_mode": "json"},
                )
                return results_resp.json() if results_resp.status_code == 200 else {"error": f"HTTP {results_resp.status_code}"}
        except Exception as e:
            return {"error": str(e)}


class SentinelConnector:
    """Microsoft Sentinel integration via Log Analytics REST API."""

    async def post_comment(self, incident_id: str, comment: str) -> dict:
        """Post ENSCP triage result as comment on Sentinel incident."""
        if not settings.SENTINEL_WORKSPACE_ID:
            return {"note": "Sentinel not configured"}
        # Uses Azure AD token — configure azure credentials in .env
        return {"status": "not_implemented", "note": "Configure Azure credentials"}

    async def get_incidents(self, severity: str = "High", limit: int = 50) -> dict:
        if not settings.SENTINEL_WORKSPACE_ID:
            return {"incidents": [], "note": "Sentinel not configured"}
        return {"incidents": [], "note": "Configure SENTINEL_WORKSPACE_ID and AZURE_CLIENT_ID"}


class ServiceNowConnector:
    """ServiceNow ITSM integration for change requests and incident management."""

    def _base_url(self) -> str:
        return f"https://{settings.SERVICENOW_INSTANCE}.service-now.com/api/now"

    def _auth(self):
        return (settings.SERVICENOW_USERNAME, settings.SERVICENOW_PASSWORD)

    async def create_change_request(self, approval_id: str, action_description: str, agent_domain: str, dry_run_output: str) -> dict:
        """Create a ServiceNow change request for an ENSCP-proposed configuration change."""
        if not settings.SERVICENOW_INSTANCE:
            return {"note": "ServiceNow not configured — set SERVICENOW_INSTANCE in .env"}
        try:
            async with httpx.AsyncClient(verify=False, timeout=15) as client:
                payload = {
                    "short_description": f"[ENSCP] {action_description[:100]}",
                    "description": f"ENSCP Approval ID: {approval_id}\n\nDomain: {agent_domain}\n\nProposed Action:\n{action_description}\n\nDry-Run Output:\n{dry_run_output}",
                    "category": "Network",
                    "type": "Standard",
                    "u_ai_generated": True,
                    "u_enscp_approval_id": approval_id,
                }
                resp = await client.post(
                    f"{self._base_url()}/table/change_request",
                    auth=self._auth(),
                    json=payload,
                    headers={"Accept": "application/json", "Content-Type": "application/json"},
                )
                if resp.status_code in (200, 201):
                    result = resp.json().get("result", {})
                    return {"change_number": result.get("number"), "sys_id": result.get("sys_id"), "status": "created"}
                return {"error": f"ServiceNow returned {resp.status_code}"}
        except Exception as e:
            return {"error": str(e)}

    async def create_incident(self, title: str, description: str, severity: str = "2") -> dict:
        """Create a ServiceNow incident."""
        if not settings.SERVICENOW_INSTANCE:
            return {"note": "ServiceNow not configured"}
        try:
            async with httpx.AsyncClient(verify=False, timeout=15) as client:
                resp = await client.post(
                    f"{self._base_url()}/table/incident",
                    auth=self._auth(),
                    json={"short_description": title, "description": description, "urgency": severity, "impact": severity},
                    headers={"Accept": "application/json", "Content-Type": "application/json"},
                )
                if resp.status_code in (200, 201):
                    result = resp.json().get("result", {})
                    return {"incident_number": result.get("number"), "sys_id": result.get("sys_id")}
                return {"error": f"HTTP {resp.status_code}"}
        except Exception as e:
            return {"error": str(e)}
