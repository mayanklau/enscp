"""
Palo Alto PAN-OS Connector
Uses pan-python + PAN-OS REST API
"""
import structlog
import httpx
from app.config import settings

log = structlog.get_logger()


def _get_headers() -> dict:
    return {"X-PAN-KEY": settings.PANOS_API_KEY, "Content-Type": "application/json"}


def _base_url() -> str:
    return f"https://{settings.PANOS_HOST}/restapi/v10.1"


async def get_security_rules(vsys: str = "vsys1") -> dict:
    """Retrieve all security policy rules from PAN-OS."""
    if not settings.PANOS_HOST:
        return {"rules": [], "note": "PANOS_HOST not configured. Set in .env"}

    try:
        async with httpx.AsyncClient(verify=False, timeout=15) as client:
            resp = await client.get(
                f"{_base_url()}/Device/VirtualSystems/{vsys}/Policies/SecurityRules",
                headers=_get_headers(),
            )
            if resp.status_code == 200:
                data = resp.json()
                rules = data.get("result", {}).get("entry", [])
                if isinstance(rules, dict):
                    rules = [rules]
                return {
                    "vsys": vsys,
                    "total_rules": len(rules),
                    "rules": [_normalize_panos_rule(r) for r in rules],
                }
            return {"error": f"PAN-OS returned HTTP {resp.status_code}", "body": resp.text[:200]}
    except Exception as e:
        log.error("panos.get_rules.failed", error=str(e))
        return {"error": str(e)}


def _normalize_panos_rule(raw: dict) -> dict:
    """Normalize PAN-OS rule to common format."""
    return {
        "name": raw.get("@name", ""),
        "source_zone": raw.get("from", {}).get("member", []),
        "destination_zone": raw.get("to", {}).get("member", []),
        "source": raw.get("source", {}).get("member", ["any"]),
        "destination": raw.get("destination", {}).get("member", ["any"]),
        "application": raw.get("application", {}).get("member", ["any"]),
        "service": raw.get("service", {}).get("member", ["application-default"]),
        "action": raw.get("action", "deny"),
        "log_start": raw.get("log-start") == "yes",
        "log_end": raw.get("log-end", "yes") == "yes",
        "disabled": raw.get("disabled") == "yes",
        "description": raw.get("description", ""),
        "profile_setting": raw.get("profile-setting", {}),
        "group": raw.get("profile-setting", {}).get("group", {}).get("member", []),
    }


async def get_nat_rules(vsys: str = "vsys1") -> dict:
    if not settings.PANOS_HOST:
        return {"rules": [], "note": "PANOS_HOST not configured"}
    try:
        async with httpx.AsyncClient(verify=False, timeout=15) as client:
            resp = await client.get(
                f"{_base_url()}/Device/VirtualSystems/{vsys}/Policies/NATRules",
                headers=_get_headers(),
            )
            if resp.status_code == 200:
                rules = resp.json().get("result", {}).get("entry", [])
                if isinstance(rules, dict):
                    rules = [rules]
                return {"nat_rules": rules, "total": len(rules)}
            return {"error": f"HTTP {resp.status_code}"}
    except Exception as e:
        return {"error": str(e)}


async def get_security_profiles() -> dict:
    if not settings.PANOS_HOST:
        return {"profiles": [], "note": "PANOS_HOST not configured"}
    try:
        async with httpx.AsyncClient(verify=False, timeout=15) as client:
            resp = await client.get(
                f"{_base_url()}/Objects/SecurityProfileGroups",
                headers=_get_headers(),
            )
            if resp.status_code == 200:
                groups = resp.json().get("result", {}).get("entry", [])
                if isinstance(groups, dict):
                    groups = [groups]
                return {"profile_groups": groups, "total": len(groups)}
            return {"error": f"HTTP {resp.status_code}"}
    except Exception as e:
        return {"error": str(e)}


async def create_security_rule(rule_name: str, source_zone: str, destination_zone: str,
                                application: list, action: str, **kwargs) -> dict:
    """Create a new security rule (dry-run compatible)."""
    if not settings.PANOS_HOST:
        return {"note": "PANOS_HOST not configured"}

    rule_body = {
        "@name": rule_name,
        "from": {"member": [source_zone]},
        "to": {"member": [destination_zone]},
        "source": {"member": kwargs.get("source_address", ["any"])},
        "destination": {"member": kwargs.get("destination_address", ["any"])},
        "application": {"member": application},
        "service": {"member": kwargs.get("service", ["application-default"])},
        "action": action,
        "log-end": "yes",
        "description": kwargs.get("description", "Created by ENSCP"),
    }

    if kwargs.get("security_profile_group"):
        rule_body["profile-setting"] = {"group": {"member": [kwargs["security_profile_group"]]}}

    # Dry-run: validate structure
    import json
    dry_run_output = f"[DRY-RUN] PAN-OS Security Rule:\n{json.dumps(rule_body, indent=2)}\n\nEquivalent CLI:\nset security policies vsys1 security rules {rule_name} from {source_zone} to {destination_zone} application {' '.join(application)} action {action} log-end yes"

    return {"dry_run": dry_run_output, "rule_body": rule_body, "status": "pending_approval"}


async def disable_rule(rule_name: str, vsys: str = "vsys1") -> dict:
    if not settings.PANOS_HOST:
        return {"note": "PANOS_HOST not configured"}
    return {
        "dry_run": f"[DRY-RUN] Would disable rule '{rule_name}' in {vsys}\nCLI: set security policies vsys1 security rules {rule_name} disabled yes",
        "status": "pending_approval",
    }


async def commit(description: str = "ENSCP automated commit") -> dict:
    """Commit pending PAN-OS changes."""
    if not settings.PANOS_HOST:
        return {"note": "PANOS_HOST not configured"}
    try:
        async with httpx.AsyncClient(verify=False, timeout=60) as client:
            resp = await client.post(
                f"https://{settings.PANOS_HOST}/api/",
                params={
                    "type": "commit",
                    "cmd": f"<commit><description>{description}</description></commit>",
                    "key": settings.PANOS_API_KEY,
                },
                timeout=60,
            )
            return {"status": resp.status_code, "response": resp.text[:500]}
    except Exception as e:
        return {"error": str(e)}
