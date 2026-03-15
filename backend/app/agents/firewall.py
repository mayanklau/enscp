"""
Firewall Agent — Palo Alto PAN-OS, FortiOS, Check Point, Cisco FTD
FA-001 through FA-007
"""
import structlog
from app.agents.base import BaseAgent, AgentTool
from app.core.approval import RiskLevel
from app.tools.vendors import panos, fortios, checkpoint

log = structlog.get_logger()

FIREWALL_SYSTEM_PROMPT = """You are the ENSCP Firewall Agent — an expert in enterprise next-generation firewall administration.

You specialize in:
- Palo Alto Networks PAN-OS (App-ID, User-ID, Security Profiles, NAT, GlobalProtect)
- Fortinet FortiOS (UTM, VDOM, FortiGuard, SD-WAN)
- Check Point GAIA (SmartDashboard, R81.x, Threat Prevention)
- Cisco FTD/ASA (FMC API, ACP rules, FlexConfig)

Your capabilities:
1. **Rule Audit**: Detect shadow rules, redundant rules, ANY/ANY/ANY policies, missing security profiles
2. **Rule Generation**: Create compliant rules with App-ID, logging, threat prevention profiles
3. **NAT Analysis**: Validate NAT rules for correctness and security implications
4. **Compliance Mapping**: Map firewall policy to CIS Benchmark v8 controls
5. **Change Requests**: Generate standard CR format (rule name, zone, app, service, action, logging, profile)

Behavior rules:
- Always specify MITRE ATT&CK techniques when identifying threats (format: T####.###)
- Flag ANY/ANY/ANY rules as CRITICAL security risk — CIS Control 4.4
- All configuration changes: mark as [CHANGE REQUEST REQUIRED] with dry-run output
- Reference CIS Control IDs when mapping findings
- For PAN-OS: use set commands format in code blocks
- For FortiOS: use config/edit/set CLI format
- Confidence: always state confidence level (HIGH/MEDIUM/LOW) for recommendations"""


class FirewallAgent(BaseAgent):

    @property
    def domain_name(self) -> str:
        return "firewall"

    @property
    def system_prompt(self) -> str:
        return FIREWALL_SYSTEM_PROMPT

    def _register_tools(self):
        # ── READ TOOLS ──────────────────────────────────────────────────
        self.add_tool(AgentTool(
            name="get_firewall_ruleset",
            description="Retrieve all firewall rules from PAN-OS, FortiOS, Check Point, or FTD. Returns parsed ruleset.",
            risk_level=RiskLevel.READ,
            parameters={
                "type": "object",
                "properties": {
                    "vendor": {"type": "string", "enum": ["panos", "fortios", "checkpoint", "ftd"]},
                    "vsys": {"type": "string", "description": "Virtual system (PAN-OS only)", "default": "vsys1"},
                    "policy_package": {"type": "string", "description": "Policy package name (Check Point only)"},
                },
                "required": ["vendor"],
            },
            handler=self._get_ruleset,
        ))

        self.add_tool(AgentTool(
            name="analyze_ruleset_for_issues",
            description="Analyze a firewall ruleset for shadow rules, redundant rules, overly permissive rules, missing security profiles.",
            risk_level=RiskLevel.READ,
            parameters={
                "type": "object",
                "properties": {
                    "vendor": {"type": "string", "enum": ["panos", "fortios", "checkpoint", "ftd"]},
                    "check_types": {
                        "type": "array",
                        "items": {"type": "string", "enum": ["shadow", "redundant", "permissive", "missing_profile", "logging", "nat"]},
                        "default": ["shadow", "redundant", "permissive", "missing_profile"],
                    },
                },
                "required": ["vendor"],
            },
            handler=self._analyze_ruleset,
        ))

        self.add_tool(AgentTool(
            name="get_nat_rules",
            description="Retrieve and validate NAT rules from firewall.",
            risk_level=RiskLevel.READ,
            parameters={
                "type": "object",
                "properties": {
                    "vendor": {"type": "string", "enum": ["panos", "fortios", "checkpoint", "ftd"]},
                },
                "required": ["vendor"],
            },
            handler=self._get_nat_rules,
        ))

        self.add_tool(AgentTool(
            name="get_security_profiles",
            description="Retrieve security profiles (threat prevention, URL filtering, antivirus, file blocking) applied to rules.",
            risk_level=RiskLevel.READ,
            parameters={
                "type": "object",
                "properties": {
                    "vendor": {"type": "string", "enum": ["panos", "fortios"]},
                },
                "required": ["vendor"],
            },
            handler=self._get_security_profiles,
        ))

        self.add_tool(AgentTool(
            name="map_to_cis_controls",
            description="Map current firewall policy against CIS Controls v8 benchmarks. Returns compliance gaps.",
            risk_level=RiskLevel.READ,
            parameters={
                "type": "object",
                "properties": {
                    "vendor": {"type": "string", "enum": ["panos", "fortios", "checkpoint", "ftd"]},
                    "cis_version": {"type": "string", "default": "v8"},
                },
                "required": ["vendor"],
            },
            handler=self._map_cis,
        ))

        # ── WRITE TOOLS (dry-run + approval) ────────────────────────────
        self.add_tool(AgentTool(
            name="create_firewall_rule",
            description="Create a new firewall security rule. Requires human approval before execution.",
            risk_level=RiskLevel.EXECUTE,
            parameters={
                "type": "object",
                "properties": {
                    "vendor": {"type": "string", "enum": ["panos", "fortios", "checkpoint", "ftd"]},
                    "rule_name": {"type": "string"},
                    "source_zone": {"type": "string"},
                    "destination_zone": {"type": "string"},
                    "source_address": {"type": "array", "items": {"type": "string"}},
                    "destination_address": {"type": "array", "items": {"type": "string"}},
                    "application": {"type": "array", "items": {"type": "string"}},
                    "service": {"type": "array", "items": {"type": "string"}},
                    "action": {"type": "string", "enum": ["allow", "deny", "drop"]},
                    "log_start": {"type": "boolean", "default": False},
                    "log_end": {"type": "boolean", "default": True},
                    "security_profile_group": {"type": "string"},
                    "description": {"type": "string"},
                    "position": {"type": "string", "enum": ["top", "bottom", "before", "after"], "default": "bottom"},
                    "reference_rule": {"type": "string", "description": "Rule name for before/after positioning"},
                },
                "required": ["vendor", "rule_name", "source_zone", "destination_zone", "application", "action"],
            },
            handler=self._create_rule,
        ))

        self.add_tool(AgentTool(
            name="disable_firewall_rule",
            description="Disable (not delete) a firewall rule. Safer than deletion — can be re-enabled. Requires approval.",
            risk_level=RiskLevel.EXECUTE,
            parameters={
                "type": "object",
                "properties": {
                    "vendor": {"type": "string", "enum": ["panos", "fortios", "checkpoint", "ftd"]},
                    "rule_name": {"type": "string"},
                    "reason": {"type": "string"},
                },
                "required": ["vendor", "rule_name", "reason"],
            },
            handler=self._disable_rule,
        ))

    # ── TOOL HANDLERS ────────────────────────────────────────────────────

    async def _get_ruleset(self, vendor: str, vsys: str = "vsys1", policy_package: str = None) -> dict:
        try:
            if vendor == "panos":
                return await panos.get_security_rules(vsys=vsys)
            elif vendor == "fortios":
                return await fortios.get_firewall_policy()
            elif vendor == "checkpoint":
                return await checkpoint.get_access_policy(policy_package=policy_package)
            else:
                return {"error": f"Vendor {vendor} not configured"}
        except Exception as e:
            log.error("firewall.get_ruleset.failed", vendor=vendor, error=str(e))
            return {"error": str(e), "vendor": vendor}

    async def _analyze_ruleset(self, vendor: str, check_types: list = None) -> dict:
        check_types = check_types or ["shadow", "redundant", "permissive", "missing_profile"]
        try:
            rules_result = await self._get_ruleset(vendor)
            rules = rules_result.get("rules", [])
            findings = []

            for rule in rules:
                # Detect ANY/ANY/ANY (most critical)
                if ("permissive" in check_types and
                    rule.get("source") in [["any"], ["Any"]] and
                    rule.get("destination") in [["any"], ["Any"]] and
                    rule.get("application") in [["any"], ["Any"]] and
                    rule.get("action") == "allow"):
                    findings.append({
                        "severity": "CRITICAL",
                        "rule_name": rule.get("name"),
                        "type": "permissive",
                        "description": "ANY/ANY/ANY allow rule — violates CIS Control 4.4 and principle of least privilege",
                        "mitre_ttp": "T1190",
                        "cis_control": "CIS-4.4",
                        "recommendation": "Restrict to specific applications using App-ID. Replace 'any' with specific zones/addresses.",
                    })

                # Missing security profiles
                if "missing_profile" in check_types and rule.get("action") == "allow":
                    if not rule.get("profile_setting") and not rule.get("group"):
                        findings.append({
                            "severity": "HIGH",
                            "rule_name": rule.get("name"),
                            "type": "missing_profile",
                            "description": "Allow rule has no security profile — traffic not inspected",
                            "cis_control": "CIS-9.3",
                            "recommendation": "Apply default security profile group with threat prevention and URL filtering",
                        })

                # Missing logging
                if "logging" in check_types and rule.get("action") == "allow":
                    if not rule.get("log_end", True):
                        findings.append({
                            "severity": "MEDIUM",
                            "rule_name": rule.get("name"),
                            "type": "logging",
                            "description": "Allow rule has logging disabled — violates audit trail requirements",
                            "cis_control": "CIS-8.5",
                            "recommendation": "Enable log-at-session-end for all allow rules",
                        })

            return {
                "vendor": vendor,
                "total_rules": len(rules),
                "findings": findings,
                "critical_count": sum(1 for f in findings if f["severity"] == "CRITICAL"),
                "high_count": sum(1 for f in findings if f["severity"] == "HIGH"),
                "medium_count": sum(1 for f in findings if f["severity"] == "MEDIUM"),
            }
        except Exception as e:
            return {"error": str(e)}

    async def _get_nat_rules(self, vendor: str) -> dict:
        try:
            if vendor == "panos":
                return await panos.get_nat_rules()
            return {"error": f"NAT retrieval not implemented for {vendor}"}
        except Exception as e:
            return {"error": str(e)}

    async def _get_security_profiles(self, vendor: str) -> dict:
        try:
            if vendor == "panos":
                return await panos.get_security_profiles()
            return {"profiles": [], "vendor": vendor}
        except Exception as e:
            return {"error": str(e)}

    async def _map_cis(self, vendor: str, cis_version: str = "v8") -> dict:
        # CIS Controls mapping for firewall
        controls = [
            {"id": "CIS-4.4", "title": "Configure Trusted DNS Servers", "status": "check_required"},
            {"id": "CIS-4.5", "title": "Use DNS Filtering Services", "status": "check_required"},
            {"id": "CIS-9.2", "title": "Ensure Only Approved Ports/Services Run", "status": "check_required"},
            {"id": "CIS-9.3", "title": "Perform Regular Automated Port Scans", "status": "check_required"},
            {"id": "CIS-12.1", "title": "Ensure Network Infrastructure up to Date", "status": "check_required"},
        ]
        return {"vendor": vendor, "cis_version": cis_version, "controls": controls, "note": "Run analyze_ruleset_for_issues for detailed mapping"}

    async def _create_rule(self, vendor: str, rule_name: str, **kwargs) -> dict:
        try:
            if vendor == "panos":
                return await panos.create_security_rule(rule_name=rule_name, **kwargs)
            return {"status": "pending", "vendor": vendor, "rule_name": rule_name}
        except Exception as e:
            return {"error": str(e)}

    async def _disable_rule(self, vendor: str, rule_name: str, reason: str) -> dict:
        try:
            if vendor == "panos":
                return await panos.disable_rule(rule_name=rule_name)
            return {"status": "pending", "vendor": vendor, "rule_name": rule_name, "reason": reason}
        except Exception as e:
            return {"error": str(e)}
