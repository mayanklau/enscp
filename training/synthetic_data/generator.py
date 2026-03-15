#!/usr/bin/env python3
"""
Synthetic Training Data Generator
Uses Claude Sonnet API to generate domain-specific fine-tuning examples.
Only anonymized scenario templates are sent — no real org data.

Usage:
  python generator.py --agent firewall --count 3000
  python generator.py --agent all --count 500
"""
import argparse
import asyncio
import json
import os
import random
import sys
from pathlib import Path

import anthropic

BASE_DIR = Path(__file__).parent
OUTPUT_DIR = BASE_DIR / "data" / "generated"
TEMPLATES_DIR = BASE_DIR / "templates"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

client = anthropic.Anthropic(api_key=os.environ.get("ANTHROPIC_API_KEY", ""))

DOMAIN_CONFIGS = {
    "firewall": {
        "system": "You generate realistic enterprise firewall administration Q&A pairs for fine-tuning a security AI.",
        "scenarios": [
            "PAN-OS shadow rule detection and remediation",
            "FortiOS ANY/ANY/ANY rule audit",
            "Check Point NAT rule validation",
            "Cisco FTD App-ID policy creation",
            "Firewall rule base cleanup and optimization",
            "Zone-based security policy design",
            "Security profile group creation and assignment",
            "CIS Benchmark mapping for firewall policy",
        ],
        "output_format": {
            "instruction": "Specific analyst query about firewall administration",
            "input": "Relevant context (ruleset snippet, error message, or config)",
            "output": "Expert response with CLI commands, CIS control references, MITRE TTPs"
        }
    },
    "email_gateway": {
        "system": "You generate realistic email security investigation Q&A pairs for fine-tuning a security AI.",
        "scenarios": [
            "Proofpoint TAP phishing detection analysis",
            "DMARC/DKIM/SPF failure diagnosis",
            "BEC (Business Email Compromise) identification",
            "Mimecast policy configuration for threat patterns",
            "Email header forensics for spoofing",
            "False positive allow-list refinement",
            "Proofpoint TAP click data analysis",
        ],
        "output_format": {
            "instruction": "Analyst query about email threat investigation",
            "input": "Email headers, threat data, or policy context",
            "output": "Expert analysis with authentication details, MITRE T1566.x mapping, remediation steps"
        }
    },
    "soc_l1": {
        "system": "You generate realistic SOC L1 alert triage Q&A pairs for fine-tuning a security AI.",
        "scenarios": [
            "Lateral movement alert triage from NDR",
            "Ransomware precursor activity investigation",
            "C2 beaconing detection and response",
            "Data exfiltration alert analysis",
            "Credential stuffing attack triage",
            "Supply chain compromise indicators",
            "Cloud account takeover investigation",
            "Insider threat behavioral analysis",
        ],
        "output_format": {
            "instruction": "SOC L1 analyst triage request with alert details",
            "input": "Alert data, IOCs, context from SIEM",
            "output": "Structured triage result: severity, TTPs, enrichment, escalation decision, immediate actions"
        }
    },
    "cloud_security": {
        "system": "You generate realistic cloud security findings Q&A for fine-tuning a security AI.",
        "scenarios": [
            "AWS Security Hub critical finding triage",
            "Public S3 bucket exposure remediation",
            "Over-privileged IAM role analysis",
            "Azure Defender alert investigation",
            "GCP SCC misconfiguration remediation",
            "Security group 0.0.0.0/0 analysis",
            "CloudTrail anomaly investigation",
        ],
        "output_format": {
            "instruction": "Cloud security finding investigation request",
            "input": "Finding details, resource ARN/ID, affected service",
            "output": "Analysis with MITRE ATT&CK for Cloud, Terraform/CloudFormation remediation snippet, CIS Cloud Benchmark reference"
        }
    },
    "nac_ise": {
        "system": "You generate realistic Cisco ISE / NAC administration Q&A for fine-tuning a security AI.",
        "scenarios": [
            "802.1X authentication failure diagnosis",
            "TrustSec SGT least-privilege review",
            "BYOD onboarding workflow configuration",
            "CoA (Change of Authorization) execution",
            "Authorization policy rule creation",
            "Profiling policy for new device types",
            "RADIUS log analysis for auth failures",
        ],
        "output_format": {
            "instruction": "NAC/ISE administration query",
            "input": "RADIUS logs, policy config, or device context",
            "output": "Expert response with ISE CLI/API commands, policy recommendations, failure code explanations"
        }
    },
    "ndr_ids": {
        "system": "You generate realistic NDR/IDS investigation Q&A for fine-tuning a security AI.",
        "scenarios": [
            "Darktrace anomaly score investigation",
            "Vectra AI lateral movement detection",
            "Snort/Suricata rule generation",
            "East-West traffic analysis",
            "C2 beaconing pattern identification",
            "Stealthwatch flow anomaly investigation",
            "Network behavioral baseline deviation",
        ],
        "output_format": {
            "instruction": "NDR/IDS alert investigation query",
            "input": "Alert details, anomaly scores, flow data",
            "output": "Threat analysis with MITRE TTPs, blast radius assessment, containment recommendation, Snort rule if applicable"
        }
    },
}

GENERATION_PROMPT_TEMPLATE = """Generate {count} high-quality fine-tuning examples for an enterprise security AI assistant.

Domain: {domain}
Scenario type: {scenario}

Output format: A JSON array of objects, each with exactly these fields:
- "instruction": The analyst's question or request (realistic, specific, technical)
- "input": Relevant context provided (log snippet, config excerpt, alert data — realistic but anonymized)
- "output": The expert AI response (technically precise, includes CLI/API commands where relevant, references MITRE ATT&CK IDs in T#### format, references CIS Control IDs where applicable)

Rules:
1. All examples must be technically accurate for real enterprise environments
2. Use realistic but anonymized IP addresses (RFC 1918 for internal: 192.168.x.x, 10.x.x.x)
3. Use realistic but fake domain names (corp.local, example-corp.com)
4. Include actual vendor CLI syntax and API parameters
5. Output responses in the structured format SOC analysts expect
6. Vary complexity: include simple, medium, and complex scenarios
7. NEVER fabricate real CVE numbers — use CVE-XXXX-XXXXX format as placeholders

Return ONLY a valid JSON array. No markdown, no preamble."""


async def generate_examples(domain: str, scenario: str, count: int = 10) -> list[dict]:
    """Generate fine-tuning examples for a domain/scenario."""
    config = DOMAIN_CONFIGS[domain]
    prompt = GENERATION_PROMPT_TEMPLATE.format(
        count=count,
        domain=domain.upper(),
        scenario=scenario,
    )

    message = client.messages.create(
        model="claude-sonnet-4-20250514",
        max_tokens=8000,
        system=config["system"],
        messages=[{"role": "user", "content": prompt}],
    )

    raw = message.content[0].text.strip()
    # Strip markdown code fences
    if raw.startswith("```"):
        raw = raw.split("```")[1]
        if raw.startswith("json"):
            raw = raw[4:]
    raw = raw.strip().rstrip("```")

    examples = json.loads(raw)
    return examples


async def generate_for_domain(domain: str, total_count: int) -> list[dict]:
    """Generate all examples for a domain across all scenarios."""
    config = DOMAIN_CONFIGS[domain]
    scenarios = config["scenarios"]
    per_scenario = max(1, total_count // len(scenarios))

    all_examples = []
    for i, scenario in enumerate(scenarios):
        print(f"  [{i+1}/{len(scenarios)}] Generating {per_scenario} examples: {scenario}...")
        try:
            examples = await generate_examples(domain, scenario, per_scenario)
            all_examples.extend(examples)
            print(f"    ✓ Got {len(examples)} examples")
        except Exception as e:
            print(f"    ✗ Failed: {e}")

    return all_examples


def save_examples(domain: str, examples: list[dict]) -> Path:
    """Save examples in Alpaca format (compatible with Unsloth/TRL)."""
    output_file = OUTPUT_DIR / f"{domain}_training_data.json"
    # Alpaca format
    alpaca_examples = [
        {
            "instruction": ex.get("instruction", ""),
            "input": ex.get("input", ""),
            "output": ex.get("output", ""),
        }
        for ex in examples
        if ex.get("instruction") and ex.get("output")
    ]
    with open(output_file, "w") as f:
        json.dump(alpaca_examples, f, indent=2)
    print(f"  Saved {len(alpaca_examples)} examples → {output_file}")
    return output_file


async def main():
    parser = argparse.ArgumentParser(description="ENSCP Synthetic Training Data Generator")
    parser.add_argument("--agent", required=True, choices=list(DOMAIN_CONFIGS.keys()) + ["all"])
    parser.add_argument("--count", type=int, default=1000, help="Total examples per domain")
    parser.add_argument("--dry-run", action="store_true", help="Print config without calling API")
    args = parser.parse_args()

    if not os.environ.get("ANTHROPIC_API_KEY"):
        print("ERROR: ANTHROPIC_API_KEY not set in environment")
        sys.exit(1)

    domains = list(DOMAIN_CONFIGS.keys()) if args.agent == "all" else [args.agent]

    print(f"\n{'='*60}")
    print(f"ENSCP Synthetic Data Generator")
    print(f"Domains: {domains}")
    print(f"Count per domain: {args.count}")
    print(f"{'='*60}\n")

    for domain in domains:
        print(f"\n[{domain.upper()}] Starting generation...")
        if args.dry_run:
            print(f"  DRY RUN — would generate {args.count} examples across {len(DOMAIN_CONFIGS[domain]['scenarios'])} scenarios")
            continue
        examples = await generate_for_domain(domain, args.count)
        output_file = save_examples(domain, examples)
        print(f"  [{domain}] Complete: {len(examples)} total examples")

    print("\n✓ Generation complete. Files saved to:", OUTPUT_DIR)


if __name__ == "__main__":
    asyncio.run(main())
