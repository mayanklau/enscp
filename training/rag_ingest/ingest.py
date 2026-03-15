#!/usr/bin/env python3
"""
RAG Knowledge Base Ingestion Pipeline
Ingests vendor documentation, CIS benchmarks, MITRE ATT&CK, and threat intel
into Qdrant vector collections per domain.

Usage:
  python ingest.py --source all
  python ingest.py --source mitre
  python ingest.py --source cis
  python ingest.py --source firewall_docs
"""
import argparse
import asyncio
import os
import sys
import json
import re
from pathlib import Path
from typing import Generator

import httpx

BASE_DIR = Path(__file__).parent
DOCS_DIR = BASE_DIR / "docs"
DOCS_DIR.mkdir(exist_ok=True)

# Qdrant connection
QDRANT_HOST = os.environ.get("QDRANT_HOST", "localhost")
QDRANT_PORT = int(os.environ.get("QDRANT_PORT", "6333"))

CHUNK_SIZE = 512
CHUNK_OVERLAP = 64


def chunk_text(text: str, size: int = CHUNK_SIZE, overlap: int = CHUNK_OVERLAP) -> list[str]:
    """Split text into overlapping chunks."""
    words = text.split()
    chunks = []
    i = 0
    while i < len(words):
        chunk = " ".join(words[i:i+size])
        chunks.append(chunk)
        i += size - overlap
    return chunks


def iter_markdown_sections(text: str) -> Generator[tuple[str, str], None, None]:
    """Split markdown into (heading, content) sections."""
    sections = re.split(r'\n#{1,3} ', text)
    for section in sections:
        if section.strip():
            lines = section.strip().split('\n', 1)
            heading = lines[0].strip('#').strip() if lines else ""
            content = lines[1] if len(lines) > 1 else lines[0]
            yield heading, content


async def ingest_mitre_attack():
    """Download and ingest MITRE ATT&CK Enterprise techniques."""
    print("Ingesting MITRE ATT&CK Enterprise...")
    try:
        async with httpx.AsyncClient(timeout=60) as client:
            resp = await client.get(
                "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
            )
            if resp.status_code != 200:
                print(f"  Could not fetch MITRE data: {resp.status_code}")
                return

        data = resp.json()
        techniques = [obj for obj in data.get("objects", []) if obj.get("type") == "attack-pattern"]
        print(f"  Found {len(techniques)} techniques")

        chunks = []
        for t in techniques:
            tid = next((ref["external_id"] for ref in t.get("external_references", []) if ref.get("source_name") == "mitre-attack"), "")
            name = t.get("name", "")
            desc = t.get("description", "")
            platforms = ", ".join(t.get("x_mitre_platforms", []))
            detection = t.get("x_mitre_detection", "")

            content = f"MITRE ATT&CK Technique {tid}: {name}\nPlatforms: {platforms}\n\nDescription: {desc[:600]}"
            if detection:
                content += f"\n\nDetection: {detection[:300]}"

            chunks.append({
                "content": content,
                "source": f"MITRE ATT&CK {tid}",
                "doc_type": "threat_framework",
                "vendor": "mitre",
            })

        await _upload_chunks(chunks, domain="global")
        print(f"  ✓ Ingested {len(chunks)} MITRE ATT&CK techniques → global collection")

    except Exception as e:
        print(f"  ✗ MITRE ingest failed: {e}")


async def ingest_cis_controls():
    """Ingest CIS Controls v8 descriptions."""
    print("Ingesting CIS Controls v8...")
    # CIS Controls v8 — key controls for network security
    controls = [
        {"id": "CIS-1", "title": "Inventory and Control of Enterprise Assets", "desc": "Actively manage (inventory, track, and correct) all enterprise assets — end-user devices, network devices, servers — to know what you need to defend."},
        {"id": "CIS-4", "title": "Secure Configuration of Enterprise Assets and Software", "desc": "Establish and maintain the secure configuration of enterprise assets and software — especially firewall rules, default deny policies, App-ID enforcement."},
        {"id": "CIS-4.4", "title": "Implement and Manage a Firewall on Servers", "desc": "Implement and manage a host-based firewall or port filtering tool on servers to limit inbound and outbound connections. Deny by default."},
        {"id": "CIS-4.5", "title": "Implement and Manage a Firewall on End-User Devices", "desc": "Implement and manage a host-based firewall or port filtering tool on end-user devices. ANY/ANY/ANY allow rules violate this control."},
        {"id": "CIS-6", "title": "Access Control Management", "desc": "Use processes and tools to create, assign, manage, and revoke access credentials and privileges for user, administrator, and service accounts."},
        {"id": "CIS-7", "title": "Continuous Vulnerability Management", "desc": "Develop a plan to continuously assess and track vulnerabilities in all enterprise assets. Remediate within defined SLAs."},
        {"id": "CIS-8", "title": "Audit Log Management", "desc": "Collect, alert, review, and retain audit logs of events that could help detect, understand, or recover from an attack. All firewall allow rules must have logging enabled."},
        {"id": "CIS-9", "title": "Email and Web Browser Protections", "desc": "Improve protections and detections of threats from email and web vectors — DMARC p=reject, URL filtering, SSL inspection, sandboxing."},
        {"id": "CIS-12", "title": "Network Infrastructure Management", "desc": "Establish, implement, and actively manage (track, report, correct) network infrastructure — switches, routers, firewalls, wireless access points, DNS, load balancers."},
        {"id": "CIS-13", "title": "Network Monitoring and Defense", "desc": "Operate processes and tooling to establish and maintain comprehensive network monitoring and defense against security threats. NDR, IDS/IPS, network flow analysis."},
        {"id": "CIS-16", "title": "Application Software Security", "desc": "Manage the security life cycle of in-house developed, hosted, or acquired software to prevent, detect, and remediate security weaknesses before they can impact the enterprise. WAF for web apps."},
    ]

    chunks = []
    for ctrl in controls:
        content = f"CIS Control {ctrl['id']}: {ctrl['title']}\n\n{ctrl['desc']}"
        chunks.append({
            "content": content,
            "source": f"CIS Controls v8 — {ctrl['id']}",
            "doc_type": "compliance_framework",
            "vendor": "cis",
        })

    await _upload_chunks(chunks, domain="global")
    await _upload_chunks(chunks, domain="firewall")
    print(f"  ✓ Ingested {len(chunks)} CIS controls → global + firewall collections")


async def ingest_panos_docs():
    """Ingest Palo Alto PAN-OS documentation snippets."""
    print("Ingesting PAN-OS documentation...")
    docs = [
        {
            "content": """PAN-OS Security Policy Rules
Security policy rules control traffic flows between zones. Key attributes:
- Name: Unique identifier (max 63 chars, no spaces)
- Source/Destination Zone: Named security zones
- Source/Destination Address: Objects or address groups
- Application: App-ID applications (use specific apps, not 'any')
- Service: application-default (recommended), or specific port
- Action: allow, deny, drop, reset-client, reset-server, reset-both
- Profile Settings: security profile group (must include threat-prevention, url-filtering, antivirus)
- Logging: Log at session start/end (both recommended for compliance)

Best practices:
1. Use App-ID instead of port-based rules
2. Apply security profiles to all allow rules
3. Enable logging on all allow rules
4. Shadow rules: higher-priority rules that match before intended rule — run Security Policy Optimizer
5. ANY/ANY/ANY rules violate CIS-4.4 and NIST SP 800-41

CLI examples:
  set security policies vsys1 security rules <name> from <zone> to <zone> application <app> action allow
  show security policies all | match disabled yes
  request security-policy-statistics reset""",
            "source": "PAN-OS 11.x Admin Guide — Security Policy",
            "doc_type": "vendor_documentation",
            "vendor": "palo_alto",
        },
        {
            "content": """PAN-OS NAT Rules
NAT rules translate IP addresses and/or ports for traffic traversing the firewall.

Types:
- Static NAT: One-to-one translation (use for servers needing consistent external IP)
- Dynamic IP: Pool of translated addresses (no PAT)
- Dynamic IP and Port (DIPP): Many-to-one translation with port
- Destination NAT: Translate destination address/port (reverse proxy, load balancing)

Security considerations:
- U-turn NAT for internal clients accessing internal servers via external IP
- Loopback interface NAT for hairpin scenarios
- Verify NAT doesn't bypass security policies — NAT is processed before security policy lookup on original packet

CLI:
  show running nat-policy
  test nat-policy-match source <ip> destination <ip> protocol tcp dest-port <port>
  debug flow basic""",
            "source": "PAN-OS 11.x Admin Guide — NAT Policy",
            "doc_type": "vendor_documentation",
            "vendor": "palo_alto",
        },
        {
            "content": """PAN-OS Threat Prevention Profiles
Security profiles inspect allowed traffic for threats.

Profile types:
1. Antivirus: Scan for malware in file transfers
2. Anti-Spyware: Block C2 traffic, DNS sinkholing
3. Vulnerability Protection: Virtual patching for CVEs
4. URL Filtering: Block/alert on URL categories
5. File Blocking: Prevent transfer of file types
6. WildFire Analysis: Cloud sandbox (or on-prem WildFire)

Apply via Security Profile Groups:
  set profiles profile-group <name> virus <av-profile> spyware <as-profile> vulnerability <vp-profile> url-filtering <uf-profile>

Best practice profile recommended settings:
- Antivirus: alert on PE/PDF/DOC, block on known malware
- Anti-Spyware: block on critical/high/medium C2 signatures, DNS sinkholing enabled
- Vulnerability Protection: block on critical/high, default on medium/low
- URL Filtering: block malware/phishing/command-and-control categories""",
            "source": "PAN-OS 11.x Admin Guide — Security Profiles",
            "doc_type": "vendor_documentation",
            "vendor": "palo_alto",
        },
    ]

    await _upload_chunks(docs, domain="firewall")
    print(f"  ✓ Ingested {len(docs)} PAN-OS docs → firewall collection")


async def ingest_email_security_docs():
    """Ingest email security documentation."""
    print("Ingesting email security documentation...")
    docs = [
        {
            "content": """DMARC, DKIM, and SPF — Email Authentication Chain

SPF (Sender Policy Framework):
- TXT record at domain root: v=spf1 include:_spf.google.com ip4:1.2.3.4 -all
- ~all = softfail (monitor), -all = hardfail (reject), ?all = neutral
- Check: SPF result in Authentication-Results header
- Common failures: forwarding breaks SPF, shared IP not in SPF record

DKIM (DomainKeys Identified Mail):
- Cryptographic signature in DKIM-Signature header
- Public key in DNS: selector._domainkey.domain TXT record
- Check alignment: d= in DKIM-Signature must match From: domain
- Common failures: message modification in transit, key rotation issues

DMARC (Domain-based Message Authentication, Reporting & Conformance):
- TXT record at _dmarc.domain: v=DMARC1; p=reject; rua=mailto:dmarc@domain.com; pct=100
- Policies: none (monitor), quarantine, reject
- Alignment: SPF or DKIM must align with From: header domain
- Recommended: p=reject; pct=100; rua=mailto:dmarc-reports@domain.com

BEC indicators that bypass authentication:
- Display name spoofing: "CEO Name" <attacker@gmail.com>
- Lookalike domains: corp-payroll.com vs corp.com
- Legitimate but compromised sender accounts""",
            "source": "Email Authentication Best Practices — RFC 7208, RFC 6376, RFC 7489",
            "doc_type": "standards_reference",
            "vendor": "email_security",
        },
    ]

    await _upload_chunks(docs, domain="email_gateway")
    print(f"  ✓ Ingested {len(docs)} email security docs → email_gateway collection")


async def _upload_chunks(chunks: list[dict], domain: str):
    """Upload document chunks to RAG engine."""
    # Import here to avoid circular dep issues at script level
    sys.path.insert(0, str(BASE_DIR.parent.parent / "backend"))
    os.environ.setdefault("DATABASE_URL", "postgresql+asyncpg://enscp:enscp@localhost:5432/enscp")

    try:
        from app.core.rag import RAGEngine
        rag = RAGEngine.get_instance()
        await rag.initialize()
        count = await rag.ingest(chunks=chunks, domain=domain)
        return count
    except Exception as e:
        print(f"    RAG upload failed (is Qdrant running?): {e}")
        # Save to local JSON as fallback
        fallback_file = DOCS_DIR / f"{domain}_chunks.json"
        existing = []
        if fallback_file.exists():
            with open(fallback_file) as f:
                existing = json.load(f)
        existing.extend(chunks)
        with open(fallback_file, "w") as f:
            json.dump(existing, f, indent=2)
        print(f"    Saved to fallback: {fallback_file}")
        return 0


async def main():
    parser = argparse.ArgumentParser(description="ENSCP RAG Knowledge Base Ingestion")
    parser.add_argument("--source", default="all",
                        choices=["all", "mitre", "cis", "panos", "email", "firewall_docs"])
    args = parser.parse_args()

    print(f"\nENSCP RAG Ingestion Pipeline — source: {args.source}\n")

    if args.source in ("all", "mitre"):
        await ingest_mitre_attack()

    if args.source in ("all", "cis"):
        await ingest_cis_controls()

    if args.source in ("all", "panos", "firewall_docs"):
        await ingest_panos_docs()

    if args.source in ("all", "email"):
        await ingest_email_security_docs()

    print("\n✓ RAG ingestion complete")


if __name__ == "__main__":
    asyncio.run(main())
