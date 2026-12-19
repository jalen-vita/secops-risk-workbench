#!/usr/bin/env python3
"""Parse auth, firewall, or syslog files and print a triage summary.

This script uses only the Python 3 standard library. All sample data in this
repo is synthetic and uses documentation or lab address ranges.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from pathlib import Path
from typing import Iterable

IPV4 = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
)
FAILED_AUTH = re.compile(
    r"Failed password|authentication failure|Invalid user|Failed publickey|login failed",
    re.I,
)
PRIV_ESC = re.compile(
    r"sudo:|COMMAND=/bin/(?:ba)?sh|session opened for user root|usermod|"
    r"privilege escalation|su:\s+\(to root\)|added .* to group (?:sudo|wheel|admin)",
    re.I,
)
PORT_SCAN_HINT = re.compile(r"port scan|nmap|syn sweep|port sweep|scan detected", re.I)
OUTBOUND_HINT = re.compile(
    r"outbound|beacon|C2|command and control|suspicious dns|query:|TXT query|connection to",
    re.I,
)
USER_PATTERNS = [
    re.compile(r"Failed password for (?:invalid user )?([A-Za-z0-9._-]+)", re.I),
    re.compile(r"Accepted (?:password|publickey) for ([A-Za-z0-9._-]+)", re.I),
    re.compile(r"sudo:\s+([A-Za-z0-9._-]+)\s*:", re.I),
    re.compile(r"session opened for user ([A-Za-z0-9._-]+)", re.I),
]
DEST_PORT_PATTERNS = [
    re.compile(r"\bDPT=(\d{1,5})\b", re.I),
    re.compile(
        r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?):(\d{1,5})\b"
    ),
]
IOC_PORT_PATTERNS = DEST_PORT_PATTERNS + [
    re.compile(r"\bSPT=(\d{1,5})\b", re.I),
    re.compile(r"\bport\s+(\d{1,5})\b", re.I),
]
SUSPICIOUS_PORTS = {4444, 1337, 6667, 31337, 8081, 8443, 53, 12345}


def unique(values: Iterable) -> list:
    seen = []
    for value in values:
        if value not in seen:
            seen.append(value)
    return seen


def extract_ips(text: str) -> list[str]:
    return unique(IPV4.findall(text))


def extract_usernames(text: str) -> list[str]:
    names: list[str] = []
    for pattern in USER_PATTERNS:
        for match in pattern.findall(text):
            name = match.rstrip(":(")
            if name.lower() not in {"invalid", "unknown", "from"} and not name.lower().startswith("pam_"):
                names.append(name)
    return unique(names)


def extract_ports(text: str, patterns=None) -> list[int]:
    ports: list[int] = []
    for pattern in patterns or IOC_PORT_PATTERNS:
        for match in pattern.findall(text):
            port = int(match)
            if 1 <= port <= 65535:
                ports.append(port)
    return sorted(unique(ports))


def extract_dest_ports(text: str) -> list[int]:
    return extract_ports(text, DEST_PORT_PATTERNS)


def iocs_from(lines: list[str]) -> dict:
    blob = "\n".join(lines)
    return {
        "ips": extract_ips(blob),
        "usernames": extract_usernames(blob),
        "ports": extract_ports(blob),
    }


def merge_iocs(groups: list[dict]) -> dict:
    ips: list[str] = []
    users: list[str] = []
    ports: list[int] = []
    for group in groups:
        ips.extend(group["ips"])
        users.extend(group["usernames"])
        ports.extend(group["ports"])
    return {
        "ips": unique(ips),
        "usernames": unique(users),
        "ports": sorted(unique(ports)),
    }


def detect_brute_force(lines: list[str]) -> dict | None:
    failed = [line for line in lines if FAILED_AUTH.search(line)]
    if len(failed) < 5:
        return None
    by_ip: dict[str, list[str]] = defaultdict(list)
    for line in failed:
        ips = extract_ips(line)
        by_ip[ips[0] if ips else "unknown-source"].append(line)
    bursts = {ip: hits for ip, hits in by_ip.items() if len(hits) >= 5}
    if not bursts and len(failed) < 8:
        return None
    evidence = []
    for hits in (bursts.values() if bursts else [failed]):
        evidence.extend(hits)
    evidence = evidence[:8]
    top = max((len(hits) for hits in bursts.values()), default=len(failed))
    severity = "Critical" if top >= 15 else "High" if top >= 8 else "Medium"
    return {
        "kind": "brute_force",
        "severity": severity,
        "title": "Authentication brute force burst",
        "evidence": evidence,
        "iocs": iocs_from(evidence),
        "recommendations": [
            "Block or rate-limit the source IPs at the firewall or SSH allow list.",
            "Confirm whether any login succeeded after the failed burst.",
            "Reset credentials for targeted accounts and review MFA coverage.",
            "Open or update an alert, add analyst notes, and start the containment checklist.",
        ],
    }


def detect_privilege_escalation(lines: list[str]) -> dict | None:
    hits = [line for line in lines if PRIV_ESC.search(line)]
    if not hits:
        return None
    severity = "High" if any(re.search(r"root|sudo|wheel|admin", line, re.I) for line in hits) else "Medium"
    return {
        "kind": "privilege_escalation",
        "severity": severity,
        "title": "Privilege escalation activity",
        "evidence": hits[:8],
        "iocs": iocs_from(hits),
        "recommendations": [
            "Verify the account owner and whether the sudo or root session was approved.",
            "Review commands run after the privilege change and look for persistence.",
            "Disable or lock the account if the activity is unauthorized.",
            "Capture host evidence before reboot or cleanup.",
        ],
    }


def detect_port_scan(lines: list[str]) -> dict | None:
    hinted = [line for line in lines if PORT_SCAN_HINT.search(line)]
    by_source: dict[str, set[int]] = defaultdict(set)
    evidence_by_source: dict[str, list[str]] = defaultdict(list)
    for line in lines:
        ips = extract_ips(line)
        ports = extract_dest_ports(line)
        if not ips or not ports:
            continue
        src = ips[0]
        by_source[src].update(ports)
        evidence_by_source[src].append(line)
    scanners = {src: ports for src, ports in by_source.items() if len(ports) >= 8}
    if not scanners and not hinted:
        return None
    if scanners:
        evidence = []
        for src in scanners:
            evidence.extend(evidence_by_source[src][:6])
    else:
        evidence = hinted[:8]
    iocs = iocs_from(evidence or lines)
    port_count = max((len(ports) for ports in scanners.values()), default=len(iocs["ports"]))
    return {
        "kind": "port_scan",
        "severity": "High" if port_count >= 20 or hinted else "Medium",
        "title": "Port sweep or reconnaissance scan",
        "evidence": evidence[:8],
        "iocs": iocs,
        "recommendations": [
            "Confirm the scan source and whether it is an approved vulnerability scan.",
            "Block the scanner if it is unsolicited and watch for follow-on exploit attempts.",
            "Check exposed services on the targeted hosts and close unused ports.",
            "Record the source IP, targeted ports, and time window in the alert notes.",
        ],
    }


def detect_suspicious_outbound(lines: list[str]) -> dict | None:
    strong = []
    for line in lines:
        dest_ports = extract_dest_ports(line)
        ips = extract_ips(line)
        dest = ips[1] if len(ips) > 1 else (ips[0] if ips else "")
        talks_to_doc = dest.startswith("198.51.100.") or dest.startswith("203.0.113.")
        if OUTBOUND_HINT.search(line) or (
            talks_to_doc and any(port in SUSPICIOUS_PORTS for port in dest_ports)
        ):
            strong.append(line)
    if not strong:
        return None
    severity = "High" if any(re.search(r"beacon|C2|4444|TXT query", line, re.I) for line in strong) else "Medium"
    return {
        "kind": "suspicious_outbound",
        "severity": severity,
        "title": "Suspicious outbound DNS or beaconing",
        "evidence": strong[:8],
        "iocs": iocs_from(strong),
        "recommendations": [
            "Isolate the host if beaconing or C2 traffic is confirmed.",
            "Sinkhole or block the destination IPs and domains at DNS and the firewall.",
            "Collect process, network, and DNS cache evidence from the source host.",
            "Hunt for the same destination across other lab or production assets.",
        ],
    }


def analyze(text: str) -> dict:
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    findings = [
        finding
        for finding in (
            detect_brute_force(lines),
            detect_privilege_escalation(lines),
            detect_port_scan(lines),
            detect_suspicious_outbound(lines),
        )
        if finding
    ]
    parsed = [
        line
        for line in lines
        if FAILED_AUTH.search(line)
        or PRIV_ESC.search(line)
        or PORT_SCAN_HINT.search(line)
        or OUTBOUND_HINT.search(line)
        or extract_ips(line)
    ]
    return {
        "lineCount": len(lines),
        "parsedCount": len(parsed),
        "findings": findings,
        "iocs": merge_iocs([finding["iocs"] for finding in findings] + [iocs_from(lines)]),
    }


def to_markdown(analysis: dict) -> str:
    lines = [
        "# Security log triage summary",
        "",
        f"Lines reviewed: {analysis['lineCount']}",
        f"Lines with useful fields: {analysis['parsedCount']}",
        f"Findings: {len(analysis['findings'])}",
        "",
        "## Extracted IOCs",
        "",
        f"IPs: {', '.join(analysis['iocs']['ips']) or 'none'}",
        f"Usernames: {', '.join(analysis['iocs']['usernames']) or 'none'}",
        f"Ports: {', '.join(str(port) for port in analysis['iocs']['ports']) or 'none'}",
        "",
    ]
    for finding in analysis["findings"]:
        lines.append(f"## {finding['title']} ({finding['severity']})")
        lines.append("")
        lines.append("Evidence:")
        for item in finding["evidence"]:
            lines.append(f"- {item}")
        lines.append("")
        lines.append("Recommended next steps:")
        for step in finding["recommendations"]:
            lines.append(f"- {step}")
        lines.append("")
    if not analysis["findings"]:
        lines.append(
            "No brute force, privilege escalation, port scan, or suspicious outbound patterns were detected."
        )
    return "\n".join(lines)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Parse security logs and print a triage summary."
    )
    parser.add_argument("logfile", help="Path to an auth, firewall, or syslog file")
    parser.add_argument(
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        help="Output format (default: markdown)",
    )
    parser.add_argument("--output", help="Optional path to write the summary")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    path = Path(args.logfile)
    if not path.is_file():
        print(f"Could not read log file: {path}", file=sys.stderr)
        return 1
    analysis = analyze(path.read_text(encoding="utf-8", errors="replace"))
    rendered = json.dumps(analysis, indent=2) if args.format == "json" else to_markdown(analysis)
    if args.output:
        Path(args.output).write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0


if __name__ == "__main__":
    sys.exit(main())
