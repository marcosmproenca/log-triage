#!/usr/bin/env python3
"""Scan Linux, Nginx, Docker, and Zabbix logs and write a triage report.

Uses the Python 3.10+ standard library only. Optionally sends the compact
JSON summary to OpenAI, Gemini, or local Ollama when --llm is provided.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable


SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

RULES: list[dict] = [
    {
        "id": "OOM_KILLER",
        "severity": "CRITICAL",
        "category": "Memory / Kernel",
        "pattern": re.compile(r"out of memory|oom[- ]killer|killed process \d+", re.I),
        "root_cause": "Host or container exhausted available memory and triggered the Linux OOM killer.",
        "actions": [
            "Check top memory consumers: `ps aux --sort=-%mem | head -n 15`",
            "Inspect kernel ring buffer: `dmesg -T | grep -i -E 'oom|killed process'`",
            "Review Docker/systemd memory limits and add swap or horizontal scaling.",
        ],
    },
    {
        "id": "DISK_FULL",
        "severity": "CRITICAL",
        "category": "Storage",
        "pattern": re.compile(r"no space left on device|disk usage (?:at )?(?:9[5-9]|100)%|enospc", re.I),
        "root_cause": "Filesystem ran out of disk space or inodes, blocking writes and services.",
        "actions": [
            "Check disk and inode usage: `df -h && df -i`",
            "Locate largest directories: `du -xhd 1 /var /tmp /opt 2>/dev/null | sort -hr | head`",
            "Rotate or prune old logs and Docker images: `docker system df`",
        ],
    },
    {
        "id": "ZABBIX_HOST_DOWN",
        "severity": "CRITICAL",
        "category": "Availability / Monitoring",
        "pattern": re.compile(r"(zabbix|icmp|agent).*?(unreachable|down|lost contact|problem:.*unavailable)", re.I),
        "root_cause": "Monitored host or agent became unreachable from Zabbix Server/Proxy.",
        "actions": [
            "Verify network reachability and proxy queue health in Zabbix.",
            "Check agent status on target host: `systemctl status zabbix-agent2`",
            "Correlate upstream switch/firewall/hypervisor alerts for blast radius.",
        ],
    },
    {
        "id": "DB_CONNECTION_ERROR",
        "severity": "HIGH",
        "category": "Database",
        "pattern": re.compile(r"(postgres|mysql|mariadb|redis|mongo|database).*?(connection refused|too many connections|timeout|could not connect)", re.I),
        "root_cause": "Application cannot connect to database or connection pool is saturated.",
        "actions": [
            "Check DB service status and active connections.",
            "Inspect connection pool sizing (PgBouncer / app pool config).",
            "Check firewall/security group rules and recent credential rotations.",
        ],
    },
    {
        "id": "HTTP_5XX_SPIKE",
        "severity": "HIGH",
        "category": "Web / Reverse Proxy",
        "pattern": re.compile(r'\s(?:500|502|503|504)\s|upstream timed out|bad gateway|service unavailable', re.I),
        "root_cause": "Reverse proxy or backend API is returning server-side 5xx errors or timing out.",
        "actions": [
            "Check upstream container/service health and restart loops: `docker ps -a`",
            "Inspect proxy error logs and upstream latency trends in Grafana.",
            "Validate recent deploys and prepare rollback if errors started after a release.",
        ],
    },
    {
        "id": "SSH_BRUTE_FORCE",
        "severity": "HIGH",
        "category": "Security",
        "pattern": re.compile(r"failed password for (?:invalid user )?\S+|authentication failure.*sshd|invalid user \S+ from", re.I),
        "root_cause": "Repeated failed SSH login attempts indicating brute-force or credential stuffing.",
        "actions": [
            "Review top offending IPs and block via firewall or Fail2Ban.",
            "Enforce SSH key-only auth (`PasswordAuthentication no`).",
            "Restrict port 22 to VPN / bastion allowlist.",
        ],
    },
    {
        "id": "TLS_CERT_ISSUE",
        "severity": "HIGH",
        "category": "Security / TLS",
        "pattern": re.compile(r"certificate (?:has )?expired|x509:.*cert|ssl_error|tls handshake error", re.I),
        "root_cause": "Expired, mismatched, or untrusted TLS certificate disrupting encrypted traffic.",
        "actions": [
            "Check certificate expiry: `openssl x509 -enddate -noout -in <cert.pem>`",
            "Renew certificate via Certbot/ACME and reload Nginx/proxy.",
            "Add Zabbix/Blackbox monitor alerting at 30/14/7 days before expiry.",
        ],
    },
    {
        "id": "SERVICE_CRASH",
        "severity": "HIGH",
        "category": "Runtime / Systemd",
        "pattern": re.compile(r"crashloop|segmentation fault|segfault|container .* exited with code [^0]|systemd.*failed", re.I),
        "root_cause": "Service process or container crashed unexpectedly.",
        "actions": [
            "Inspect logs before crash: `journalctl -u <service> -n 100 --no-pager`",
            "Check container exit code and restart policy: `docker inspect <container>`",
            "Verify recent config or environment variable changes.",
        ],
    },
    {
        "id": "AUTH_DENIED",
        "severity": "MEDIUM",
        "category": "Access / Auth",
        "pattern": re.compile(r"permission denied|access denied|401 unauthorized|403 forbidden|invalid token", re.I),
        "root_cause": "File permission, RBAC, or API credential error blocking legitimate operations.",
        "actions": [
            "Verify file ownership/permissions or service account RBAC roles.",
            "Check if API keys or OAuth tokens expired or were rotated.",
        ],
    },
    {
        "id": "GENERIC_ERROR",
        "severity": "LOW",
        "category": "General Error",
        "pattern": re.compile(r"\b(error|exception|traceback|critical|fatal)\b", re.I),
        "root_cause": "Unclassified error entry requiring brief manual context review.",
        "actions": [
            "Correlate surrounding log lines (±2 minutes) with application releases.",
        ],
    },
]

IP_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
TIMESTAMP_REGEX = re.compile(
    r"(\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?|"
    r"[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
)


@dataclass
class Finding:
    rule_id: str
    severity: str
    category: str
    count: int
    root_cause: str
    actions: list[str]
    sample_lines: list[str] = field(default_factory=list)
    first_seen: str | None = None
    last_seen: str | None = None
    top_ips: list[tuple[str, int]] = field(default_factory=list)


@dataclass
class TriageReport:
    generated_at: str
    source_files: list[str]
    total_lines_scanned: int
    matched_lines: int
    overall_severity: str
    findings: list[Finding]
    llm_summary: str | None = None
    llm_provider: str | None = None


def iter_log_lines(paths: Iterable[Path]) -> tuple[list[str], int, list[tuple[str, str]]]:
    sources: list[str] = []
    total = 0
    lines: list[tuple[str, str]] = []
    for p in paths:
        if not p.exists():
            raise FileNotFoundError(f"Log file not found: {p}")
        sources.append(str(p))
        with p.open("r", encoding="utf-8", errors="replace") as fh:
            for raw in fh:
                total += 1
                clean = raw.rstrip("\r\n")
                if clean.strip():
                    lines.append((p.name, clean))
    return sources, total, lines


def extract_timestamp(line: str) -> str | None:
    match = TIMESTAMP_REGEX.search(line)
    return match.group(1) if match else None


def analyze_lines(lines: list[tuple[str, str]], max_samples: int = 3) -> tuple[int, list[Finding]]:
    buckets: dict[str, dict] = {}
    matched = 0

    for source_name, text in lines:
        hit_rule = None
        for rule in RULES:
            if rule["pattern"].search(text):
                hit_rule = rule
                break
        if not hit_rule:
            continue

        matched += 1
        rid = hit_rule["id"]
        if rid not in buckets:
            buckets[rid] = {
                "rule": hit_rule,
                "count": 0,
                "samples": [],
                "timestamps": [],
                "ips": Counter(),
            }
        entry = buckets[rid]
        entry["count"] += 1
        if len(entry["samples"]) < max_samples:
            entry["samples"].append(f"[{source_name}] {text[:240]}")
        ts = extract_timestamp(text)
        if ts:
            entry["timestamps"].append(ts)
        for ip in IP_REGEX.findall(text):
            entry["ips"][ip] += 1

    findings: list[Finding] = []
    for entry in buckets.values():
        rule = entry["rule"]
        timestamps = entry["timestamps"]
        findings.append(
            Finding(
                rule_id=rule["id"],
                severity=rule["severity"],
                category=rule["category"],
                count=entry["count"],
                root_cause=rule["root_cause"],
                actions=list(rule["actions"]),
                sample_lines=entry["samples"],
                first_seen=timestamps[0] if timestamps else None,
                last_seen=timestamps[-1] if timestamps else None,
                top_ips=entry["ips"].most_common(5),
            )
        )

    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 99), -f.count))
    return matched, findings


def determine_overall_severity(findings: list[Finding]) -> str:
    if not findings:
        return "LOW"
    return min((f.severity for f in findings), key=lambda s: SEVERITY_ORDER.get(s, 99))


def build_llm_prompt(report: TriageReport) -> str:
    compact = {
        "overall_severity": report.overall_severity,
        "total_lines_scanned": report.total_lines_scanned,
        "matched_lines": report.matched_lines,
        "findings": [
            {
                "rule_id": f.rule_id,
                "severity": f.severity,
                "count": f.count,
                "root_cause": f.root_cause,
                "top_ips": f.top_ips,
                "sample": f.sample_lines[:2],
            }
            for f in report.findings[:8]
        ],
    }
    return (
        "You are a senior SRE / AIOps engineer. Summarize the incident triage below in 4-6 concise bullet points: "
        "probable primary root cause, blast radius, and prioritized next 3 remediation commands.\n\n"
        f"{json.dumps(compact, indent=2)}"
    )


def call_http_json(url: str, payload: dict, headers: dict[str, str], timeout: int = 25) -> dict:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json", **headers}, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def enrich_with_llm(report: TriageReport, provider: str) -> tuple[str | None, str | None]:
    prompt = build_llm_prompt(report)
    if provider == "openai":
        api_key = os.getenv("OPENAI_API_KEY")
        if not api_key:
            return None, "openai (skipped: OPENAI_API_KEY not set)"
        model = os.getenv("OPENAI_MODEL", "gpt-4o-mini")
        resp = call_http_json(
            "https://api.openai.com/v1/chat/completions",
            {"model": model, "messages": [{"role": "user", "content": prompt}], "temperature": 0.2},
            {"Authorization": f"Bearer {api_key}"},
        )
        return resp["choices"][0]["message"]["content"].strip(), f"openai:{model}"

    if provider == "gemini":
        api_key = os.getenv("GEMINI_API_KEY")
        if not api_key:
            return None, "gemini (skipped: GEMINI_API_KEY not set)"
        model = os.getenv("GEMINI_MODEL", "gemini-2.0-flash")
        resp = call_http_json(
            f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}",
            {"contents": [{"parts": [{"text": prompt}]}]},
            {},
        )
        return resp["candidates"][0]["content"]["parts"][0]["text"].strip(), f"gemini:{model}"

    if provider == "ollama":
        host = os.getenv("OLLAMA_HOST", "http://127.0.0.1:11434").rstrip("/")
        model = os.getenv("OLLAMA_MODEL", "llama3.2")
        resp = call_http_json(
            f"{host}/api/generate",
            {"model": model, "prompt": prompt, "stream": False},
            {},
        )
        return resp.get("response", "").strip() or None, f"ollama:{model}"

    return None, None


def render_markdown(report: TriageReport) -> str:
    lines = [
        "# Incident Triage Report",
        "",
        f"- **Generated:** {report.generated_at}",
        f"- **Overall Severity:** `{report.overall_severity}`",
        f"- **Sources:** {', '.join(f'`{s}`' for s in report.source_files)}",
        f"- **Lines Scanned:** {report.total_lines_scanned}",
        f"- **Matched Events:** {report.matched_lines}",
    ]
    if report.llm_provider:
        lines.append(f"- **LLM Enrichment:** `{report.llm_provider}`")
    lines.append("")

    if report.llm_summary:
        lines.extend(["## Executive AI Summary", "", report.llm_summary, ""])

    if not report.findings:
        lines.extend(["## Findings", "", "No matching incident patterns detected.", ""])
        return "\n".join(lines)

    lines.extend([
        "## Summary Table",
        "",
        "| Severity | Rule ID | Category | Count | First Seen | Last Seen |",
        "|---|---|---|---:|---|---|",
    ])
    for f in report.findings:
        lines.append(
            f"| `{f.severity}` | `{f.rule_id}` | {f.category} | {f.count} | {f.first_seen or '-'} | {f.last_seen or '-'} |"
        )
    lines.append("")

    lines.append("## Detailed Findings & Remediation")
    lines.append("")
    for f in report.findings:
        lines.extend([
            f"### [{f.severity}] {f.rule_id} ({f.count}x)",
            f"**Category:** {f.category}  ",
            f"**Probable Root Cause:** {f.root_cause}",
            "",
        ])
        if f.top_ips:
            ips_str = ", ".join(f"`{ip}` ({cnt})" for ip, cnt in f.top_ips)
            lines.append(f"**Top IPs:** {ips_str}\n")
        lines.append("**Recommended Actions:**")
        for act in f.actions:
            lines.append(f"- {act}")
        lines.append("")
        if f.sample_lines:
            lines.append("<details><summary>Sample log lines</summary>\n\n```text")
            lines.extend(f.sample_lines)
            lines.append("```\n</details>\n")

    return "\n".join(lines)


def build_report(paths: list[Path], llm_provider: str = "none") -> TriageReport:
    sources, total, lines = iter_log_lines(paths)
    matched, findings = analyze_lines(lines)
    report = TriageReport(
        generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        source_files=sources,
        total_lines_scanned=total,
        matched_lines=matched,
        overall_severity=determine_overall_severity(findings),
        findings=findings,
    )
    if llm_provider != "none":
        try:
            summary, used = enrich_with_llm(report, llm_provider)
            report.llm_summary = summary
            report.llm_provider = used
        except (urllib.error.URLError, KeyError, TimeoutError, json.JSONDecodeError) as exc:
            report.llm_provider = f"{llm_provider} (fallback heuristic: {exc})"
    return report


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Analyze Linux, Nginx, Docker, and Zabbix logs")
    parser.add_argument("logs", nargs="+", type=Path, help="One or more log file paths to analyze")
    parser.add_argument("--format", choices=("md", "json"), default="md", help="Output format (default: md)")
    parser.add_argument("--output", "-o", type=Path, default=None, help="Optional file path to write report")
    parser.add_argument(
        "--llm",
        choices=("none", "openai", "gemini", "ollama"),
        default="none",
        help="Optional LLM enrichment provider (default: none / offline heuristic)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    report = build_report(args.logs, llm_provider=args.llm)
    output_text = (
        json.dumps(asdict(report), indent=2, ensure_ascii=False)
        if args.format == "json"
        else render_markdown(report)
    )
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(output_text, encoding="utf-8")
        print(f"Report written to {args.output}")
    else:
        print(output_text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
