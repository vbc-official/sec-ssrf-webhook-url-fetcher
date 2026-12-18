#!/usr/bin/env python3
"""Python runner and input validator for sec-ssrf-webhook-url-fetcher."""

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

SKILL_SPEC: Dict[str, Any] = json.loads(r"""{
  "id": "156",
  "slug": "sec-ssrf-webhook-url-fetcher",
  "title": "Preventing Server-Side Request Forgery (SSRF) in URL Fetchers",
  "description": "Hardens outbound HTTP clients, webhook dispatchers, link-preview fetchers, and PDF/image renderers against Server-Side Request Forgery (SSRF) and DNS rebinding attacks.",
  "category": "Cybersecurity & AppSec",
  "language": "en",
  "nd30Compliant": false,
  "inputsRequired": [
    {
      "field": "Outbound HTTP / Fetcher Code",
      "detail": "HTTP client library, webhook sender, or headless renderer handling external URLs."
    },
    {
      "field": "Intended Destination Policy",
      "detail": "Whether destinations are open internet URLs or a strict domain allowlist."
    },
    {
      "field": "Cloud & Network Topology",
      "detail": "Cloud provider (IMDSv2 availability), VPC egress proxy, and internal service CIDRs."
    },
    {
      "field": "Timeout & Size Limits",
      "detail": "Acceptable connection timeout, read timeout, and maximum response payload size."
    }
  ],
  "workflowSteps": [
    {
      "stepTitle": "Enforce Scheme, Port, and Domain Allowlists",
      "actions": [
        "Parse the URL strictly using a standard parser; allow only https: (or http: if explicitly required) and ports 80/443.",
        "Reject URLs containing userinfo (user:pass@host) and, where possible, enforce an explicit hostname allowlist."
      ]
    },
    {
      "stepTitle": "Resolve DNS and Block Non-Public IP Ranges",
      "actions": [
        "Resolve all A (IPv4) and AAAA (IPv6) records before connecting and reject if any resolved IP falls in private or reserved ranges.",
        "Normalize IPv4-mapped IPv6 addresses (e.g., ::ffff:127.0.0.1, ::ffff:169.254.169.254) before range checking."
      ]
    },
    {
      "stepTitle": "Pin Resolved IP to Prevent DNS Rebinding",
      "actions": [
        "Connect directly to the validated IP address using a custom DNS lookup hook while preserving the TLS SNI and Host header.",
        "Disable automatic HTTP redirects or manually validate each 3xx Location target through the same SSRF guard (max 3 hops)."
      ]
    },
    {
      "stepTitle": "Harden Cloud Metadata and Egress Controls",
      "actions": [
        "Require IMDSv2 (session token + hop limit = 1) on AWS EC2/ECS or equivalent metadata protection on GCP/Azure.",
        "Route untrusted outbound fetches through a dedicated isolated egress proxy with zero access to internal VPC subnets."
      ]
    },
    {
      "stepTitle": "Apply Resource Bounds and Test Bypass Vectors",
      "actions": [
        "Enforce strict connect/read timeouts (e.g., 3s/10s) and stream response size caps (e.g., 5 MB).",
        "Test against 127.0.0.1, 0.0.0.0, [::1], 169.254.169.254, decimal/octal IPs, 302 redirects to localhost, and DNS rebinding."
      ]
    }
  ],
  "rules": [
    "Blocked IPv4 CIDRs: 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4.",
    "Blocked IPv6 CIDRs: ::/128, ::1/128, ::ffff:0:0/96 (check mapped IPv4), fc00::/7, fe80::/10, ff00::/8.",
    "Redirect Rule: Never follow redirects blindly; validate every redirect target with the full DNS+IP check."
  ],
  "pitfalls": [
    "Checking only hostname !== 'localhost' via regex, which is bypassed by 127.1, 2130706433, [::1], or nip.io.",
    "Resolving DNS once to check the IP, then letting the HTTP client resolve DNS a second time (TOCTOU DNS rebinding).",
    "Allowing file://, gopher://, or dict:// schemes in libraries like curl or headless browsers."
  ],
  "checklist": [
    "Reusable SSRF-safe HTTP client wrapper with custom lookup pinning and redirect validation.",
    "Complete IPv4/IPv6 private and metadata CIDR blocklist.",
    "Cloud metadata hardening (IMDSv2) and egress firewall/proxy configuration.",
    "Automated SSRF bypass test suite covering alternate IP encodings, IPv6, and 302 redirects."
  ]
}""")


def build_template() -> Dict[str, str]:
    """Create starter JSON keyed by every required field."""
    return {item["field"]: "" for item in SKILL_SPEC["inputsRequired"]}


def validate_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Validate input JSON against required fields."""
    missing: List[str] = []
    present: List[str] = []
    for item in SKILL_SPEC["inputsRequired"]:
        field = item["field"]
        val = payload.get(field)
        if val is None or (isinstance(val, str) and not val.strip()):
            missing.append(field)
        else:
            present.append(field)
    total = len(SKILL_SPEC["inputsRequired"])
    score = round((len(present) / total) * 100, 1) if total else 100.0
    return {
        "skill": SKILL_SPEC["slug"],
        "ready": len(missing) == 0,
        "readinessPercent": score,
        "presentFields": present,
        "missingFields": missing,
    }


def render_runbook(payload: Dict[str, Any]) -> str:
    """Render structured Markdown runbook from supplied inputs."""
    lines = [
        f"# Runbook: [{SKILL_SPEC['id']}] {SKILL_SPEC['title']}",
        f"- Category: {SKILL_SPEC['category']}",
        "",
        "## Provided Inputs",
    ]
    for item in SKILL_SPEC["inputsRequired"]:
        field = item["field"]
        lines.append(f"- **{field}**: {payload.get(field, '<missing>')}")
    lines.append("")
    lines.append("## Workflow Steps")
    for idx, step in enumerate(SKILL_SPEC["workflowSteps"], start=1):
        lines.append(f"{idx}. **{step['stepTitle']}**")
        for act in step["actions"]:
            lines.append(f"   - {act}")
    lines.append("")
    lines.append("## Checklist")
    for chk in SKILL_SPEC["checklist"]:
        lines.append(f"- [ ] {chk}")
    return "\n".join(lines)


def export_markdown_report(payload: Dict[str, Any], out_path: Path) -> None:
    """Write a complete Markdown audit and checklist report to disk."""
    validation = validate_payload(payload)
    sections = [
        render_runbook(payload),
        "",
        "## Readiness Assessment",
        f"- Ready: {validation['ready']}",
        f"- Readiness Score: {validation['readinessPercent']}%",
        f"- Missing Fields: {', '.join(validation['missingFields']) or 'None'}",
        "",
        "## Key Rules & Guardrails",
    ]
    for rule in SKILL_SPEC["rules"]:
        sections.append(f"- {rule}")
    sections.append("")
    sections.append("## Common Pitfalls")
    for pitfall in SKILL_SPEC["pitfalls"]:
        sections.append(f"- {pitfall}")
    out_path.write_text("\n".join(sections) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=f"Runner for {SKILL_SPEC['slug']}")
    parser.add_argument("--info", action="store_true")
    parser.add_argument("--checklist", action="store_true")
    parser.add_argument("--template", metavar="FILE")
    parser.add_argument("--validate", metavar="FILE")
    parser.add_argument("--runbook", metavar="FILE")
    args = parser.parse_args()

    if args.template:
        out_path = Path(args.template)
        out_path.write_text(json.dumps(build_template(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"Wrote starter input template to {out_path}")
        return 0
    if args.validate:
        data = json.loads(Path(args.validate).read_text(encoding="utf-8"))
        report = validate_payload(data)
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if report["ready"] else 2
    if args.runbook:
        data = json.loads(Path(args.runbook).read_text(encoding="utf-8"))
        print(render_runbook(data))
        return 0
    if args.checklist:
        for idx, chk in enumerate(SKILL_SPEC["checklist"], start=1):
            print(f"{idx}. [ ] {chk}")
        return 0

    print(json.dumps({
        "id": SKILL_SPEC["id"],
        "slug": SKILL_SPEC["slug"],
        "title": SKILL_SPEC["title"],
        "category": SKILL_SPEC["category"],
        "requiredInputCount": len(SKILL_SPEC["inputsRequired"]),
        "workflowStepCount": len(SKILL_SPEC["workflowSteps"]),
    }, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
