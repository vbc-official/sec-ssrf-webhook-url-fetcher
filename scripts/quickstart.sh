#!/usr/bin/env bash
set -euo pipefail

SKILL_ID="156"
SKILL_SLUG="sec-ssrf-webhook-url-fetcher"
REPO_URL="https://github.com/vbc-official/sec-ssrf-webhook-url-fetcher.git"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

show_help() {
  cat <<EOF
Usage: bash scripts/quickstart.sh [--info | --inputs | --checklist | --template FILE | --validate FILE | --install DIR]
Skill: [${SKILL_ID}] ${SKILL_SLUG}
EOF
}

show_info() {
  printf 'Skill ID: %s\n' "${SKILL_ID}"
  printf 'Slug:     %s\n' "${SKILL_SLUG}"
  printf 'Repo:     %s\n' "${REPO_URL}"
}

show_inputs() {
  printf 'Required inputs for %s:\n' "${SKILL_SLUG}"
  printf '  - %s: %s\n' "Outbound HTTP / Fetcher Code" "HTTP client library, webhook sender, or headless renderer handling external URLs."
  printf '  - %s: %s\n' "Intended Destination Policy" "Whether destinations are open internet URLs or a strict domain allowlist."
  printf '  - %s: %s\n' "Cloud & Network Topology" "Cloud provider (IMDSv2 availability), VPC egress proxy, and internal service CIDRs."
  printf '  - %s: %s\n' "Timeout & Size Limits" "Acceptable connection timeout, read timeout, and maximum response payload size."
}

show_checklist() {
  printf 'Verification checklist for %s:\n' "${SKILL_SLUG}"
  printf '%s\n' "1. [ ] Reusable SSRF-safe HTTP client wrapper with custom lookup pinning and redirect validation."
  printf '%s\n' "2. [ ] Complete IPv4/IPv6 private and metadata CIDR blocklist."
  printf '%s\n' "3. [ ] Cloud metadata hardening (IMDSv2) and egress firewall/proxy configuration."
  printf '%s\n' "4. [ ] Automated SSRF bypass test suite covering alternate IP encodings, IPv6, and 302 redirects."
}

MODE="${1:---info}"
case "${MODE}" in
  --help|-h) show_help ;;
  --info) show_info ;;
  --inputs) show_inputs ;;
  --checklist) show_checklist ;;
  --template)
    OUT_FILE="${2:-input-template.json}"
    if command -v python >/dev/null 2>&1; then python "${SCRIPT_DIR}/run_skill.py" --template "${OUT_FILE}"; else node "${SCRIPT_DIR}/validate_skill.js" --template "${OUT_FILE}"; fi
    ;;
  --validate)
    IN_FILE="${2:?Missing input JSON file path}"
    if command -v python >/dev/null 2>&1; then python "${SCRIPT_DIR}/run_skill.py" --validate "${IN_FILE}"; else node "${SCRIPT_DIR}/validate_skill.js" --validate "${IN_FILE}"; fi
    ;;
  --install)
    TARGET_DIR="${2:-.agents/skills/${SKILL_SLUG}}"
    git clone "${REPO_URL}" "${TARGET_DIR}"
    ;;
  *)
    show_help
    exit 1
    ;;
esac
