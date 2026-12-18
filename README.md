# Preventing Server-Side Request Forgery (SSRF) in URL Fetchers (Phòng chống Server-Side Request Forgery (SSRF) khi tải URL)

> **Category / Danh mục:** Cybersecurity & AppSec | **Repository:** `vbc-official/sec-ssrf-webhook-url-fetcher` | **License:** MIT

- **EN:** Hardens outbound HTTP clients, webhook dispatchers, link-preview fetchers, and PDF/image renderers against Server-Side Request Forgery (SSRF) and DNS rebinding attacks.
- **VI:** **Phòng chống Server-Side Request Forgery (SSRF) khi tải URL** - Gia cố HTTP client gọi ra ngoài, bộ gửi webhook, trình xem trước liên kết và bộ render PDF/ảnh trước tấn công Server-Side Request Forgery (SSRF) và DNS rebinding.

---

## 1. Overview & Core Capabilities / Tổng quan & Chức năng

This bilingual SEO skill equips AI agents and practitioners with a complete, repeatable execution workflow for **Preventing Server-Side Request Forgery (SSRF) in URL Fetchers** (**Phòng chống Server-Side Request Forgery (SSRF) khi tải URL**):
1. **Input Schema Enforcement / Kiểm tra đầu vào:** Validates 4 required input fields before execution begins.
2. **Structured 5-Step Workflow / Quy trình 5 bước chuẩn:** Guides execution from discovery and standards checks through final deliverable generation.
3. **Guardrails & Quality Gate / Kiểm soát chất lượng:** Enforces domain rules, highlights common failure modes, and provides a 4-item verification checklist.

## 2. When to Use & Sample Prompts / Khi nào sử dụng & Câu lệnh mẫu

- Implementing features that fetch user-supplied URLs: webhooks, RSS/feed importers, avatar-by-URL, OAuth metadata, or link previews.
- Running headless browsers (Puppeteer/Playwright) or PDF generators (wkhtmltopdf/WeasyPrint) on untrusted HTML or URLs.
- Deploying services on AWS, GCP, or Azure where cloud metadata endpoints (169.254.169.254) are reachable from instances.

**Sample Prompts (EN / VI):**
- *"Use `sec-ssrf-webhook-url-fetcher` to execute Preventing Server-Side Request Forgery (SSRF) in URL Fetchers for my current project."*
- *"Áp dụng skill `sec-ssrf-webhook-url-fetcher` (Phòng chống Server-Side Request Forgery (SSRF) khi tải URL) cho dự án hiện tại và xuất checklist nghiệm thu."*
- *"Generate the required input template and verification checklist for Preventing Server-Side Request Forgery (SSRF) in URL Fetchers."*

## 3. Core Principles & Standards / Nguyên tắc & Tiêu chuẩn

- Validate and resolve URLs at the network connection layer, not only via naive string or regex checks.
- Block all private, loopback, link-local, multicast, and cloud-metadata IP ranges for both IPv4 and IPv6.
- Prevent DNS rebinding and redirect bypasses by pinning the resolved IP on the socket and re-validating every HTTP redirect hop.

## 4. Required Inputs / Dữ liệu đầu vào

| Input Field | Requirement & Format |
| :--- | :--- |
| **Outbound HTTP / Fetcher Code** | HTTP client library, webhook sender, or headless renderer handling external URLs. |
| **Intended Destination Policy** | Whether destinations are open internet URLs or a strict domain allowlist. |
| **Cloud & Network Topology** | Cloud provider (IMDSv2 availability), VPC egress proxy, and internal service CIDRs. |
| **Timeout & Size Limits** | Acceptable connection timeout, read timeout, and maximum response payload size. |

**Sample JSON Payload (`input.json`):**
```json
{
  "Outbound HTTP / Fetcher Code": "<HTTP client library, webhook sender, or headless>",
  "Intended Destination Policy": "<Whether destinations are open internet URLs or a>",
  "Cloud & Network Topology": "<Cloud provider (IMDSv2 availability), VPC egress>",
  "Timeout & Size Limits": "<Acceptable connection timeout, read timeout, and>"
}
```

## 5. Step-by-Step Workflow / Quy trình thực hiện từng bước

### Step 1: Enforce Scheme, Port, and Domain Allowlists
  - Parse the URL strictly using a standard parser; allow only https: (or http: if explicitly required) and ports 80/443.
  - Reject URLs containing userinfo (user:pass@host) and, where possible, enforce an explicit hostname allowlist.

### Step 2: Resolve DNS and Block Non-Public IP Ranges
  - Resolve all A (IPv4) and AAAA (IPv6) records before connecting and reject if any resolved IP falls in private or reserved ranges.
  - Normalize IPv4-mapped IPv6 addresses (e.g., ::ffff:127.0.0.1, ::ffff:169.254.169.254) before range checking.

### Step 3: Pin Resolved IP to Prevent DNS Rebinding
  - Connect directly to the validated IP address using a custom DNS lookup hook while preserving the TLS SNI and Host header.
  - Disable automatic HTTP redirects or manually validate each 3xx Location target through the same SSRF guard (max 3 hops).

### Step 4: Harden Cloud Metadata and Egress Controls
  - Require IMDSv2 (session token + hop limit = 1) on AWS EC2/ECS or equivalent metadata protection on GCP/Azure.
  - Route untrusted outbound fetches through a dedicated isolated egress proxy with zero access to internal VPC subnets.

### Step 5: Apply Resource Bounds and Test Bypass Vectors
  - Enforce strict connect/read timeouts (e.g., 3s/10s) and stream response size caps (e.g., 5 MB).
  - Test against 127.0.0.1, 0.0.0.0, [::1], 169.254.169.254, decimal/octal IPs, 302 redirects to localhost, and DNS rebinding.

## 6. Rules, Formulas & Guardrails / Quy tắc & Định mức kiểm soát

- Blocked IPv4 CIDRs: 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4.
- Blocked IPv6 CIDRs: ::/128, ::1/128, ::ffff:0:0/96 (check mapped IPv4), fc00::/7, fe80::/10, ff00::/8.
- Redirect Rule: Never follow redirects blindly; validate every redirect target with the full DNS+IP check.

## 7. Common Pitfalls & Verification Checklist / Lỗi thường gặp & Checklist nghiệm thu

### Common Pitfalls to Avoid
- [!] Checking only hostname !== 'localhost' via regex, which is bypassed by 127.1, 2130706433, [::1], or nip.io.
- [!] Resolving DNS once to check the IP, then letting the HTTP client resolve DNS a second time (TOCTOU DNS rebinding).
- [!] Allowing file://, gopher://, or dict:// schemes in libraries like curl or headless browsers.

### Verification Checklist
- [ ] Reusable SSRF-safe HTTP client wrapper with custom lookup pinning and redirect validation.
- [ ] Complete IPv4/IPv6 private and metadata CIDR blocklist.
- [ ] Cloud metadata hardening (IMDSv2) and egress firewall/proxy configuration.
- [ ] Automated SSRF bypass test suite covering alternate IP encodings, IPv6, and 302 redirects.

## 8. Installation & Repository Layout / Hướng dẫn Cài đặt & Cấu trúc Kho

### Quick Install / Cài đặt nhanh
```bash
git clone https://github.com/vbc-official/sec-ssrf-webhook-url-fetcher.git
```

- **Antigravity Plugin:** Copy this repository into `%USERPROFILE%\.gemini\config\plugins\sec-ssrf-webhook-url-fetcher` (Windows) or `~/.gemini/config/plugins/sec-ssrf-webhook-url-fetcher` (macOS/Linux).
- **Standalone Skill (Antigravity / Claude Code / Codex / Cursor / Gemini CLI):** Copy `skills/sec-ssrf-webhook-url-fetcher/` into `.agents/skills/sec-ssrf-webhook-url-fetcher` or `.claude/skills/sec-ssrf-webhook-url-fetcher`.

### Repository Layout / Cấu trúc tệp
```text
sec-ssrf-webhook-url-fetcher/
├── SKILL.md                              # Bilingual EN/VI agent instruction specification
├── skills/sec-ssrf-webhook-url-fetcher/SKILL.md         # Plugin-compatible skill path
├── plugin.json                           # Antigravity plugin manifest
├── README.md                             # Bilingual EN/VI user & SEO guide
└── assets/icon.svg
```

## License / Giấy phép

MIT License - Copyright (c) 2026 Vietnam Enterprise Community Development Co., Ltd. (VBC).
