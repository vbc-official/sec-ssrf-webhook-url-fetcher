---
name: sec-ssrf-webhook-url-fetcher
description: >-
  Use when: Implementing features that fetch user-supplied URLs: webhooks, RSS/feed importers, avatar-by-URL, OAuth metadata, or link previews. Hardens outbound HTTP clients, webhook dispatchers, link-preview fetchers, and PDF/image renderers against Server-Side Request Forgery (SSRF) and DNS rebinding attacks. Produces: Reusable SSRF-safe HTTP client wrapper with custom lookup pinning and redirect validation. | Kích hoạt khi cần: Phòng chống Server-Side Request Forgery (SSRF) khi tải URL - Gia cố HTTP client gọi ra ngoài, bộ gửi webhook, trình xem trước liên kết và bộ render PDF/ảnh trước tấn công Server-Side Request Forgery (SSRF) và DNS rebinding..
---

# Preventing Server-Side Request Forgery (SSRF) in URL Fetchers (Phòng chống Server-Side Request Forgery (SSRF) khi tải URL)

> **Language Rule / Quy tắc ngôn ngữ:** Respond in the user's language (English or Vietnamese) or bilingually when requested.
> **Category / Danh mục:** Cybersecurity & AppSec | **Repository:** `vbc-official/sec-ssrf-webhook-url-fetcher`
> **VI Summary:** Gia cố HTTP client gọi ra ngoài, bộ gửi webhook, trình xem trước liên kết và bộ render PDF/ảnh trước tấn công Server-Side Request Forgery (SSRF) và DNS rebinding.

## 1. When to Use / Khi nào kích hoạt
- Implementing features that fetch user-supplied URLs: webhooks, RSS/feed importers, avatar-by-URL, OAuth metadata, or link previews.
- Running headless browsers (Puppeteer/Playwright) or PDF generators (wkhtmltopdf/WeasyPrint) on untrusted HTML or URLs.
- Deploying services on AWS, GCP, or Azure where cloud metadata endpoints (169.254.169.254) are reachable from instances.

## 2. Core Principles & Standards / Nguyên tắc & Tiêu chuẩn
- Validate and resolve URLs at the network connection layer, not only via naive string or regex checks.
- Block all private, loopback, link-local, multicast, and cloud-metadata IP ranges for both IPv4 and IPv6.
- Prevent DNS rebinding and redirect bypasses by pinning the resolved IP on the socket and re-validating every HTTP redirect hop.

## 3. Required Inputs / Dữ liệu đầu vào
| Input Field | Requirement & Format |
| :--- | :--- |
| **Outbound HTTP / Fetcher Code** | HTTP client library, webhook sender, or headless renderer handling external URLs. |
| **Intended Destination Policy** | Whether destinations are open internet URLs or a strict domain allowlist. |
| **Cloud & Network Topology** | Cloud provider (IMDSv2 availability), VPC egress proxy, and internal service CIDRs. |
| **Timeout & Size Limits** | Acceptable connection timeout, read timeout, and maximum response payload size. |

## 4. Step-by-Step Workflow / Quy trình thực hiện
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

## 5. Rules, Formulas & Guardrails / Quy tắc kiểm soát
- Blocked IPv4 CIDRs: 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4.
- Blocked IPv6 CIDRs: ::/128, ::1/128, ::ffff:0:0/96 (check mapped IPv4), fc00::/7, fe80::/10, ff00::/8.
- Redirect Rule: Never follow redirects blindly; validate every redirect target with the full DNS+IP check.

## 6. Common Pitfalls & Verification Checklist / Lỗi thường gặp & Checklist nghiệm thu
### Common Pitfalls to Avoid
- [!] Checking only hostname !== 'localhost' via regex, which is bypassed by 127.1, 2130706433, [::1], or nip.io.
- [!] Resolving DNS once to check the IP, then letting the HTTP client resolve DNS a second time (TOCTOU DNS rebinding).
- [!] Allowing file://, gopher://, or dict:// schemes in libraries like curl or headless browsers.

### Verification Checklist
- [ ] Reusable SSRF-safe HTTP client wrapper with custom lookup pinning and redirect validation.
- [ ] Complete IPv4/IPv6 private and metadata CIDR blocklist.
- [ ] Cloud metadata hardening (IMDSv2) and egress firewall/proxy configuration.
- [ ] Automated SSRF bypass test suite covering alternate IP encodings, IPv6, and 302 redirects.
