import fs from "node:fs";
import path from "node:path";

export interface SkillInputSpec {
  field: string;
  detail: string;
}

export interface WorkflowStepSpec {
  stepTitle: string;
  actions: string[];
}

export interface SkillSpecification {
  id: string;
  slug: string;
  title: string;
  description: string;
  category: string;
  language: string;
  inputsRequired: SkillInputSpec[];
  workflowSteps: WorkflowStepSpec[];
  rules: string[];
  pitfalls: string[];
  checklist: string[];
}

export interface ValidationSummary {
  slug: string;
  ready: boolean;
  readinessPercent: number;
  presentFields: string[];
  missingFields: string[];
}

export const SKILL_SPEC: SkillSpecification = {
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
};

export function createInputTemplate(): Record<string, string> {
  const template: Record<string, string> = {};
  for (const item of SKILL_SPEC.inputsRequired) {
    template[item.field] = "";
  }
  return template;
}

export function validateSkillInput(payload: Record<string, unknown>): ValidationSummary {
  const presentFields: string[] = [];
  const missingFields: string[] = [];
  for (const item of SKILL_SPEC.inputsRequired) {
    const raw = payload[item.field];
    const hasValue = raw !== undefined && raw !== null && String(raw).trim().length > 0;
    if (hasValue) presentFields.push(item.field);
    else missingFields.push(item.field);
  }
  const total = SKILL_SPEC.inputsRequired.length;
  const readinessPercent = total > 0 ? Math.round((presentFields.length / total) * 1000) / 10 : 100;
  return { slug: SKILL_SPEC.slug, ready: missingFields.length === 0, readinessPercent, presentFields, missingFields };
}

function runCli(): void {
  const args = process.argv.slice(2);
  if (args.includes("--checklist")) {
    console.log(SKILL_SPEC.checklist.map((item, idx) => `${idx + 1}. [ ] ${item}`).join("\n"));
    return;
  }
  const tplIdx = args.indexOf("--template");
  if (tplIdx !== -1 && args[tplIdx + 1]) {
    const outPath = path.resolve(args[tplIdx + 1]);
    fs.writeFileSync(outPath, JSON.stringify(createInputTemplate(), null, 2) + "\n", "utf8");
    console.log("Wrote template:", outPath);
    return;
  }
  const valIdx = args.indexOf("--validate");
  if (valIdx !== -1 && args[valIdx + 1]) {
    const parsed = JSON.parse(fs.readFileSync(path.resolve(args[valIdx + 1]), "utf8")) as Record<string, unknown>;
    const result = validateSkillInput(parsed);
    console.log(JSON.stringify(result, null, 2));
    if (!result.ready) process.exitCode = 2;
    return;
  }
  console.log(JSON.stringify({
    id: SKILL_SPEC.id,
    slug: SKILL_SPEC.slug,
    title: SKILL_SPEC.title,
    category: SKILL_SPEC.category,
    inputs: SKILL_SPEC.inputsRequired.map((x) => x.field),
  }, null, 2));
}

if (process.argv[1] && process.argv[1].endsWith("skill_runner.ts")) {
  runCli();
}
