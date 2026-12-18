<#
.SYNOPSIS
PowerShell runner for standalone skill repository sec-ssrf-webhook-url-fetcher.
#>
[CmdletBinding()]
param(
    [ValidateSet('Info', 'Checklist', 'Template', 'Validate', 'InstallLocal')]
    [string]$Mode = 'Info',
    [string]$Path = '',
    [string]$TargetDir = '.agents/skills/sec-ssrf-webhook-url-fetcher'
)

$ErrorActionPreference = 'Stop'
$SkillId = '156'
$SkillSlug = 'sec-ssrf-webhook-url-fetcher'
$RepoUrl = 'https://github.com/vbc-official/sec-ssrf-webhook-url-fetcher.git'

$RequiredInputs = @(
    @{ Field = 'Outbound HTTP / Fetcher Code'; Detail = 'HTTP client library, webhook sender, or headless renderer handling external URLs.' },
    @{ Field = 'Intended Destination Policy'; Detail = 'Whether destinations are open internet URLs or a strict domain allowlist.' },
    @{ Field = 'Cloud & Network Topology'; Detail = 'Cloud provider (IMDSv2 availability), VPC egress proxy, and internal service CIDRs.' },
    @{ Field = 'Timeout & Size Limits'; Detail = 'Acceptable connection timeout, read timeout, and maximum response payload size.' }
)
$Checklist = @(
    'Reusable SSRF-safe HTTP client wrapper with custom lookup pinning and redirect validation.',
    'Complete IPv4/IPv6 private and metadata CIDR blocklist.',
    'Cloud metadata hardening (IMDSv2) and egress firewall/proxy configuration.',
    'Automated SSRF bypass test suite covering alternate IP encodings, IPv6, and 302 redirects.'
)

switch ($Mode) {
    'Info' {
        [PSCustomObject]@{
            Id = $SkillId
            Slug = $SkillSlug
            Title = 'Preventing Server-Side Request Forgery (SSRF) in URL Fetchers'
            Category = 'Cybersecurity & AppSec'
            RequiredInputs = $RequiredInputs.Count
            ChecklistItems = $Checklist.Count
            CloneCommand = "git clone $RepoUrl $TargetDir"
        } | Format-List
    }
    'Checklist' {
        for ($i = 0; $i -lt $Checklist.Count; $i++) {
            Write-Output ("{0}. [ ] {1}" -f ($i + 1), $Checklist[$i])
        }
    }
    'Template' {
        $outPath = if ($Path) { $Path } else { "$SkillSlug-input.json" }
        $tpl = [ordered]@{}
        foreach ($item in $RequiredInputs) { $tpl[$item.Field] = '' }
        $tpl | ConvertTo-Json -Depth 4 | Set-Content -Path $outPath -Encoding UTF8
        Write-Output "Created template at $outPath"
    }
    'Validate' {
        if (-not $Path -or -not (Test-Path $Path)) { throw "Provide an existing JSON file via -Path." }
        $payload = Get-Content -Path $Path -Raw -Encoding UTF8 | ConvertFrom-Json
        $missing = @()
        $present = @()
        foreach ($item in $RequiredInputs) {
            $f = $item.Field
            $val = $payload.$f
            if ($null -eq $val -or [string]::IsNullOrWhiteSpace([string]$val)) { $missing += $f } else { $present += $f }
        }
        [PSCustomObject]@{ Skill = $SkillSlug; Ready = ($missing.Count -eq 0); Present = $present; Missing = $missing } | ConvertTo-Json -Depth 4
        if ($missing.Count -gt 0) { exit 2 }
    }
    'InstallLocal' {
        git clone $RepoUrl $TargetDir
    }
}
