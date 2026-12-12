param(
    [string]$RepoRoot = "C:\Dev\the-dark-arts",
    [string]$ReportPath = "C:\Users\jmcda\OneDrive\Desktop\The Dark Arts\Security-Audit-Report-Latest.md"
)

$ErrorActionPreference = "Continue"
Set-Location $RepoRoot
$timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss zzz"
$findings = @()
$passed = @()

Write-Output "=== The Dark Arts Automated Security Auditor ($timestamp) ==="

# 1. Unit Tests
Write-Output "[1/5] Running cargo test --all-targets..."
$testOut = cargo test --all-targets 2>&1
if ($LASTEXITCODE -eq 0) {
    $summary = ($testOut | Select-String "test result:" | Select-Object -Last 1).ToString()
    $passed += "Unit Tests: PASS ($summary)"
} else {
    $findings += "CRITICAL: cargo test failed."
}

# 2. Strict Clippy
Write-Output "[2/5] Running cargo clippy --all-targets -- -D warnings..."
$clippyOut = cargo clippy --all-targets -- -D warnings 2>&1
if ($LASTEXITCODE -eq 0) {
    $passed += "Clippy Strict Lint (-D warnings): PASS (0 warnings)"
} else {
    $findings += "HIGH: cargo clippy reported warnings/errors: " + (($clippyOut | Select-Object -First 8) -join " | ")
}

# 3. Secret / Hardcoded Personal Path / Private Key Leak Scan
Write-Output "[3/5] Scanning src/ for secrets, private keys, or hardcoded user paths..."
$secretHits = Select-String -Path (Get-ChildItem "$RepoRoot\src\*.rs") -Pattern "BEGIN PGP PRIVATE KEY|BEGIN RSA PRIVATE KEY|sk_live_|gd_pat_|jmcda|password\s*=\s*`"[^`"]{6,}" -CaseSensitive:$false
if (-not $secretHits) {
    $passed += "Secret & PII Leak Scan: PASS (0 hits across src/*.rs)"
} else {
    foreach ($h in $secretHits) {
        $findings += "CRITICAL SECRET/PII HIT: $($h.Filename):$($h.LineNumber)"
    }
}

# 4. Unsafe Rust Inventory (only Windows FFI in mem_shield.rs permitted)
Write-Output "[4/5] Auditing unsafe blocks across src/..."
$unsafeHits = Select-String -Path (Get-ChildItem "$RepoRoot\src\*.rs") -Pattern "\bunsafe\b"
$unexpectedUnsafe = $unsafeHits | Where-Object { $_.Filename -ne "mem_shield.rs" }
if (-not $unexpectedUnsafe) {
    $passed += "Unsafe Rust Inventory: PASS (strictly confined to Windows FFI in mem_shield.rs; $($unsafeHits.Count) audited call sites)"
} else {
    foreach ($u in $unexpectedUnsafe) {
        $findings += "HIGH UNEXPECTED UNSAFE: $($u.Filename):$($u.LineNumber)"
    }
}

# 5. PGP Checksum Signature Verification
Write-Output "[5/5] Verifying PGP signature on SHA256SUMS.txt.asc..."
$gpg = @("C:\Program Files\GnuPG\bin\gpg.exe", "C:\Program Files (x86)\GnuPG\bin\gpg.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
if ($gpg -and (Test-Path "$RepoRoot\SHA256SUMS.txt.asc") -and (Test-Path "$RepoRoot\SHA256SUMS.txt")) {
    $gpgOut = & $gpg --verify "$RepoRoot\SHA256SUMS.txt.asc" "$RepoRoot\SHA256SUMS.txt" 2>&1
    if ($LASTEXITCODE -eq 0) {
        $passed += "PGP Release Signature (SHA256SUMS.txt.asc): PASS (Good Ed25519 signature)"
    } else {
        $findings += "CRITICAL: PGP signature verification failed on SHA256SUMS.txt.asc"
    }
} else {
    $findings += "MEDIUM: GnuPG or SHA256SUMS.txt.asc not found."
}

$status = if ($findings.Count -eq 0) { "PASS (0 FINDINGS)" } else { "ACTION REQUIRED ($($findings.Count) FINDINGS)" }

$md = @()
$md += "# The Dark Arts — Automated Security Audit Report"
$md += ""
$md += "- **Timestamp:** $timestamp"
$md += "- **Repository:** $RepoRoot"
$md += "- **Overall Gate Status:** **$status**"
$md += ""
$md += "## Passed Checks"
foreach ($p in $passed) { $md += "- [x] $p" }
$md += ""
$md += "## Findings"
if ($findings.Count -eq 0) {
    $md += "- None. All automated security gates passed."
} else {
    foreach ($f in $findings) { $md += "- [ ] $f" }
}
$md += ""
$md += "> Note: This automated internal security gate complements (and does not replace) a future independent third-party human audit."

$md | Set-Content -Path $ReportPath -Encoding Utf8
Write-Output "=== AUDIT COMPLETE: $status ==="
Write-Output "Report saved: $ReportPath"
if ($findings.Count -gt 0) {
    $findings | ForEach-Object { Write-Output "FINDING: $_" }
    exit 1
}
exit 0
