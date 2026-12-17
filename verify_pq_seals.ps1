param(
    [string]$TargetFile
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Verifier = Join-Path $Root "pq_verify\verify_pq_seals.mjs"

if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
    throw "Node.js >= 24 (with OpenSSL >= 3.5 for ML-DSA-87 & SLH-DSA-SHAKE-256s) is required to run offline PQ signature verification."
}

if ([string]::IsNullOrWhiteSpace($TargetFile)) {
    & node $Verifier
} else {
    $resolved = Resolve-Path $TargetFile
    & node $Verifier --file $resolved.Path
}
exit $LASTEXITCODE
