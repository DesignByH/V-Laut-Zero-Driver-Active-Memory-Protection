param(
    [switch]$Rebuild
)

$ErrorActionPreference = "Stop"
$env:CUDA_VISIBLE_DEVICES = ""
$env:PYTHONDONTWRITEBYTECODE = "1"

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$BuildDir = Join-Path $Root "build"
$ResultsDir = Join-Path $Root "results"
$RunDir = Join-Path $ResultsDir "reviewer_run"

New-Item -ItemType Directory -Force -Path $BuildDir | Out-Null
New-Item -ItemType Directory -Force -Path $ResultsDir | Out-Null
New-Item -ItemType Directory -Force -Path $RunDir | Out-Null

$TargetExe = Join-Path $BuildDir "vault_challenge_target.exe"
$HarnessExe = Join-Path $BuildDir "redbox_audit_harness.exe"
$CryptoExe = Join-Path $BuildDir "probe_crypto_codegen.exe"
$OsAclExe = Join-Path $BuildDir "probe_os_acl.exe"
$MemExe = Join-Path $BuildDir "probe_mem_forensics.exe"

if ($Rebuild.IsPresent) {
    throw "This is a black-box challenge release: the implementation source is not included, so -Rebuild is unavailable. Run without -Rebuild to exercise the shipped prebuilt (/MT) binaries."
}
$missing = @()
foreach ($exe in @($TargetExe, $HarnessExe, $CryptoExe, $OsAclExe, $MemExe)) {
    if (-not (Test-Path $exe)) { $missing += (Split-Path -Leaf $exe) }
}
if ($missing.Count -gt 0) {
    throw "Missing prebuilt binaries in build\: $($missing -join ', '). This black-box release ships compiled binaries only."
}
Write-Output "[1/5] Using shipped prebuilt static-CRT (/MT) binaries in build\ (black-box challenge; no source included)."

$utf8NoBom = [System.Text.UTF8Encoding]::new($false)

Write-Output "[2/5] Running Suite 1/4: Baseline 11-vector redbox audit harness & CNG Known-Answer Tests..."
$selfRaw = (& $TargetExe --selftest) -join "`n"
if ($LASTEXITCODE -ne 0) { throw "vault_challenge_target.exe --selftest exited with code $LASTEXITCODE" }
$selfJson = $selfRaw | ConvertFrom-Json
if (-not $selfJson.ok -or -not $selfJson.kat_verified) { throw "Windows CNG Known-Answer Tests (FIPS 180-4 / RFC 4231 / NIST SP 800-38A) failed" }

& $HarnessExe | Out-Null
if ($LASTEXITCODE -ne 0) { throw "redbox_audit_harness.exe exited with code $LASTEXITCODE" }
$TopRedboxJson = Join-Path $ResultsDir "redbox_audit_results.json"
$RunRedboxJson = Join-Path $RunDir "redbox_audit_results.json"
if (-not (Test-Path $TopRedboxJson)) { throw "Missing $TopRedboxJson after redbox_audit_harness.exe" }
Copy-Item -Force $TopRedboxJson $RunRedboxJson

Write-Output "[3/5] Running Suite 2/4: Crypto & codegen harness (rotation, domain separation, zero-heap, PE scan)..."
$cryptoRaw = (& $CryptoExe $TargetExe) -join "`n"
if ($LASTEXITCODE -ne 0) { throw "probe_crypto_codegen.exe exited with code $LASTEXITCODE" }
$RunCryptoJson = Join-Path $RunDir "crypto_codegen_results.json"
[System.IO.File]::WriteAllText($RunCryptoJson, $cryptoRaw, $utf8NoBom)

Write-Output "[4/5] Running Suite 3/4: OS ACL & hardening harness (creation race, threads, rights, mitigations)..."
$RunOsAclJson = Join-Path $RunDir "os_acl_results.json"
& $OsAclExe --out $RunOsAclJson | Out-Null
if ($LASTEXITCODE -ne 0) { throw "probe_os_acl.exe exited with code $LASTEXITCODE" }

Write-Output "[5/5] Running Suite 4/4: Memory forensics harness (live snapshots, MiniDump, stack residue, SEH wipe)..."
$memRaw = (& $MemExe) -join "`n"
if ($LASTEXITCODE -ne 0) { throw "probe_mem_forensics.exe exited with code $LASTEXITCODE" }
$RunMemJson = Join-Path $RunDir "mem_forensics_results.json"
[System.IO.File]::WriteAllText($RunMemJson, $memRaw, $utf8NoBom)

# Clean check for transient artifacts
$leftoverDumps = @(Get-ChildItem -Recurse -File $Root -Filter "*.dmp" -ErrorAction SilentlyContinue)
if ($leftoverDumps.Count -gt 0) {
    $leftoverDumps | Remove-Item -Force
    throw "Found unexpected leftover .dmp files after test run."
}
$leftoverObjs = @(Get-ChildItem -Recurse -File $Root -Filter "*.obj" -ErrorAction SilentlyContinue)
if ($leftoverObjs.Count -gt 0) {
    $leftoverObjs | Remove-Item -Force
    throw "Found unexpected leftover .obj files after test run."
}

# Parse and fail-closed validate all 4 JSON reports
$r1 = Get-Content -Raw $RunRedboxJson | ConvertFrom-Json
$r2 = Get-Content -Raw $RunCryptoJson | ConvertFrom-Json
$r3 = Get-Content -Raw $RunOsAclJson | ConvertFrom-Json
$r4 = Get-Content -Raw $RunMemJson | ConvertFrom-Json

$v06 = $r1.vectors | Where-Object { $_.id -eq "V06" }
$v09 = $r1.vectors | Where-Object { $_.id -eq "V09" }
$v10 = $r1.vectors | Where-Object { $_.id -eq "V10" }
$v11 = $r1.vectors | Where-Object { $_.id -eq "V11" }

$ho1a = $r3.H_O1a_kernel_creation_hardened_launch
$ho1b = $r3.H_O1b_unwrapped_launch_control
$ho2  = $r3.H_O2_post_init_thread_inheritance
$ho3  = $r3.H_O3_access_matrix_dos_and_mitigations
$ho4  = $r3.H_O4_fail_closed_virtuallock_wer_uef

$hc1  = $r2.hc1_active_mac_fail_closed.multi_trial
$hc2  = $r2.hc2_domain_separation_and_disjointness
$hc5  = $r2.hc5_zero_heap_and_32_lane_space
$hc6  = $r2.hc6_static_pe_and_rdata_scan

$failures = New-Object System.Collections.Generic.List[string]

if ($r1.in_scope_vectors_passed -ne 10 -or $r1.in_scope_vectors_total -ne 10 -or $r1.verdict -ne "PASS_WITH_HONEST_BOUNDARIES") {
    $failures.Add("Baseline suite did not pass 10/10 PASS_WITH_HONEST_BOUNDARIES")
}
if ($v11.status -ne "BOUNDARY_EXPOSED") {
    $failures.Add("Expected honest V11 BOUNDARY_EXPOSED positive control")
}
if ($hc1.trials_rotate_returned_false -ne $hc1.trials -or $hc1.trials_laundered_mac_ok -ne 0) {
    $failures.Add("Crypto HC1 rotation fail-closure failed")
}
if ($hc2.all_138b_exact_matches -ne 0 -or $hc2.seal_v2_roundtrip_ok_of_100 -ne 100 -or $hc2.seal_v2_tamper_rejected_of_100 -ne 100) {
    $failures.Add("Crypto HC2 domain separation / EtM failed")
}
$heapBytes = [int64]$hc5.hmac_sha256_33b_heap_alloc_bytes + [int64]$hc5.derive_step_schedule_heap_alloc_bytes + [int64]$hc5.init_from_sealed_heap_alloc_bytes + [int64]$hc5.rotate_epoch_heap_alloc_bytes + [int64]$hc5.verify_guess_ct_heap_alloc_bytes
if ($null -eq $hc5 -or $heapBytes -ne 0 -or [int64]$hc5.joint_reachable_ab_schedules -ne 245760) {
    $failures.Add("Crypto HC5 zero-heap allocation / 32-lane schedule check failed")
}
if (($hc6.plaintext_flag_prefix_hits + $hc6.xor_0x00_to_0xFF_flag_prefix_hits + $hc6.xor_0x00_to_0xFF_expected_secret_hits) -ne 0) {
    $failures.Add("Crypto HC6 PE static secret scan failed")
}
if ($ho1a.exposed_trials -ne 0 -or $ho1a.trials -ne 20) {
    $failures.Add("OS ACL HO1a creation-time isolation exposed trials > 0")
}
$ho2Exposed = @($ho2.thread_probes | Where-Object { $_.open_ok -or $_.err -ne 5 }).Count
if ($ho2.thread_probes.Count -ne 3 -or $ho2Exposed -ne 0) {
    $failures.Add("OS ACL HO2 post-init thread lock check failed")
}
if ($ho3.denied_count -ne 14 -or $ho3.process_terminate_dos_resistance.open_terminate_ok -or -not $ho3.process_terminate_dos_resistance.process_stayed_alive) {
    $failures.Add("OS ACL HO3 rights matrix / PROCESS_TERMINATE check failed")
}
if ($ho4.unchecked_hardening_status.Count -ne 0 -or $ho4.unchecked_virtuallock.Count -ne 0) {
    $failures.Add("OS ACL HO4 unchecked fail-closed source sites found")
}
if ($r4.hm3.open_ok -or $r4.hm3.open_err -ne 5 -or $r4.hm3.bytes_scanned -ne 0 -or $r4.hm3.minidump_qlim_write_ok) {
    $failures.Add("Mem forensics HM3 hardened isolation check failed")
}
if (-not $r4.hm1.recovered_ok -or -not $r4.hm2.recovered_ok) {
    $failures.Add("Expected DACL-off positive boundary controls HM1/HM2 to trigger cleanly")
}
if ($r4.hm4.active_mac_key_residue_found -or $r4.hm4.mask_seed_residue_found -or $r4.hm4.schedule_8b_slice_hits -ne 0 -or $r4.hm4.teardown_dead_nz_bytes -ne 0 -or $r4.hm4.eh_dead_nz_bytes -ne 0) {
    $failures.Add("Mem forensics HM4 stack/teardown/SEH wipe check failed")
}

Write-Output ""
Write-Output "===================================================================="
Write-Output "  < O—pi >  V-LAUT REVIEWER VERIFICATION SUMMARY (100% CPU-ONLY)"
Write-Output "===================================================================="
Write-Output ("  1. Baseline 11-Vector : {0}/{1} in-scope DEFENDED ({2}) | KAT={3} | Dudect |t|={4} | Entropy={5} bpb | V11={6}" -f `
    $r1.in_scope_vectors_passed, $r1.in_scope_vectors_total, $r1.verdict, $selfJson.kat_verified, `
    [Math]::Abs([double]$v09.trimmed_t), $v06.bank_entropy_bpb, $v11.status)
Write-Output ("  2. Crypto & Codegen   : {0}/{1} rotate aborts ({2} laundered) | {3} PE hits | 0 B heap | {4} joint schedules" -f `
    $hc1.trials_rotate_returned_false, $hc1.trials, $hc1.trials_laundered_mac_ok, `
    ($hc6.plaintext_flag_prefix_hits + $hc6.xor_0x00_to_0xFF_flag_prefix_hits + $hc6.xor_0x00_to_0xFF_expected_secret_hits), `
    $hc5.joint_reachable_ab_schedules)
Write-Output ("  3. OS ACL & Hardening : {0}/{1} creation race (control {2}/{3} open) | 3/3 threads err=5 | {4}/16 rights denied | 0 unchecked locks" -f `
    $ho1a.exposed_trials, $ho1a.trials, $ho1b.exposed_trials, $ho1b.trials, $ho3.denied_count)
Write-Output ("  4. Memory Forensics   : {0} B hardened scan (err={1}) | {2} stack slice hits | {3} B teardown/SEH residue | DACL-off control={4} ms" -f `
    $r4.hm3.bytes_scanned, $r4.hm3.open_err, $r4.hm4.schedule_8b_slice_hits, `
    ($r4.hm4.teardown_dead_nz_bytes + $r4.hm4.eh_dead_nz_bytes), $r4.hm1.elapsed_ms)
Write-Output "  5. Outputs Saved To   : results\reviewer_run\"
Write-Output "===================================================================="

if ($failures.Count -gt 0) {
    foreach ($f in $failures) { Write-Error $f }
    exit 1
}

exit 0
