# `< O—π >` V-Laut Reviewer Package — Quickstart & Independent Verification Guide

**V-Laut: Zero-Driver Active Memory Protection for Windows (`Ring-3`)**

This standalone **black-box challenge** archive contains the complete **2-page pre-registered study**, **prebuilt static-CRT (`/MT`) x64 challenge binaries backed by vetted Windows CNG (`bcrypt.dll`) primitives**, an **offline Triple Post-Quantum signature verifier & public-key trust bundle**, a **reproducible PDF/PNG renderer**, **reference JSON outputs**, and a **one-command 26-check verification runner** (100% CPU-only, 0 kernel drivers). The vault implementation source is intentionally withheld; attack the shipped binaries with your own tools.

---

## 1. Verify Triple Post-Quantum Signatures First (`Ed25519` + `ML-DSA-87` + `SLH-DSA-SHAKE-256s`)

Every sealed study artifact (`PDF`, Page 1/2 `PNG`, `MD`), documentation file, and the outer release `.zip` is signed using **Ed25519 + NIST FIPS 204 `ML-DSA-87` + NIST FIPS 205 `SLH-DSA-SHAKE-256s`** over **`SHA3-256`**. Only the **public SPKI trust bundle** (`pq_verify/root_trust_bundle.json`) is shipped; zero private keys are included.

Requires **Node.js ≥ 24** (`OpenSSL ≥ 3.5` built in, zero `npm install` needed):

```powershell
# Verify all 7 internal .pq_seal.json signatures against pq_verify\root_trust_bundle.json
powershell -NoProfile -ExecutionPolicy Bypass -File .\verify_pq_seals.ps1

# Optionally verify the outer archive you downloaded (with its adjacent .pq_seal.json):
powershell -NoProfile -ExecutionPolicy Bypass -File .\verify_pq_seals.ps1 -TargetFile ..\V-Laut_Reviewer_Package.zip
```

---

## 2. Run All 26 Verification Checks + Known-Answer Tests (`100%` CPU-Only)

Run immediately using the shipped prebuilt static-CRT (`/MT`) executables (no compiler required):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\run_all_tests.ps1
```

This exercises the `26` checks (including the embedded FIPS 180-4 / RFC 4231 / NIST SP 800-38A Known-Answer Tests) entirely from the prebuilt binaries. `-Rebuild` is unavailable in this black-box release because the implementation source is not included.

Fresh telemetry JSONs are written to `results\reviewer_run\`.

---

## 3. Reproduce the 2-Page PDF & 300 DPI PNGs From Your Live Run

Install the pinned CPU-only plotting dependencies from [requirements-study.txt](requirements-study.txt) and re-render the study from your live test JSONs (or from `results\baseline_reference\`):

```powershell
pip install -r .\requirements-study.txt
python .\render_preregistered_final_study.py --results-dir .\results\reviewer_run --out-dir .\study\reproduced
```

---

## 4. Independent Manual / External Attack Testing

Treat `build\vault_challenge_target.exe` as a **black box** and attack it with your own external tools (the implementation source is not distributed):

- **Self-test + CNG KATs:** `.\build\vault_challenge_target.exe --selftest`
- **Hardened child mode:** Launch `--mode hardened --stdin-sealed` via `r3v::spawn_hardened_process()`, then attempt `ReadProcessMemory`, `MiniDumpWriteDump`, Process Hacker, or `CreateRemoteThread` under the same non-admin Windows user SID.

---

## 5. Cryptographic Backend & File Integrity

- **Vetted System Primitives (0 Hand-Rolled Crypto):** The vault uses Windows CNG (`bcrypt.dll`) exclusively: `AES-256-CTR` (`BCryptEncrypt` ECB+CTR), `HMAC-SHA256`, `SHA-256` (`BCryptHash`), and `BCryptGenRandom` (`0` RSA/ECC → immune to Shor's algorithm, `128`-bit Grover margin).
- **Verify All File SHA-256 Checksums in PowerShell:**

```powershell
Get-Content .\CHECKSUMS_SHA256.txt | ForEach-Object {
    $hash, $rel = $_ -split '\s+', 2
    $actual = (Get-FileHash -Algorithm SHA256 -Path $rel).Hash.ToLower()
    if ($actual -ne $hash) { throw "SHA-256 MISMATCH: $rel" }
}
"ALL CHECKSUMS VERIFIED (0 MISMATCHES)"
```

---

## 6. Package Layout & Honest Scope Reminder

```text
V-Laut_Reviewer_Package/
├── START_HERE_REVIEWER.md        # This guide
├── CHECKSUMS_SHA256.txt          # Deterministic SHA-256 inventory of every shipped file
├── run_all_tests.ps1             # One-command 26-check + KAT runner (prebuilt binaries)
├── verify_pq_seals.ps1           # One-command Ed25519 + ML-DSA-87 + SLH-DSA-SHAKE-256s verifier
├── render_preregistered_final_study.py & requirements-study.txt  # Reproducible study renderer
├── pq_verify/                    # Public SPKI trust bundle + zero-dep Node verifier
├── study/                        # 2-page study PDF, Page 1/2 PNGs, Markdown + .pq_seal.json
├── build/                        # Prebuilt static-CRT (/MT) x64 challenge binaries (black box; no source)
└── results/baseline_reference/   # Reference JSON telemetry + MSVC /FAcs codegen audit
```

Three checks (`#24`–`#26`) are intentionally included as **out-of-scope boundary controls** so reviewers can confirm the offensive probes genuinely recover secrets when OS isolation is turned off (`#24`/`#25`: `--mode crypto-only`) or bypassed before entry (`#26`: `CREATE_SUSPENDED` hostile parent). Ring-0 kernel drivers, `SeDebugPrivilege` admins, hypervisors, and hardware DMA lie outside user-mode (`Ring-3`) boundaries.
