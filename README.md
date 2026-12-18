# `< O—π >` V-Laut: Zero-Driver Active Memory Protection for Windows

[![DOI](https://zenodo.org/badge/1501336477.svg)](https://zenodo.org/badge/latestdoi/1501336477)

![V-Laut — Pre-Registered Reproducible Study · Page 1](study/PRE_REGISTERED_RING3_VAULT_STUDY.png)

<sub>Full 2-page study: <a href="study/PRE_REGISTERED_RING3_VAULT_STUDY.pdf">PDF</a> · <a href="study/PRE_REGISTERED_RING3_VAULT_STUDY_PAGE2.png">Page 2</a></sub>

A standalone **black-box challenge** release (Windows x64, `Ring-3`) of an active-memory vault plus a reproducible security test suite engineered to keep **Local AI Models & PC Games intact** without kernel drivers, DRM stutter, or packed-binary heuristics. The vault implementation source is intentionally withheld; reviewers exercise and attack the shipped prebuilt binaries.

> **Vetted Windows CNG + Post-Quantum Safe:** `V-Laut` delegates all symmetric cryptography exclusively to **Windows CNG (`bcrypt.dll`)**: `AES-256-CTR`, `HMAC-SHA256`, `SHA-256` (`BCryptHash` / `BCryptEncrypt`), and `BCryptGenRandom` — `0` hand-rolled symmetric primitives and `0` RSA/ECC (`128`-bit Grover post-quantum margin, immune to Shor's algorithm; verified against FIPS 180-4, RFC 4231, and NIST SP 800-38A KATs). Published deliverables carry independently verifiable **NIST Level-5 Triple-PQ signatures** (`ML-DSA-87` + `SLH-DSA-SHAKE-256s` + `Ed25519` over `SHA3-256`).

---

## Key Capabilities (`26 / 26` Author-Run Reproducible Checks)

- **Kernel-Creation `S-1-3-4` + `TokenDefaultDacl` Isolation:** Closes startup `ReadProcessMemory` race windows (`0/20` exposed, `0.0000 ms`), locks `14/16` Win32 process rights (`err=5`, including same-user `PROCESS_TERMINATE` DoS), blocks pre-init and post-init `CreateThread` / `QueueUserWorkItem` threads (`err=5`), and enables `4/4` Windows process mitigations.
- **Runtime Pipe Provisioning & Crash Zeroization:** `0 / 188,928` secret bytes anywhere in the compiled PE image; secrets arrive strictly post-lock over `stdin` or CSPRNG, protected by `VirtualLock`, `SEM_NOGPFAULTERRORBOX`, `WerSetFlags`, and `SetUnhandledExceptionFilter` emergency wiping.
- **Fail-Closed Active-RAM Rotation & Compiler Hygiene:** `32`-lane double-buffered banks (`87.5%` dynamic-nonce keyed chaff, `7.996 bpb`), fail-closed `active_tag_` verification before every rotation (`100/100` tamper aborts), zero C++ heap allocations in crypto paths, CNG stack frame scrubbing + volatile barriers preventing register plaintext materialization, `0` dead-store-eliminated wipes, `0 B` caller stack residue, and branchless `sete al` constant-time checks (`|t| < 4.5` across `N = 20,000`).

---

## Repository Contents

- [build/vault_challenge_target.exe](build/) — Prebuilt black-box challenge target (Windows CNG `bcrypt.dll` backend) supporting hardened, diagnostic, KAT, and self-test modes. Attack it with your own external tools; the implementation source is not distributed.
- [build/](build/) — Prebuilt static-CRT (`/MT`) x64 binaries: challenge target, redbox audit harness, and the three adversarial probe suites.
- [run_all_tests.ps1](run_all_tests.ps1) — One-command CPU-only runner executing all `4` verification suites (`26` checks) against the shipped prebuilt binaries.
- [verify_pq_seals.ps1](verify_pq_seals.ps1) & [pq_verify/](pq_verify/) — Offline fail-closed `Ed25519 + ML-DSA-87 + SLH-DSA-SHAKE-256s` cryptographic verifier and public-key-only `root_trust_bundle.json`.
- [render_preregistered_final_study.py](render_preregistered_final_study.py) & [requirements-study.txt](requirements-study.txt) — Reproduces the 2-page Bento study ([PDF](study/PRE_REGISTERED_RING3_VAULT_STUDY.pdf) · [Page 1 PNG](study/PRE_REGISTERED_RING3_VAULT_STUDY.png) · [Page 2 PNG](study/PRE_REGISTERED_RING3_VAULT_STUDY_PAGE2.png) · [Markdown](study/PRE_REGISTERED_RING3_VAULT_STUDY.md)) directly from JSON telemetry.
- [USE_CASES.md](USE_CASES.md) — Plain-English use-case summary, post-quantum profile, and non-goals.
- [THREAT_MODEL.md](THREAT_MODEL.md) — Explicit Ring-3 adversary model and out-of-scope physical/OS limits.
