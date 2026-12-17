# `< O—π >` V-Laut Use-Case Summary & Security Profile

**V-Laut: Zero-Driver Active Memory Protection for Windows** — Keep Local AI Models & PC Games Intact with `0 B` binary secrets, `0.0000 ms` creation-time `VM_READ` exposure, `0` kernel drivers, vetted Windows CNG (`bcrypt.dll`) primitives, and `256`-bit post-quantum symmetric resistance.

---

## 1. Post-Quantum & Cryptographic Profile (Important Distinction)

- **Inside the Active-Memory Vault (prebuilt challenge binary):**
  - Uses **`256`-bit symmetric cryptography exclusively**, implemented via vetted **Windows CNG (`bcrypt.dll`)** system primitives: `AES-256-CTR` (`BCryptEncrypt` ECB+CTR), `HMAC-SHA256`, `SHA-256` (`BCryptHash`), and `BCryptGenRandom` (`enc_key`, `mac_key`, `step_root`, `mask_seed`, `chaff_key`), verified at startup self-test against FIPS 180-4, RFC 4231, and NIST SP 800-38A Known-Answer Tests (`0` hand-rolled symmetric primitives).
  - **Zero RSA and zero ECC** inside the vault — completely immune to Shor's quantum algorithm.
  - Retains a **`128`-bit post-quantum security margin** against Grover's algorithm (NIST standard post-quantum safety floor for symmetric primitives).
- **On Published Study, Source & Release Deliverables (`.pq_seal.json`):**
  - Signed with **Triple Post-Quantum + Classical Attestation**: `Ed25519` + **NIST FIPS 204 `ML-DSA-87`** + **NIST FIPS 205 `SLH-DSA-SHAKE-256s`** over **`SHA3-256`**.
  - Independently verifiable offline via `.\verify_pq_seals.ps1` using the included public-key-only `pq_verify/root_trust_bundle.json`.
- **Future Network Key-Delivery Note:** Locally provisioned secrets over `stdin`/IPC require no asymmetric key exchange. If sealed secrets are ever transmitted over a public network from a remote license server, wrap the transport key exchange in hybrid **`ML-KEM-1024` + `X25519`**.

---

## 2. Core Practical Use Cases

### 1. Local AI Models & Offline Autonomous Agents
- **Problem:** Local AI inference runners, agents, and MCP tools frequently store API keys, vault tokens, or proprietary signing keys in plain `std::string` / heap memory where peer same-user malware or browser helpers can run `ReadProcessMemory` or `MiniDumpWriteDump`. Installing heavy kernel anti-cheat or packing tools often breaks CUDA workloads or triggers Defender alerts.
- **How V-Laut Helps:** Runs `100%` in user-mode (`Ring-3`) with **`0%` GPU/VRAM impact** and **`0 B` C++ heap allocations** in cryptographic paths. Locks process/thread handles at birth (`S-1-3-4` + `TokenDefaultDacl`) and prevents `MiniDump` / `VM_READ` scraping without touching CUDA contexts.

### 2. Offline & Single-Player PC Games
- **Problem:** Kernel DRM drivers introduce BSOD risks, frame-time micro-stutter, and Windows patch incompatibilities, while executable packers trigger false-positive antivirus flags and bloated startup delays.
- **How V-Laut Helps:** Zero kernel drivers, clean un-packed MSVC C++20 PE binary, `25 ms` fail-closed share rotation, crash/WER minidump opt-out (`WerSetFlags` + `SetUnhandledExceptionFilter` zeroization), and branchless `sete al` constant-time verification (`|t| < 4.5` across `20,000` cycles).

### 3. Desktop Applications & Local Secret Brokers
- **Problem:** Same-user non-admin processes normally inherit `WRITE_DAC` via implicit Windows `OWNER_RIGHTS` and can inspect newly spawned worker/threadpool threads via `OpenThread(THREAD_GET_CONTEXT)`.
- **How V-Laut Helps:** Enforces explicit `S-1-3-4` (`OWNER_RIGHTS`) DACLs on both the process and `TokenDefaultDacl` *before* secret delivery over anonymous `stdin` pipes, closing pre-hardening race windows (`0/20` exposed) and blocking post-init `CreateThread` / `QueueUserWorkItem` thread hijacks (`err=5`).

### 4. Reproducible Security Research & Peer Replication
- **Problem:** Proprietary security tools rarely release runnable adversarial test suites, offline PQ verifiers, and figure-rendering scripts for external inspection.
- **How V-Laut Helps:** Ships the prebuilt black-box challenge target, the `26`-check automated CPU-only adversarial harnesses, `verify_pq_seals.ps1`, and `render_preregistered_final_study.py` so external researchers can independently run every attack, re-derive every measurement and chart, and probe the shipped binary with their own tools — while the vault implementation source is withheld.

---

## 3. Explicit Non-Goals (When NOT to Rely on Ring-3 Alone)

Consistent with [THREAT_MODEL.md](THREAT_MODEL.md), user-mode (`Ring-3`) protection cannot stop:
- **Competitive Multiplayer Anti-Cheat Against Kernel/Driver Cheats:** A kernel-mode (`Ring-0`) driver, BYOVD exploit, `SeDebugPrivilege` administrator, hypervisor VMI, or physical PCIe DMA device operates below Windows Ring-3 DACLs.
- **Malicious `CREATE_SUSPENDED` Parent Launchers:** A hostile parent process retains full child inspection rights prior to entry point execution or pipe provisioning.
- **Intentionally Disabled OS ACL Diagnostic Mode:** Cryptographic bank sharing is defense-in-depth alongside Windows `S-1-3-4` DACLs, not a standalone replacement if an attacker can read all private RAM simultaneously with full source code.
