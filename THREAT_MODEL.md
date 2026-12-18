# Threat Model & Honest Security Boundaries (Ring-3 Active-Memory Vault)

This is a **black-box challenge** release: the vault implementation source is not distributed. The adversary is assumed to hold the prebuilt challenge binary, this documented protocol, and the compiler toolchain used, and may reverse-engineer binary offsets. Runtime CSPRNG secrets (`BCryptGenRandom`), vetted Windows CNG (`bcrypt.dll`) primitives (`AES-256-CTR`, `HMAC-SHA256`, `SHA-256`), runtime-provisioned sealed payloads, and Ring-3 OS isolation protect the 32-byte secret. (Note: because the source is withheld, part of the obfuscation layer's resistance also rests on the implementation not being published; the OS `S-1-3-4` DACL is the primary control and does not depend on secrecy.)

---

## 1. In-Scope Adversary (Target: Same Non-Admin Windows User, Ring-3)

A non-elevated malware or red-team tool executing under the **same Windows user SID** as the target process, attempting:
1. **`V01` Direct Process Memory Read:** `OpenProcess(PROCESS_VM_READ)` + full private/committed region `ReadProcessMemory` scanning. The target locks its DACL *before* receiving any secret, AND `spawn_hardened_process` attaches the `S-1-3-4` DACL at kernel process-creation time (`0 ms` pre-hardening race).
2. **`V02` Full Memory Minidump:** `MiniDumpWriteDump(MiniDumpWithFullMemory)` offline extraction.
3. **`V03` Owner `WRITE_DAC` Escalation:** `OpenProcess(WRITE_DAC)` exploiting implicit Windows owner rights (`OWNER_RIGHTS`), verified both without `S-1-3-4` (positive control) and with `S-1-3-4` (`OWNER_RIGHTS`).
4. **`V04` Thread Context Scraping & Post-Init Thread Creation:** Enumerating pre-init and post-init threads (`CreateThread`, threadpool) and attempting `OpenThread(THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME | WRITE_DAC)`. Closed via `SetTokenInformation(TokenDefaultDacl)` + thread sweeping.
5. **`V05` Remote Code / Thread Injection & Same-User DoS:** Attempting `PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD` or `PROCESS_TERMINATE` (`PROCESS_TERMINATE` removed in `kHardenedProcRights`).
6. **`V06` Unhardened Contiguous Scraping Control (`--mode crypto-only`):** Verifies `0` 32-byte hits and `0` 8-byte slice leaks against naive RAM/string scanners (`32` lanes / `87.5%` keyed chaff via `AES-256-CTR`, dynamic per-epoch chaff nonce, domain-separated `StepSchedule`). *See Section 2 for the algebraic co-residency caveat when OS DACLs are off.*
7. **`V07` Active-Slot 1-Bit Write Malleability & Rotation Fail-Closure:** `verify_guess_ct()` AND `rotate_epoch()` both verify `active_tag_` fail-closed *before* touching or re-masking shares (`teardown_zeroize()` on mismatch).
8. **`V08` Sealed Ciphertext / EtM Tag 1-Bit Tampering:** Flipping random bits across ciphertext and MAC tags (`100` trials) using HKDF-domain-separated encryption and MAC subkeys (`BCrypt` HMAC-SHA256 & AES-256-CTR, validated against FIPS 180-4 / RFC 4231 / NIST SP 800-38A KATs).
9. **`V09` Timing Side Channels:** Cycle-accurate `RDTSCP` Welch's *t*-test (`N = 20,000`), verified branchless `sete al` without `P_w` register materialization or dead-store-eliminated wipes.
10. **`V10` Post-Teardown Forensic Residue & Crash Hygiene:** Inspecting active banks after `teardown_zeroize()` (`dead_nz_bytes == 0`), fail-closed `VirtualLock` & `HardeningStatus::ok_strict`, `0 B` C++ heap allocations, CNG stack scrubbing (`scrub_cng_stack_frame()`), and `SEM_NOGPFAULTERRORBOX` + `WerSetFlags` + `SetUnhandledExceptionFilter`.

---

## 2. Explicit Out-of-Scope Threats (Honest Non-Goals)

User-mode cryptography and Ring-3 OS ACLs **cannot** stop:
- **`--mode crypto-only` Single-Snapshot Algebraic Recovery (when OS DACLs are intentionally disabled):** Without `S-1-3-4` OS DACLs blocking `ReadProcessMemory`, a scanner reading all `MEM_PRIVATE` pages simultaneously can read the co-resident share banks and key-schedule material and algebraically reconstruct the secret. The share obfuscation is therefore a defense-in-depth / anti-contiguous-scan layer alongside the `S-1-3-4` OS DACLs (`--mode hardened`); the OS DACL — not the obfuscation — is what blocks the memory read in the first place.
- **Malicious Parent `CREATE_SUSPENDED` Pre-Init Inspection (`V11`):** A hostile parent spawning the child suspended holds `PROCESS_ALL_ACCESS` on the child handle before `main()` or `stdin` provisioning runs.
- **Ring-0 Kernel Drivers, BYOVD, Hypervisor VMI, or `SeDebugPrivilege`:** Kernel-level or privileged attackers bypass Ring-3 DACLs and read co-resident RAM simultaneously.
- **Physical PCIe DMA / Cold-Boot Attacks & Lab EM/Power DPA.**
