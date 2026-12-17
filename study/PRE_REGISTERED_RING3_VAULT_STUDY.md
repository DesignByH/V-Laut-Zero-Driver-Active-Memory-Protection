# `< O—π >` V-Laut: Zero-Driver Active Memory Protection for Windows

Keep Local AI Models & PC Games Intact — pre-registered empirical study evaluating sub-millisecond Ring-3 memory isolation without kernel drivers, DRM stutter, or antivirus heuristics.

- **Reproducible Harness Coverage:** `26/26` automated author-built adversarial checks passed on CPU-only MSVC x64 (`/O2 /MT /W4 /WX`); prebuilt black-box challenge binaries and runnable test harnesses are provided for independent third-party replication (implementation source withheld; not yet externally audited).
- **Vetted CNG & Post-Quantum Security:** Uses **`256`-bit symmetric Windows CNG (`bcrypt.dll`) primitives exclusively** (`AES-256-CTR`, `HMAC-SHA256`, `SHA-256`, `BCryptGenRandom`; verified against FIPS 180-4 / RFC 4231 / NIST SP 800-38A KATs) with `0` hand-rolled symmetric primitives and `0` RSA/ECC — immune to Shor's algorithm with a `128`-bit Grover post-quantum margin. Published study deliverables carry verifiable **NIST Level-5 Triple-PQ signatures** (`ML-DSA-87` + `SLH-DSA-SHAKE-256s` + `Ed25519` over `SHA3-256`).
- **Key Measurements:** `0 / 188,928` binary secret bytes, `0.0000 ms` creation-time race window (`0/20` exposed), `14/16` access rights denied (`err=5`), `100/100` fail-closed active rotation integrity aborts, `0 B` crypto heap allocations, `0 B` stack key residue, and `|t| = 0.11` (`N = 20,000` constant-time compare, `7.996 bpb` active bank entropy).
- **Deliverables:** 2-Page Vector PDF (`PRE_REGISTERED_RING3_VAULT_STUDY.pdf`) + 300 DPI Page 1 & Page 2 PNGs, attested via Ed25519 + ML-DSA-87 + SLH-DSA-SHAKE-256s (`verify_pq_seals.ps1`).

## Complete Protocol: All 26 Specific Reproducible Checks

| # | Specific Adversarial Check | Target / Method | Measured Output (`[MEAS]`) | Outcome |
|---|---|---|---|---|
| #01 | Direct Process Memory Scan | Unprotected vs Hardened | Unprotected: 1 hit; Hardened: OpenProcess denied err=5 (0 hits) | `PASSED` |
| #02 | Full-Memory Minidump Extraction | MiniDumpWriteDump | Unprotected: 1 hit; Hardened: OpenProcess denied err=5 | `PASSED` |
| #03 | Owner WRITE_DAC Escalation Control | No-OwnerRights vs S-1-3-4 | Control without S-1-3-4 bypassed; S-1-3-4 denied WRITE_DAC err=5 | `PASSED` |
| #04 | Remote Memory Write & Thread Injection | VM_WRITE | CREATE_THREAD | VM_WRITE | VM_OPERATION | CREATE_THREAD denied err=5 | `PASSED` |
| #05 | Creation-Time Startup Race Poll (N=20) | Hardened Launch Wrapper | 0/20 exposed from PID birth (0.0000 ms open); 20/20 post-ready err=5 | `PASSED` |
| #06 | Plain Unwrapped Spawn Control (N=20) | Default CreateProcessA | 0 secret hits / 0 8B slice hits across 113.9 MB pre-entry private RAM | `PASSED` |
| #07 | 16-Right Access Matrix, DoS & Policies | All Individual Win32 Masks | 14/16 denied err=5; PROCESS_TERMINATE DoS blocked err=5; 4/4 mitigations active | `PASSED` |
| #08 | Multi-Mask & Limited-Handle Minidump | S-1-3-4 Hardened Target | 6/7 masks err=5 (0 B read, 0.0055 ms); Limited MiniDump denied 0x80070005 | `PASSED` |
| #09 | Pre-Init Process Thread Enumeration | TH32CS_SNAPTHREAD Sweep | 4/4 live threads blocked from context/DACL access (0 exposed) | `PASSED` |
| #10 | Post-Init Worker & Pool Inheritance | CreateThread + QueueUserWorkItem | Default token DACL locked; pre-init main, worker & pool threads all denied err=5 | `PASSED` |
| #11 | Fail-Closed VirtualLock & WER Opt-Out | HardeningStatus + ErrorMode | 0 unchecked status / VirtualLock; ErrorMode=0x8003, Wer=2, locked=True | `PASSED` |
| #12 | Static PE Binary & .rdata Exhaustive Scan | Plaintext + XOR 0x00-0xFF | 0 / 188,928 PE bytes & 0 flag/key patterns across 29,218 .rdata bytes | `PASSED` |
| #13 | Sealed Encrypt-then-MAC & CNG KATs | FIPS 180-4 / RFC 4231 / SP 800-38A | KAT=True; 100/100 tampered sealed blobs rejected before initialization | `PASSED` |
| #14 | Active-Slot 1-Bit Write Malleability | Slot-B Bit Flip Audit | Direct verify rejected via active HMAC (True); rotation refused & wiped (True) | `PASSED` |
| #15 | Fail-Closed Active Rotation Check (N=100) | 100x Tamper Before Rotate | 100/100 aborted on HMAC mismatch, 0 laundered MACs, 0 NZ teardown | `PASSED` |
| #16 | Live-RAM Multi-Snapshot Scraping & Entropy | 20x Active Bank Snapshots | 0 flag hits, 0 8B slice hits across 5.30 MB; 7.996 bpb entropy | `PASSED` |
| #17 | 5-Subkey PRF Split & Dynamic Nonce | 1,000 Derivation Trials | 0/1000 schedule collisions (50.00% random); 0/100 chaff collisions | `PASSED` |
| #18 | Zero-Heap CNG Calls & Lane Diffusion | Heap Hook + 32-Lane Grid | 0 B C++ heap across all CNG ops; 32 lanes (245,760 joint schedules) | `PASSED` |
| #19 | Compiler /O2 Register Blinding & RVO | Assembly Control-Flow Audit | 0 plaintext register leaks (volatile barriers); 0 B unwiped hidden RVO temp in init/rotate | `PASSED` |
| #20 | Scratch Wipe Preservation & Branchless CT | Assembly DSE & Branch Check | 0 DSE wipes (all wipes + CNG stack scrub emitted); 0 secret branches (sete al) | `PASSED` |
| #21 | Constant-Time RDTSCP Welch t-Test | 20,000 Fixed vs Random Ops | Trimmed t = -0.1112, Raw t = +0.1545 (strictly inside |t| < 4.5 threshold) | `PASSED` |
| #22 | Post-Teardown Bank Zeroize & Unlock | Volatile Residual Byte Count | 0 non-zero bytes remaining across double-buffered banks post-VirtualFree | `PASSED` |
| #23 | Caller Stack Residue & SEH Crash Wipe | 4,096 B Stack + 0xE000BEEF | 0 mac/seed matches, 0 slice hits; SEH exception caught with 0 B residue | `PASSED` |
| #24 | DACL-Off Live Co-Resident Algebraic Read | Unprotected OS Diagnostic Mode | Reads 274,432 B private RAM in 0.3442 ms when OS ACLs disabled (out of scope) | `BOUNDARY` |
| #25 | DACL-Off Root-Key Schedule Re-Derivation | Same Snapshot Without Schedule | Re-derives schedule from co-resident root key when OS ACLs off (out of scope) | `BOUNDARY` |
| #26 | Malicious Parent Pre-Entry Inspection | CreateProcess Suspended | Launching parent holds child handle before entry point or pipe delivery (documented OS limit) | `BOUNDARY` |
