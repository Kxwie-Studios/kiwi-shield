# Changelog

## v1.5.0

### Added
- **Indirect syscall dispatcher (`syscall`)**: Resolves clean SSNs directly from on-disk `%SystemRoot%\System32\ntdll.dll` exports and transitions through a verified `syscall; ret` gadget inside mapped `ntdll.dll` for Tier-1 NT anti-debug probes (`NtQueryInformationProcess`, `NtSetInformationThread`, `NtQueryInformationThread`), bypassing in-memory user-mode `ntdll` hooks with a clean fallback.
- **PE sealer library & CLI (`pe_sealer`, `kiwi-shield-seal`)**: Appends the signed/encrypted `.kwsec` vault section and Ed25519-signed v2 integrity trailer (`KWSIGV2!`) to any PE32+ executable (`seal`, `verify`, `keygen`, `self-probe`), backed by a live spawned-EXE E2E test verifying `.rdata`, `.kwsec`, `.text`, and trailer tamper detection.
- **Release & formatting workflows**: Added `cargo fmt --all -- --check` to `ci.yml` and `.github/workflows/release.yml` publishing `kiwi-shield-seal-windows-x86_64.exe` and `.sha256` on tag pushes.
- Upgraded `kiwi-vm` dependency to `v1.5.0`.

### Fixed
- **DLL vs host-EXE module resolution (`api_resolver::own_module_base`, `own_module_path`)**: Unified module base discovery on `VirtualQuery(own_module_base).AllocationBase` and trailer path lookup on `GetModuleFileNameW`, fixing PE/vault/trailer checks when `kiwi-shield` runs inside a `.dll` rather than the host `.exe`.
- **Synced x86_64 prologue decoder (`anti_re`)**: Synchronized `x64_insn_len` with `kiwi-vm v1.5.0` and fixed `is_critical_fn_hooked` to treat non-entry `FF 25` jumps as tail-call terminators while still flagging entry and post-`endbr64` detours.

## v1.4.0

### Fixed
- Fixed `#[kiwi_obf]` unit-return and variable-shadowing edge cases, Windows `ApiSetMap` v6 forwarder resolution, and clean-host false positives.
- Redesigned crate logo and updated README header.

## v1.3.0

### Added
- Upgraded `kiwi-vm` dependency to `v1.3.0`: `ShieldRuntime` now holds a persistent module-bounded `KiwiVm` (`VmConfig::code_bounds`), executes full 256-bit 30-slot v2 entitlement policies (`.text`, `.rdata`, `pe_structural_blake3`), and exposes `compute_vm_attest_mac_v2_bound` coupled to `ExecutionProof::derive_release_key` and `challenge_commitment_bound`.
- Transcript-bound `unwrap_envelope_v2_bound` (binding client/server X25519 keys, watermark, and challenge ID into HKDF info) with branchless silent AEAD failure (`DecryptionFailed`) on poisoned VM proofs.
- Trailer v2 (`KWSIGV2!`, `SignedIntegrityTrailerV2`) signing `expected_structural_blake3`, LoadConfig XFG pointer normalization (`+280/+288/+296`), and `FLAG_MONITOR_DOS_DEVICE` + `MONITOR_FLAG_MITM_PROXY` wiring.
- ECDSA P-256 low-S normalization (`normalize_p256_low_s`), CNG P-256 verification (`verify_dpop_proof`), and `#[kiwi_obf(strict)]` with `Stmt::Item` hoisting.

### Fixed
- Eliminated release-build false positives in `anti_re::is_critical_fn_hooked` by replacing raw byte scanning with a full x86_64 instruction-boundary prologue decoder and full trampoline checks.
- Synchronized PEB `InMemoryOrderModuleList` and EAT traversal under `LdrLockLoaderLock`/`LdrUnlockLoaderLock`, cached `monitor_guard` API handles without per-scan `FreeLibrary`, and hardened `own_image_base()` via `VirtualQuery` `MEM_IMAGE` checks.
- Guarded `PEB->ProcessHeap` debug-flag reads against Windows 10/11 Segment Heap (`SegmentSignature == 0xFFEEFFEE`), validated `FF 25` indirect-jump slots via `VirtualQuery` before dereferencing, enforced full PE header/reloc region bounds, checked `VirtualProtect` in `LockedPlaintext::drop`, enforced System32 validation on Delay-Load IATs, and failed closed when Tier-1 `ntdll` stubs cannot be read.
- Hardened `verify_ed25519_jwt` (`nbf`, reject `crit`, reject duplicate JSON keys), fixed `watchdog` condvar lost-wakeup race and split non-blocking `is_frozen_fast()`, keyed `heartbeat_chain` with `OsRng`, handled `NTE_EXISTS` without TPM-to-software downgrade, fixed Windows ARM64 compilation, wrapped `kiwi_shield::{obf_wstr!, obf_cstr!}` in `Zeroizing`, and fixed `kiwi-obf-macro` `.copied()` borrow-checking and callsite determinism.

## v1.2.0

### Added
- Statement-level AST CFG flattening (`#[kiwi_obf]`, `#[kiwi_obf(heavy)]`) with rolling data-flow state masks, zero `unsafe` (`#![forbid(unsafe_code)]` compatible), and new proc-macros (`obf_bytes!`, `obf_wstr!`, `obf_cstr!`, `obf_u32!`, `obf_u64!`, `obf_opaque_true!`, `obf_opaque_false!`).
- Context-bound VM attestation (`compute_vm_attest_mac_bound`) and envelope unwrapping (`unwrap_envelope_bound`) paired with `kiwi-vm v1.2.0`.
- PE structural integrity digest (EntryPoint, DllCharacteristics, critical DataDirectories, non-vault sections, `.pdata`), `.text` slack-cave & LoadConfig CFG pointer verification, Delay-Load IAT + System32 PEB target validation, tiered 24-byte `ntdll.dll` stub checking, and fast seek-based trailer loading.
- Zero-syscall `KUSER_SHARED_DATA` debugger/SpeedHack checks, `PEB->ProcessHeap` debug flag scan, multi-thread `DR0`–`DR3`/`DR7` scan, parent-process & Frida thread-name passive probes, and bogus-length + query-back `ThreadHideFromDebugger`.
- Zero-IAT `monitor_guard` using compile-time hashed processes, `QueryDosDeviceW` probes, aligned ETW denylist, and localhost MITM proxy soft check.
- `KIWI_SHIELD_REQUIRE_SECRET=1` CI enforcement, `verify_strict()` + `!is_weak()` Ed25519 checks, and `zeroize` features across cryptographic crates.

### Fixed
- Decoupled `derive_local_storage_key()` from build-volatile `.kwsec` random padding so local rollback stores remain readable across binary updates (with `derive_legacy_vault_storage_key()` migration helper).
- Fixed Windows `CryptProtectData`/`CryptUnprotectData` empty-buffer handling, `NtQueryInformationProcess(ProcessDebugObjectHandle)` handle cleanup, and Windows API-set / `#ordinal` forwarder resolution in `api_resolver`.
- Hardened `watchdog` against `SuspendThread` freeze attacks using condvar wake-pings without S0ix sleep false positives.

## v1.1.0

### Added
- Private build-secret BLAKE3 code generation driven by `KIWI_SHIELD_BUILD_SECRET` (with optional `KIWI_SHIELD_BUILD_SEED` for deterministic builds), shared across `kiwi-shield` and the bundled `kiwi-obf-macro` proc-macro crate.
- Polymorphic build-generated export/module hash variants and primes in `api_resolver`, replacing static FNV-1a constants.
- Per-callsite 3-share `obf_str!` / `obf_bytes!` cipher generation backed by `Zeroizing` and upgraded `#[kiwi_obf]` to a 12-state shuffled CFG flattener with 3 state encodings and 6 number-theoretic opaque predicate families.
- Secret-derived PE trailer magic, vault magic, and vault section names (`pe_integrity`, `pe_vault`) with explicit `KIWI_TRAILER_MAGIC`, `KIWI_VAULT_MAGIC`, and `KIWI_VAULT_SECTION` overrides.
- Updated `kiwi-vm` dependency to `v1.1.0`.

### Fixed
- Simplified `Watchdog::is_frozen` boolean return to pass Rust 1.100 `clippy::needless_bool` lints cleanly.

## v1.0.0

- Initial standalone Windows x86_64 release bundling `kiwi-obf-macro`, zero-IAT PEB API resolver, tiered anti-debug/anti-RE/ETW monitor checks, relocation- and IAT-normalized `.text`/`.rdata` integrity, authenticated PE vault, jittered BLAKE3 watchdog, `kiwi-vm`-bound X25519 envelope, TPM 2.0 CNG DPoP, HWID, DPAPI, and process mitigations.
