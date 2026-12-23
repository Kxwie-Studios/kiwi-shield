# Changelog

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
