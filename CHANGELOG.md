# Changelog

## v2.4.0

### Added
- **Unbacked call-stack frame probe (`src/anti_re.rs`, `src/lib.rs`)**: Added `FLAG_UNBACKED_CALL_STACK` (`1 << 36`, compact code `f36`) using PEB-resolved `RtlCaptureStackBackTrace` and `VirtualQuery` (`MEM_COMMIT` + `MEM_IMAGE`) validation inside `probe_re_environment`, catching manual-mapped or shellcode-invoked callers without touching the IAT.

### Changed
- **4-bucket nested CFF dispatch with `#[inline(never)]` step/decode helpers (`kiwi-obf-macro`)**: Switched `Standard` flattening to the 4-bucket `emit_nested_heavy_dispatch` dispatcher with monotonic bucket assignment (removing dead `emit_flat_match_dispatch`), moved `black_box(Option::None)` slot declarations ahead of `__kw_st` initialization, and wrapped arm bodies in an inner block scope before state transitions so drops run prior to `__kw_step`. Brings static CFF transition recovery down to `0%` across `#[kiwi_obf]`, `#[kiwi_obf(heavy)]`, and `kw_rust_secret_check` while keeping `#[kiwi_obf(heavy)]` at `~31 KB` (`896 ns` mean, `0/110` Z3 cracks, `0/68` SiMBA2/3/4 collapses).
- **Updated `kiwi-vm` dependency to `v2.4.0`**: Synced `Cargo.lock` to `kiwi-vm` v2.4.0 (structured `PolicyBuilder` frontend and `SealedPayload` helpers) alongside verified live Win32 `DEBUG_ONLY_THIS_PROCESS` detection (`key_diverged=true`) and 4/4 live 1-byte sealed PE v2 tamper detection.

## v2.3.0

### Changed
- **3-round rotated S-box SPN opaque predicates and XorShift-wrapped CFF state cipher (`kiwi-obf-macro`)**: Replaced the bare quadratic prelude in `predicates.rs` variant 2 with a 3-round bijective rotated 2-share S-box SPN (`__kw_spn3`), wrapped `cff.rs` quadratic state polynomials with invertible `x ^ (x >> 33)` and `p ^ (p >> 35)` layers (with exact 5-step Hensel lifting for `4 | p2`), and stripped redundant parentheses in `mba.rs` (`strip_parens`) for zero `unused_parens` warnings under `#![forbid(unsafe_code)]`. Dropped degree-2 polynomial (`QUAD_POLY`) and SiMBA collapses across `#[kiwi_obf]`, `#[kiwi_obf(heavy)]`, and `kw_rust_secret_check` to `0/1,028`.
- **32-bit Euclidean stride in polymorphic string decryption (`src/obf.rs`)**: Switched `perm_step` / `gcd_u32` from 64-bit `usize` to `u32` arithmetic so LLVM emits native 32-bit division without dead 64-bit fast-path branches, bringing Z3 opaque branch cracks to `0/112` (44 SMT timeouts) across all obfuscated exports alongside 4/4 live 1-byte PE tamper detection and `kiwi-vm` v2.3.0.

## v2.2.0

### Changed
- **2-share 256-byte `.rdata` S-box SPN opaque predicates (`kiwi-obf-macro`, `build.rs`, `src/cff.rs`)**: Replaced pure-algebraic degree-3 polynomial and affine opaque predicates with 2-share Fisher-Yates `.rdata` S-box SPN and Feistel bijections behind `black_box` (preserving `#![forbid(unsafe_code)]` on `kiwi-obf-macro`), dropping Z3 opaque cracks across `#[kiwi_obf]`, `#[kiwi_obf(heavy)]`, and `obf_opaque_true!` from `13/107` down to `0/105` (with 44 SMT solver timeouts) and removing the remaining SplitMix golden-ratio constant in `src/obf.rs`.
- **Background OS-sweep offloading and zero-copy PE section hashing (`src/anti_debug.rs`, `src/watchdog.rs`, `src/pe_integrity.rs`, `src/lib.rs`)**: Split fast synchronous debug probes (`probe_debug_flags_fast`) from heavy OS-wide `monitor_guard` process/window/driver/ETW sweeps now run on `IntegrityWatchdog` via `latched_tamper_mask`, added `section_needs_patch()` to hash untouched sections like `.text` directly in place without heap copy, and cached per-call `VirtualQuery` regions in `verify_iat_integrity`. Full `attest_execution` latency dropped 29x from `32.97 ms` (`30 ops/s`) to `1.13 ms` (`887 ops/s`), updated alongside `kiwi-vm` v2.2.0.

## v2.1.0

### Added
- **Aliased safe atomic memory bounces in `#[kiwi_obf(mba)]` (`kiwi-obf-macro`)**: Enforced `#![forbid(unsafe_code)]` on `kiwi-obf-macro` and updated `build_mba_expr` to evaluate operands once and bracket every rewritten integer operation (8-bit through 128-bit signed/unsigned) with dynamic-index `[AtomicU64; 4]` stack scratchpad store/load bounces behind `core::hint::black_box(&__kw_mem)`, surviving `-O3` into real x86_64 memory instructions that block pure-SSA MBA simplifiers.
- **Concurrent interlocked VM attestation and live watchdog epoch coupling (`src/watchdog.rs`, `src/lib.rs`)**: Upgraded `ShieldRuntime::attest_execution` to `kiwi-vm` v2.1.0 `execute_interlocked_bound` (2 concurrent OS threads exchanging per-epoch S-box-ARX tokens). Added `IntegrityWatchdog::live_epoch`, `wait_next_epoch`, `live_health_poison`, and `ShieldRuntime::watchdog_live_epoch`, mixing live seqlock chain health branchlessly into `probe_integrity_poison`, `derive_attested_release_key`, and `unseal_attested_secret` so freezing, killing, or forging the watchdog thread silently diverges derived keys.

## v2.0.0

### Added
- **Control-flow flattener v2 and AST MBA (`kiwi-obf-macro`)**: Replaced the single-arm fallback planner with a borrow-liveness and statement-grouping CFG lowerer that handles `unsafe fn`, `unsafe { ... }` blocks (without emitting `unsafe` in `#![forbid(unsafe_code)]` crates), `if`/`else`, `while`, `loop`, shadowing, and crypto or closure calls. State transitions now run through an input-coupled 2-lane quadratic permutation polynomial cipher with per-function 16-entry nibble S-box Feistel rounds and a 2-level nested dispatcher under `#[kiwi_obf(heavy)]`, asymmetric disguised-twin degree-3 Rivest polynomial and shifted nibble S-box opaque predicates (removing symmetric `P(x) != P(x ^ d)` patterns), and `black_box`-barriered 3-variable and odd-conjugated AST mixed boolean-arithmetic rewriting (including `wrapping_mul`) under `#[kiwi_obf(mba)]` (on by default in `heavy`).
- **PE Vault v2 and keyed commitment trailer (`pe_vault`, `pe_sealer`, `pe_integrity`, `kiwi-shield-seal`)**: Added `VAULT_VERSION_V2`, 256-round iterated keyed BLAKE3 stretching in `derive_vault_key_v2` (binding `salt`, `.text`, `.rdata`, structural hash, and an external 32-byte secret share to stop offline static decryption), and a per-entry encrypted binary TLV table (`seal_vault_tlv_v2` / `open_vault_entry_v2`) with branchless KCV key mixing that decrypts only the requested entry into `VirtualLock`'d `LockedPlaintext`. Added `SignedIntegrityCommitment` (`KWSIGV3!`), `seal_pe_bytes_v2`, `verify_sealed_pe_bytes_v2`, and `--vault-v2` / `--vault-secret` flags on `kiwi-shield-seal`.
- **Zero-heap `ObfStr<N>`, polymorphic ciphers, whitebox secrets, and synthesized API hashes (`obf`, `api_resolver`, `build.rs`)**: Added stack-only `ObfStr<N>` and `obf_stack_str!`, expanded `obf_str!` / `obf_bytes!` across 4 per-callsite cipher families (4-round byte Feistel, ARX-CBC, 2-share masked S-box stream, rolling affine) with coprime-stride affine-permuted byte decryption order, routed `mod_hash!` and `api_hash!` through runtime MBA synthesis so raw hash immediates do not land in `.text` or `.rdata`, and replaced static XOR shares in `build.rs` with an 8-round build-generated whitebox S-box/Feistel network (`shield_gen::derive_vm_attest_key`).
- **Silent poison attestation and `kiwi-vm` v2.0.0 integration (`lib`, `pe_integrity`)**: Added `ShieldRuntime::probe_integrity_poison`, `derive_attested_release_key`, `unseal_attested_secret`, `open_vault_v2_entry`, `initialize_with_vault_secret`, and `register_shield_integrity_snapshot` wired to `kiwi-vm` v2.0.0.

### Fixed
- **Watchdog cryptographic chain verification (`watchdog`)**: Replaced the weak `heartbeat_chain != initial_chain_seed` check in `is_frozen()` and `is_frozen_fast()` with seqlock-synchronized MAC and cryptographic recurrence verification under `chain_key`, cross-checked against monotonic `Instant` and `KUSER_SHARED_DATA` ticks.
- **Full-body critical function integrity and `ProcessInstrumentationCallback` (`anti_re`, `syscall`)**: Upgraded `is_critical_fn_hooked` from 32-byte prologues to `.pdata`-bounded multi-window BLAKE3 body checksums covering `kiwi_indirect_syscall`, and wired `FLAG_INSTRUMENTATION_CB` to query `ProcessInstrumentationCallback` (`0x28`) through `NtQueryInformationProcess`.
- **Removed unreachable post-return loop (`kiwi-obf-macro`)**: Merged pre-states, flattened CFG blocks, and post-states into one `'__kw_disp` loop so post-states run before returning rather than sitting dead after `break`.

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
- Zero-syscall `KUSER_SHARED_DATA` debugger/SpeedHack checks, `PEB->ProcessHeap` debug flag scan, multi-thread `DR0`-`DR3`/`DR7` scan, parent-process & Frida thread-name passive probes, and bogus-length + query-back `ThreadHideFromDebugger`.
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
