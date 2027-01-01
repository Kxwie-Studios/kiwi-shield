<div align="center">
  <img src="./logo.svg" width="80" height="80" alt="kiwi-shield logo" />
  <h1>kiwi-shield</h1>
  <p><strong>Rust obfuscator and Windows anti-tamper crate</strong></p>
  <p>
    <a href="https://github.com/Kxwie-Studios/kiwi-shield/releases/latest"><img src="https://img.shields.io/github/v/release/Kxwie-Studios/kiwi-shield?style=flat-square" alt="Release" /></a>
    <a href="https://github.com/Kxwie-Studios/kiwi-shield/actions"><img src="https://img.shields.io/github/actions/workflow/status/Kxwie-Studios/kiwi-shield/ci.yml?branch=main&style=flat-square" alt="CI" /></a>
    <a href="#requirements-and-testing"><img src="https://img.shields.io/badge/target-Windows%20x86__64-informational?style=flat-square" alt="Windows x86_64" /></a>
    <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-lightgrey?style=flat-square" alt="License: MIT" /></a>
  </p>
  <p>
    Combines AST control-flow flattening (<code>#[kiwi_obf]</code>), aliased-memory AST mixed boolean-arithmetic rewriting, and zero-heap stack string decryption with Windows runtime integrity checks: PEB API resolution, indirect syscalls, unbacked call-stack detection, multi-factor PE vault v2, live watchdog epoch coupling, TPM 2.0 DPoP, and concurrent 2-thread <code>kiwi-vm</code> v2.4.0 attestation.
  </p>
  <p>
    <a href="https://github.com/Kxwie-Studios/kiwi-shield/releases/latest">Releases</a> ·
    <a href="./CHANGELOG.md">Changelog</a> ·
    <a href="./SECURITY.md">Security</a> ·
    <a href="https://github.com/Kxwie-Studios/kiwi-vm">kiwi-vm</a>
  </p>
</div>

## Modules

| Module | Role |
| :--- | :--- |
| `api_resolver` | x64 PEB walk (`gs:[0x60]`), DLL- and EXE-safe `own_module_base()` / `own_module_path()`, System32 PEB inventory, and runtime-synthesized polymorphic export hash macros (`mod_hash!`, `api_hash!`) with Windows API-set and `#ordinal` forwarder handling. |
| `syscall` | Indirect x86_64 syscall dispatcher reading clean SSNs from on-disk `%SystemRoot%\System32\ntdll.dll` and jumping through a verified `syscall; ret` gadget in mapped `ntdll.dll` for `NtQueryInformationProcess`, `NtSetInformationThread`, and `NtQueryInformationThread`. |
| `pe_sealer` & `kiwi-shield-seal` | Library and standalone CLI sealing PE32+ binaries with `.kwsec` vault v1 (`KWSIGV2!`) or multi-factor TLV vault v2 with keyed integrity commitments (`KWSIGV3!`, `--vault-v2`, `--vault-secret`). |
| `anti_debug` | Tiered hard-tamper and soft-telemetry checks: PEB `BeingDebugged` / `NtGlobalFlag` / Segment-Heap-guarded `ProcessHeap`, zero-syscall `KUSER_SHARED_DATA` probes, `CheckRemoteDebuggerPresent`, `NtQueryInformationProcess` (`DebugPort` / `DebugFlags` / `DebugObjectHandle`), multi-thread `DR0`-`DR3` scan, `.text`/`.rdata` RWX checks, and multi-sample RDTSC/QPC timing checks. |
| `anti_re` | Kernel debugger check (`NtQuerySystemInformation(0x23)`), live `ProcessInstrumentationCallback` (`0x28`) detection, thread start-address `MEM_IMAGE` checks, PEB-resolved `RtlCaptureStackBackTrace` unbacked call-stack validation (`FLAG_UNBACKED_CALL_STACK`), `.text`/`.rdata` `PAGE_GUARD` scan, and `.pdata`-bounded multi-window BLAKE3 body checksums for critical functions including `kiwi_indirect_syscall`. |
| `monitor_guard` | Zero-IAT checks for active capture tools (`procmon`, `regshot`, `x64dbg`, `frida`, API monitors) across hashed process names, obfuscated window/DOS device probes (`QueryDosDeviceW`), loaded kernel drivers, localhost MITM proxy telemetry, and aligned ETW registry trace checks (`QueryAllTracesW`). |
| `pe_integrity` | Relocation- and IAT-normalized `.text`, `.rdata`, and PE structural BLAKE3 hashing matching on-disk PE32+ images bit-for-bit against ASLR-relocated memory, `.text` slack and LoadConfig CFG pointer verification, tiered 24-byte `ntdll.dll` stub checks, Standard + Delay-Load IAT validation, and Authenticode-safe trailer parsing (v1, v2, and keyed v3 commitments). |
| `pe_vault` | Authenticated `.kwsec` vault supporting v1 JSON blobs (`seal_vault_blob` / `open_vault_blob`) and v2 multi-factor per-entry encrypted TLV tables (`seal_vault_tlv_v2` / `open_vault_entry_v2`) bound to `.text`, `.rdata`, structural hash, and an external secret share, decrypting a single entry into `VirtualLock`'d `LockedPlaintext`. |
| `watchdog` | Background integrity thread (`ThreadHideFromDebugger` with bogus-length and query-back verification), build-seeded jitter, instant `is_finished()` death checks, condvar wake-ping anti-freeze, seqlock-verified BLAKE3 heartbeat MAC + chain recurrence checked against `Instant` and `KUSER_SHARED_DATA`, and live epoch / branchless health-poison coupling (`live_epoch`, `wait_next_epoch`, `live_health_poison`) mixed directly into attested key derivation. |
| `envelope` | Ephemeral X25519 + HKDF-SHA256 + ChaCha20-Poly1305 + strict Ed25519 envelope unwrapping bound to `kiwi-vm` `ExecutionProof` and `ExecutionContext`, decrypting in place into `VirtualLock`'d `PAGE_READONLY` memory zeroized on drop. |
| `tpm_dpop` | Non-exportable ECDSA P-256 device identity key stored in Windows CNG (`Microsoft Platform Crypto Provider` TPM 2.0 with software KSP fallback) for request- and integrity-bound DPoP proofs. |
| `hwid` & `dpapi` | Native Win32 4-component hardware fingerprint (SMBIOS Type 1/2, `MachineGuid`, volume serial, CPUID), update-stable `derive_local_storage_key`, and `CryptProtectData` / `CryptUnprotectData` session sealing. |
| `cff`, `obf`, `kiwi-obf-macro` | `#![forbid(unsafe_code)]` AST CFG flattener (`#[kiwi_obf]`, `#[kiwi_obf(heavy)]`, `#[kiwi_obf(strict)]`, `#[kiwi_obf(mba)]`) with 4-bucket nested dispatch over `#[inline(never)]` 2-lane quadratic state step/decode helpers, 3-round rotated 2-share `.rdata` S-box SPN predicates, aliased `[AtomicU64; 4]` memory-bounced AST MBA rewriter, zero-heap `ObfStr<N>` (`obf_stack_str!`), 4-family polymorphic `obf_str!` / `obf_bytes!`, `obf_wstr!`, `obf_cstr!`, `obf_u32!`, `obf_u64!`, and `cff_flatten!`. |
| `mitigation` | PEB-resolved DLL search-order hardening (`SetDllDirectoryW("")`) and Windows process mitigation policies (`ProcessExtensionPointDisablePolicy`, `ProcessImageLoadPolicy`). |

## Usage

Add `kiwi-shield` to `Cargo.toml`:

```toml
[dependencies]
kiwi-shield = { git = "https://github.com/Kxwie-Studios/kiwi-shield.git", tag = "v2.4.0" }
```

### Sealing a Windows PE32+ executable (`kiwi-shield-seal`)

Standard v1 vault + v2 trailer:

```powershell
kiwi-shield-seal keygen --out .\keys
kiwi-shield-seal seal .\target\release\app.exe --out .\dist\app-sealed.exe --key-file .\keys\release.sk.hex
kiwi-shield-seal verify .\dist\app-sealed.exe --pubkey (Get-Content .\keys\release.pk.hex)
```

Confidential v2 TLV vault + keyed v3 commitment trailer:

```powershell
kiwi-shield-seal seal .\target\release\app.exe --out .\dist\app-v2.exe --key-file .\keys\release.sk.hex --vault-v2 --vault-secret 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef --vault-json .\secrets.json
kiwi-shield-seal verify .\dist\app-v2.exe --pubkey (Get-Content .\keys\release.pk.hex) --vault-secret 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
```

### Initializing the runtime and attesting execution

```rust
use kiwi_shield::{obf_stack_str, ShieldConfig, ShieldRuntime};

let runtime = ShieldRuntime::initialize_with_config(ShieldConfig {
    release_signing_pubkey: None,
    device_key_name: obf_stack_str!("MyApp_DeviceKey").as_str().to_string(),
});

let mut poison = 0u64;
runtime.probe_integrity_poison(&mut poison);

let now = 1_760_000_000u64;
let nonce = 0xCAFEu64;
let proof = runtime.attest_execution(1, 1, now, now + 900, nonce).unwrap();
assert!(proof.is_clean());

let release_key = runtime.derive_attested_release_key(&proof, b"app-release", nonce, poison);
let attest_mac = runtime.compute_vm_attest_mac_v2_bound(&proof, "ch-1", "deadbeef", "sub-1", nonce);
assert_eq!(release_key.len(), 32);
assert_eq!(attest_mac.len(), 64);
```

### Verifying Ed25519 JWTs and signed action leases

```rust
use kiwi_shield::verify_ed25519_jwt;

if let Some(claims) = verify_ed25519_jwt(token, &server_pubkey, "auth.example.com", "desktop", now) {
    println!("verified subject={} tier={}", claims.sub, claims.tier);
}
```

## Production build secrets and custom wire markers

Set private build secrets in CI or release builds (never commit them) so hash constants, whitebox tables, string ciphers, CFF parameters, PE section names, and trailer/vault magic bytes stay unique to each release:

| Variable | Purpose |
| :--- | :--- |
| `KIWI_SHIELD_BUILD_SECRET` | Private secret driving BLAKE3 codegen for API hashes, string cipher tables, whitebox key networks, `#[kiwi_obf]` / `cff_flatten!` parameters, and derived PE markers. |
| `KIWI_VM_BUILD_SECRET` | Private secret forwarded to `kiwi-vm` build-time ISA, keystream, MBA, and policy codegen. |
| `KIWI_VM_ATTEST_SECRET_HEX` | 64-character hex (32-byte) secret baked into the build-generated 8-round whitebox S-box/Feistel network for VM attestation. Required on release builds. |
| `KIWI_TRAILER_MAGIC`, `KIWI_TRAILER_V2_MAGIC`, `KIWI_TRAILER_V3_MAGIC`, `KIWI_VAULT_MAGIC`, `KIWI_VAULT_SECTION` | Optional 1-8 byte overrides for trailer magic, vault magic, and vault PE section name (auto-derived from `KIWI_SHIELD_BUILD_SECRET` when unset). |
| `KIWI_ALLOW_DEV_ATTEST_SECRET=1` | Allows local non-CI release test builds to use the placeholder dev attestation key. |
| `KIWI_SHIELD_REQUIRE_SECRET=1` | Fails release builds when `KIWI_SHIELD_BUILD_SECRET` is unset. |
| `KIWI_SHIELD_BUILD_SEED` | Optional 64-bit hex seed for reproducible builds under a given secret. |

## Requirements and testing

- Windows 10/11 x86_64 (MSVC toolchain)
- Rust stable (`1.80+`)

```powershell
$env:KIWI_ALLOW_DEV_ATTEST_SECRET = "1"
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --all-targets
```

Release check with private build secrets:

```powershell
$env:KIWI_SHIELD_REQUIRE_SECRET = "1"
$env:KIWI_SHIELD_BUILD_SECRET = "<private-secret>"
$env:KIWI_VM_BUILD_SECRET = "<private-secret>"
$env:KIWI_VM_ATTEST_SECRET_HEX = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
cargo test --workspace --release
```

## License

MIT, see [LICENSE](LICENSE).
