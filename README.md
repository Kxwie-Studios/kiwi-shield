<div align="center">
  <img src="./logo.svg" width="80" height="80" alt="kiwi-shield logo" />
  <h1>kiwi-shield</h1>
  <p><strong>Rust obfuscator and Windows anti-tamper crate</strong></p>
  <p>
    <a href="https://github.com/Kxwie-Studios/kiwi-shield/releases/latest"><img src="https://img.shields.io/github/v/release/Kxwie-Studios/kiwi-shield?style=flat-square" alt="Release" /></a>
    <a href="https://github.com/Kxwie-Studios/kiwi-shield/actions"><img src="https://img.shields.io/github/actions/workflow/status/Kxwie-Studios/kiwi-shield/ci.yml?branch=main&style=flat-square" alt="CI" /></a>
    <a href="#requirements--testing"><img src="https://img.shields.io/badge/target-Windows%20x86__64-informational?style=flat-square" alt="Windows x86_64" /></a>
    <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-lightgrey?style=flat-square" alt="License: MIT" /></a>
  </p>
  <p>
    Pairs zero-unsafe AST control-flow flattening (<code>#[kiwi_obf]</code>) and stack-decrypted string macros with Windows runtime defense: loader-locked PEB API resolution, <code>ntdll</code> syscall and Segment Heap checks, PE integrity, TPM 2.0 DPoP, and <code>kiwi-vm</code>-bound envelopes.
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
| `api_resolver` | x64 PEB walk (`gs:[0x60]`), `own_module_base()` / `own_module_path()` DLL- and EXE-safe module discovery, System32 PEB module inventory, and build-generated polymorphic export hash resolver with Windows API-set & `#ordinal` forwarder handling (`mod_hash!`, `api_hash!`), avoiding static security-API IAT imports and standard FNV-1a signatures. |
| `syscall` | Indirect x86_64 syscall dispatcher extracting clean SSNs from on-disk `%SystemRoot%\System32\ntdll.dll` and jumping through a verified `syscall; ret` gadget inside mapped `ntdll.dll` for `NtQueryInformationProcess`, `NtSetInformationThread`, and `NtQueryInformationThread`. |
| `pe_sealer` & `kiwi-shield-seal` | Library + standalone CLI sealing PE32+ executables with an authenticated `.kwsec` vault section and Ed25519-signed v2 integrity trailer (`seal`, `verify`, `keygen`, `self-probe`). |
| `anti_debug` | Tiered hard-tamper and soft-telemetry detection: PEB `BeingDebugged` / `NtGlobalFlag` / `ProcessHeap` debug flags, zero-syscall `KUSER_SHARED_DATA` checks (`KdDebuggerEnabled` + `InterruptTime` vs QPC SpeedHack cross-check), `CheckRemoteDebuggerPresent`, `NtQueryInformationProcess` (`DebugPort`/`DebugFlags`/`DebugObjectHandle` with ScyllaHide guard), multi-thread hardware breakpoints (`DR0`–`DR3`), full `.text`/`.rdata` RWX page scan, suspicious DLL/process/window/parent/Frida thread checks, and multi-sample RDTSC/QPC drift. |
| `anti_re` | Kernel debugger check (`NtQuerySystemInformation(0x23)`), process instrumentation callback telemetry, thread start-address `MEM_IMAGE` backing scan, `.text`/`.rdata` `PAGE_GUARD` scan, and 16-byte critical function prologue hook detection. |
| `monitor_guard` | Zero-IAT detection of active capture/instrumentation tools (`procmon`, `regshot`, `x64dbg`, `frida`, API monitors) across compile-time hashed processes, obfuscated windows/DOS devices (`QueryDosDeviceW`), loaded kernel drivers, localhost MITM proxy telemetry, and aligned ETW registry trace denylist (`QueryAllTracesW`). |
| `pe_integrity` | Relocation- and IAT-normalized `.text` + `.rdata` + PE structural BLAKE3 hashing matching on-disk PE32+ bytes bit-for-bit against ASLR-relocated live memory, `.text` slack-cave & LoadConfig CFG pointer verification, tiered 24-byte disk-vs-memory `ntdll.dll` syscall stub comparison, Standard + Delay-Load IAT System32 verification, and fast seek-based Authenticode-safe trailer parsing. |
| `pe_vault` | Authenticated PE section vault using strict Ed25519 signatures (`verify_strict` + `!is_weak()`) and ChaCha20-Poly1305 with keys derived from live `.text` + `.rdata` BLAKE3 digests (`BLAKE3_keyed`), enforcing sealed PE structural/section manifests and customizable/secret-derived section name and wire magic. |
| `watchdog` | Background integrity thread (`ThreadHideFromDebugger` with bogus-length & query-back validation) with build-seeded jittered re-verification, instant `is_finished()` death detection, condvar wake-ping anti-freeze check, Tier-1 ntdll anti-debug hook promotion, rolling BLAKE3 heartbeat chain, cached snapshot reads, and immediate shutdown on drop. |
| `envelope` | Ephemeral X25519 (RFC 7748 all-zero rejection) + HKDF-SHA256 + ChaCha20-Poly1305 + strict Ed25519 signed payload unwrapping bound to `kiwi-vm` `ExecutionProof` & `ExecutionContext` (`unwrap_envelope_bound`), decrypting directly into `VirtualLock`'d page-aligned memory zeroized on drop. |
| `tpm_dpop` | Non-exportable ECDSA P-256 device identity key stored in Windows CNG (`Microsoft Platform Crypto Provider` TPM 2.0 with software KSP fallback) for request- and integrity-bound DPoP signatures. |
| `hwid` & `dpapi` | Native Win32 4-component hardware fingerprint (SMBIOS Type 1/2, `MachineGuid`, volume serial, CPUID), build-stable `derive_local_storage_key` (survives binary updates), and `CryptProtectData` / `CryptUnprotectData` session sealing with volatile zeroization. |
| `cff`, `obf`, `kiwi-obf-macro` | Zero-`unsafe` statement-level AST CFG flattener (`#[kiwi_obf]`, `#[kiwi_obf(heavy)]`) with rolling data-flow state masks, `cff_flatten!`, `obf_str!`, `obf_bytes!`, `obf_wstr!`, `obf_cstr!`, `obf_u32!`, `obf_u64!`, and `obf_opaque_true!` / `obf_opaque_false!` macros backed by `Zeroizing`. |
| `mitigation` | PEB-resolved DLL search-order hardening (`SetDllDirectoryW("")`) and process mitigation policies (`ProcessExtensionPointDisablePolicy`, `ProcessImageLoadPolicy`). |

## Usage

Add `kiwi-shield` to `Cargo.toml`:

```toml
[dependencies]
kiwi-shield = { git = "https://github.com/Kxwie-Studios/kiwi-shield.git", tag = "v1.5.0" }
```

### Sealing a Windows PE32+ executable (`kiwi-shield-seal`)

```powershell
kiwi-shield-seal keygen --out .\keys
kiwi-shield-seal seal .\target\release\app.exe --out .\dist\app-sealed.exe --key-file .\keys\release.sk.hex
kiwi-shield-seal verify .\dist\app-sealed.exe --pubkey (Get-Content .\keys\release.pk.hex)
```

### Initializing the runtime and attesting execution

```rust
use kiwi_shield::{ShieldConfig, ShieldRuntime};

let runtime = ShieldRuntime::initialize_with_config(ShieldConfig {
    release_signing_pubkey: None,
    device_key_name: "MyApp_DeviceKey".into(),
});

let status = runtime.status();
assert!(status.watchdog_alive);
assert!(status.iat_clean);

let now = 1_760_000_000u64;
let proof = runtime.attest_execution(1, 1, now, now + 900, 0xCAFE).unwrap();
assert!(proof.is_clean());

let attest_mac = runtime.compute_vm_attest_mac(&proof, "challenge-1", "deadbeef", "subject-1");
assert_eq!(attest_mac.len(), 64);
```

### Verifying Ed25519 JWTs and signed action leases

```rust
use kiwi_shield::verify_ed25519_jwt;

if let Some(claims) = verify_ed25519_jwt(token, &server_pubkey, "auth.example.com", "desktop", now) {
    println!("verified subject={} tier={}", claims.sub, claims.tier);
}
```

## Production Build Secrets & Custom Wire Markers

Set private build secrets in CI/release builds (never commit them to source control) so static signatures, API hash primes/variants, string cipher constants, CFF state layouts, PE section names, and trailer/vault magic bytes do not transfer from this public repository into protected binaries:

| Variable | Purpose |
| :--- | :--- |
| `KIWI_SHIELD_BUILD_SECRET` | Private secret driving BLAKE3 codegen for API hash primes/variants, `obf_str!`/`obf_bytes!` cipher constants, `#[kiwi_obf]` / `cff_flatten!` parameters, and derived PE section/trailer/vault markers. |
| `KIWI_VM_BUILD_SECRET` | Private secret forwarded to `kiwi-vm` build-time ISA/keystream/MBA/policy codegen. |
| `KIWI_VM_ATTEST_SECRET_HEX` | 64-character hex (32-byte) secret split-masked at build time for `compute_vm_attest_mac`. Required on release builds. |
| `KIWI_TRAILER_MAGIC`, `KIWI_VAULT_MAGIC`, `KIWI_VAULT_SECTION` | Optional explicit 1–8 byte overrides for trailer magic, vault magic, and vault PE section name (auto-derived from `KIWI_SHIELD_BUILD_SECRET` when unset). |
| `KIWI_ALLOW_DEV_ATTEST_SECRET=1` | Allows local non-CI release test builds to use the placeholder dev attestation key. |
| `KIWI_SHIELD_REQUIRE_SECRET=1` | Fails release builds closed when `KIWI_SHIELD_BUILD_SECRET` is unset (recommended in CI). |
| `KIWI_SHIELD_BUILD_SEED` | Optional 64-bit hex seed for reproducible builds under a given secret. |

## Requirements & Testing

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
