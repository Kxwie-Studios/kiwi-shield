<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./docs/banner-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="./docs/banner-light.svg">
  <img alt="kiwi-shield v1.1.0 — Windows Runtime Anti-Tamper & Attestation" src="./docs/banner-dark.svg" width="100%">
</picture>

<p>
  <a href="https://github.com/Kxwie-Studios/kiwi-shield/actions"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/Kxwie-Studios/kiwi-shield/ci.yml?branch=main&style=flat-square&label=CI&labelColor=141619&color=4ea87e"></a>
  <a href="https://github.com/Kxwie-Studios/kiwi-shield/releases/latest"><img alt="Release" src="https://img.shields.io/github/v/release/Kxwie-Studios/kiwi-shield?style=flat-square&label=RELEASE&labelColor=141619&color=d96b43"></a>
  <img alt="Windows x86_64" src="https://img.shields.io/badge/TARGET-WINDOWS%20X86__64-24272d?style=flat-square&labelColor=141619">
  <img alt="Rust 1.80+" src="https://img.shields.io/badge/RUST-1.80%2B-24272d?style=flat-square&labelColor=141619">
  <a href="./LICENSE"><img alt="License MIT" src="https://img.shields.io/badge/LICENSE-MIT-24272d?style=flat-square&labelColor=141619"></a>
</p>

Native Windows runtime anti-tamper, PE integrity verification, compile-time obfuscation, and hardware-bound cryptographic attestation crate in Rust, paired with [kiwi-vm](https://github.com/Kxwie-Studios/kiwi-vm).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./docs/architecture-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="./docs/architecture-light.svg">
  <img alt="kiwi-shield Defense-in-Depth Runtime Architecture" src="./docs/architecture-dark.svg" width="100%">
</picture>

See [GitHub Releases](https://github.com/Kxwie-Studios/kiwi-shield/releases/latest), [CHANGELOG.md](./CHANGELOG.md), and [SECURITY.md](./SECURITY.md).

## Modules

| Module | Role |
| :--- | :--- |
| `api_resolver` | x64 PEB walk (`gs:[0x60]`) and build-generated polymorphic export hash resolver with recursive forwarder handling (`mod_hash!`, `api_hash!`), avoiding static security-API IAT imports and standard FNV-1a signatures. |
| `anti_debug` | Tiered hard-tamper and soft-telemetry detection: PEB `BeingDebugged` / `NtGlobalFlag`, `CheckRemoteDebuggerPresent`, `NtQueryInformationProcess` (`DebugPort`/`DebugFlags`/`DebugObjectHandle`), hardware breakpoints (`DR0`–`DR3`), full `.text`/`.rdata` RWX page scan, suspicious DLL/process/window checks, and multi-sample RDTSC/QPC drift. |
| `anti_re` | Kernel debugger check (`NtQuerySystemInformation(0x23)`), process instrumentation callback telemetry, thread start-address `MEM_IMAGE` backing scan, `.text`/`.rdata` `PAGE_GUARD` scan, and critical function prologue hook detection. |
| `monitor_guard` | Detects active capture/instrumentation tools (`procmon`, `regshot`, `x64dbg`, `frida`, API monitors) across processes, windows, loaded kernel drivers, and dynamic ETW registry trace sessions (`QueryAllTracesW`). |
| `pe_integrity` | Relocation- and IAT-normalized `.text` + `.rdata` BLAKE3 hashing matching on-disk PE32+ bytes bit-for-bit against ASLR-relocated live memory, cached disk-vs-memory `ntdll.dll` syscall stub comparison, IAT `MEM_IMAGE` verification, and Authenticode-safe trailer parsing with customizable/secret-derived magic bytes. |
| `pe_vault` | Authenticated PE section vault using Ed25519 signatures and ChaCha20-Poly1305 with keys derived from live `.text` + `.rdata` BLAKE3 digests (`BLAKE3_keyed`) and customizable/secret-derived section name and wire magic. |
| `watchdog` | Background integrity thread (`ThreadHideFromDebugger`) with build-seeded jittered re-verification, monotonic anti-freeze detection, rolling BLAKE3 heartbeat chain, cached snapshot reads, and immediate condvar-driven shutdown on drop. |
| `envelope` | Ephemeral X25519 + HKDF-SHA256 + ChaCha20-Poly1305 + Ed25519 signed payload unwrapping bound to `kiwi-vm` `ExecutionProof` poison diffusion, decrypting directly into `VirtualLock`'d page-aligned memory zeroized on drop. |
| `tpm_dpop` | Non-exportable ECDSA P-256 device identity key stored in Windows CNG (`Microsoft Platform Crypto Provider` TPM 2.0 with software KSP fallback) for request- and integrity-bound DPoP signatures. |
| `hwid` & `dpapi` | Native Win32 4-component hardware fingerprint (SMBIOS Type 1/2, `MachineGuid`, volume serial, CPUID) and `CryptProtectData` / `CryptUnprotectData` session sealing with volatile zeroization. |
| `cff`, `obf`, `kiwi-obf-macro` | Compile-time `#[kiwi_obf]` 12-state CFG flattener (shuffled dispatcher arms, 3 state encodings, 6 number-theoretic opaque predicate families), `cff_flatten!` macro, and per-callsite 3-share `obf_str!` / `obf_bytes!` macros backed by `Zeroizing`. |
| `mitigation` | PEB-resolved DLL search-order hardening (`SetDllDirectoryW("")`) and process mitigation policies (`ProcessExtensionPointDisablePolicy`, `ProcessImageLoadPolicy`). |

## Usage

Add `kiwi-shield` to `Cargo.toml`:

```toml
[dependencies]
kiwi-shield = { git = "https://github.com/Kxwie-Studios/kiwi-shield.git", tag = "v1.1.0" }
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
$env:KIWI_SHIELD_BUILD_SECRET = "<private-secret>"
$env:KIWI_VM_BUILD_SECRET = "<private-secret>"
$env:KIWI_VM_ATTEST_SECRET_HEX = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
cargo check --workspace --release
```

## License

MIT — see [LICENSE](LICENSE).
