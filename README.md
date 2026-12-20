# kiwi-shield

Native Windows runtime anti-tamper, PE integrity verification, compile-time obfuscation, and hardware-bound cryptographic attestation crate in Rust, paired with [kiwi-vm](https://github.com/Kxwie-Studios/kiwi-vm).

## Modules

| Module | Role |
| :--- | :--- |
| `api_resolver` | x64 PEB walk (`gs:[0x60]`) and build-salted FNV-1a export hash resolver with recursive forwarder handling (`mod_hash!`, `api_hash!`), avoiding static security-API IAT imports. |
| `anti_debug` | Tiered hard-tamper and soft-telemetry detection: PEB `BeingDebugged` / `NtGlobalFlag`, `CheckRemoteDebuggerPresent`, `NtQueryInformationProcess` (`DebugPort`/`DebugFlags`/`DebugObjectHandle`), hardware breakpoints (`DR0`–`DR3`), full `.text`/`.rdata` RWX page scan, suspicious DLL/process/window checks, and multi-sample RDTSC/QPC drift. |
| `anti_re` | Kernel debugger check (`NtQuerySystemInformation(0x23)`), process instrumentation callback telemetry, thread start-address `MEM_IMAGE` backing scan, `.text`/`.rdata` `PAGE_GUARD` scan, and critical function prologue hook detection. |
| `monitor_guard` | Detects active capture/instrumentation tools (`procmon`, `regshot`, `x64dbg`, `frida`, API monitors) across processes, windows, loaded kernel drivers, and dynamic ETW registry trace sessions (`QueryAllTracesW`). |
| `pe_integrity` | Relocation- and IAT-normalized `.text` + `.rdata` BLAKE3 hashing matching on-disk PE32+ bytes bit-for-bit against ASLR-relocated live memory, cached disk-vs-memory `ntdll.dll` syscall stub comparison, IAT `MEM_IMAGE` verification, and Authenticode-safe `KWSIGV1!` trailer parsing. |
| `pe_vault` | Authenticated `.kwsec` PE section vault (`KWSVLT1!`) using Ed25519 signatures and ChaCha20-Poly1305 with keys derived from live `.text` + `.rdata` BLAKE3 digests (`BLAKE3_keyed`). |
| `watchdog` | Background integrity thread (`ThreadHideFromDebugger`) with jittered re-verification, monotonic anti-freeze detection, rolling BLAKE3 heartbeat chain, cached snapshot reads, and immediate condvar-driven shutdown on drop. |
| `envelope` | Ephemeral X25519 + HKDF-SHA256 + ChaCha20-Poly1305 + Ed25519 signed payload unwrapping bound to `kiwi-vm` `ExecutionProof` poison diffusion, decrypting directly into `VirtualLock`'d page-aligned memory zeroized on drop. |
| `tpm_dpop` | Non-exportable ECDSA P-256 device identity key stored in Windows CNG (`Microsoft Platform Crypto Provider` TPM 2.0 with software KSP fallback) for request- and integrity-bound DPoP signatures. |
| `hwid` & `dpapi` | Native Win32 4-component hardware fingerprint (SMBIOS Type 1/2, `MachineGuid`, volume serial, CPUID) and `CryptProtectData` / `CryptUnprotectData` session sealing with volatile zeroization. |
| `cff`, `obf`, `kiwi-obf-macro` | Compile-time `#[kiwi_obf]` 12-state CFG flattener (bundled under `macros/kiwi-obf-macro`), `cff_flatten!` macro with number-theoretic opaque predicates, and per-callsite inlined polymorphic `obf_str!` / `obf_bytes!` macros backed by `Zeroizing`. |
| `mitigation` | PEB-resolved DLL search-order hardening (`SetDllDirectoryW("")`) and process mitigation policies (`ProcessExtensionPointDisablePolicy`, `ProcessImageLoadPolicy`). |

## Usage

Add `kiwi-shield` to `Cargo.toml`:

```toml
[dependencies]
kiwi-shield = { git = "https://github.com/Kxwie-Studios/kiwi-shield.git", tag = "v1.0.0" }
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

## Build-Time Secrets & Environment Variables

| Variable | Purpose |
| :--- | :--- |
| `KIWI_VM_ATTEST_SECRET_HEX` | 64-character hex (32-byte) secret split-masked at build time for `compute_vm_attest_mac`. Required on release builds. |
| `KIWI_ALLOW_DEV_ATTEST_SECRET=1` | Allows local non-CI release test builds to use the placeholder dev secret. |
| `KIWI_SHIELD_BUILD_SEED` | Optional 64-bit hex seed for deterministic `SHIELD_BUILD_SALT` and `SHIELD_CFF_SALT`. |

## Requirements & Testing

- Windows 10/11 x86_64 (MSVC toolchain)
- Rust stable (`1.80+`)

```powershell
$env:KIWI_ALLOW_DEV_ATTEST_SECRET = "1"
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --all-targets
```

Release check with an explicit build secret:

```powershell
$env:KIWI_VM_ATTEST_SECRET_HEX = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
cargo check --workspace --release
```

## License

MIT — see [LICENSE](LICENSE).
