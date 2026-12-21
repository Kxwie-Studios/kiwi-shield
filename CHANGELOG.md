# Changelog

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
