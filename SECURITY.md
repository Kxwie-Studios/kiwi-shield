# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `1.3.x` | Yes |
| `< 1.3.0` | No |

## Deployment Requirements

Production releases compiled with `kiwi-shield` must configure private, high-entropy build secrets in CI (`KIWI_SHIELD_REQUIRE_SECRET=1`, `KIWI_VM_REQUIRE_SECRET=1`) and never commit them to source control:

- `KIWI_SHIELD_BUILD_SECRET`
- `KIWI_VM_BUILD_SECRET`
- `KIWI_VM_ATTEST_SECRET_HEX` (64-character hex)

Never enable `KIWI_ALLOW_DEV_ATTEST_SECRET=1` in shipped binaries.

## Reporting a Vulnerability

If you discover a bypass, memory-safety issue, or cryptographic vulnerability in `kiwi-shield`, report it privately via email at **lukas.seidl1304@icloud.com** rather than opening a public issue.

Include:
- Windows build version, architecture, and Rust toolchain version
- Affected module (`api_resolver`, `pe_integrity`, `pe_vault`, `envelope`, `watchdog`, etc.)
- Minimal reproducer and observed vs. expected behavior
