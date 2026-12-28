mod cff;
mod literals;
mod predicates;
mod rng;

use proc_macro::TokenStream;

/// Control-flow flattening (CFG flattening) attribute macro.
///
/// Supports `#[kiwi_obf]` (standard) and `#[kiwi_obf(heavy)]` (increased decoy
/// density and inter-statement MBA opaque guards). Emits 100% safe Rust
/// (`#![forbid(unsafe_code)]` compatible) with rolling data-flow coupled state
/// masking and statement-level AST CFG flattening for eligible functions.
#[proc_macro_attribute]
pub fn kiwi_obf(attr: TokenStream, item: TokenStream) -> TokenStream {
    cff::expand_kiwi_obf(attr, item)
}

/// Deprecated unsalted 64-bit FNV-1a ASCII case-insensitive module hash (`u64`).
/// Prefer `kiwi_shield::mod_hash!` for build-salted polymorphic hashes.
#[deprecated(note = "Use kiwi_shield::mod_hash! for build-salted polymorphic hashes")]
#[proc_macro]
pub fn mod_hash(input: TokenStream) -> TokenStream {
    literals::expand_mod_hash(input)
}

/// Deprecated unsalted 64-bit FNV-1a exact-case API export hash (`u64`).
/// Prefer `kiwi_shield::api_hash!` for build-salted polymorphic hashes.
#[deprecated(note = "Use kiwi_shield::api_hash! for build-salted polymorphic hashes")]
#[proc_macro]
pub fn api_hash(input: TokenStream) -> TokenStream {
    literals::expand_api_hash(input)
}

/// Compile-time encrypted byte array (`[u8; N]`), supporting both array literals
/// (`obf_bytes!([0xde, 0xad])`) and byte-string literals (`obf_bytes!(b"secret")`).
#[proc_macro]
pub fn obf_bytes(input: TokenStream) -> TokenStream {
    literals::expand_obf_bytes(input)
}

/// Compile-time encrypted NUL-terminated UTF-16LE wide string (`[u16; N + 1]`)
/// decoded on the stack with zero heap allocations and zero plaintext in `.rdata`.
#[proc_macro]
pub fn obf_wstr(input: TokenStream) -> TokenStream {
    literals::expand_obf_wstr(input)
}

/// Compile-time encrypted NUL-terminated UTF-8 C-string byte array (`[u8; N + 1]`)
/// decoded on the stack with zero heap allocations and zero plaintext in `.rdata`.
#[proc_macro]
pub fn obf_cstr(input: TokenStream) -> TokenStream {
    literals::expand_obf_cstr(input)
}

/// Compile-time 3-share affine + MBA opaque `u32` constant reconstruction.
#[proc_macro]
pub fn obf_u32(input: TokenStream) -> TokenStream {
    literals::expand_obf_u32(input)
}

/// Compile-time 3-share affine + MBA opaque `u64` constant reconstruction.
#[proc_macro]
pub fn obf_u64(input: TokenStream) -> TokenStream {
    literals::expand_obf_u64(input)
}

/// Compile-time randomized non-linear algebraic/MBA opaque predicate (`true`).
#[proc_macro]
pub fn obf_opaque_true(input: TokenStream) -> TokenStream {
    literals::expand_obf_opaque_true(input)
}

/// Compile-time randomized non-linear algebraic/MBA opaque predicate (`false`).
#[proc_macro]
pub fn obf_opaque_false(input: TokenStream) -> TokenStream {
    literals::expand_obf_opaque_false(input)
}
