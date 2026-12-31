#![forbid(unsafe_code)]

mod cff;
mod literals;
mod mba;
mod predicates;
mod rng;

use proc_macro::TokenStream;

#[proc_macro_attribute]
pub fn kiwi_obf(attr: TokenStream, item: TokenStream) -> TokenStream {
    cff::expand_kiwi_obf(attr, item)
}

#[deprecated(note = "Use kiwi_shield::mod_hash! for build-salted polymorphic hashes")]
#[proc_macro]
pub fn mod_hash(input: TokenStream) -> TokenStream {
    literals::expand_mod_hash(input)
}

#[deprecated(note = "Use kiwi_shield::api_hash! for build-salted polymorphic hashes")]
#[proc_macro]
pub fn api_hash(input: TokenStream) -> TokenStream {
    literals::expand_api_hash(input)
}

#[proc_macro]
pub fn obf_bytes(input: TokenStream) -> TokenStream {
    literals::expand_obf_bytes(input)
}

#[proc_macro]
pub fn obf_wstr(input: TokenStream) -> TokenStream {
    literals::expand_obf_wstr(input)
}

#[proc_macro]
pub fn obf_cstr(input: TokenStream) -> TokenStream {
    literals::expand_obf_cstr(input)
}

#[proc_macro]
pub fn obf_u32(input: TokenStream) -> TokenStream {
    literals::expand_obf_u32(input)
}

#[proc_macro]
pub fn obf_u64(input: TokenStream) -> TokenStream {
    literals::expand_obf_u64(input)
}

#[proc_macro]
pub fn obf_opaque_true(input: TokenStream) -> TokenStream {
    literals::expand_obf_opaque_true(input)
}

#[proc_macro]
pub fn obf_opaque_false(input: TokenStream) -> TokenStream {
    literals::expand_obf_opaque_false(input)
}
