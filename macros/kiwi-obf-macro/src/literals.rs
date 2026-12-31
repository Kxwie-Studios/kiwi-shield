use crate::predicates::{emit_opaque_false, emit_opaque_true};
use crate::rng::MacroRng;
use proc_macro::TokenStream;
use quote::quote;
use syn::parse::{Parse, ParseStream};
use syn::{Expr, Lit, LitByteStr, LitStr};

const FNV1A_OFFSET_64: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A_PRIME_64: u64 = 0x0000_0100_0000_01b3;

fn callsite_loc() -> (usize, usize) {
    let span = proc_macro::Span::call_site();
    (span.line(), span.column())
}

pub fn expand_mod_hash(input: TokenStream) -> TokenStream {
    let lit = syn::parse_macro_input!(input as LitStr);
    let s = lit.value();
    let mut h = FNV1A_OFFSET_64;
    for mut b in s.bytes() {
        if b.is_ascii_uppercase() {
            b += 32;
        }
        h ^= b as u64;
        h = h.wrapping_mul(FNV1A_PRIME_64);
    }
    TokenStream::from(quote! { #h })
}

pub fn expand_api_hash(input: TokenStream) -> TokenStream {
    let lit = syn::parse_macro_input!(input as LitStr);
    let s = lit.value();
    let mut h = FNV1A_OFFSET_64;
    for b in s.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(FNV1A_PRIME_64);
    }
    TokenStream::from(quote! { #h })
}

struct ObfBytesInput(Vec<u8>);

fn parse_byte_elem(expr: &Expr) -> syn::Result<u8> {
    match expr {
        Expr::Lit(el) => match &el.lit {
            Lit::Int(li) => li.base10_parse::<u8>(),
            Lit::Byte(lb) => Ok(lb.value()),
            _ => Err(syn::Error::new_spanned(
                expr,
                "obf_bytes! array elements must be u8 integer or byte literals",
            )),
        },
        Expr::Group(g) => parse_byte_elem(&g.expr),
        Expr::Paren(p) => parse_byte_elem(&p.expr),
        _ => Err(syn::Error::new_spanned(
            expr,
            "obf_bytes! array elements must be u8 integer or byte literals",
        )),
    }
}

impl Parse for ObfBytesInput {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        if input.peek(LitByteStr) {
            let bstr: LitByteStr = input.parse()?;
            if !input.is_empty() {
                return Err(input.error("unexpected trailing tokens in obf_bytes!"));
            }
            return Ok(Self(bstr.value()));
        }

        let expr: Expr = input.parse()?;
        if !input.is_empty() {
            return Err(input.error("unexpected trailing tokens in obf_bytes!"));
        }
        match expr {
            Expr::Array(arr) => {
                let mut out = Vec::with_capacity(arr.elems.len());
                for elem in &arr.elems {
                    out.push(parse_byte_elem(elem)?);
                }
                Ok(Self(out))
            }
            Expr::Repeat(rep) => {
                let val = parse_byte_elem(&rep.expr)?;
                let len = match *rep.len {
                    Expr::Lit(syn::ExprLit {
                        lit: Lit::Int(ref li),
                        ..
                    }) => li.base10_parse::<usize>()?,
                    _ => {
                        return Err(syn::Error::new_spanned(
                            rep.len,
                            "obf_bytes! repeat length must be an integer literal",
                        ));
                    }
                };
                Ok(Self(vec![val; len]))
            }
            other => Err(syn::Error::new_spanned(
                other,
                "obf_bytes! expects a byte string literal (`b\"...\"`) or a byte array literal (`[1, 2, 3]`)",
            )),
        }
    }
}

fn feistel4_round_f(r: u8, rk: u8) -> u8 {
    let x = (r ^ rk).wrapping_mul(0x0D).wrapping_add(rk >> 1);
    (x ^ (x >> 3)) & 0x0F
}

fn feistel4_encrypt(plain: u8, ks: u64) -> u8 {
    let mut l = (plain >> 4) & 0x0F;
    let mut r = plain & 0x0F;
    for round in 0..4u32 {
        let rk = ((ks >> (round * 8)) & 0x0F) as u8;
        let nl = r;
        let nr = l ^ feistel4_round_f(r, rk);
        l = nl;
        r = nr;
    }
    (l << 4) | (r & 0x0F)
}

fn emit_encrypted_u8_array(domain: &str, plain: &[u8]) -> proc_macro2::TokenStream {
    let n = plain.len();
    if n == 0 {
        return quote! { ::core::hint::black_box([0u8; 0]) };
    }

    let (line, col) = callsite_loc();
    let mut rng = MacroRng::for_callsite(domain, plain, line, col);
    let family = (rng.next_u64() & 3) as u8;

    let key = rng.next_u64();
    let k_rot = rng.next_range(5, 59);
    let k_c = rng.next_u64();
    let k_b = rng.next_u64();
    let k_a = (key ^ k_c).rotate_left(k_rot).wrapping_sub(k_b);

    let weyl = rng.next_odd_u64();
    let mul_a = rng.next_odd_u64();
    let mul_b = rng.next_odd_u64();
    let fb_mul = rng.next_odd_u64();

    match family {
        0 => {
            let fb_rot = rng.next_range(1, 7);
            let mut state = key;
            let mut prev: u8 = ((key >> 11) & 0xFF) as u8;
            let mut cipher = Vec::with_capacity(n);
            for (idx, &p) in plain.iter().enumerate() {
                let mut z = state.wrapping_add((idx as u64).wrapping_mul(weyl))
                    ^ (prev as u64).wrapping_mul(fb_mul);
                z = (z ^ (z >> 29)).wrapping_mul(mul_a);
                z = (z ^ (z >> 27)).wrapping_mul(mul_b);
                state = z ^ (z >> 31);
                let whitened = p ^ prev.rotate_left(fb_rot);
                let c = feistel4_encrypt(whitened, state) ^ ((state >> 40) as u8);
                cipher.push(c);
                prev = c;
            }
            quote! {
                {
                    const __KW_CT: [u8; #n] = [#(#cipher),*];
                    let __kw_ka: u64 = ::core::hint::black_box(#k_a as u64);
                    let __kw_kb: u64 = ::core::hint::black_box(#k_b as u64);
                    let __kw_kc: u64 = ::core::hint::black_box(#k_c as u64);
                    let mut __kw_st: u64 = ::core::hint::black_box(
                        (__kw_ka.wrapping_add(__kw_kb)).rotate_right(#k_rot) ^ __kw_kc
                    );
                    let mut __kw_prev: u8 = ::core::hint::black_box(((__kw_st >> 11) & 0xFF) as u8);
                    let mut __kw_out: [u8; #n] = [0u8; #n];
                    let mut __kw_i: usize = 0;
                    while __kw_i < #n {
                        let __kw_c: u8 = ::core::hint::black_box(__KW_CT[__kw_i]);
                        let mut __kw_z: u64 = __kw_st
                            .wrapping_add((__kw_i as u64).wrapping_mul(#weyl as u64))
                            ^ (__kw_prev as u64).wrapping_mul(#fb_mul as u64);
                        __kw_z = (__kw_z ^ (__kw_z >> 29)).wrapping_mul(#mul_a as u64);
                        __kw_z = (__kw_z ^ (__kw_z >> 27)).wrapping_mul(#mul_b as u64);
                        __kw_st = ::core::hint::black_box(__kw_z ^ (__kw_z >> 31));
                        let __kw_e: u8 = __kw_c ^ ((__kw_st >> 40) as u8);
                        let mut __kw_l: u8 = (__kw_e >> 4) & 0x0F;
                        let mut __kw_r: u8 = __kw_e & 0x0F;
                        let mut __kw_rd: u32 = 4;
                        while __kw_rd > 0 {
                            __kw_rd -= 1;
                            let __kw_rk: u8 = ((__kw_st >> (__kw_rd * 8)) & 0x0F) as u8;
                            let __kw_fx: u8 = (__kw_l ^ __kw_rk)
                                .wrapping_mul(0x0D)
                                .wrapping_add(__kw_rk >> 1);
                            let __kw_f: u8 = (__kw_fx ^ (__kw_fx >> 3)) & 0x0F;
                            let __kw_pl: u8 = __kw_r ^ __kw_f;
                            __kw_r = __kw_l;
                            __kw_l = __kw_pl;
                        }
                        __kw_out[__kw_i] = ((__kw_l << 4) | (__kw_r & 0x0F))
                            ^ __kw_prev.rotate_left(#fb_rot);
                        __kw_prev = __kw_c;
                        __kw_i += 1;
                    }
                    ::core::hint::black_box(__kw_out)
                }
            }
        }
        1 => {
            let r1 = rng.next_range(1, 7);
            let r2 = rng.next_range(1, 7);
            let fb_rot = rng.next_range(1, 7);
            let mut state = key;
            let mut prev: u8 = ((key >> 11) & 0xFF) as u8;
            let mut cipher = Vec::with_capacity(n);
            for (idx, &p) in plain.iter().enumerate() {
                let mut z = state.wrapping_add((idx as u64).wrapping_mul(weyl))
                    ^ (prev as u64).wrapping_mul(fb_mul);
                z = (z ^ (z >> 29)).wrapping_mul(mul_a);
                z = (z ^ (z >> 27)).wrapping_mul(mul_b);
                state = z ^ (z >> 31);
                let k1 = (state & 0xFF) as u8;
                let k2 = ((state >> 24) & 0xFF) as u8;
                let mid = p.rotate_left(r1).wrapping_add(k1) ^ prev.rotate_left(fb_rot);
                let c = (mid.rotate_left(r2) ^ k2).wrapping_add(k1 ^ prev);
                cipher.push(c);
                prev = c;
            }
            quote! {
                {
                    const __KW_CT: [u8; #n] = [#(#cipher),*];
                    let __kw_ka: u64 = ::core::hint::black_box(#k_a as u64);
                    let __kw_kb: u64 = ::core::hint::black_box(#k_b as u64);
                    let __kw_kc: u64 = ::core::hint::black_box(#k_c as u64);
                    let mut __kw_st: u64 = ::core::hint::black_box(
                        (__kw_ka.wrapping_add(__kw_kb)).rotate_right(#k_rot) ^ __kw_kc
                    );
                    let mut __kw_prev: u8 = ::core::hint::black_box(((__kw_st >> 11) & 0xFF) as u8);
                    let mut __kw_out: [u8; #n] = [0u8; #n];
                    let mut __kw_i: usize = 0;
                    while __kw_i < #n {
                        let __kw_c: u8 = ::core::hint::black_box(__KW_CT[__kw_i]);
                        let mut __kw_z: u64 = __kw_st
                            .wrapping_add((__kw_i as u64).wrapping_mul(#weyl as u64))
                            ^ (__kw_prev as u64).wrapping_mul(#fb_mul as u64);
                        __kw_z = (__kw_z ^ (__kw_z >> 29)).wrapping_mul(#mul_a as u64);
                        __kw_z = (__kw_z ^ (__kw_z >> 27)).wrapping_mul(#mul_b as u64);
                        __kw_st = ::core::hint::black_box(__kw_z ^ (__kw_z >> 31));
                        let __kw_k1: u8 = (__kw_st & 0xFF) as u8;
                        let __kw_k2: u8 = ((__kw_st >> 24) & 0xFF) as u8;
                        let __kw_mid: u8 =
                            (__kw_c.wrapping_sub(__kw_k1 ^ __kw_prev) ^ __kw_k2).rotate_right(#r2);
                        __kw_out[__kw_i] = (__kw_mid ^ __kw_prev.rotate_left(#fb_rot))
                            .wrapping_sub(__kw_k1)
                            .rotate_right(#r1);
                        __kw_prev = __kw_c;
                        __kw_i += 1;
                    }
                    ::core::hint::black_box(__kw_out)
                }
            }
        }
        2 => {
            let mut sbox = [0u8; 16];
            for (i, slot) in sbox.iter_mut().enumerate() {
                *slot = i as u8;
            }
            rng.shuffle(&mut sbox);
            let mut inv_sbox = [0u8; 16];
            for (i, &v) in sbox.iter().enumerate() {
                inv_sbox[v as usize] = i as u8;
            }
            let sb_idx_mask = (rng.next_u64() as u8) & 0x0F;
            let sb_out_mask = (rng.next_u64() as u8) | 1;
            let mut masked_inv = [0u8; 16];
            for i in 0..16usize {
                masked_inv[i ^ (sb_idx_mask as usize)] = inv_sbox[i] ^ sb_out_mask;
            }

            let mut state = key;
            let mut prev: u8 = ((key >> 15) & 0xFF) as u8;
            let mut cipher = Vec::with_capacity(n);
            for (idx, &p) in plain.iter().enumerate() {
                let mut z = state.wrapping_add((idx as u64).wrapping_mul(weyl))
                    ^ (prev as u64).wrapping_mul(fb_mul);
                z = (z ^ (z >> 29)).wrapping_mul(mul_a);
                z = (z ^ (z >> 27)).wrapping_mul(mul_b);
                state = z ^ (z >> 31);
                let k1 = (state & 0xFF) as u8;
                let k2 = ((state >> 32) & 0xFF) as u8;
                let x = p ^ k1 ^ prev;
                let sub = (sbox[(x >> 4) as usize] << 4) | sbox[(x & 0x0F) as usize];
                let c = sub.wrapping_add(k2);
                cipher.push(c);
                prev = c;
            }
            quote! {
                {
                    const __KW_CT: [u8; #n] = [#(#cipher),*];
                    const __KW_ISBOX: [u8; 16] = [#(#masked_inv),*];
                    let __kw_ka: u64 = ::core::hint::black_box(#k_a as u64);
                    let __kw_kb: u64 = ::core::hint::black_box(#k_b as u64);
                    let __kw_kc: u64 = ::core::hint::black_box(#k_c as u64);
                    let mut __kw_st: u64 = ::core::hint::black_box(
                        (__kw_ka.wrapping_add(__kw_kb)).rotate_right(#k_rot) ^ __kw_kc
                    );
                    let mut __kw_prev: u8 = ::core::hint::black_box(((__kw_st >> 15) & 0xFF) as u8);
                    let mut __kw_out: [u8; #n] = [0u8; #n];
                    let mut __kw_i: usize = 0;
                    while __kw_i < #n {
                        let __kw_c: u8 = ::core::hint::black_box(__KW_CT[__kw_i]);
                        let mut __kw_z: u64 = __kw_st
                            .wrapping_add((__kw_i as u64).wrapping_mul(#weyl as u64))
                            ^ (__kw_prev as u64).wrapping_mul(#fb_mul as u64);
                        __kw_z = (__kw_z ^ (__kw_z >> 29)).wrapping_mul(#mul_a as u64);
                        __kw_z = (__kw_z ^ (__kw_z >> 27)).wrapping_mul(#mul_b as u64);
                        __kw_st = ::core::hint::black_box(__kw_z ^ (__kw_z >> 31));
                        let __kw_k1: u8 = (__kw_st & 0xFF) as u8;
                        let __kw_k2: u8 = ((__kw_st >> 32) & 0xFF) as u8;
                        let __kw_s: u8 = __kw_c.wrapping_sub(__kw_k2);
                        let __kw_hi: u8 = (__KW_ISBOX[((__kw_s >> 4) ^ #sb_idx_mask) as usize]
                            ^ #sb_out_mask)
                            & 0x0F;
                        let __kw_lo: u8 = (__KW_ISBOX[((__kw_s & 0x0F) ^ #sb_idx_mask) as usize]
                            ^ #sb_out_mask)
                            & 0x0F;
                        __kw_out[__kw_i] = ((__kw_hi << 4) | __kw_lo) ^ __kw_k1 ^ __kw_prev;
                        __kw_prev = __kw_c;
                        __kw_i += 1;
                    }
                    ::core::hint::black_box(__kw_out)
                }
            }
        }
        _ => {
            let rot = rng.next_range(1, 7);
            let mut state = key;
            let mut prev: u8 = ((key >> 19) & 0xFF) as u8;
            let mut cipher = Vec::with_capacity(n);
            for (idx, &p) in plain.iter().enumerate() {
                let mut z = state.wrapping_add((idx as u64).wrapping_mul(weyl))
                    ^ (prev as u64).wrapping_mul(fb_mul);
                z = (z ^ (z >> 29)).wrapping_mul(mul_a);
                z = (z ^ (z >> 27)).wrapping_mul(mul_b);
                state = z ^ (z >> 31);
                let a = ((state & 0xFF) as u8) | 1;
                let b = ((state >> 16) & 0xFF) as u8;
                let c = p.wrapping_mul(a).wrapping_add(b).rotate_left(rot) ^ prev;
                cipher.push(c);
                prev = c;
            }
            quote! {
                {
                    const __KW_CT: [u8; #n] = [#(#cipher),*];
                    let __kw_ka: u64 = ::core::hint::black_box(#k_a as u64);
                    let __kw_kb: u64 = ::core::hint::black_box(#k_b as u64);
                    let __kw_kc: u64 = ::core::hint::black_box(#k_c as u64);
                    let mut __kw_st: u64 = ::core::hint::black_box(
                        (__kw_ka.wrapping_add(__kw_kb)).rotate_right(#k_rot) ^ __kw_kc
                    );
                    let mut __kw_prev: u8 = ::core::hint::black_box(((__kw_st >> 19) & 0xFF) as u8);
                    let mut __kw_out: [u8; #n] = [0u8; #n];
                    let mut __kw_i: usize = 0;
                    while __kw_i < #n {
                        let __kw_c: u8 = ::core::hint::black_box(__KW_CT[__kw_i]);
                        let mut __kw_z: u64 = __kw_st
                            .wrapping_add((__kw_i as u64).wrapping_mul(#weyl as u64))
                            ^ (__kw_prev as u64).wrapping_mul(#fb_mul as u64);
                        __kw_z = (__kw_z ^ (__kw_z >> 29)).wrapping_mul(#mul_a as u64);
                        __kw_z = (__kw_z ^ (__kw_z >> 27)).wrapping_mul(#mul_b as u64);
                        __kw_st = ::core::hint::black_box(__kw_z ^ (__kw_z >> 31));
                        let __kw_a: u8 = ((__kw_st & 0xFF) as u8) | 1;
                        let __kw_b: u8 = ((__kw_st >> 16) & 0xFF) as u8;
                        let mut __kw_inv: u8 = __kw_a;
                        __kw_inv = __kw_inv.wrapping_mul(2u8.wrapping_sub(__kw_a.wrapping_mul(__kw_inv)));
                        __kw_inv = __kw_inv.wrapping_mul(2u8.wrapping_sub(__kw_a.wrapping_mul(__kw_inv)));
                        __kw_inv = __kw_inv.wrapping_mul(2u8.wrapping_sub(__kw_a.wrapping_mul(__kw_inv)));
                        __kw_out[__kw_i] = (__kw_c ^ __kw_prev)
                            .rotate_right(#rot)
                            .wrapping_sub(__kw_b)
                            .wrapping_mul(__kw_inv);
                        __kw_prev = __kw_c;
                        __kw_i += 1;
                    }
                    ::core::hint::black_box(__kw_out)
                }
            }
        }
    }
}

pub fn expand_obf_bytes(input: TokenStream) -> TokenStream {
    let parsed = syn::parse_macro_input!(input as ObfBytesInput);
    TokenStream::from(emit_encrypted_u8_array("obf_bytes", &parsed.0))
}

pub fn expand_obf_cstr(input: TokenStream) -> TokenStream {
    let lit = syn::parse_macro_input!(input as LitStr);
    let val = lit.value();
    if val.as_bytes().contains(&0) {
        return syn::Error::new_spanned(
            lit,
            "obf_cstr! string literal must not contain interior NUL bytes",
        )
        .to_compile_error()
        .into();
    }
    let mut bytes = val.into_bytes();
    bytes.push(0u8);
    TokenStream::from(emit_encrypted_u8_array("obf_cstr", &bytes))
}

pub fn expand_obf_wstr(input: TokenStream) -> TokenStream {
    let lit = syn::parse_macro_input!(input as LitStr);
    let val = lit.value();
    let mut units: Vec<u16> = val.encode_utf16().collect();
    units.push(0u16);
    let n = units.len();

    let (line, col) = callsite_loc();
    let mut ctx = Vec::with_capacity(n * 2);
    for &u in &units {
        ctx.extend_from_slice(&u.to_le_bytes());
    }
    let mut rng = MacroRng::for_callsite("obf_wstr", &ctx, line, col);

    let key = rng.next_u64();
    let k_rot = rng.next_range(5, 59);
    let k_c = rng.next_u64();
    let k_b = rng.next_u64();
    let k_a = (key ^ k_c).rotate_left(k_rot).wrapping_sub(k_b);

    let weyl = rng.next_odd_u64();
    let mul_a = rng.next_odd_u64();
    let mul_b = rng.next_odd_u64();
    let fb_mul = rng.next_odd_u64();
    let r1 = rng.next_range(1, 15);
    let r2 = rng.next_range(1, 15);
    let fb_rot = rng.next_range(1, 15);

    let mut state = key;
    let mut prev: u16 = ((key >> 13) & 0xFFFF) as u16;
    let mut cipher = Vec::with_capacity(n);

    for (idx, &u) in units.iter().enumerate() {
        let mut z = state.wrapping_add((idx as u64).wrapping_mul(weyl))
            ^ (prev as u64).wrapping_mul(fb_mul);
        z = (z ^ (z >> 29)).wrapping_mul(mul_a);
        z = (z ^ (z >> 27)).wrapping_mul(mul_b);
        state = z ^ (z >> 31);

        let k1 = (state & 0xFFFF) as u16;
        let k2 = ((state >> 24) & 0xFFFF) as u16;

        let mid = u.rotate_left(r1).wrapping_add(k1) ^ prev.rotate_left(fb_rot);
        let c = (mid.rotate_left(r2) ^ k2).wrapping_add(k1 ^ prev);
        cipher.push(c);
        prev = c;
    }

    let expanded = quote! {
        {
            const __KW_WCT: [u16; #n] = [#(#cipher),*];
            let __kw_ka: u64 = ::core::hint::black_box(#k_a as u64);
            let __kw_kb: u64 = ::core::hint::black_box(#k_b as u64);
            let __kw_kc: u64 = ::core::hint::black_box(#k_c as u64);
            let mut __kw_st: u64 = ::core::hint::black_box(
                (__kw_ka.wrapping_add(__kw_kb)).rotate_right(#k_rot) ^ __kw_kc
            );
            let mut __kw_prev: u16 = ::core::hint::black_box(((__kw_st >> 13) & 0xFFFF) as u16);
            let mut __kw_out: [u16; #n] = [0u16; #n];
            let mut __kw_i: usize = 0;
            while __kw_i < #n {
                let __kw_c: u16 = ::core::hint::black_box(__KW_WCT[__kw_i]);
                let mut __kw_z: u64 = __kw_st
                    .wrapping_add((__kw_i as u64).wrapping_mul(#weyl as u64))
                    ^ (__kw_prev as u64).wrapping_mul(#fb_mul as u64);
                __kw_z = (__kw_z ^ (__kw_z >> 29)).wrapping_mul(#mul_a as u64);
                __kw_z = (__kw_z ^ (__kw_z >> 27)).wrapping_mul(#mul_b as u64);
                __kw_st = ::core::hint::black_box(__kw_z ^ (__kw_z >> 31));
                let __kw_k1: u16 = (__kw_st & 0xFFFF) as u16;
                let __kw_k2: u16 = ((__kw_st >> 24) & 0xFFFF) as u16;
                let __kw_mid: u16 = (__kw_c.wrapping_sub(__kw_k1 ^ __kw_prev) ^ __kw_k2).rotate_right(#r2);
                __kw_out[__kw_i] = (__kw_mid ^ __kw_prev.rotate_left(#fb_rot))
                    .wrapping_sub(__kw_k1)
                    .rotate_right(#r1);
                __kw_prev = __kw_c;
                __kw_i += 1;
            }
            ::core::hint::black_box(__kw_out)
        }
    };

    TokenStream::from(expanded)
}

fn parse_const_u32(expr: &Expr) -> syn::Result<u32> {
    match expr {
        Expr::Lit(syn::ExprLit {
            lit: Lit::Int(li), ..
        }) => li.base10_parse::<u32>(),
        Expr::Path(ep) => {
            let segs: Vec<String> = ep
                .path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect();
            match segs.as_slice() {
                [t, c] if t == "u32" && c == "MAX" => Ok(u32::MAX),
                [t, c] if t == "u32" && c == "MIN" => Ok(u32::MIN),
                [_, t, c] if t == "u32" && c == "MAX" => Ok(u32::MAX),
                [_, t, c] if t == "u32" && c == "MIN" => Ok(u32::MIN),
                _ => Err(syn::Error::new_spanned(
                    expr,
                    "obf_u32! expects a u32 integer literal, `u32::MIN`, or `u32::MAX`",
                )),
            }
        }
        Expr::Paren(p) => parse_const_u32(&p.expr),
        Expr::Group(g) => parse_const_u32(&g.expr),
        _ => Err(syn::Error::new_spanned(
            expr,
            "obf_u32! expects a u32 integer literal, `u32::MIN`, or `u32::MAX`",
        )),
    }
}

fn parse_const_u64(expr: &Expr) -> syn::Result<u64> {
    match expr {
        Expr::Lit(syn::ExprLit {
            lit: Lit::Int(li), ..
        }) => li.base10_parse::<u64>(),
        Expr::Path(ep) => {
            let segs: Vec<String> = ep
                .path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect();
            match segs.as_slice() {
                [t, c] if t == "u64" && c == "MAX" => Ok(u64::MAX),
                [t, c] if t == "u64" && c == "MIN" => Ok(u64::MIN),
                [_, t, c] if t == "u64" && c == "MAX" => Ok(u64::MAX),
                [_, t, c] if t == "u64" && c == "MIN" => Ok(u64::MIN),
                _ => Err(syn::Error::new_spanned(
                    expr,
                    "obf_u64! expects a u64 integer literal, `u64::MIN`, or `u64::MAX`",
                )),
            }
        }
        Expr::Paren(p) => parse_const_u64(&p.expr),
        Expr::Group(g) => parse_const_u64(&g.expr),
        _ => Err(syn::Error::new_spanned(
            expr,
            "obf_u64! expects a u64 integer literal, `u64::MIN`, or `u64::MAX`",
        )),
    }
}

pub fn expand_obf_u32(input: TokenStream) -> TokenStream {
    let expr = syn::parse_macro_input!(input as Expr);
    let val = match parse_const_u32(&expr) {
        Ok(v) => v,
        Err(e) => return e.to_compile_error().into(),
    };

    let (line, col) = callsite_loc();
    let mut rng = MacroRng::for_callsite("obf_u32", &val.to_le_bytes(), line, col);

    let mul = rng.next_odd_u32();
    let a = rng.next_u32();
    let c = rng.next_u32();
    let rot = rng.next_range(1, 31);
    let mba_mask = rng.next_u32();
    let add_variant = (rng.next_u64() % 3) as u8;
    let xor_variant = (rng.next_u64() % 2) as u8;

    let inner = val.rotate_left(rot) ^ c;
    let b = inner.wrapping_sub(a.wrapping_mul(mul));

    let mba_add = match add_variant {
        0 => quote! { (__kw_p ^ __kw_b).wrapping_add((__kw_p & __kw_b) << 1) },
        1 => quote! { (__kw_p | __kw_b).wrapping_add(__kw_p & __kw_b) },
        _ => quote! {
            ((__kw_p ^ __kw_m)
                .wrapping_add((__kw_p & __kw_m) << 1)
                .wrapping_add(__kw_b))
                .wrapping_sub(__kw_m)
        },
    };

    let mba_xor = match xor_variant {
        0 => quote! { (__kw_s | __kw_c).wrapping_sub(__kw_s & __kw_c) },
        _ => quote! { __kw_s.wrapping_add(__kw_c).wrapping_sub((__kw_s & __kw_c) << 1) },
    };

    let expanded = quote! {
        {
            let __kw_a: u32 = ::core::hint::black_box(#a as u32);
            let __kw_b: u32 = ::core::hint::black_box(#b as u32);
            let __kw_c: u32 = ::core::hint::black_box(#c as u32);
            let __kw_mul: u32 = ::core::hint::black_box(#mul as u32);
            let __kw_m: u32 = ::core::hint::black_box(#mba_mask as u32);
            let __kw_p: u32 = ::core::hint::black_box(__kw_a.wrapping_mul(__kw_mul));
            let __kw_s: u32 = ::core::hint::black_box(#mba_add);
            let __kw_x: u32 = ::core::hint::black_box(#mba_xor);
            ::core::hint::black_box(__kw_x.rotate_right(#rot))
        }
    };

    TokenStream::from(expanded)
}

pub fn expand_obf_u64(input: TokenStream) -> TokenStream {
    let expr = syn::parse_macro_input!(input as Expr);
    let val = match parse_const_u64(&expr) {
        Ok(v) => v,
        Err(e) => return e.to_compile_error().into(),
    };

    let (line, col) = callsite_loc();
    let mut rng = MacroRng::for_callsite("obf_u64", &val.to_le_bytes(), line, col);

    let mul = rng.next_odd_u64();
    let a = rng.next_u64();
    let c = rng.next_u64();
    let rot = rng.next_range(1, 63);
    let mba_mask = rng.next_u64();
    let add_variant = (rng.next_u64() % 3) as u8;
    let xor_variant = (rng.next_u64() % 2) as u8;

    let inner = val.rotate_left(rot) ^ c;
    let b = inner.wrapping_sub(a.wrapping_mul(mul));

    let mba_add = match add_variant {
        0 => quote! { (__kw_p ^ __kw_b).wrapping_add((__kw_p & __kw_b) << 1) },
        1 => quote! { (__kw_p | __kw_b).wrapping_add(__kw_p & __kw_b) },
        _ => quote! {
            ((__kw_p ^ __kw_m)
                .wrapping_add((__kw_p & __kw_m) << 1)
                .wrapping_add(__kw_b))
                .wrapping_sub(__kw_m)
        },
    };

    let mba_xor = match xor_variant {
        0 => quote! { (__kw_s | __kw_c).wrapping_sub(__kw_s & __kw_c) },
        _ => quote! { __kw_s.wrapping_add(__kw_c).wrapping_sub((__kw_s & __kw_c) << 1) },
    };

    let expanded = quote! {
        {
            let __kw_a: u64 = ::core::hint::black_box(#a as u64);
            let __kw_b: u64 = ::core::hint::black_box(#b as u64);
            let __kw_c: u64 = ::core::hint::black_box(#c as u64);
            let __kw_mul: u64 = ::core::hint::black_box(#mul as u64);
            let __kw_m: u64 = ::core::hint::black_box(#mba_mask as u64);
            let __kw_p: u64 = ::core::hint::black_box(__kw_a.wrapping_mul(__kw_mul));
            let __kw_s: u64 = ::core::hint::black_box(#mba_add);
            let __kw_x: u64 = ::core::hint::black_box(#mba_xor);
            ::core::hint::black_box(__kw_x.rotate_right(#rot))
        }
    };

    TokenStream::from(expanded)
}

fn ensure_empty_input(input: TokenStream, macro_name: &str) -> Result<(), TokenStream> {
    if !input.is_empty() {
        let ts2 = proc_macro2::TokenStream::from(input);
        return Err(
            syn::Error::new_spanned(ts2, format!("{macro_name}! takes no arguments"))
                .to_compile_error()
                .into(),
        );
    }
    Ok(())
}

pub fn expand_obf_opaque_true(input: TokenStream) -> TokenStream {
    if let Err(err) = ensure_empty_input(input, "obf_opaque_true") {
        return err;
    }
    let (line, col) = callsite_loc();
    let mut rng = MacroRng::for_callsite("obf_opaque_true", b"true", line, col);
    let rot = rng.next_range(5, 59);
    let seed_a = rng.next_u64();
    let seed_b = rng.next_u64();
    let pred = emit_opaque_true(
        quote! {
            ((&__kw_ent_m as *const u8) as usize as u64)
                .rotate_left(#rot)
                ^ ::core::hint::black_box(#seed_a as u64)
                ^ ::core::hint::black_box(#seed_b as u64)
        },
        &mut rng,
    );

    TokenStream::from(quote! {
        {
            let __kw_ent_m: u8 = 0;
            #pred
        }
    })
}

pub fn expand_obf_opaque_false(input: TokenStream) -> TokenStream {
    if let Err(err) = ensure_empty_input(input, "obf_opaque_false") {
        return err;
    }
    let (line, col) = callsite_loc();
    let mut rng = MacroRng::for_callsite("obf_opaque_false", b"false", line, col);
    let rot = rng.next_range(5, 59);
    let seed_a = rng.next_u64();
    let seed_b = rng.next_u64();
    let pred = emit_opaque_false(
        quote! {
            ((&__kw_ent_m as *const u8) as usize as u64)
                .rotate_left(#rot)
                ^ ::core::hint::black_box(#seed_a as u64)
                ^ ::core::hint::black_box(#seed_b as u64)
        },
        &mut rng,
    );

    TokenStream::from(quote! {
        {
            let __kw_ent_m: u8 = 0;
            #pred
        }
    })
}
