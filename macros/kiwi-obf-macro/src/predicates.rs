use crate::rng::MacroRng;
use proc_macro2::TokenStream;
use quote::quote;

fn make_split_sbox256(rng: &mut MacroRng) -> ([u8; 256], [u8; 256]) {
    let mut s = [0u8; 256];
    for (i, slot) in s.iter_mut().enumerate() {
        *slot = i as u8;
    }
    for i in (1..256).rev() {
        let j = (rng.next_u64() as usize) % (i + 1);
        s.swap(i, j);
    }
    let mut s0 = [0u8; 256];
    let mut s1 = [0u8; 256];
    for i in 0..256usize {
        let m = (rng.next_u64() & 0xFF) as u8;
        s0[i] = m;
        s1[i] = s[i] ^ m;
    }
    (s0, s1)
}

fn disguised_quad_pair(rng: &mut MacroRng) -> ([u64; 3], [u64; 3]) {
    let a0 = rng.next_u64();
    let a1 = rng.next_odd_u64();
    let a2 = (rng.next_u64() & !1u64) | 2u64;
    let d = rng.next_odd_u64();
    let d2 = d.wrapping_mul(d);
    let b0 = a0
        .wrapping_add(a1.wrapping_mul(d))
        .wrapping_add(a2.wrapping_mul(d2));
    let b1 = a1.wrapping_add(2u64.wrapping_mul(a2).wrapping_mul(d));
    let b2 = a2;
    ([a0, a1, a2], [b0, b1, b2])
}

fn emit_bijection_predicate(
    var_expr: TokenStream,
    expect_true: bool,
    rng: &mut MacroRng,
) -> TokenStream {
    let variant = (rng.next_u64() % 3) as u8;
    let (s0, s1) = make_split_sbox256(rng);
    let s0_toks = s0.iter().copied();
    let s1_toks = s1.iter().copied();
    let m1 = rng.next_odd_u64();
    let k1 = rng.next_u64();
    let m2 = rng.next_odd_u64();
    let k2 = rng.next_u64();
    let sh1 = rng.next_range(13, 27);
    let sh2 = rng.next_range(17, 33);

    let cmp = if expect_true {
        quote! { != }
    } else {
        quote! { == }
    };

    match variant {
        0 => {
            let a0 = rng.next_u64();
            let a1 = rng.next_odd_u64();
            let d = rng.next_odd_u64();
            let b0 = a0.wrapping_add(a1.wrapping_mul(d));
            quote! {
                {
                    static __KW_S0: [u8; 256] = [#(#s0_toks),*];
                    static __KW_S1: [u8; 256] = [#(#s1_toks),*];
                    #[inline(always)]
                    fn __kw_sb(__p0: &[u8; 256], __p1: &[u8; 256], __v: u64, __pos: u32) -> u64 {
                        let __sh = __pos * 8;
                        let __idx = ((__v >> __sh) & 0xFF) as usize;
                        let __b = (__p0[__idx] ^ __p1[__idx]) as u64;
                        (__v & !(0xFFu64 << __sh)) | (__b << __sh)
                    }
                    #[inline(always)]
                    fn __kw_spn(__p0: &[u8; 256], __p1: &[u8; 256], __u: u64) -> u64 {
                        let mut __v = ::core::hint::black_box(__u)
                            .wrapping_mul(#m1 as u64)
                            .wrapping_add(#k1 as u64);
                        __v = __kw_sb(__p0, __p1, __v, 0);
                        __v = __kw_sb(__p0, __p1, __v, 3);
                        __v ^= __v >> #sh1;
                        __v = ::core::hint::black_box(__v)
                            .wrapping_mul(#m2 as u64)
                            .wrapping_add(#k2 as u64);
                        __v = __kw_sb(__p0, __p1, __v, 1);
                        __v = __kw_sb(__p0, __p1, __v, 5);
                        __v ^= __v >> #sh2;
                        ::core::hint::black_box(__v)
                    }
                    let __p0 = ::core::hint::black_box(&__KW_S0);
                    let __p1 = ::core::hint::black_box(&__KW_S1);
                    let __x: u64 = ::core::hint::black_box(#var_expr);
                    let __pa = (#a0 as u64).wrapping_add(__x.wrapping_mul(#a1 as u64));
                    let __pb = (#b0 as u64).wrapping_add(__x.wrapping_mul(#a1 as u64));
                    let __ha = __kw_spn(__p0, __p1, __pa);
                    let __hb = __kw_spn(__p0, __p1, __pb);
                    ::core::hint::black_box(__ha #cmp __hb)
                }
            }
        }
        1 => {
            let a0 = rng.next_u64();
            let a1 = rng.next_odd_u64();
            let d = rng.next_odd_u64();
            let b0 = a0.wrapping_add(a1.wrapping_mul(d));
            let fm1 = rng.next_odd_u32();
            let fm2 = rng.next_odd_u32();
            let fm3 = rng.next_odd_u32();
            let fc1 = rng.next_u32();
            let fc2 = rng.next_u32();
            let fc3 = rng.next_u32();
            let fr1 = rng.next_range(5, 25);
            let fr2 = rng.next_range(5, 25);
            let fr3 = rng.next_range(5, 25);
            quote! {
                {
                    static __KW_S0: [u8; 256] = [#(#s0_toks),*];
                    static __KW_S1: [u8; 256] = [#(#s1_toks),*];
                    #[inline(always)]
                    fn __kw_rf(__p0: &[u8; 256], __p1: &[u8; 256], __r: u32, __m: u32, __c: u32, __rot: u32) -> u32 {
                        let __w = __r.wrapping_mul(__m) ^ __c;
                        let __i0 = (__w & 0xFF) as usize;
                        let __i1 = ((__w >> 16) & 0xFF) as usize;
                        let __b0 = (__p0[__i0] ^ __p1[__i0]) as u32;
                        let __b1 = (__p0[__i1] ^ __p1[__i1]) as u32;
                        (__w.rotate_left(__rot) ^ (__b0 << 5) ^ (__b1 << 19)).wrapping_add(__w >> 11)
                    }
                    #[inline(always)]
                    fn __kw_feistel(__p0: &[u8; 256], __p1: &[u8; 256], __u: u64) -> u64 {
                        let __in = ::core::hint::black_box(__u);
                        let mut __l = __in as u32;
                        let mut __r = (__in >> 32) as u32;
                        __l ^= __kw_rf(__p0, __p1, __r, #fm1 as u32, #fc1 as u32, #fr1);
                        __r ^= __kw_rf(__p0, __p1, __l, #fm2 as u32, #fc2 as u32, #fr2);
                        __l ^= __kw_rf(__p0, __p1, __r, #fm3 as u32, #fc3 as u32, #fr3);
                        ::core::hint::black_box((__l as u64) | ((__r as u64) << 32))
                    }
                    let __p0 = ::core::hint::black_box(&__KW_S0);
                    let __p1 = ::core::hint::black_box(&__KW_S1);
                    let __x: u64 = ::core::hint::black_box(#var_expr);
                    let __pa = (#a0 as u64).wrapping_add(__x.wrapping_mul(#a1 as u64));
                    let __pb = (#b0 as u64).wrapping_add(__x.wrapping_mul(#a1 as u64));
                    let __ha = __kw_feistel(__p0, __p1, __pa);
                    let __hb = __kw_feistel(__p0, __p1, __pb);
                    ::core::hint::black_box(__ha #cmp __hb)
                }
            }
        }
        _ => {
            let ([a0, a1, a2], [b0, b1, b2]) = disguised_quad_pair(rng);
            quote! {
                {
                    static __KW_S0: [u8; 256] = [#(#s0_toks),*];
                    static __KW_S1: [u8; 256] = [#(#s1_toks),*];
                    #[inline(always)]
                    fn __kw_sb(__p0: &[u8; 256], __p1: &[u8; 256], __v: u64, __pos: u32) -> u64 {
                        let __sh = __pos * 8;
                        let __idx = ((__v >> __sh) & 0xFF) as usize;
                        let __b = (__p0[__idx] ^ __p1[__idx]) as u64;
                        (__v & !(0xFFu64 << __sh)) | (__b << __sh)
                    }
                    #[inline(always)]
                    fn __kw_spn(__p0: &[u8; 256], __p1: &[u8; 256], __u: u64) -> u64 {
                        let mut __v = ::core::hint::black_box(__u)
                            .wrapping_mul(#m1 as u64)
                            .wrapping_add(#k1 as u64);
                        __v = __kw_sb(__p0, __p1, __v, 2);
                        __v = __kw_sb(__p0, __p1, __v, 6);
                        __v ^= __v >> #sh1;
                        __v = ::core::hint::black_box(__v)
                            .wrapping_mul(#m2 as u64)
                            .wrapping_add(#k2 as u64);
                        __v = __kw_sb(__p0, __p1, __v, 0);
                        __v = __kw_sb(__p0, __p1, __v, 4);
                        __v ^= __v >> #sh2;
                        ::core::hint::black_box(__v)
                    }
                    let __p0 = ::core::hint::black_box(&__KW_S0);
                    let __p1 = ::core::hint::black_box(&__KW_S1);
                    let __x: u64 = ::core::hint::black_box(#var_expr);
                    let __x2: u64 = __x.wrapping_mul(__x);
                    let __qa = (#a0 as u64)
                        .wrapping_add((#a1 as u64).wrapping_mul(__x))
                        .wrapping_add((#a2 as u64).wrapping_mul(__x2));
                    let __qb = (#b0 as u64)
                        .wrapping_add((#b1 as u64).wrapping_mul(__x))
                        .wrapping_add((#b2 as u64).wrapping_mul(__x2));
                    let __ha = __kw_spn(__p0, __p1, __qa);
                    let __hb = __kw_spn(__p0, __p1, __qb);
                    ::core::hint::black_box(__ha #cmp __hb)
                }
            }
        }
    }
}

pub fn emit_opaque_true(var_expr: TokenStream, rng: &mut MacroRng) -> TokenStream {
    emit_bijection_predicate(var_expr, true, rng)
}

pub fn emit_opaque_false(var_expr: TokenStream, rng: &mut MacroRng) -> TokenStream {
    emit_bijection_predicate(var_expr, false, rng)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_sbox256_is_bijection_and_quad_pair_disjoint() {
        let mut rng = MacroRng::for_callsite("pred_test", b"sbox256", 1, 1);
        let (s0, s1) = make_split_sbox256(&mut rng);
        let mut seen = [false; 256];
        for i in 0..256 {
            let v = (s0[i] ^ s1[i]) as usize;
            assert!(!seen[v]);
            seen[v] = true;
        }
        for _ in 0..8 {
            let (a, b) = disguised_quad_pair(&mut rng);
            assert_ne!(a[0], b[0]);
            for x in [
                0u64,
                1,
                2,
                3,
                7,
                42,
                u64::MAX,
                0x8000_0000_0000_0000,
                0xDEAD_BEEF_CAFE_BABE,
            ] {
                let qa = a[0]
                    .wrapping_add(a[1].wrapping_mul(x))
                    .wrapping_add(a[2].wrapping_mul(x).wrapping_mul(x));
                let qb = b[0]
                    .wrapping_add(b[1].wrapping_mul(x))
                    .wrapping_add(b[2].wrapping_mul(x).wrapping_mul(x));
                assert_ne!(qa, qb);
            }
        }
    }
}
