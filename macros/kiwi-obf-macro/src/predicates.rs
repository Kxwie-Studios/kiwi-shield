use crate::rng::MacroRng;
use proc_macro2::TokenStream;
use quote::quote;

fn disguised_deg3_pair(rng: &mut MacroRng) -> ([u64; 4], [u64; 4]) {
    let a0 = rng.next_u64();
    let a1 = rng.next_odd_u64();
    let a2 = (rng.next_u64() & !1u64) | 2u64;
    let a3 = (rng.next_u64() & !3u64) | 4u64;
    let d = rng.next_odd_u64();
    let d2 = d.wrapping_mul(d);
    let d3 = d2.wrapping_mul(d);

    let b0 = a0
        .wrapping_add(a1.wrapping_mul(d))
        .wrapping_add(a2.wrapping_mul(d2))
        .wrapping_add(a3.wrapping_mul(d3));
    let b1 = a1
        .wrapping_add(2u64.wrapping_mul(a2).wrapping_mul(d))
        .wrapping_add(3u64.wrapping_mul(a3).wrapping_mul(d2));
    let b2 = a2.wrapping_add(3u64.wrapping_mul(a3).wrapping_mul(d));
    let b3 = a3;

    ([a0, a1, a2, a3], [b0, b1, b2, b3])
}

fn shifted_nib_sbox_pair(rng: &mut MacroRng) -> ([u8; 16], [u8; 16], u8, u8) {
    let mut s = [0u8; 16];
    for (i, slot) in s.iter_mut().enumerate() {
        *slot = i as u8;
    }
    for i in (1..16).rev() {
        let j = (rng.next_u64() as usize) % (i + 1);
        s.swap(i, j);
    }
    let shift = 1 + ((rng.next_u64() % 15) as usize);
    let mask_a = ((rng.next_u64() & 0xFF) as u8) | 1;
    let mask_b = (((rng.next_u64() >> 8) & 0xFF) as u8) | 1;
    let mut enc_a = [0u8; 16];
    let mut enc_b = [0u8; 16];
    for i in 0..16usize {
        enc_a[i] = s[i] ^ mask_a;
        enc_b[i] = s[(i + shift) & 15] ^ mask_b;
    }
    (enc_a, enc_b, mask_a, mask_b)
}

fn emit_bijection_predicate(
    var_expr: TokenStream,
    expect_true: bool,
    rng: &mut MacroRng,
) -> TokenStream {
    let variant = (rng.next_u64() % 6) as u8;
    let ([a0, a1, a2, a3], [b0, b1, b2, b3]) = disguised_deg3_pair(rng);
    let m1 = rng.next_odd_u64();
    let m2 = rng.next_odd_u64();
    let fm1 = rng.next_odd_u32();
    let fm2 = rng.next_odd_u32();
    let fm3 = rng.next_odd_u32();
    let fm4 = rng.next_odd_u32();
    let fc1 = rng.next_u32();
    let fc2 = rng.next_u32();
    let fc3 = rng.next_u32();
    let fc4 = rng.next_u32();
    let fr1 = rng.next_range(5, 27);
    let fr2 = rng.next_range(5, 27);
    let fr3 = rng.next_range(5, 27);
    let fr4 = rng.next_range(5, 27);
    let sh1 = rng.next_range(17, 33);
    let sh2 = rng.next_range(19, 35);
    let r1 = rng.next_range(7, 57);
    let out_mask = rng.next_u64();
    let out_k = rng.next_u64();
    let b0_blind = b0.wrapping_add(out_k);

    let cmp = if expect_true {
        quote! { != }
    } else {
        quote! { == }
    };

    match variant {
        0 => {
            let (s_a, s_b, ma, mb) = shifted_nib_sbox_pair(rng);
            let s_a_toks = s_a.iter().copied();
            let s_b_toks = s_b.iter().copied();
            quote! {
                {
                    const __KW_SA: [u8; 16] = [#(#s_a_toks),*];
                    const __KW_SB: [u8; 16] = [#(#s_b_toks),*];
                    let __x: u64 = ::core::hint::black_box(#var_expr);
                    let __p: u64 = ::core::hint::black_box(
                        (#a0 as u64).wrapping_add(
                            __x.wrapping_mul(
                                (#a1 as u64).wrapping_add(
                                    __x.wrapping_mul(
                                        (#a2 as u64).wrapping_add(__x.wrapping_mul(#a3 as u64))
                                    )
                                )
                            )
                        )
                    );
                    let mut __lhs: u64 = 0u64;
                    let mut __rhs: u64 = 0u64;
                    let mut __n: u32 = 0;
                    while __n < 16 {
                        let __nib = ((__p >> (__n * 4)) & 0x0F) as usize;
                        let __va = (::core::hint::black_box(__KW_SA[__nib]) ^ (#ma as u8)) as u64;
                        let __vb = (::core::hint::black_box(__KW_SB[__nib]) ^ (#mb as u8)) as u64;
                        __lhs |= __va << (__n * 4);
                        __rhs |= __vb << (__n * 4);
                        __n += 1;
                    }
                    __lhs = (__lhs ^ (#out_mask as u64)).wrapping_mul(#m1 as u64);
                    __rhs = (__rhs ^ (#out_mask as u64)).wrapping_mul(#m1 as u64);
                    ::core::hint::black_box(__lhs #cmp __rhs)
                }
            }
        }
        1 => quote! {
            {
                let __x: u64 = ::core::hint::black_box(#var_expr);
                let __x2: u64 = ::core::hint::black_box(__x.wrapping_mul(__x));
                let __x3: u64 = ::core::hint::black_box(__x2.wrapping_mul(__x));
                let __pa: u64 = ::core::hint::black_box(
                    (#a0 as u64).wrapping_add(
                        __x.wrapping_mul(
                            (#a1 as u64).wrapping_add(
                                __x.wrapping_mul(
                                    (#a2 as u64).wrapping_add(__x.wrapping_mul(#a3 as u64))
                                )
                            )
                        )
                    )
                );
                let __pb_raw: u64 = ::core::hint::black_box(
                    (#b0_blind as u64)
                        .wrapping_add((#b1 as u64).wrapping_mul(__x))
                        .wrapping_add((#b2 as u64).wrapping_mul(__x2))
                        .wrapping_add((#b3 as u64).wrapping_mul(__x3))
                );
                let __pb: u64 = ::core::hint::black_box(__pb_raw.wrapping_sub(#out_k as u64));
                let __fa: u64 = (__pa ^ (__pa >> #sh1)).wrapping_mul(#m1 as u64).rotate_left(#r1);
                let __fb: u64 = (__pb ^ (__pb >> #sh1)).wrapping_mul(#m1 as u64).rotate_left(#r1);
                ::core::hint::black_box(__fa #cmp __fb)
            }
        },
        2 => quote! {
            {
                let __x: u64 = ::core::hint::black_box(#var_expr);
                let __x2: u64 = ::core::hint::black_box(__x.wrapping_mul(__x));
                let __p: u64 = ::core::hint::black_box(
                    (#a0 as u64)
                        .wrapping_add((#a1 as u64).wrapping_mul(__x))
                        .wrapping_add(__x2.wrapping_mul((#a2 as u64).wrapping_add((#a3 as u64).wrapping_mul(__x))))
                );
                let __q: u64 = ::core::hint::black_box(
                    (#b0 as u64).wrapping_add(
                        __x.wrapping_mul(
                            (#b1 as u64).wrapping_add(
                                __x.wrapping_mul((#b2 as u64).wrapping_add(__x.wrapping_mul(#b3 as u64)))
                            )
                        )
                    )
                );
                let mut __la: u32 = __p as u32;
                let mut __ha: u32 = (__p >> 32) as u32;
                __la ^= (__ha.wrapping_mul(#fm1 as u32).rotate_left(#fr1) ^ (#fc1 as u32)).wrapping_add(__ha >> 11);
                __ha ^= (__la.wrapping_mul(#fm2 as u32).rotate_left(#fr2) ^ (#fc2 as u32)).wrapping_add(__la >> 13);
                __la ^= (__ha.wrapping_mul(#fm3 as u32).rotate_left(#fr3) ^ (#fc3 as u32)).wrapping_add(__ha >> 9);
                let __wa: u64 = ((__la as u64) | ((__ha as u64) << 32)).wrapping_mul(#m2 as u64);

                let mut __lb: u32 = __q as u32;
                let mut __hb: u32 = (__q >> 32) as u32;
                __lb ^= (__hb.wrapping_mul(#fm1 as u32).rotate_left(#fr1) ^ (#fc1 as u32)).wrapping_add(__hb >> 11);
                __hb ^= (__lb.wrapping_mul(#fm2 as u32).rotate_left(#fr2) ^ (#fc2 as u32)).wrapping_add(__lb >> 13);
                __lb ^= (__hb.wrapping_mul(#fm3 as u32).rotate_left(#fr3) ^ (#fc3 as u32)).wrapping_add(__hb >> 9);
                let __wb: u64 = ((__lb as u64) | ((__hb as u64) << 32)).wrapping_mul(#m2 as u64);
                ::core::hint::black_box(__wa #cmp __wb)
            }
        },
        3 => {
            let (s_a, s_b, ma, mb) = shifted_nib_sbox_pair(rng);
            let s_a_toks = s_a.iter().copied();
            let s_b_toks = s_b.iter().copied();
            quote! {
                {
                    const __KW_SA: [u8; 16] = [#(#s_a_toks),*];
                    const __KW_SB: [u8; 16] = [#(#s_b_toks),*];
                    let __x: u64 = ::core::hint::black_box(#var_expr);
                    let mut __lo: u32 = __x as u32;
                    let mut __hi: u32 = (__x >> 32) as u32;
                    __lo = __lo.wrapping_add((__hi.wrapping_mul(#fm1 as u32) ^ (#fc1 as u32)).rotate_left(#fr1));
                    __hi ^= (__lo.wrapping_mul(#fm2 as u32).wrapping_add(#fc2 as u32)).rotate_right(#fr2);
                    __lo = __lo.wrapping_sub((__hi.wrapping_mul(#fm3 as u32) ^ (#fc3 as u32)).rotate_left(#fr3));
                    __hi = __hi.wrapping_add((__lo.wrapping_mul(#fm4 as u32) ^ (#fc4 as u32)).rotate_right(#fr4));
                    let __w: u64 = ::core::hint::black_box((__lo as u64) | ((__hi as u64) << 32));
                    let __n0 = (__w & 0x0F) as usize;
                    let __n1 = ((__w >> 28) & 0x0F) as usize;
                    let __ua: u64 = ((::core::hint::black_box(__KW_SA[__n0]) ^ (#ma as u8)) as u64)
                        | (((::core::hint::black_box(__KW_SA[__n1]) ^ (#ma as u8)) as u64) << 4);
                    let __ub: u64 = ((::core::hint::black_box(__KW_SB[__n0]) ^ (#mb as u8)) as u64)
                        | (((::core::hint::black_box(__KW_SB[__n1]) ^ (#mb as u8)) as u64) << 4);
                    let __ta: u64 = (__w ^ __ua).wrapping_mul(#m1 as u64);
                    let __tb: u64 = (__w ^ __ub).wrapping_mul(#m1 as u64);
                    ::core::hint::black_box(__ta #cmp __tb)
                }
            }
        }
        4 => {
            let m_mask = rng.next_u64();
            let lo_m = m_mask as u32;
            let hi_m = (m_mask >> 32) as u32;
            quote! {
                {
                    let __x: u64 = ::core::hint::black_box(#var_expr);
                    let __x2: u64 = ::core::hint::black_box(__x.wrapping_mul(__x));
                    let __pa: u64 = ::core::hint::black_box(
                        (#a0 as u64)
                            .wrapping_add((#a1 as u64).wrapping_mul(__x))
                            .wrapping_add((#a2 as u64).wrapping_mul(__x2))
                            .wrapping_add((#a3 as u64).wrapping_mul(__x2).wrapping_mul(__x))
                    );
                    let __pb: u64 = ::core::hint::black_box(
                        (#b0 as u64)
                            .wrapping_add((#b1 as u64).wrapping_mul(__x))
                            .wrapping_add((#b2 as u64).wrapping_mul(__x2))
                            .wrapping_add((#b3 as u64).wrapping_mul(__x2).wrapping_mul(__x))
                    );
                    let __la = ((__pa as u32) ^ (#lo_m as u32)).wrapping_mul(#fm1 as u32);
                    let __ha = (((__pa >> 32) as u32) ^ (#hi_m as u32)).wrapping_mul(#fm2 as u32);
                    let __ra = (((__la as u64) | ((__ha as u64) << 32)) ^ (__pa >> #sh2)).wrapping_mul(#m1 as u64);

                    let __lb = ((__pb as u32) ^ (#lo_m as u32)).wrapping_mul(#fm1 as u32);
                    let __hb = (((__pb >> 32) as u32) ^ (#hi_m as u32)).wrapping_mul(#fm2 as u32);
                    let __rb = (((__lb as u64) | ((__hb as u64) << 32)) ^ (__pb >> #sh2)).wrapping_mul(#m1 as u64);
                    ::core::hint::black_box(__ra #cmp __rb)
                }
            }
        }
        _ => quote! {
            {
                let __x: u64 = ::core::hint::black_box(#var_expr);
                let __u: u64 = ::core::hint::black_box(
                    (#a0 as u64).wrapping_add(
                        __x.wrapping_mul(
                            (#a1 as u64).wrapping_add(
                                __x.wrapping_mul((#a2 as u64).wrapping_add(__x.wrapping_mul(#a3 as u64)))
                            )
                        )
                    )
                );
                let __v: u64 = ::core::hint::black_box(
                    (#b0 as u64).wrapping_add(
                        __x.wrapping_mul(
                            (#b1 as u64).wrapping_add(
                                __x.wrapping_mul((#b2 as u64).wrapping_add(__x.wrapping_mul(#b3 as u64)))
                            )
                        )
                    )
                );
                let __au: u64 = (__u ^ (__u.wrapping_mul(#m1 as u64) << 1)).rotate_left(#r1);
                let __av: u64 = (__v ^ (__v.wrapping_mul(#m1 as u64) << 1)).rotate_left(#r1);
                let __bu: u64 = (__au ^ (__au >> #sh1)).wrapping_mul(#m2 as u64);
                let __bv: u64 = (__av ^ (__av >> #sh1)).wrapping_mul(#m2 as u64);
                ::core::hint::black_box(__bu #cmp __bv)
            }
        },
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
    fn disguised_deg3_pair_never_collides() {
        let mut rng = MacroRng::for_callsite("pred_test", b"deg3", 1, 1);
        for _ in 0..8 {
            let (a, b) = disguised_deg3_pair(&mut rng);
            assert_ne!(a[0], b[0]);
            assert_ne!(a[1], b[1]);
            assert_ne!(a[2], b[2]);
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
                let pa = a[0]
                    .wrapping_add(a[1].wrapping_mul(x))
                    .wrapping_add(a[2].wrapping_mul(x).wrapping_mul(x))
                    .wrapping_add(a[3].wrapping_mul(x).wrapping_mul(x).wrapping_mul(x));
                let pb = b[0]
                    .wrapping_add(b[1].wrapping_mul(x))
                    .wrapping_add(b[2].wrapping_mul(x).wrapping_mul(x))
                    .wrapping_add(b[3].wrapping_mul(x).wrapping_mul(x).wrapping_mul(x));
                assert_ne!(pa, pb);
            }
        }
    }
}
