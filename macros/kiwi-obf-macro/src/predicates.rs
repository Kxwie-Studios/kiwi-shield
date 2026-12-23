use proc_macro2::TokenStream;
use quote::quote;

/// Emits a 64-bit non-linear algebraic or MBA opaque predicate that ALWAYS
/// evaluates to `true` for every `u64` value (including `u64::MAX` wraparound),
/// shielded behind `::core::hint::black_box` with zero `unsafe`.
pub fn emit_opaque_true(
    variant: u8,
    var_expr: TokenStream,
    rot: u32,
    salt: u64,
) -> TokenStream {
    match variant % 8 {
        // 2-consecutive product divisibility by 2: v*(v+1) is always even
        0 => quote! {
            {
                let __v: u64 = ::core::hint::black_box(#var_expr);
                ::core::hint::black_box((__v.wrapping_mul(__v.wrapping_add(1)) & 1) == 0)
            }
        },
        // 4-consecutive product divisibility by 8: v*(v+1)*(v+2)*(v+3) == 0 (mod 8)
        1 => quote! {
            {
                let __v: u64 = ::core::hint::black_box(#var_expr);
                let __p: u64 = __v
                    .wrapping_mul(__v.wrapping_add(1))
                    .wrapping_mul(__v.wrapping_add(2))
                    .wrapping_mul(__v.wrapping_add(3));
                ::core::hint::black_box((__p & 7) == 0)
            }
        },
        // Odd quadratic residue mod 8: (2k+1)^2 == 1 (mod 8)
        2 => quote! {
            {
                let __v: u64 = ::core::hint::black_box(#var_expr) | 1;
                ::core::hint::black_box((__v.wrapping_mul(__v) & 7) == 1)
            }
        },
        // Quadratic residue bitmask mod 16: squares mod 16 are strictly {0, 1, 4, 9} (0x0213)
        3 => quote! {
            {
                let __v: u64 = ::core::hint::black_box(#var_expr);
                let __sq_mod16: u32 = (__v.wrapping_mul(__v) & 15) as u32;
                ::core::hint::black_box(((0x0213u32 >> __sq_mod16) & 1) != 0)
            }
        },
        // Disjoint quadratic residue classes mod 8: x^2 in {0,1,4}, 7*y^2-1 in {3,6,7}
        4 => quote! {
            {
                let __x: u64 = ::core::hint::black_box(#var_expr);
                let __y: u64 = ::core::hint::black_box(__x.rotate_left(#rot) ^ (#salt as u64));
                ::core::hint::black_box(
                    (__x.wrapping_mul(__x) & 7)
                        != (__y.wrapping_mul(__y).wrapping_mul(7).wrapping_sub(1) & 7)
                )
            }
        },
        // MBA addition-equivalence tautology: (x ^ y) + 2*(x & y) == (x | y) + (x & y)
        5 => quote! {
            {
                let __x: u64 = ::core::hint::black_box(#var_expr);
                let __y: u64 = ::core::hint::black_box(__x.rotate_right(#rot).wrapping_add(#salt as u64));
                let __lhs: u64 = (__x ^ __y).wrapping_add((__x & __y) << 1);
                let __rhs: u64 = (__x | __y).wrapping_add(__x & __y);
                ::core::hint::black_box(__lhs == __rhs)
            }
        },
        // MBA subtraction-AND tautology: ((x ^ y) + 2*(x & y)) - (x | y) == (x & y)
        6 => quote! {
            {
                let __x: u64 = ::core::hint::black_box(#var_expr);
                let __y: u64 = ::core::hint::black_box(__x.rotate_left(#rot) ^ (#salt as u64));
                let __lhs: u64 = ((__x ^ __y).wrapping_add((__x & __y) << 1)).wrapping_sub(__x | __y);
                ::core::hint::black_box(__lhs == (__x & __y))
            }
        },
        // Odd fourth power mod 16: (2k+1)^4 == 1 (mod 16)
        _ => quote! {
            {
                let __o: u64 = ::core::hint::black_box(#var_expr) | 1;
                let __sq: u64 = __o.wrapping_mul(__o);
                ::core::hint::black_box((__sq.wrapping_mul(__sq) & 15) == 1)
            }
        },
    }
}

/// Emits a 64-bit non-linear algebraic or MBA opaque predicate that ALWAYS
/// evaluates to `false` for every `u64` value, shielded behind `::core::hint::black_box`.
pub fn emit_opaque_false(
    variant: u8,
    var_expr: TokenStream,
    rot: u32,
    salt: u64,
) -> TokenStream {
    match variant % 8 {
        // 4-consecutive product is always 0 mod 8, never non-zero mod 8
        0 => quote! {
            {
                let __v: u64 = ::core::hint::black_box(#var_expr);
                let __p: u64 = __v
                    .wrapping_mul(__v.wrapping_add(1))
                    .wrapping_mul(__v.wrapping_add(2))
                    .wrapping_mul(__v.wrapping_add(3));
                ::core::hint::black_box((__p & 7) != 0)
            }
        },
        // Quadratic non-residue mod 16: squares mod 16 are never outside {0,1,4,9}
        1 => quote! {
            {
                let __v: u64 = ::core::hint::black_box(#var_expr);
                let __sq_mod16: u32 = (__v.wrapping_mul(__v) & 15) as u32;
                ::core::hint::black_box(((0x0213u32 >> __sq_mod16) & 1) == 0)
            }
        },
        // Odd square is always 1 mod 8, never 5 mod 8
        2 => quote! {
            {
                let __o: u64 = ::core::hint::black_box(#var_expr) | 1;
                ::core::hint::black_box((__o.wrapping_mul(__o) & 7) == 5)
            }
        },
        // Disjoint quadratic residue classes mod 8 cannot collide
        3 => quote! {
            {
                let __x: u64 = ::core::hint::black_box(#var_expr);
                let __y: u64 = ::core::hint::black_box(__x.rotate_left(#rot) ^ (#salt as u64));
                ::core::hint::black_box(
                    (__x.wrapping_mul(__x) & 7)
                        == (__y.wrapping_mul(__y).wrapping_mul(7).wrapping_sub(1) & 7)
                )
            }
        },
        // MBA falsity: (x ^ y) + 2*(x & y) != (x | y) + (x & y) is impossible
        4 => quote! {
            {
                let __x: u64 = ::core::hint::black_box(#var_expr);
                let __y: u64 = ::core::hint::black_box(__x.rotate_right(#rot).wrapping_add(#salt as u64));
                let __lhs: u64 = (__x ^ __y).wrapping_add((__x & __y) << 1);
                let __rhs: u64 = (__x | __y).wrapping_add(__x & __y);
                ::core::hint::black_box(__lhs != __rhs)
            }
        },
        // MBA falsity: (x | y) - (x & y) != (x ^ y) is impossible
        5 => quote! {
            {
                let __x: u64 = ::core::hint::black_box(#var_expr);
                let __y: u64 = ::core::hint::black_box(__x.rotate_left(#rot) ^ (#salt as u64));
                ::core::hint::black_box((__x | __y).wrapping_sub(__x & __y) != (__x ^ __y))
            }
        },
        // Odd fourth power is always 1 mod 16, never 9 mod 16
        6 => quote! {
            {
                let __o: u64 = ::core::hint::black_box(#var_expr) | 1;
                let __sq: u64 = __o.wrapping_mul(__o);
                ::core::hint::black_box((__sq.wrapping_mul(__sq) & 15) == 9)
            }
        },
        // v*(v+1) is always even, never odd
        _ => quote! {
            {
                let __v: u64 = ::core::hint::black_box(#var_expr);
                ::core::hint::black_box((__v.wrapping_mul(__v.wrapping_add(1)) & 1) == 1)
            }
        },
    }
}
