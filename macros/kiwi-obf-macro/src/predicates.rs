use proc_macro2::TokenStream;
use quote::quote;

pub fn emit_opaque_true(variant: u8, var_expr: TokenStream, rot: u32, salt: u64) -> TokenStream {
    match variant % 8 {
        0 => quote! {
            {
                let __v: u64 = ::core::hint::black_box(#var_expr);
                ::core::hint::black_box((__v.wrapping_mul(__v.wrapping_add(1)) & 1) == 0)
            }
        },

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

        2 => quote! {
            {
                let __v: u64 = ::core::hint::black_box(#var_expr) | 1;
                ::core::hint::black_box((__v.wrapping_mul(__v) & 7) == 1)
            }
        },

        3 => quote! {
            {
                let __v: u64 = ::core::hint::black_box(#var_expr);
                let __sq_mod16: u32 = (__v.wrapping_mul(__v) & 15) as u32;
                ::core::hint::black_box(((0x0213u32 >> __sq_mod16) & 1) != 0)
            }
        },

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

        5 => quote! {
            {
                let __x: u64 = ::core::hint::black_box(#var_expr);
                let __y: u64 = ::core::hint::black_box(__x.rotate_right(#rot).wrapping_add(#salt as u64));
                let __lhs: u64 = (__x ^ __y).wrapping_add((__x & __y) << 1);
                let __rhs: u64 = (__x | __y).wrapping_add(__x & __y);
                ::core::hint::black_box(__lhs == __rhs)
            }
        },

        6 => quote! {
            {
                let __x: u64 = ::core::hint::black_box(#var_expr);
                let __y: u64 = ::core::hint::black_box(__x.rotate_left(#rot) ^ (#salt as u64));
                let __lhs: u64 = ((__x ^ __y).wrapping_add((__x & __y) << 1)).wrapping_sub(__x | __y);
                ::core::hint::black_box(__lhs == (__x & __y))
            }
        },

        _ => quote! {
            {
                let __o: u64 = ::core::hint::black_box(#var_expr) | 1;
                let __sq: u64 = __o.wrapping_mul(__o);
                ::core::hint::black_box((__sq.wrapping_mul(__sq) & 15) == 1)
            }
        },
    }
}

pub fn emit_opaque_false(variant: u8, var_expr: TokenStream, rot: u32, salt: u64) -> TokenStream {
    match variant % 8 {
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

        1 => quote! {
            {
                let __v: u64 = ::core::hint::black_box(#var_expr);
                let __sq_mod16: u32 = (__v.wrapping_mul(__v) & 15) as u32;
                ::core::hint::black_box(((0x0213u32 >> __sq_mod16) & 1) == 0)
            }
        },

        2 => quote! {
            {
                let __o: u64 = ::core::hint::black_box(#var_expr) | 1;
                ::core::hint::black_box((__o.wrapping_mul(__o) & 7) == 5)
            }
        },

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

        4 => quote! {
            {
                let __x: u64 = ::core::hint::black_box(#var_expr);
                let __y: u64 = ::core::hint::black_box(__x.rotate_right(#rot).wrapping_add(#salt as u64));
                let __lhs: u64 = (__x ^ __y).wrapping_add((__x & __y) << 1);
                let __rhs: u64 = (__x | __y).wrapping_add(__x & __y);
                ::core::hint::black_box(__lhs != __rhs)
            }
        },

        5 => quote! {
            {
                let __x: u64 = ::core::hint::black_box(#var_expr);
                let __y: u64 = ::core::hint::black_box(__x.rotate_left(#rot) ^ (#salt as u64));
                ::core::hint::black_box((__x | __y).wrapping_sub(__x & __y) != (__x ^ __y))
            }
        },

        6 => quote! {
            {
                let __o: u64 = ::core::hint::black_box(#var_expr) | 1;
                let __sq: u64 = __o.wrapping_mul(__o);
                ::core::hint::black_box((__sq.wrapping_mul(__sq) & 15) == 9)
            }
        },

        _ => quote! {
            {
                let __v: u64 = ::core::hint::black_box(#var_expr);
                ::core::hint::black_box((__v.wrapping_mul(__v.wrapping_add(1)) & 1) == 1)
            }
        },
    }
}
