use proc_macro::TokenStream;
use quote::quote;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::time::{SystemTime, UNIX_EPOCH};
use syn::{parse_macro_input, ItemFn};

struct MacroRng(u64);

impl MacroRng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_range(&mut self, lo: u32, hi_inclusive: u32) -> u32 {
        let span = (hi_inclusive - lo + 1) as u64;
        lo + (self.next() % span) as u32
    }

    fn next_unique_state(&mut self, used: &mut Vec<u64>) -> u64 {
        loop {
            let cand = self.next() | 1;
            if !used.contains(&cand) {
                used.push(cand);
                return cand;
            }
        }
    }

    fn shuffle<T>(&mut self, slice: &mut [T]) {
        for i in (1..slice.len()).rev() {
            let j = (self.next() as usize) % (i + 1);
            slice.swap(i, j);
        }
    }
}

fn fn_seed(fn_name: &str) -> u64 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0xA11C_E551_CAFE_BABE);
    let mut h = RandomState::new().build_hasher();
    if let Ok(secret) = std::env::var("KIWI_SHIELD_BUILD_SECRET") {
        h.write(secret.as_bytes());
    }
    h.write(fn_name.as_bytes());
    h.write_u64(nanos);
    h.write_u32(std::process::id());
    h.finish() ^ nanos.rotate_left(19)
}

fn emit_opaque_pred(
    variant: u8,
    var_expr: proc_macro2::TokenStream,
    rot: u32,
) -> proc_macro2::TokenStream {
    match variant % 6 {
        0 => quote! {
            {
                let __v: u64 = ::core::hint::black_box(#var_expr);
                ::core::hint::black_box((__v.wrapping_mul(__v.wrapping_add(1)) & 1) == 0)
            }
        },
        1 => quote! {
            {
                let __v: u64 = ::core::hint::black_box(#var_expr);
                let __y: u64 = __v.rotate_left(#rot);
                ::core::hint::black_box((__v.wrapping_mul(__v) & 7) != (__y.wrapping_mul(__y).wrapping_mul(7).wrapping_sub(1) & 7))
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
                ::core::hint::black_box((__v.wrapping_mul(__v).wrapping_add(__v).wrapping_add(1) & 1) == 1)
            }
        },
        4 => quote! {
            {
                let __v: u64 = ::core::hint::black_box(#var_expr);
                let __p = __v
                    .wrapping_mul(__v.wrapping_add(1))
                    .wrapping_mul(__v.wrapping_add(2))
                    .wrapping_mul(__v.wrapping_add(3));
                ::core::hint::black_box((__p & 7) == 0)
            }
        },
        _ => quote! {
            {
                let __v: u64 = ::core::hint::black_box(#var_expr);
                let __sq = __v.wrapping_mul(__v) & 3;
                ::core::hint::black_box(__sq != 2 && __sq != 3)
            }
        },
    }
}

#[proc_macro_attribute]
pub fn kiwi_obf(_attr: TokenStream, item: TokenStream) -> TokenStream {
    let input = parse_macro_input!(item as ItemFn);

    let attrs = &input.attrs;
    let vis = &input.vis;
    let sig = &input.sig;
    let orig_block = &input.block;

    let mut rng = MacroRng(fn_seed(&sig.ident.to_string()));
    let mut used = Vec::with_capacity(12);
    let s_init = rng.next_unique_state(&mut used);
    let s_pre_a = rng.next_unique_state(&mut used);
    let s_pre_b = rng.next_unique_state(&mut used);
    let s_exec = rng.next_unique_state(&mut used);
    let s_post_a = rng.next_unique_state(&mut used);
    let s_post_b = rng.next_unique_state(&mut used);
    let s_done = rng.next_unique_state(&mut used);
    let s_decoy_1 = rng.next_unique_state(&mut used);
    let s_decoy_2 = rng.next_unique_state(&mut used);
    let s_decoy_3 = rng.next_unique_state(&mut used);
    let s_decoy_4 = rng.next_unique_state(&mut used);
    let s_decoy_5 = rng.next_unique_state(&mut used);

    let k_salt_a = rng.next();
    let k_salt_b = rng.next();
    let k_salt_c = rng.next();
    let c_noise_1 = rng.next();
    let c_noise_2 = rng.next();
    let c_noise_3 = rng.next() | 1;
    let c_step = rng.next() | 1;
    let mask_rot = rng.next_range(5, 59);
    let state_mode = (rng.next() % 3) as u8;
    let state_rot = rng.next_range(3, 59);

    let encode_state = |target: u64| -> proc_macro2::TokenStream {
        match state_mode {
            0 => quote! { (#target as u64) ^ __kw_mask },
            1 => quote! { (#target as u64).wrapping_add(__kw_mask) },
            _ => quote! { ((#target as u64) ^ __kw_mask).rotate_left(#state_rot) },
        }
    };

    let decode_state = match state_mode {
        0 => quote! { ::core::hint::black_box(__kw_state ^ __kw_mask) },
        1 => quote! { ::core::hint::black_box(__kw_state.wrapping_sub(__kw_mask)) },
        _ => quote! { ::core::hint::black_box(__kw_state.rotate_right(#state_rot) ^ __kw_mask) },
    };

    let p_init = emit_opaque_pred(
        (rng.next() % 6) as u8,
        quote! { __kw_acc ^ __kw_cur },
        rng.next_range(5, 57),
    );
    let p_pre_a = emit_opaque_pred(
        (rng.next() % 6) as u8,
        quote! { __kw_acc ^ __kw_sb },
        rng.next_range(5, 57),
    );
    let p_pre_b = emit_opaque_pred(
        (rng.next() % 6) as u8,
        quote! { __kw_acc.wrapping_mul(#c_noise_3 as u64) ^ __kw_sa },
        rng.next_range(5, 57),
    );
    let p_post_a = emit_opaque_pred(
        (rng.next() % 6) as u8,
        quote! { __kw_acc ^ __kw_sc },
        rng.next_range(5, 57),
    );
    let p_post_b = emit_opaque_pred(
        (rng.next() % 6) as u8,
        quote! { __kw_acc.wrapping_add(#c_step as u64) ^ __kw_sa },
        rng.next_range(5, 57),
    );

    let is_async = sig.asyncness.is_some();
    let is_unsafe = sig.unsafety.is_some();
    let ret_ty = &sig.output;

    let init_exec = if is_async {
        if is_unsafe {
            quote! { let mut __kw_exec = ::core::option::Option::Some(async { unsafe #orig_block }); }
        } else {
            quote! { let mut __kw_exec = ::core::option::Option::Some(async #orig_block); }
        }
    } else if is_unsafe {
        quote! { let mut __kw_exec = ::core::option::Option::Some(|| #ret_ty { unsafe #orig_block }); }
    } else {
        quote! { let mut __kw_exec = ::core::option::Option::Some(|| #ret_ty #orig_block); }
    };

    let run_exec = if is_async {
        quote! {
            if let ::core::option::Option::Some(__fut) = __kw_exec.take() {
                __kw_out = ::core::option::Option::Some(__fut.await);
            }
        }
    } else {
        quote! {
            if let ::core::option::Option::Some(__f) = __kw_exec.take() {
                __kw_out = ::core::option::Option::Some(__f());
            }
        }
    };

    let st_init = encode_state(s_init);
    let st_pre_a = encode_state(s_pre_a);
    let st_pre_b = encode_state(s_pre_b);
    let st_exec = encode_state(s_exec);
    let st_post_a = encode_state(s_post_a);
    let st_post_b = encode_state(s_post_b);
    let st_done = encode_state(s_done);
    let st_d1 = encode_state(s_decoy_1);
    let st_d2 = encode_state(s_decoy_2);
    let st_d3 = encode_state(s_decoy_3);
    let st_d4 = encode_state(s_decoy_4);
    let st_d5 = encode_state(s_decoy_5);

    let mut arms: Vec<(u64, proc_macro2::TokenStream)> = vec![
        (
            s_done,
            quote! {
                if let ::core::option::Option::Some(__v) = __kw_out.take() {
                    ::core::hint::black_box(__kw_acc);
                    return __v;
                }
                __kw_state = #st_exec;
            },
        ),
        (
            s_init,
            quote! {
                if #p_init {
                    __kw_acc = __kw_acc.wrapping_add(#c_step as u64);
                    __kw_state = #st_pre_a;
                } else {
                    __kw_state = #st_d1;
                }
            },
        ),
        (
            s_pre_a,
            quote! {
                if #p_pre_a {
                    __kw_state = #st_pre_b;
                } else {
                    __kw_state = #st_d2;
                }
            },
        ),
        (
            s_pre_b,
            quote! {
                if #p_pre_b {
                    __kw_state = #st_exec;
                } else {
                    __kw_state = #st_d4;
                }
            },
        ),
        (
            s_exec,
            quote! {
                #run_exec
                __kw_acc = __kw_acc.wrapping_add(1);
                __kw_state = #st_post_a;
            },
        ),
        (
            s_post_a,
            quote! {
                if #p_post_a {
                    __kw_acc = (__kw_acc | __kw_sb).wrapping_sub(__kw_acc & __kw_sb);
                    __kw_state = #st_post_b;
                } else {
                    __kw_state = #st_d4;
                }
            },
        ),
        (
            s_post_b,
            quote! {
                if #p_post_b {
                    __kw_state = #st_done;
                } else {
                    __kw_state = #st_d3;
                }
            },
        ),
        (
            s_decoy_1,
            quote! {
                __kw_acc = (__kw_acc ^ (#c_noise_1 as u64)).wrapping_add((__kw_acc & (#c_noise_2 as u64)) << 1);
                __kw_state = #st_d2;
            },
        ),
        (
            s_decoy_2,
            quote! {
                __kw_acc = __kw_acc.wrapping_mul(#c_noise_2 as u64).rotate_left(11) ^ __kw_cur;
                __kw_state = #st_d3;
            },
        ),
        (
            s_decoy_3,
            quote! {
                __kw_acc = ::core::hint::black_box(__kw_acc.rotate_right(5) ^ __kw_sb);
                __kw_state = #st_exec;
            },
        ),
        (
            s_decoy_4,
            quote! {
                __kw_acc = (__kw_acc.wrapping_mul(#c_noise_3 as u64) ^ __kw_sa).rotate_left(19);
                __kw_state = #st_d5;
            },
        ),
        (
            s_decoy_5,
            quote! {
                __kw_acc = __kw_acc.wrapping_add(#c_noise_1 as u64) ^ __kw_cur.rotate_right(13);
                __kw_state = #st_d3;
            },
        ),
    ];

    rng.shuffle(&mut arms);

    let mut dispatch_chain = quote! {
        {
            __kw_state = #st_d1;
        }
    };
    for (state_val, body) in arms.into_iter().rev() {
        dispatch_chain = quote! {
            if __kw_cur == (#state_val as u64) {
                #body
            } else #dispatch_chain
        };
    }

    let expanded = quote! {
        #(#attrs)*
        #vis #sig {
            #init_exec
            let __kw_marker: u8 = 0;
            let __kw_stack_ent: u64 = (&__kw_marker as *const u8) as usize as u64;
            let __kw_sa: u64 = unsafe { ::core::ptr::read_volatile(&(#k_salt_a as u64)) };
            let __kw_sb: u64 = unsafe { ::core::ptr::read_volatile(&(#k_salt_b as u64)) };
            let __kw_sc: u64 = unsafe { ::core::ptr::read_volatile(&(#k_salt_c as u64)) };
            let __kw_mask: u64 = ::core::hint::black_box((__kw_stack_ent.rotate_left(#mask_rot) ^ __kw_sa ^ __kw_sb.rotate_right(7) ^ __kw_sc) | 1);
            let mut __kw_state: u64 = #st_init;
            let mut __kw_acc: u64 = ::core::hint::black_box((#c_noise_1 as u64) ^ __kw_sc);
            let mut __kw_out = ::core::option::Option::None;

            loop {
                let __kw_cur: u64 = #decode_state;
                #dispatch_chain
            }
        }
    };

    TokenStream::from(expanded)
}
