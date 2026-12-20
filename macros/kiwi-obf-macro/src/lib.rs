use proc_macro::TokenStream;
use quote::quote;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::time::{SystemTime, UNIX_EPOCH};
use syn::{parse_macro_input, ItemFn};

struct SplitMix64(u64);

impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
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
}

fn fn_seed(fn_name: &str) -> u64 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0xA11C_E551_CAFE_BABE);
    let mut h = RandomState::new().build_hasher();
    h.write(fn_name.as_bytes());
    h.write_u64(nanos);
    h.write_u32(std::process::id());
    h.finish() ^ nanos.rotate_left(19)
}

#[proc_macro_attribute]
pub fn kiwi_obf(_attr: TokenStream, item: TokenStream) -> TokenStream {
    let input = parse_macro_input!(item as ItemFn);

    let attrs = &input.attrs;
    let vis = &input.vis;
    let sig = &input.sig;
    let orig_block = &input.block;

    let mut rng = SplitMix64(fn_seed(&sig.ident.to_string()));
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

    let expanded = quote! {
        #(#attrs)*
        #vis #sig {
            #init_exec
            let __kw_marker: u8 = 0;
            let __kw_stack_ent: u64 = (&__kw_marker as *const u8) as usize as u64;
            let __kw_sa: u64 = unsafe { ::core::ptr::read_volatile(&(#k_salt_a as u64)) };
            let __kw_sb: u64 = unsafe { ::core::ptr::read_volatile(&(#k_salt_b as u64)) };
            let __kw_sc: u64 = unsafe { ::core::ptr::read_volatile(&(#k_salt_c as u64)) };
            let __kw_mask: u64 = ::core::hint::black_box((__kw_stack_ent.rotate_left(13) ^ __kw_sa ^ __kw_sb.rotate_right(7) ^ __kw_sc) | 1);
            let mut __kw_state: u64 = (#s_init as u64) ^ __kw_mask;
            let mut __kw_acc: u64 = ::core::hint::black_box((#c_noise_1 as u64) ^ __kw_sc);
            let mut __kw_out = ::core::option::Option::None;

            loop {
                let __kw_cur: u64 = ::core::hint::black_box(__kw_state ^ __kw_mask);
                if __kw_cur == (#s_done as u64) {
                    if let ::core::option::Option::Some(__v) = __kw_out.take() {
                        ::core::hint::black_box(__kw_acc);
                        return __v;
                    }
                    __kw_state = (#s_exec as u64) ^ __kw_mask;
                } else if __kw_cur == (#s_decoy_4 as u64) {
                    __kw_acc = (__kw_acc.wrapping_mul(#c_noise_3 as u64) ^ __kw_sa).rotate_left(19);
                    __kw_state = (#s_decoy_5 as u64) ^ __kw_mask;
                } else if __kw_cur == (#s_post_a as u64) {
                    let __p = ::core::hint::black_box(__kw_acc ^ __kw_sc);
                    let __q = __p.rotate_left(11);
                    let __ok = ((__p.wrapping_mul(__p) & 7) != (__q.wrapping_mul(__q).wrapping_mul(7).wrapping_sub(1) & 7));
                    if ::core::hint::black_box(__ok) {
                        __kw_acc = (__kw_acc | __kw_sb).wrapping_sub(__kw_acc & __kw_sb);
                        __kw_state = (#s_post_b as u64) ^ __kw_mask;
                    } else {
                        __kw_state = (#s_decoy_4 as u64) ^ __kw_mask;
                    }
                } else if __kw_cur == (#s_decoy_2 as u64) {
                    __kw_acc = __kw_acc.wrapping_mul(#c_noise_2 as u64).rotate_left(11) ^ __kw_cur;
                    __kw_state = (#s_decoy_3 as u64) ^ __kw_mask;
                } else if __kw_cur == (#s_init as u64) {
                    let __v = ::core::hint::black_box(__kw_acc ^ __kw_cur);
                    let __y = __v.rotate_left(17);
                    let __pred = ((__v.wrapping_mul(__v.wrapping_add(1)) & 1) == 0)
                        && ((__v.wrapping_mul(__v) & 7) != (__y.wrapping_mul(__y).wrapping_mul(7).wrapping_sub(1) & 7));
                    if ::core::hint::black_box(__pred) {
                        __kw_acc = __kw_acc.wrapping_add(0x9E37_79B9_7F4A_7C15u64);
                        __kw_state = (#s_pre_a as u64) ^ __kw_mask;
                    } else {
                        __kw_state = (#s_decoy_1 as u64) ^ __kw_mask;
                    }
                } else if __kw_cur == (#s_decoy_1 as u64) {
                    __kw_acc = (__kw_acc ^ (#c_noise_1 as u64)).wrapping_add((__kw_acc & (#c_noise_2 as u64)) << 1);
                    __kw_state = (#s_decoy_2 as u64) ^ __kw_mask;
                } else if __kw_cur == (#s_pre_b as u64) {
                    let __z = ::core::hint::black_box(__kw_acc.wrapping_mul(5) ^ __kw_sa);
                    if ::core::hint::black_box((__z.wrapping_mul(__z.wrapping_add(1)) & 1) == 0) {
                        __kw_state = (#s_exec as u64) ^ __kw_mask;
                    } else {
                        __kw_state = (#s_decoy_4 as u64) ^ __kw_mask;
                    }
                } else if __kw_cur == (#s_post_b as u64) {
                    let __v2 = ::core::hint::black_box(__kw_acc.wrapping_mul(3) ^ __kw_sa);
                    if ::core::hint::black_box((__v2.wrapping_mul(__v2.wrapping_add(1)) & 1) == 0) {
                        __kw_state = (#s_done as u64) ^ __kw_mask;
                    } else {
                        __kw_state = (#s_decoy_3 as u64) ^ __kw_mask;
                    }
                } else if __kw_cur == (#s_pre_a as u64) {
                    let __w = ::core::hint::black_box(__kw_acc ^ __kw_sb);
                    let __lhs = __w.wrapping_mul(__w) & 7;
                    let __rhs = __w.rotate_left(9).wrapping_mul(__w.rotate_left(9)).wrapping_mul(7).wrapping_sub(1) & 7;
                    if ::core::hint::black_box(__lhs != __rhs) {
                        __kw_state = (#s_pre_b as u64) ^ __kw_mask;
                    } else {
                        __kw_state = (#s_decoy_2 as u64) ^ __kw_mask;
                    }
                } else if __kw_cur == (#s_decoy_5 as u64) {
                    __kw_acc = (__kw_acc.wrapping_add(#c_noise_1 as u64)) ^ __kw_cur.rotate_right(13);
                    __kw_state = (#s_decoy_3 as u64) ^ __kw_mask;
                } else if __kw_cur == (#s_decoy_3 as u64) {
                    __kw_acc = ::core::hint::black_box(__kw_acc.rotate_right(5) ^ __kw_sb);
                    __kw_state = (#s_exec as u64) ^ __kw_mask;
                } else if __kw_cur == (#s_exec as u64) {
                    #run_exec
                    __kw_acc = __kw_acc.wrapping_add(1);
                    __kw_state = (#s_post_a as u64) ^ __kw_mask;
                } else {
                    __kw_state = (#s_decoy_1 as u64) ^ __kw_mask;
                }
            }
        }
    };

    TokenStream::from(expanded)
}
