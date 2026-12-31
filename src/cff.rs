use crate::shield_gen::{
    CFF_MASK_ROT, CFF_MUL_A, CFF_MUL_B, CFF_NIB_MA, CFF_NIB_MB, CFF_NOISE_MUL, CFF_PA0, CFF_PA1,
    CFF_PA2, CFF_PA3, CFF_PB0, CFF_PB1, CFF_PB2, CFF_PB3, CFF_PRED_VARIANT, CFF_SBOX_A, CFF_SBOX_B,
    CFF_WEYL, SHIELD_CFF_SALT,
};

#[inline(always)]
fn eval_poly_a(z: u64) -> u64 {
    core::hint::black_box(CFF_PA0.wrapping_add(z.wrapping_mul(
        CFF_PA1.wrapping_add(z.wrapping_mul(CFF_PA2.wrapping_add(z.wrapping_mul(CFF_PA3)))),
    )))
}

#[inline(always)]
fn eval_poly_b(z: u64) -> u64 {
    let z2 = core::hint::black_box(z.wrapping_mul(z));
    let z3 = core::hint::black_box(z2.wrapping_mul(z));
    core::hint::black_box(
        CFF_PB0
            .wrapping_add(CFF_PB1.wrapping_mul(z))
            .wrapping_add(CFF_PB2.wrapping_mul(z2))
            .wrapping_add(CFF_PB3.wrapping_mul(z3)),
    )
}

#[inline(always)]
fn bij_feistel(z: u64, m1: u64, m2: u64) -> u64 {
    let mut w = z.wrapping_mul(m1 | 1).wrapping_add(CFF_WEYL);
    w ^= w >> 23;
    let mut lo = w as u32;
    let mut hi = (w >> 32) as u32;
    lo ^= hi
        .wrapping_mul((m1 as u32) | 1)
        .rotate_left(11)
        .wrapping_add(hi >> 9);
    hi ^= lo
        .wrapping_mul((m2 as u32) | 1)
        .rotate_left(17)
        .wrapping_add(lo >> 13);
    lo ^= hi
        .wrapping_mul(((m1 ^ m2) as u32) | 1)
        .rotate_left(7)
        .wrapping_add(hi >> 11);
    ((lo as u64) | ((hi as u64) << 32)).wrapping_mul(m2 | 1)
}

#[inline(always)]
pub fn opaque_always_true(x: u64) -> bool {
    let v = core::hint::black_box(x ^ SHIELD_CFF_SALT);
    let ok = match CFF_PRED_VARIANT {
        0 => {
            let pa = eval_poly_a(v);
            let pb = eval_poly_b(v);
            bij_feistel(pa, CFF_MUL_A, CFF_MUL_B) != bij_feistel(pb, CFF_MUL_A, CFF_MUL_B)
        }
        1 => {
            let p = eval_poly_a(v);
            let mut lhs = 0u64;
            let mut rhs = 0u64;
            let mut n = 0u32;
            while n < 16 {
                let nib = ((p >> (n * 4)) & 0x0F) as usize;
                let va = (core::hint::black_box(CFF_SBOX_A[nib]) ^ CFF_NIB_MA) as u64;
                let vb = (core::hint::black_box(CFF_SBOX_B[nib]) ^ CFF_NIB_MB) as u64;
                lhs |= va << (n * 4);
                rhs |= vb << (n * 4);
                n += 1;
            }
            (lhs ^ CFF_WEYL).wrapping_mul(CFF_MUL_A) != (rhs ^ CFF_WEYL).wrapping_mul(CFF_MUL_A)
        }
        2 => {
            let pa = eval_poly_a(v);
            let pb = eval_poly_b(v);
            let fa = (pa ^ (pa >> 27))
                .wrapping_mul(CFF_NOISE_MUL | 1)
                .rotate_left(19);
            let fb = (pb ^ (pb >> 27))
                .wrapping_mul(CFF_NOISE_MUL | 1)
                .rotate_left(19);
            fa != fb
        }
        _ => {
            let w = bij_feistel(v, CFF_NOISE_MUL, CFF_MUL_A);
            let pa = eval_poly_a(w);
            let pb = eval_poly_b(w);
            bij_feistel(pa, CFF_MUL_B, CFF_NOISE_MUL) != bij_feistel(pb, CFF_MUL_B, CFF_NOISE_MUL)
        }
    };
    core::hint::black_box(ok)
}

#[inline(always)]
pub fn runtime_cff_mask() -> u64 {
    let local_marker = 0u8;
    let stack_ent = core::hint::black_box(&local_marker as *const u8) as usize as u64;
    core::hint::black_box((stack_ent.rotate_left(CFF_MASK_ROT) ^ SHIELD_CFF_SALT) | 1)
}

#[inline(always)]
pub fn evolve_cff_mask(mask: u64, step_acc: u64) -> u64 {
    let mixed = mask
        .rotate_left(7)
        .wrapping_add(step_acc.wrapping_mul(CFF_NOISE_MUL))
        ^ CFF_WEYL;
    core::hint::black_box(mixed | 1)
}

#[inline(always)]
pub const fn cff_state_id(seed: u64, idx: u64) -> u64 {
    let mut z = seed
        .wrapping_add(SHIELD_CFF_SALT)
        .wrapping_add(idx.wrapping_mul(CFF_WEYL));
    z = (z ^ (z >> 30)).wrapping_mul(CFF_MUL_A);
    z = (z ^ (z >> 27)).wrapping_mul(CFF_MUL_B);
    z ^ (z >> 31)
}

#[macro_export]
macro_rules! cff_flatten {
    (
        seed: $seed:expr,
        $( $idx:literal => $body:block ),+ $(,)?
    ) => {{
        let mut __cff_mask: u64 = $crate::cff::runtime_cff_mask();
        let __cff_done: u64 = $crate::cff::cff_state_id($seed, $crate::shield_gen::CFF_DONE_IDX);
        let __cff_decoy_a: u64 = $crate::cff::cff_state_id($seed, $crate::shield_gen::CFF_DECOY_A_IDX);
        let __cff_decoy_b: u64 = $crate::cff::cff_state_id($seed, $crate::shield_gen::CFF_DECOY_B_IDX);
        let mut __cff_state: u64 = $crate::cff::cff_state_id($seed, 0u64) ^ __cff_mask;
        let mut __cff_step_acc: u64 = 0u64;

        loop {
            let __cur = core::hint::black_box(__cff_state ^ __cff_mask);
            if __cur == __cff_done {
                break;
            }
            $(
                if __cur == $crate::cff::cff_state_id($seed, $idx as u64) {
                    if $crate::cff::opaque_always_true(__cur ^ __cff_step_acc) {
                        $body
                        __cff_step_acc = __cff_step_acc.wrapping_add(1);
                        __cff_mask = $crate::cff::evolve_cff_mask(__cff_mask, __cff_step_acc);
                        __cff_state = $crate::cff::cff_state_id($seed, ($idx as u64) + 1u64) ^ __cff_mask;
                    } else {
                        __cff_state = __cff_decoy_a ^ __cff_mask;
                    }
                    continue;
                }
            )+
            if __cur == __cff_decoy_a {
                __cff_step_acc = __cff_step_acc.rotate_left(7) ^ $crate::shield_gen::CFF_NOISE_XOR;
                __cff_mask = $crate::cff::evolve_cff_mask(__cff_mask, __cff_step_acc);
                __cff_state = __cff_decoy_b ^ __cff_mask;
                continue;
            }
            if __cur == __cff_decoy_b {
                __cff_step_acc = __cff_step_acc.wrapping_mul($crate::shield_gen::CFF_NOISE_MUL);
                __cff_state = __cff_done ^ __cff_mask;
                continue;
            }
            __cff_state = __cff_done ^ __cff_mask;
        }
        core::hint::black_box(__cff_step_acc);
    }};
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opaque_predicates_and_cff_flatten_execute_exact_order() {
        for sample in [0u64, 1, 7, 42, u64::MAX, 0xDEAD_BEEF_CAFE_BABE] {
            assert!(opaque_always_true(sample));
        }

        let mut trace = Vec::new();
        crate::cff_flatten!(
            seed: 0x1337_C0DE_55AA_9911,
            0 => { trace.push(10); },
            1 => { trace.push(20); },
            2 => { trace.push(30); },
            3 => { trace.push(40); },
        );
        assert_eq!(trace, vec![10, 20, 30, 40]);
    }
}
