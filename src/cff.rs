use crate::shield_gen::{
    CFF_MASK_ROT, CFF_MUL_A, CFF_MUL_B, CFF_NOISE_MUL, CFF_PRED_VARIANT, CFF_WEYL, SHIELD_CFF_SALT,
};

#[inline(always)]
pub fn opaque_always_true(x: u64) -> bool {
    let v = core::hint::black_box(x ^ SHIELD_CFF_SALT);
    let ok = match CFF_PRED_VARIANT {
        0 => {
            let even_prod = (v.wrapping_mul(v.wrapping_add(1)) & 1) == 0;
            let lhs = v.wrapping_mul(v) & 7;
            let y = v.rotate_left(13);
            let rhs = y.wrapping_mul(y).wrapping_mul(7).wrapping_sub(1) & 7;
            let quad4 = v
                .wrapping_mul(v.wrapping_add(1))
                .wrapping_mul(v.wrapping_add(2))
                .wrapping_mul(v.wrapping_add(3));
            even_prod && (lhs != rhs) && ((quad4 & 7) == 0)
        }
        1 => {
            let odd = v | 1;
            let sq_ok = (odd.wrapping_mul(odd) & 7) == 1;
            let quad = v
                .wrapping_mul(v.wrapping_add(1))
                .wrapping_mul(v.wrapping_add(2))
                .wrapping_mul(v.wrapping_add(3));
            sq_ok && ((quad & 7) == 0)
        }
        2 => {
            let odd_poly = (v.wrapping_mul(v).wrapping_add(v).wrapping_add(1) & 1) == 1;
            let sq4 = v.wrapping_mul(v) & 3;
            let mba_eq = ((v ^ (v.rotate_left(5)))
                .wrapping_add(2u64.wrapping_mul(v & (v.rotate_left(5)))))
                == v.wrapping_add(v.rotate_left(5));
            odd_poly && sq4 != 2 && sq4 != 3 && mba_eq
        }
        _ => {
            let lhs = v.wrapping_mul(v) & 7;
            let y = v.rotate_right(19);
            let rhs = y.wrapping_mul(y).wrapping_mul(7).wrapping_sub(1) & 7;
            let odd = v | 1;
            (lhs != rhs) && ((odd.wrapping_mul(odd) & 7) == 1)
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
