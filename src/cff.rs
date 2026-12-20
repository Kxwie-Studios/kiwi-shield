use crate::shield_gen::SHIELD_CFF_SALT;

#[inline(always)]
pub fn opaque_always_true(x: u64) -> bool {
    let v = core::hint::black_box(x ^ SHIELD_CFF_SALT);
    let even_prod = (v.wrapping_mul(v.wrapping_add(1)) & 1) == 0;
    let lhs = v.wrapping_mul(v) & 7;
    let y = v.rotate_left(13);
    let rhs = y.wrapping_mul(y).wrapping_mul(7).wrapping_sub(1) & 7;
    core::hint::black_box(even_prod && (lhs != rhs))
}

#[inline(always)]
pub fn runtime_cff_mask() -> u64 {
    let local_marker = 0u8;
    let stack_ent = (&local_marker as *const u8) as usize as u64;
    core::hint::black_box((stack_ent.rotate_left(17) ^ SHIELD_CFF_SALT) | 1)
}

#[inline(always)]
pub const fn cff_state_id(seed: u64, idx: u64) -> u64 {
    let mut z = seed
        .wrapping_add(SHIELD_CFF_SALT)
        .wrapping_add(idx.wrapping_mul(0x9E37_79B9_7F4A_7C15));
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[macro_export]
macro_rules! cff_flatten {
    (
        seed: $seed:expr,
        $( $idx:literal => $body:block ),+ $(,)?
    ) => {{
        let __cff_mask: u64 = $crate::cff::runtime_cff_mask();
        let __cff_done: u64 = $crate::cff::cff_state_id($seed, 0xFFFF_u64);
        let __cff_decoy_a: u64 = $crate::cff::cff_state_id($seed, 0xDEAD_1_u64);
        let __cff_decoy_b: u64 = $crate::cff::cff_state_id($seed, 0xDEAD_2_u64);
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
                        __cff_state = $crate::cff::cff_state_id($seed, ($idx as u64) + 1u64) ^ __cff_mask;
                    } else {
                        __cff_state = __cff_decoy_a ^ __cff_mask;
                    }
                    continue;
                }
            )+
            if __cur == __cff_decoy_a {
                __cff_step_acc = __cff_step_acc.rotate_left(7) ^ 0xA5A5_1337;
                __cff_state = __cff_decoy_b ^ __cff_mask;
                continue;
            }
            if __cur == __cff_decoy_b {
                __cff_step_acc = __cff_step_acc.wrapping_mul(31);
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
