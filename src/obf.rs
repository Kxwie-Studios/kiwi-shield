use zeroize::Zeroizing;

#[inline(always)]
pub const fn mix_step(state: u64, idx: usize, prev_cipher: u8) -> (u64, u8) {
    let mut z = state
        .wrapping_add((idx as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15))
        ^ ((prev_cipher as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9));
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    let next = z ^ (z >> 31);
    (next, (next & 0xFF) as u8)
}

#[inline(always)]
pub const fn encrypt_cbc_rot<const N: usize>(input: &[u8], seed: u64, rot: u32) -> [u8; N] {
    let mut out = [0u8; N];
    let mut state = seed;
    let mut prev = ((seed >> 8) & 0xFF) as u8;
    let mut i = 0;
    while i < N {
        let (next_state, k) = mix_step(state, i, prev);
        state = next_state;
        let c = input[i].rotate_left(rot) ^ k;
        out[i] = c;
        prev = c;
        i += 1;
    }
    out
}

#[inline(always)]
pub fn inline_decrypt_fixed<const N: usize>(
    cipher: &[u8; N],
    seed_a: u64,
    seed_b: u64,
    rot: u32,
) -> Zeroizing<[u8; N]> {
    let sa = unsafe { core::ptr::read_volatile(&seed_a) };
    let sb = unsafe { core::ptr::read_volatile(&seed_b) };
    let mut state = core::hint::black_box(sa ^ sb);
    let mut prev = ((state >> 8) & 0xFF) as u8;
    let mut out = Zeroizing::new([0u8; N]);
    let mut i = 0;
    while i < N {
        let c = unsafe { core::ptr::read_volatile(&cipher[i]) };
        let (next_state, k) = mix_step(state, i, prev);
        state = core::hint::black_box(next_state);
        out[i] = (c ^ k).rotate_right(rot);
        prev = c;
        i += 1;
    }
    out
}

#[inline(always)]
pub fn inline_bytes_to_zeroizing_str<const N: usize>(buf: Zeroizing<[u8; N]>) -> Zeroizing<String> {
    let s = String::from_utf8(buf.as_slice().to_vec()).unwrap_or_default();
    Zeroizing::new(s)
}

pub const fn fnv1a_64(s: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut i = 0;
    while i < s.len() {
        h ^= s[i] as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
        i += 1;
    }
    h
}

#[macro_export]
macro_rules! obf_str {
    ($lit:literal) => {{
        const RAW: &[u8] = $lit.as_bytes();
        const LEN: usize = RAW.len();
        const LOC_HASH: u64 =
            $crate::obf::fnv1a_64(concat!(file!(), ":", line!(), ":", column!()).as_bytes());
        const SEED: u64 =
            LOC_HASH ^ $crate::shield_gen::SHIELD_BUILD_SALT ^ 0xD1B5_4A32_D192_ED03;
        const SEED_A: u64 = SEED ^ (LOC_HASH.rotate_left(19) | 0xA5A5_0001_5A5A_0001);
        const SEED_B: u64 = SEED ^ SEED_A;
        const ROT: u32 = (((SEED >> 16) as u32) % 7) + 1;
        const ENC: [u8; LEN] = $crate::obf::encrypt_cbc_rot::<LEN>(RAW, SEED, ROT);
        let plain = $crate::obf::inline_decrypt_fixed::<LEN>(&ENC, SEED_A, SEED_B, ROT);
        $crate::obf::inline_bytes_to_zeroizing_str::<LEN>(plain)
    }};
}

#[macro_export]
macro_rules! obf_bytes {
    ($arr:expr) => {{
        const RAW: &[u8] = &$arr;
        const LEN: usize = RAW.len();
        const LOC_HASH: u64 =
            $crate::obf::fnv1a_64(concat!(file!(), ":", line!(), ":", column!()).as_bytes());
        const SEED: u64 =
            LOC_HASH ^ $crate::shield_gen::SHIELD_BUILD_SALT ^ 0x7A91_44CC_E31B_9055;
        const SEED_A: u64 = SEED ^ (LOC_HASH.rotate_left(29) | 0x3C3C_0001_C3C3_0001);
        const SEED_B: u64 = SEED ^ SEED_A;
        const ROT: u32 = (((SEED >> 24) as u32) % 7) + 1;
        const ENC: [u8; LEN] = $crate::obf::encrypt_cbc_rot::<LEN>(RAW, SEED, ROT);
        $crate::obf::inline_decrypt_fixed::<LEN>(&ENC, SEED_A, SEED_B, ROT)
    }};
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn obf_str_and_bytes_inline_polymorphic_roundtrip() {
        const RAW: &[u8] = b"https://api.example.com";
        const ENC: [u8; 23] = encrypt_cbc_rot::<23>(RAW, 0x1234_5678_9ABC_DEF0, 3);
        assert_ne!(&ENC[..], RAW);
        let dec =
            inline_decrypt_fixed::<23>(&ENC, 0x1234_5678_0000_0000, 0x0000_0000_9ABC_DEF0, 3);
        assert_eq!(&*dec, RAW);

        let s = crate::obf_str!("https://api.example.com");
        assert_eq!(s.as_str(), "https://api.example.com");

        let key = crate::obf_bytes!([1u8, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(&*key, &[1, 2, 3, 4, 5, 6, 7, 8]);
    }
}
