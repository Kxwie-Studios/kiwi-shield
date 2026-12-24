use crate::shield_gen::{
    OBF_FB_MUL, OBF_LOC_INIT, OBF_LOC_PRIME, OBF_MUL_A, OBF_MUL_B, OBF_SHIFT_A, OBF_SHIFT_B,
    OBF_SHIFT_C, OBF_VARIANT, OBF_WEYL,
};
use zeroize::Zeroizing;

#[inline(always)]
pub const fn mix_step(state: u64, idx: usize, prev_cipher: u8) -> (u64, u8) {
    let idx_term = (idx as u64).wrapping_mul(OBF_WEYL);
    let fb_term = (prev_cipher as u64).wrapping_mul(OBF_FB_MUL);
    let mut z = match OBF_VARIANT {
        0 => state.wrapping_add(idx_term) ^ fb_term,
        1 => (state ^ idx_term).wrapping_add(fb_term),
        _ => state.wrapping_add(fb_term).rotate_left(13) ^ idx_term,
    };
    z = (z ^ (z >> OBF_SHIFT_A)).wrapping_mul(OBF_MUL_A);
    z = (z ^ (z >> OBF_SHIFT_B)).wrapping_mul(OBF_MUL_B);
    let next = z ^ (z >> OBF_SHIFT_C);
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
        let c = input[i].rotate_left(rot).wrapping_add(k) ^ (prev.rotate_left(3));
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
    seed_c: u64,
    seed_rot: u32,
    rot: u32,
) -> Zeroizing<[u8; N]> {
    let sa = core::hint::black_box(seed_a);
    let sb = core::hint::black_box(seed_b);
    let sc = core::hint::black_box(seed_c);
    let mut state = core::hint::black_box((sa.wrapping_add(sb)).rotate_right(seed_rot) ^ sc);
    let mut prev = ((state >> 8) & 0xFF) as u8;
    let mut out = Zeroizing::new([0u8; N]);
    let mut i = 0;
    while i < N {
        let c = core::hint::black_box(cipher[i]);
        let (next_state, k) = mix_step(state, i, prev);
        state = core::hint::black_box(next_state);
        out[i] = (c ^ prev.rotate_left(3)).wrapping_sub(k).rotate_right(rot);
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

pub const fn location_hash(s: &[u8]) -> u64 {
    let mut h: u64 = OBF_LOC_INIT;
    let mut i = 0;
    while i < s.len() {
        h ^= s[i] as u64;
        h = h.wrapping_mul(OBF_LOC_PRIME);
        i += 1;
    }
    h
}

/// Mixes source location with content length & content digest so two `obf_str!` / `obf_bytes!`
/// expansions on the same line or inside the same macro never share a keystream.
pub const fn site_and_content_hash(loc: &[u8], content: &[u8]) -> u64 {
    let mut h = location_hash(loc) ^ ((content.len() as u64).wrapping_mul(OBF_WEYL));
    let mut i = 0;
    while i < content.len() {
        h ^= (content[i] as u64).wrapping_add((i as u64).wrapping_mul(0x9E37_79B9));
        h = h.wrapping_mul(OBF_LOC_PRIME).rotate_left(7);
        i += 1;
    }
    h ^ (h >> 29)
}

#[macro_export]
macro_rules! obf_str {
    ($lit:literal) => {{
        const RAW: &[u8] = $lit.as_bytes();
        const LEN: usize = RAW.len();
        const LOC_HASH: u64 = $crate::obf::site_and_content_hash(
            concat!(file!(), ":", line!(), ":", column!()).as_bytes(),
            RAW,
        );
        const SEED: u64 = LOC_HASH
            ^ $crate::shield_gen::SHIELD_BUILD_SALT
            ^ $crate::shield_gen::OBF_STR_DOMAIN;
        const SEED_ROT: u32 = (((LOC_HASH >> 5) as u32) % 53) + 5;
        const SEED_C: u64 = LOC_HASH.rotate_left(19) ^ $crate::shield_gen::OBF_WEYL;
        const SEED_B: u64 = LOC_HASH.rotate_right(11) ^ $crate::shield_gen::OBF_MUL_A;
        const SEED_A: u64 = (SEED ^ SEED_C).rotate_left(SEED_ROT).wrapping_sub(SEED_B);
        const ROT: u32 = (((SEED >> 16) as u32) % 7) + 1;
        const ENC: [u8; LEN] = $crate::obf::encrypt_cbc_rot::<LEN>(RAW, SEED, ROT);
        let plain =
            $crate::obf::inline_decrypt_fixed::<LEN>(&ENC, SEED_A, SEED_B, SEED_C, SEED_ROT, ROT);
        $crate::obf::inline_bytes_to_zeroizing_str::<LEN>(plain)
    }};
}

#[macro_export]
macro_rules! obf_bytes {
    ($arr:expr) => {{
        const RAW: &[u8] = &$arr;
        const LEN: usize = RAW.len();
        const LOC_HASH: u64 = $crate::obf::site_and_content_hash(
            concat!(file!(), ":", line!(), ":", column!()).as_bytes(),
            RAW,
        );
        const SEED: u64 = LOC_HASH
            ^ $crate::shield_gen::SHIELD_BUILD_SALT
            ^ $crate::shield_gen::OBF_BYTES_DOMAIN;
        const SEED_ROT: u32 = (((LOC_HASH >> 7) as u32) % 53) + 5;
        const SEED_C: u64 = LOC_HASH.rotate_left(29) ^ $crate::shield_gen::OBF_WEYL;
        const SEED_B: u64 = LOC_HASH.rotate_right(17) ^ $crate::shield_gen::OBF_MUL_B;
        const SEED_A: u64 = (SEED ^ SEED_C).rotate_left(SEED_ROT).wrapping_sub(SEED_B);
        const ROT: u32 = (((SEED >> 24) as u32) % 7) + 1;
        const ENC: [u8; LEN] = $crate::obf::encrypt_cbc_rot::<LEN>(RAW, SEED, ROT);
        $crate::obf::inline_decrypt_fixed::<LEN>(&ENC, SEED_A, SEED_B, SEED_C, SEED_ROT, ROT)
    }};
}

#[macro_export]
macro_rules! obf_wstr {
    ($lit:literal) => {{
        ::zeroize::Zeroizing::new(::kiwi_obf_macro::obf_wstr!($lit))
    }};
}

#[macro_export]
macro_rules! obf_cstr {
    ($lit:literal) => {{
        ::zeroize::Zeroizing::new(::kiwi_obf_macro::obf_cstr!($lit))
    }};
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn obf_str_and_bytes_inline_polymorphic_roundtrip() {
        const RAW: &[u8] = b"https://api.example.com";
        const SEED: u64 = 0x1234_5678_9ABC_DEF0;
        const SEED_ROT: u32 = 17;
        const SEED_C: u64 = 0x55AA_33CC_1122_7788;
        const SEED_B: u64 = 0x9988_7766_5544_3322;
        const SEED_A: u64 = (SEED ^ SEED_C).rotate_left(SEED_ROT).wrapping_sub(SEED_B);
        const ENC: [u8; 23] = encrypt_cbc_rot::<23>(RAW, SEED, 3);
        assert_ne!(&ENC[..], RAW);
        let dec = inline_decrypt_fixed::<23>(&ENC, SEED_A, SEED_B, SEED_C, SEED_ROT, 3);
        assert_eq!(&*dec, RAW);

        let s = crate::obf_str!("https://api.example.com");
        assert_eq!(s.as_str(), "https://api.example.com");

        let key = crate::obf_bytes!([1u8, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(&*key, &[1, 2, 3, 4, 5, 6, 7, 8]);

        // Distinct content on same site hash yields distinct seeds
        assert_ne!(
            site_and_content_hash(b"same:1:1", b"alpha"),
            site_and_content_hash(b"same:1:1", b"bravo")
        );
    }
}
