use crate::shield_gen::{
    OBF_FB_MUL, OBF_INV_SBOX_S0, OBF_INV_SBOX_S1, OBF_LOC_INIT, OBF_LOC_PRIME, OBF_MUL_A,
    OBF_MUL_B, OBF_SBOX, OBF_SBOX_IDX_MASK, OBF_SHIFT_A, OBF_SHIFT_B, OBF_SHIFT_C, OBF_VARIANT,
    OBF_WEYL, SHIELD_BUILD_SALT,
};
use core::fmt;
use core::ops::Deref;
use zeroize::Zeroizing;

pub struct ObfStr<const N: usize>(Zeroizing<[u8; N]>);

impl<const N: usize> ObfStr<N> {
    #[inline(always)]
    pub fn from_utf8_bytes(buf: Zeroizing<[u8; N]>) -> Self {
        Self(buf)
    }

    #[inline(always)]
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(self.0.as_slice()).unwrap_or("")
    }

    #[inline(always)]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl<const N: usize> Deref for ObfStr<N> {
    type Target = str;

    #[inline(always)]
    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl<const N: usize> AsRef<str> for ObfStr<N> {
    #[inline(always)]
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl<const N: usize> AsRef<[u8]> for ObfStr<N> {
    #[inline(always)]
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl<const N: usize> fmt::Display for ObfStr<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl<const N: usize> fmt::Debug for ObfStr<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl<const N: usize> PartialEq<str> for ObfStr<N> {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl<const N: usize> PartialEq<&str> for ObfStr<N> {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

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
const fn poly_state_step<const FAMILY: u8>(state: u64, idx: usize, prev: u8) -> u64 {
    let idx_term =
        (idx as u64).wrapping_mul(OBF_WEYL ^ ((FAMILY as u64).wrapping_mul(SHIELD_BUILD_SALT | 1)));
    let fb_term = (prev as u64).wrapping_mul(OBF_FB_MUL);
    let mut z = match FAMILY {
        0 => (state ^ idx_term).rotate_left(11).wrapping_add(fb_term),
        1 => state.wrapping_add(idx_term) ^ fb_term.rotate_left(7),
        2 => state.wrapping_add(fb_term).rotate_right(17) ^ idx_term,
        _ => (state.wrapping_mul(OBF_MUL_A) ^ idx_term).wrapping_add(fb_term),
    };
    z = (z ^ (z >> OBF_SHIFT_A)).wrapping_mul(OBF_MUL_A);
    z = (z ^ (z >> OBF_SHIFT_B)).wrapping_mul(OBF_MUL_B);
    z ^ (z >> OBF_SHIFT_C)
}

#[inline(always)]
const fn feistel4_f(r: u8, rk: u8) -> u8 {
    let x = (r ^ rk).wrapping_mul(0x0D).wrapping_add(rk >> 1);
    (x ^ (x >> 3)) & 0x0F
}

#[inline(always)]
const fn feistel4_enc(plain: u8, ks: u64) -> u8 {
    let mut l = (plain >> 4) & 0x0F;
    let mut r = plain & 0x0F;
    let mut rd = 0u32;
    while rd < 4 {
        let rk = ((ks >> (rd * 8)) & 0x0F) as u8;
        let nl = r;
        let nr = l ^ feistel4_f(r, rk);
        l = nl;
        r = nr;
        rd += 1;
    }
    (l << 4) | (r & 0x0F)
}

#[inline(always)]
fn feistel4_dec(cipher: u8, ks: u64) -> u8 {
    let mut l = (cipher >> 4) & 0x0F;
    let mut r = cipher & 0x0F;
    let mut rd = 4u32;
    while rd > 0 {
        rd -= 1;
        let rk = ((ks >> (rd * 8)) & 0x0F) as u8;
        let pl = r ^ feistel4_f(l, rk);
        r = l;
        l = pl;
    }
    (l << 4) | (r & 0x0F)
}

#[inline(always)]
fn mod_inv_u8(a: u8) -> u8 {
    let odd = a | 1;
    let mut inv = odd;
    inv = inv.wrapping_mul(2u8.wrapping_sub(odd.wrapping_mul(inv)));
    inv = inv.wrapping_mul(2u8.wrapping_sub(odd.wrapping_mul(inv)));
    inv.wrapping_mul(2u8.wrapping_sub(odd.wrapping_mul(inv)))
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
const fn gcd_u32(mut a: u32, mut b: u32) -> u32 {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a
}

#[inline(always)]
const fn perm_step(n: usize, seed: u64) -> usize {
    if n <= 2 {
        return 1;
    }
    let n32 = n as u32;
    let mut cand = (((seed >> 28) as u32) % (n32 - 1)) + 1;
    while gcd_u32(cand, n32) != 1 {
        cand += 1;
        if cand >= n32 {
            cand = 1;
        }
    }
    cand as usize
}

#[inline(always)]
fn inv_sbox_lookup(idx: u8) -> u8 {
    let slot = (idx ^ OBF_SBOX_IDX_MASK) as usize;
    let s0 = core::hint::black_box(OBF_INV_SBOX_S0[slot]);
    let s1 = core::hint::black_box(OBF_INV_SBOX_S1[slot]);
    core::hint::black_box(s0 ^ s1)
}

#[inline(always)]
pub const fn encrypt_poly<const N: usize, const FAMILY: u8>(
    input: &[u8],
    seed: u64,
    rot: u32,
) -> [u8; N] {
    let mut out = [0u8; N];
    if N == 0 {
        return out;
    }
    let step = perm_step(N, seed);
    let off = ((seed >> 44) as usize) % N;
    let mut state = seed;
    let mut prev = ((seed >> (8 + (FAMILY as u32) * 3)) & 0xFF) as u8;
    let mut i = 0;
    while i < N {
        let pos = (i.wrapping_mul(step).wrapping_add(off)) % N;
        state = poly_state_step::<FAMILY>(state, pos, prev);
        let p = input[pos];
        let c = match FAMILY {
            0 => {
                let w = p ^ prev.rotate_left(rot);
                feistel4_enc(w, state) ^ ((state >> 40) as u8)
            }
            1 => {
                let k1 = (state & 0xFF) as u8;
                let k2 = ((state >> 24) & 0xFF) as u8;
                let mid = p.rotate_left(rot).wrapping_add(k1) ^ prev.rotate_left(3);
                (mid.rotate_left(2) ^ k2).wrapping_add(k1 ^ prev)
            }
            2 => {
                let k1 = (state & 0xFF) as u8;
                let k2 = ((state >> 32) & 0xFF) as u8;
                OBF_SBOX[(p ^ k1 ^ prev) as usize].wrapping_add(k2)
            }
            _ => {
                let a = ((state & 0xFF) as u8) | 1;
                let b = ((state >> 16) & 0xFF) as u8;
                p.wrapping_mul(a).wrapping_add(b).rotate_left(rot) ^ prev
            }
        };
        out[i] = c;
        prev = c;
        i += 1;
    }
    out
}

#[inline(always)]
pub fn inline_decrypt_poly<const N: usize, const FAMILY: u8>(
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
    let init_seed = core::hint::black_box((sa.wrapping_add(sb)).rotate_right(seed_rot) ^ sc);
    let mut out = Zeroizing::new([0u8; N]);
    if N == 0 {
        return out;
    }
    let step = core::hint::black_box(perm_step(N, init_seed));
    let off = core::hint::black_box(((init_seed >> 44) as usize) % N);
    let mut state = init_seed;
    let mut prev = core::hint::black_box(((state >> (8 + (FAMILY as u32) * 3)) & 0xFF) as u8);
    let mut i = 0;
    while i < N {
        let pos = (i.wrapping_mul(step).wrapping_add(off)) % N;
        let c = core::hint::black_box(cipher[i]);
        state = core::hint::black_box(poly_state_step::<FAMILY>(state, pos, prev));
        out[pos] = match FAMILY {
            0 => {
                let e = c ^ ((state >> 40) as u8);
                feistel4_dec(e, state) ^ prev.rotate_left(rot)
            }
            1 => {
                let k1 = (state & 0xFF) as u8;
                let k2 = ((state >> 24) & 0xFF) as u8;
                let mid = (c.wrapping_sub(k1 ^ prev) ^ k2).rotate_right(2);
                (mid ^ prev.rotate_left(3))
                    .wrapping_sub(k1)
                    .rotate_right(rot)
            }
            2 => {
                let k1 = (state & 0xFF) as u8;
                let k2 = ((state >> 32) & 0xFF) as u8;
                let idx = c.wrapping_sub(k2);
                inv_sbox_lookup(idx) ^ k1 ^ prev
            }
            _ => {
                let a = ((state & 0xFF) as u8) | 1;
                let b = ((state >> 16) & 0xFF) as u8;
                let inv = mod_inv_u8(a);
                (c ^ prev)
                    .rotate_right(rot)
                    .wrapping_sub(b)
                    .wrapping_mul(inv)
            }
        };
        prev = c;
        i += 1;
    }
    out
}

#[inline(always)]
pub fn synthesize_u64<const VARIANT: u8>(
    a: u64,
    b: u64,
    c: u64,
    mul: u64,
    m: u64,
    rot: u32,
) -> u64 {
    let ka = core::hint::black_box(a);
    let kb = core::hint::black_box(b);
    let kc = core::hint::black_box(c);
    let kmul = core::hint::black_box(mul);
    let km = core::hint::black_box(m);
    let p = core::hint::black_box(ka.wrapping_mul(kmul));
    let s = core::hint::black_box(match VARIANT % 3 {
        0 => (p ^ kb).wrapping_add((p & kb) << 1),
        1 => (p | kb).wrapping_add(p & kb),
        _ => ((p ^ km).wrapping_add((p & km) << 1).wrapping_add(kb)).wrapping_sub(km),
    });
    let x = core::hint::black_box(match (VARIANT / 3) & 1 {
        0 => (s | kc).wrapping_sub(s & kc),
        _ => s.wrapping_add(kc).wrapping_sub((s & kc) << 1),
    });
    core::hint::black_box(x.rotate_right(rot))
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
macro_rules! obf_stack_str {
    ($lit:literal) => {{
        const RAW: &[u8] = $lit.as_bytes();
        const LEN: usize = RAW.len();
        const LOC_HASH: u64 = $crate::obf::site_and_content_hash(
            concat!(file!(), ":", line!(), ":", column!()).as_bytes(),
            RAW,
        );
        const SEED: u64 =
            LOC_HASH ^ $crate::shield_gen::SHIELD_BUILD_SALT ^ $crate::shield_gen::OBF_STR_DOMAIN;
        const FAMILY: u8 = ((SEED >> 40) as u8) & 3;
        const SEED_ROT: u32 = (((LOC_HASH >> 5) as u32) % 53) + 5;
        const SEED_C: u64 = LOC_HASH.rotate_left(19) ^ $crate::shield_gen::OBF_WEYL;
        const SEED_B: u64 = LOC_HASH.rotate_right(11) ^ $crate::shield_gen::OBF_MUL_A;
        const SEED_A: u64 = (SEED ^ SEED_C).rotate_left(SEED_ROT).wrapping_sub(SEED_B);
        const ROT: u32 = (((SEED >> 16) as u32) % 7) + 1;
        const ENC: [u8; LEN] = $crate::obf::encrypt_poly::<LEN, FAMILY>(RAW, SEED, ROT);
        let plain = $crate::obf::inline_decrypt_poly::<LEN, FAMILY>(
            &ENC, SEED_A, SEED_B, SEED_C, SEED_ROT, ROT,
        );
        $crate::obf::ObfStr::from_utf8_bytes(plain)
    }};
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
        const SEED: u64 =
            LOC_HASH ^ $crate::shield_gen::SHIELD_BUILD_SALT ^ $crate::shield_gen::OBF_STR_DOMAIN;
        const FAMILY: u8 = ((SEED >> 40) as u8) & 3;
        const SEED_ROT: u32 = (((LOC_HASH >> 5) as u32) % 53) + 5;
        const SEED_C: u64 = LOC_HASH.rotate_left(19) ^ $crate::shield_gen::OBF_WEYL;
        const SEED_B: u64 = LOC_HASH.rotate_right(11) ^ $crate::shield_gen::OBF_MUL_A;
        const SEED_A: u64 = (SEED ^ SEED_C).rotate_left(SEED_ROT).wrapping_sub(SEED_B);
        const ROT: u32 = (((SEED >> 16) as u32) % 7) + 1;
        const ENC: [u8; LEN] = $crate::obf::encrypt_poly::<LEN, FAMILY>(RAW, SEED, ROT);
        let plain = $crate::obf::inline_decrypt_poly::<LEN, FAMILY>(
            &ENC, SEED_A, SEED_B, SEED_C, SEED_ROT, ROT,
        );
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
        const SEED: u64 =
            LOC_HASH ^ $crate::shield_gen::SHIELD_BUILD_SALT ^ $crate::shield_gen::OBF_BYTES_DOMAIN;
        const FAMILY: u8 = ((SEED >> 40) as u8) & 3;
        const SEED_ROT: u32 = (((LOC_HASH >> 7) as u32) % 53) + 5;
        const SEED_C: u64 = LOC_HASH.rotate_left(29) ^ $crate::shield_gen::OBF_WEYL;
        const SEED_B: u64 = LOC_HASH.rotate_right(17) ^ $crate::shield_gen::OBF_MUL_B;
        const SEED_A: u64 = (SEED ^ SEED_C).rotate_left(SEED_ROT).wrapping_sub(SEED_B);
        const ROT: u32 = (((SEED >> 24) as u32) % 7) + 1;
        const ENC: [u8; LEN] = $crate::obf::encrypt_poly::<LEN, FAMILY>(RAW, SEED, ROT);
        $crate::obf::inline_decrypt_poly::<LEN, FAMILY>(&ENC, SEED_A, SEED_B, SEED_C, SEED_ROT, ROT)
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
    fn obf_str_stack_str_and_all_four_polymorphic_cipher_families_roundtrip() {
        const RAW: &[u8] = b"https://api.example.com";
        const SEED: u64 = 0x1234_5678_9ABC_DEF0;
        const SEED_ROT: u32 = 17;
        const SEED_C: u64 = 0x55AA_33CC_1122_7788;
        const SEED_B: u64 = 0x9988_7766_5544_3322;
        const SEED_A: u64 = (SEED ^ SEED_C).rotate_left(SEED_ROT).wrapping_sub(SEED_B);

        const ENC_LEGACY: [u8; 23] = encrypt_cbc_rot::<23>(RAW, SEED, 3);
        assert_ne!(&ENC_LEGACY[..], RAW);
        assert_eq!(
            &*inline_decrypt_fixed::<23>(&ENC_LEGACY, SEED_A, SEED_B, SEED_C, SEED_ROT, 3),
            RAW
        );

        const ENC0: [u8; 23] = encrypt_poly::<23, 0>(RAW, SEED, 3);
        const ENC1: [u8; 23] = encrypt_poly::<23, 1>(RAW, SEED, 3);
        const ENC2: [u8; 23] = encrypt_poly::<23, 2>(RAW, SEED, 3);
        const ENC3: [u8; 23] = encrypt_poly::<23, 3>(RAW, SEED, 3);
        assert_ne!(ENC0, ENC1);
        assert_ne!(ENC1, ENC2);
        assert_ne!(ENC2, ENC3);
        assert_ne!(ENC0, ENC3);
        assert_eq!(
            &*inline_decrypt_poly::<23, 0>(&ENC0, SEED_A, SEED_B, SEED_C, SEED_ROT, 3),
            RAW
        );
        assert_eq!(
            &*inline_decrypt_poly::<23, 1>(&ENC1, SEED_A, SEED_B, SEED_C, SEED_ROT, 3),
            RAW
        );
        assert_eq!(
            &*inline_decrypt_poly::<23, 2>(&ENC2, SEED_A, SEED_B, SEED_C, SEED_ROT, 3),
            RAW
        );
        assert_eq!(
            &*inline_decrypt_poly::<23, 3>(&ENC3, SEED_A, SEED_B, SEED_C, SEED_ROT, 3),
            RAW
        );

        let stack_s: ObfStr<23> = crate::obf_stack_str!("https://api.example.com");
        assert_eq!(&*stack_s, "https://api.example.com");
        assert_eq!(stack_s.as_str(), "https://api.example.com");
        assert_eq!(format!("{stack_s:?}"), "[REDACTED]");

        let s = crate::obf_str!("https://api.example.com");
        assert_eq!(s.as_str(), "https://api.example.com");

        let key = crate::obf_bytes!([1u8, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(&*key, &[1, 2, 3, 4, 5, 6, 7, 8]);

        assert_ne!(
            site_and_content_hash(b"same:1:1", b"alpha"),
            site_and_content_hash(b"same:1:1", b"bravo")
        );

        for v in [0u64, 1, u64::MAX, 0xDEAD_BEEF_CAFE_BABE] {
            let mul = 0x9E37_79B9_7F4A_7C15u64;
            let a = 0x1122_3344_5566_7788u64;
            let c = 0x8877_6655_4433_2211u64;
            let m = 0x55AA_55AA_33CC_33CCu64;
            let rot = 19u32;
            let b = (v.rotate_left(rot) ^ c).wrapping_sub(a.wrapping_mul(mul));
            assert_eq!(synthesize_u64::<0>(a, b, c, mul, m, rot), v);
            assert_eq!(synthesize_u64::<1>(a, b, c, mul, m, rot), v);
            assert_eq!(synthesize_u64::<2>(a, b, c, mul, m, rot), v);
            assert_eq!(synthesize_u64::<3>(a, b, c, mul, m, rot), v);
            assert_eq!(synthesize_u64::<4>(a, b, c, mul, m, rot), v);
            assert_eq!(synthesize_u64::<5>(a, b, c, mul, m, rot), v);
        }
    }
}
