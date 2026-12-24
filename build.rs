use std::collections::hash_map::RandomState;
use std::env;
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const DEV_ATTEST_SECRET_HEX: &str =
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

struct BuildRng {
    key: [u8; 32],
    counter: u64,
}

impl BuildRng {
    fn from_material(secret: Option<&str>, explicit_seed: Option<u64>) -> Self {
        let mut h = blake3::Hasher::new_derive_key("kiwi-shield-build-rng-v2");
        if let Some(s) = secret {
            h.update(b"S:");
            h.update(&(s.len() as u64).to_le_bytes());
            h.update(s.as_bytes());
        }
        if let Some(seed) = explicit_seed {
            h.update(b"D:");
            h.update(&seed.to_le_bytes());
        }
        if secret.is_none() && explicit_seed.is_none() {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0x8812_9934_AABB_CCDD_1122_3344_5566_7788);
            h.update(&nanos.to_le_bytes());
            h.update(&std::process::id().to_le_bytes());
            if let Ok(out_dir) = env::var("OUT_DIR") {
                h.update(out_dir.as_bytes());
            }
            for round in 0u64..4 {
                let mut rs = RandomState::new().build_hasher();
                let stack_var = round.wrapping_mul(0x9E37_79B9_7F4A_7C15);
                rs.write_u64(stack_var);
                rs.write_usize(&stack_var as *const u64 as usize);
                h.update(&rs.finish().to_le_bytes());
            }
        }
        Self {
            key: *h.finalize().as_bytes(),
            counter: 0,
        }
    }

    fn next_u64(&mut self) -> u64 {
        let mut h = blake3::Hasher::new_keyed(&self.key);
        h.update(&self.counter.to_le_bytes());
        self.counter = self.counter.wrapping_add(1);
        let out = h.finalize();
        u64::from_le_bytes(out.as_bytes()[0..8].try_into().unwrap())
    }

    fn next_u8(&mut self) -> u8 {
        (self.next_u64() & 0xFF) as u8
    }

    fn next_odd_u64(&mut self) -> u64 {
        self.next_u64() | 0x0001_0001_0001_0001
    }

    fn next_range(&mut self, lo: u32, hi_inclusive: u32) -> u32 {
        let span = (hi_inclusive - lo + 1) as u64;
        lo + (self.next_u64() % span) as u32
    }
}

fn parse_hex_32(s: &str) -> Option<[u8; 32]> {
    let trimmed = s.trim();
    if trimmed.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn parse_8_bytes(env_name: &str) -> Option<[u8; 8]> {
    let raw = env::var(env_name).ok()?;
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > 8 {
        panic!("{env_name} must be between 1 and 8 ASCII bytes");
    }
    let mut out = [0u8; 8];
    out[..bytes.len()].copy_from_slice(bytes);
    Some(out)
}

fn derive_marker_bytes(secret: &str, label: &[u8]) -> [u8; 8] {
    let mut h = blake3::Hasher::new();
    h.update(b"kiwi-shield-marker-v1.1:");
    h.update(label);
    h.update(secret.as_bytes());
    let d = h.finalize();
    let mut out = [0u8; 8];
    out.copy_from_slice(&d.as_bytes()[0..8]);
    out
}

fn derive_section_name(secret: &str) -> [u8; 8] {
    let raw = derive_marker_bytes(secret, b"pe-section");
    const HEX: &[u8; 16] = b"0123456789abcdef";
    [
        b'.',
        HEX[(raw[0] >> 4) as usize],
        HEX[(raw[0] & 0x0F) as usize],
        HEX[(raw[1] >> 4) as usize],
        HEX[(raw[1] & 0x0F) as usize],
        HEX[(raw[2] >> 4) as usize],
        HEX[(raw[2] & 0x0F) as usize],
        0,
    ]
}

fn parse_explicit_seed() -> Option<u64> {
    let raw = env::var("KIWI_SHIELD_BUILD_SEED").ok()?;
    let trimmed = raw.trim().trim_start_matches("0x").trim_start_matches("0X");
    if trimmed.is_empty() {
        return None;
    }
    Some(u64::from_str_radix(trimmed, 16).unwrap_or_else(|_| {
        panic!("KIWI_SHIELD_BUILD_SEED must be a valid hexadecimal u64 (got '{raw}')")
    }))
}

fn main() {
    println!("cargo:rerun-if-env-changed=KIWI_SHIELD_BUILD_SECRET");
    println!("cargo:rerun-if-env-changed=KIWI_SHIELD_BUILD_SEED");
    println!("cargo:rerun-if-env-changed=KIWI_SHIELD_REQUIRE_SECRET");
    println!("cargo:rerun-if-env-changed=KIWI_VM_ATTEST_SECRET_HEX");
    println!("cargo:rerun-if-env-changed=KIWI_ALLOW_DEV_ATTEST_SECRET");
    println!("cargo:rerun-if-env-changed=KIWI_TRAILER_MAGIC");
    println!("cargo:rerun-if-env-changed=KIWI_TRAILER_V2_MAGIC");
    println!("cargo:rerun-if-env-changed=KIWI_VAULT_MAGIC");
    println!("cargo:rerun-if-env-changed=KIWI_VAULT_SECTION");
    println!("cargo:rerun-if-env-changed=CI");
    println!("cargo:rerun-if-changed=build.rs");

    let is_release = env::var("PROFILE").as_deref() == Ok("release");
    let is_ci = env::var("CI")
        .map(|v| !v.is_empty() && v != "0" && v != "false")
        .unwrap_or(false);
    let require_shield_secret = env::var("KIWI_SHIELD_REQUIRE_SECRET").as_deref() == Ok("1");

    let secret = env::var("KIWI_SHIELD_BUILD_SECRET")
        .ok()
        .filter(|s| !s.trim().is_empty());

    if require_shield_secret {
        match secret.as_deref() {
            Some(s) if s.len() >= 16 => {}
            _ => panic!(
                "KIWI_SHIELD_REQUIRE_SECRET=1 requires KIWI_SHIELD_BUILD_SECRET (>= 16 chars)"
            ),
        }
    } else if is_release && secret.is_none() {
        println!(
            "cargo:warning=KIWI_SHIELD_BUILD_SECRET is unset in release build; \
             using default PE markers (.kwsec/KWSIGV1!/KWSVLT1!)"
        );
    }

    let explicit_seed = parse_explicit_seed();
    let mut rng = BuildRng::from_material(secret.as_deref(), explicit_seed);

    let build_salt = rng.next_odd_u64();
    let cff_salt = rng.next_odd_u64();

    let api_mod_init = rng.next_odd_u64();
    let api_mod_prime = rng.next_odd_u64();
    let api_mod_rot = rng.next_range(5, 57);
    let api_exp_init = rng.next_odd_u64();
    let api_exp_prime = rng.next_odd_u64();
    let api_exp_rot = rng.next_range(5, 57);
    let api_final_mix = rng.next_odd_u64();
    let api_hash_variant = (rng.next_u64() % 3) as u8;

    let obf_weyl = rng.next_odd_u64();
    let obf_mul_a = rng.next_odd_u64();
    let obf_mul_b = rng.next_odd_u64();
    let obf_fb_mul = rng.next_odd_u64();
    let obf_shift_a = rng.next_range(23, 33);
    let obf_shift_b = rng.next_range(21, 31);
    let obf_shift_c = rng.next_range(25, 35);
    let obf_str_domain = rng.next_u64();
    let obf_bytes_domain = rng.next_u64();
    let obf_loc_init = rng.next_odd_u64();
    let obf_loc_prime = rng.next_odd_u64();
    let obf_variant = (rng.next_u64() % 3) as u8;

    let cff_weyl = rng.next_odd_u64();
    let cff_mul_a = rng.next_odd_u64();
    let cff_mul_b = rng.next_odd_u64();
    let cff_done_idx = rng.next_odd_u64() | 0x0001_0000;
    let cff_decoy_a_idx = rng.next_odd_u64() | 0x0002_0000;
    let cff_decoy_b_idx = rng.next_odd_u64() | 0x0004_0000;
    let cff_noise_xor = rng.next_u64();
    let cff_noise_mul = rng.next_odd_u64();
    let cff_mask_rot = rng.next_range(7, 57);
    let cff_pred_variant = (rng.next_u64() % 4) as u8;

    let wd_jitter_seed = rng.next_odd_u64();
    let wd_jitter_mul = rng.next_odd_u64();

    let trailer_magic = parse_8_bytes("KIWI_TRAILER_MAGIC").unwrap_or_else(|| {
        secret
            .as_deref()
            .map(|s| derive_marker_bytes(s, b"trailer"))
            .unwrap_or(*b"KWSIGV1!")
    });
    let trailer_v2_magic = parse_8_bytes("KIWI_TRAILER_V2_MAGIC").unwrap_or_else(|| {
        secret
            .as_deref()
            .map(|s| derive_marker_bytes(s, b"trailer-v2"))
            .unwrap_or(*b"KWSIGV2!")
    });
    let vault_magic = parse_8_bytes("KIWI_VAULT_MAGIC").unwrap_or_else(|| {
        secret
            .as_deref()
            .map(|s| derive_marker_bytes(s, b"vault"))
            .unwrap_or(*b"KWSVLT1!")
    });
    let vault_section = parse_8_bytes("KIWI_VAULT_SECTION").unwrap_or_else(|| {
        secret
            .as_deref()
            .map(derive_section_name)
            .unwrap_or(*b".kwsec\0\0")
    });

    let allow_dev_secret = env::var("KIWI_ALLOW_DEV_ATTEST_SECRET").as_deref() == Ok("1");

    let attest_raw = match env::var("KIWI_VM_ATTEST_SECRET_HEX") {
        Ok(raw) => {
            let parsed = parse_hex_32(&raw).unwrap_or_else(|| {
                panic!("KIWI_VM_ATTEST_SECRET_HEX must be exactly 64 hex characters (32 bytes)")
            });
            if is_release && parsed == [0u8; 32] {
                panic!("KIWI_VM_ATTEST_SECRET_HEX must not be all-zero in release builds");
            }
            parsed
        }
        Err(_) => {
            if is_release && (is_ci || !allow_dev_secret) {
                panic!(
                    "release build requires KIWI_VM_ATTEST_SECRET_HEX (64 hex chars); \
                     set KIWI_ALLOW_DEV_ATTEST_SECRET=1 for local release testing only"
                );
            }
            parse_hex_32(DEV_ATTEST_SECRET_HEX).unwrap()
        }
    };

    // Split attest key across 3 non-adjacent, per-byte affine+XOR shares
    let attest_rot = rng.next_range(1, 7);
    let attest_step = rng.next_u8() | 1;
    let attest_affine = (rng.next_u8() | 1).max(3);
    let mut pad_a = [0u8; 32];
    let mut pad_b = [0u8; 32];
    let mut pad_c = [0u8; 32];
    let mut masked = [0u8; 32];
    let mut perm = [0usize; 32];
    for (i, slot) in perm.iter_mut().enumerate() {
        *slot = i;
    }
    // Fisher-Yates shuffle of share storage order so shares are scattered
    for i in (1..32).rev() {
        let j = (rng.next_u64() as usize) % (i + 1);
        perm.swap(i, j);
    }
    for i in 0..32 {
        let p = perm[i];
        pad_a[p] = rng.next_u8();
        pad_b[p] = rng.next_u8();
        pad_c[p] = rng.next_u8();
        let step = (i as u8)
            .wrapping_mul(attest_step)
            .wrapping_add(attest_affine);
        masked[p] = attest_raw[i]
            .rotate_left(attest_rot)
            .wrapping_add(step)
            ^ pad_a[p]
            ^ pad_b[p]
            ^ pad_c[p];
    }

    let out = format!(
        "pub const SHIELD_BUILD_SALT: u64 = 0x{build_salt:016X};\n\
         pub const SHIELD_CFF_SALT: u64 = 0x{cff_salt:016X};\n\
         pub const API_MOD_INIT: u64 = 0x{api_mod_init:016X};\n\
         pub const API_MOD_PRIME: u64 = 0x{api_mod_prime:016X};\n\
         pub const API_MOD_ROT: u32 = {api_mod_rot};\n\
         pub const API_EXP_INIT: u64 = 0x{api_exp_init:016X};\n\
         pub const API_EXP_PRIME: u64 = 0x{api_exp_prime:016X};\n\
         pub const API_EXP_ROT: u32 = {api_exp_rot};\n\
         pub const API_FINAL_MIX: u64 = 0x{api_final_mix:016X};\n\
         pub const API_HASH_VARIANT: u8 = {api_hash_variant};\n\
         pub const OBF_WEYL: u64 = 0x{obf_weyl:016X};\n\
         pub const OBF_MUL_A: u64 = 0x{obf_mul_a:016X};\n\
         pub const OBF_MUL_B: u64 = 0x{obf_mul_b:016X};\n\
         pub const OBF_FB_MUL: u64 = 0x{obf_fb_mul:016X};\n\
         pub const OBF_SHIFT_A: u32 = {obf_shift_a};\n\
         pub const OBF_SHIFT_B: u32 = {obf_shift_b};\n\
         pub const OBF_SHIFT_C: u32 = {obf_shift_c};\n\
         pub const OBF_STR_DOMAIN: u64 = 0x{obf_str_domain:016X};\n\
         pub const OBF_BYTES_DOMAIN: u64 = 0x{obf_bytes_domain:016X};\n\
         pub const OBF_LOC_INIT: u64 = 0x{obf_loc_init:016X};\n\
         pub const OBF_LOC_PRIME: u64 = 0x{obf_loc_prime:016X};\n\
         pub const OBF_VARIANT: u8 = {obf_variant};\n\
         pub const CFF_WEYL: u64 = 0x{cff_weyl:016X};\n\
         pub const CFF_MUL_A: u64 = 0x{cff_mul_a:016X};\n\
         pub const CFF_MUL_B: u64 = 0x{cff_mul_b:016X};\n\
         pub const CFF_DONE_IDX: u64 = 0x{cff_done_idx:016X};\n\
         pub const CFF_DECOY_A_IDX: u64 = 0x{cff_decoy_a_idx:016X};\n\
         pub const CFF_DECOY_B_IDX: u64 = 0x{cff_decoy_b_idx:016X};\n\
         pub const CFF_NOISE_XOR: u64 = 0x{cff_noise_xor:016X};\n\
         pub const CFF_NOISE_MUL: u64 = 0x{cff_noise_mul:016X};\n\
         pub const CFF_MASK_ROT: u32 = {cff_mask_rot};\n\
         pub const CFF_PRED_VARIANT: u8 = {cff_pred_variant};\n\
         pub const WD_JITTER_SEED: u64 = 0x{wd_jitter_seed:016X};\n\
         pub const WD_JITTER_MUL: u64 = 0x{wd_jitter_mul:016X};\n\
         pub const SHIELD_TRAILER_MAGIC: [u8; 8] = {trailer_magic:?};\n\
         pub const SHIELD_TRAILER_V2_MAGIC: [u8; 8] = {trailer_v2_magic:?};\n\
         pub const SHIELD_VAULT_MAGIC: [u8; 8] = {vault_magic:?};\n\
         pub const SHIELD_VAULT_SECTION: [u8; 8] = {vault_section:?};\n\
         const ATTEST_KEY_SHARE_0: [u8; 32] = {pad_a:?};\n\
         const ATTEST_KEY_PERM: [usize; 32] = {perm:?};\n\
         const ATTEST_KEY_MASKED: [u8; 32] = {masked:?};\n\
         const ATTEST_KEY_SHARE_1: [u8; 32] = {pad_b:?};\n\
         const ATTEST_KEY_SHARE_2: [u8; 32] = {pad_c:?};\n\
         #[inline(always)]\n\
         pub fn unmask_vm_attest_key() -> zeroize::Zeroizing<[u8; 32]> {{\n\
             let mut out = zeroize::Zeroizing::new([0u8; 32]);\n\
             for i in 0..32 {{\n\
                 let p = core::hint::black_box(ATTEST_KEY_PERM[i]);\n\
                 let m = core::hint::black_box(ATTEST_KEY_MASKED[p]);\n\
                 let a = core::hint::black_box(ATTEST_KEY_SHARE_0[p]);\n\
                 let b = core::hint::black_box(ATTEST_KEY_SHARE_1[p]);\n\
                 let c = core::hint::black_box(ATTEST_KEY_SHARE_2[p]);\n\
                 let step = (i as u8).wrapping_mul(0x{attest_step:02X}).wrapping_add(0x{attest_affine:02X});\n\
                 out[i] = (m ^ a ^ b ^ c).wrapping_sub(step).rotate_right({attest_rot});\n\
             }}\n\
             out\n\
         }}\n"
    );

    let out_dir = env::var("OUT_DIR").expect("OUT_DIR not set");
    fs::write(Path::new(&out_dir).join("shield_generated.rs"), out)
        .expect("failed to write shield_generated.rs");
}
