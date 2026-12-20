use std::collections::hash_map::RandomState;
use std::env;
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const DEV_ATTEST_SECRET_HEX: &str =
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_u8(&mut self) -> u8 {
        (self.next_u64() & 0xFF) as u8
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

fn derive_seed() -> u64 {
    if let Ok(raw) = env::var("KIWI_SHIELD_BUILD_SEED") {
        let trimmed = raw.trim().trim_start_matches("0x").trim_start_matches("0X");
        if let Ok(v) = u64::from_str_radix(trimmed, 16) {
            return v;
        }
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x8812_9934_AABB_CCDD);
    let mut h = RandomState::new().build_hasher();
    h.write_u64(nanos);
    h.write_u32(std::process::id());
    h.finish() ^ nanos.rotate_left(23)
}

fn main() {
    println!("cargo:rerun-if-env-changed=KIWI_SHIELD_BUILD_SEED");
    println!("cargo:rerun-if-env-changed=KIWI_VM_ATTEST_SECRET_HEX");
    println!("cargo:rerun-if-env-changed=KIWI_ALLOW_DEV_ATTEST_SECRET");
    println!("cargo:rerun-if-env-changed=CI");
    println!("cargo:rerun-if-changed=build.rs");

    let mut rng = SplitMix64(derive_seed());
    let build_salt = rng.next_u64() | 1;
    let cff_salt = rng.next_u64() | 1;

    let is_release = env::var("PROFILE").as_deref() == Ok("release");
    let is_ci = env::var("CI")
        .map(|v| !v.is_empty() && v != "0" && v != "false")
        .unwrap_or(false);
    let allow_dev_secret = env::var("KIWI_ALLOW_DEV_ATTEST_SECRET").as_deref() == Ok("1");

    let attest_raw = match env::var("KIWI_VM_ATTEST_SECRET_HEX") {
        Ok(raw) => parse_hex_32(&raw).unwrap_or_else(|| {
            panic!("KIWI_VM_ATTEST_SECRET_HEX must be exactly 64 hex characters (32 bytes)")
        }),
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

    let mut pad_a = [0u8; 32];
    let mut pad_b = [0u8; 32];
    let mut masked = [0u8; 32];
    for i in 0..32 {
        pad_a[i] = rng.next_u8();
        pad_b[i] = rng.next_u8();
        masked[i] = attest_raw[i] ^ pad_a[i] ^ pad_b[i] ^ ((i as u8).wrapping_mul(0x5B));
    }

    let out = format!(
        "pub const SHIELD_BUILD_SALT: u64 = 0x{build_salt:016X};\n\
         pub const SHIELD_CFF_SALT: u64 = 0x{cff_salt:016X};\n\
         const ATTEST_KEY_MASKED: [u8; 32] = {masked:?};\n\
         const ATTEST_KEY_PAD_A: [u8; 32] = {pad_a:?};\n\
         const ATTEST_KEY_PAD_B: [u8; 32] = {pad_b:?};\n\
         #[inline(always)]\n\
         pub fn unmask_vm_attest_key() -> zeroize::Zeroizing<[u8; 32]> {{\n\
             let mut out = zeroize::Zeroizing::new([0u8; 32]);\n\
             for i in 0..32 {{\n\
                 let m = unsafe {{ core::ptr::read_volatile(&ATTEST_KEY_MASKED[i]) }};\n\
                 let a = unsafe {{ core::ptr::read_volatile(&ATTEST_KEY_PAD_A[i]) }};\n\
                 let b = unsafe {{ core::ptr::read_volatile(&ATTEST_KEY_PAD_B[i]) }};\n\
                 out[i] = m ^ a ^ b ^ ((i as u8).wrapping_mul(0x5B));\n\
             }}\n\
             out\n\
         }}\n"
    );

    let out_dir = env::var("OUT_DIR").expect("OUT_DIR not set");
    fs::write(Path::new(&out_dir).join("shield_generated.rs"), out)
        .expect("failed to write shield_generated.rs");
}
