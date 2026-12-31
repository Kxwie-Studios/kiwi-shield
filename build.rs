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
        let mut h = blake3::Hasher::new_derive_key("kiwi-shield-build-rng-v3");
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

    fn derive_sub(&mut self, label: &[u8], extra: &[u8]) -> Self {
        let mut h = blake3::Hasher::new_keyed(&self.key);
        h.update(&self.counter.to_le_bytes());
        self.counter = self.counter.wrapping_add(1);
        h.update(label);
        h.update(extra);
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

    fn next_mult4_nonzero_u64(&mut self) -> u64 {
        (self.next_u64() & !3u64) | 4u64
    }

    fn next_range(&mut self, lo: u32, hi_inclusive: u32) -> u32 {
        let span = (hi_inclusive - lo + 1) as u64;
        lo + (self.next_u64() % span) as u32
    }

    fn shuffle<T>(&mut self, slice: &mut [T]) {
        for i in (1..slice.len()).rev() {
            let j = (self.next_u64() as usize) % (i + 1);
            slice.swap(i, j);
        }
    }
}

fn emit_split_u64(out: &mut String, fn_name: &str, val: u64, rng: &mut BuildRng) {
    let rot = rng.next_range(5, 59);
    let c = rng.next_u64();
    let b = rng.next_u64();
    let a = (val ^ c).rotate_left(rot).wrapping_sub(b);
    out.push_str(&format!(
        "#[inline(always)]\nfn {fn_name}() -> u64 {{\n\
         \tlet a: u64 = core::hint::black_box(0x{a:016X});\n\
         \tlet b: u64 = core::hint::black_box(0x{b:016X});\n\
         \tlet c: u64 = core::hint::black_box(0x{c:016X});\n\
         \tcore::hint::black_box(a.wrapping_add(b).rotate_right({rot}) ^ c)\n\
         }}\n"
    ));
}

fn emit_masked_byte_table(out: &mut String, fn_name: &str, raw: &[u8; 256], rng: &mut BuildRng) {
    let idx_mask = rng.next_u8() | 1;
    let out_mask = rng.next_u8() | 1;
    let rot = rng.next_range(1, 7);
    let mut enc = [0u8; 256];
    for i in 0..256usize {
        enc[i ^ (idx_mask as usize)] = raw[i].rotate_left(rot) ^ out_mask;
    }
    let upper = fn_name.to_ascii_uppercase();
    out.push_str(&format!("static {upper}_T: [u8; 256] = [\n"));
    for chunk in enc.chunks(16) {
        out.push_str("    ");
        for b in chunk {
            out.push_str(&format!("0x{b:02X}, "));
        }
        out.push('\n');
    }
    out.push_str(&format!(
        "];\n#[inline(always)]\nfn {fn_name}(idx: usize) -> u8 {{\n\
         \tlet slot = (idx & 0xFF) ^ 0x{idx_mask:02X};\n\
         \tlet v = core::hint::black_box({upper}_T[slot]);\n\
         \tcore::hint::black_box((v ^ 0x{out_mask:02X}).rotate_right({rot}))\n\
         }}\n"
    ));
}

struct WhiteboxAttestNet {
    iv: [u64; 4],
    rk: [u64; 12],
    ks: [[u8; 256]; 4],
    kt64: [u64; 256],
    p0: u64,
    p1: u64,
    p2: u64,
}

impl WhiteboxAttestNet {
    fn build(rng: &mut BuildRng) -> Self {
        let mut iv = [0u64; 4];
        for slot in &mut iv {
            *slot = rng.next_odd_u64();
        }
        let mut rk = [0u64; 12];
        for slot in &mut rk {
            *slot = rng.next_odd_u64();
        }
        let mut ks = [[0u8; 256]; 4];
        for tbl in &mut ks {
            for (i, slot) in tbl.iter_mut().enumerate() {
                *slot = i as u8;
            }
            rng.shuffle(tbl);
        }
        let mut kt64 = [0u64; 256];
        for slot in &mut kt64 {
            *slot = rng.next_u64();
        }
        Self {
            iv,
            rk,
            ks,
            kt64,
            p0: rng.next_u64(),
            p1: rng.next_odd_u64(),
            p2: rng.next_mult4_nonzero_u64(),
        }
    }

    fn round_f(&self, x: u64, rk: u64) -> u64 {
        let mut bytes = x.to_le_bytes();
        let mut acc = rk;
        for (i, b) in bytes.iter_mut().enumerate() {
            let s = self.ks[i & 3][*b as usize];
            *b = s;
            acc = acc.rotate_left(9) ^ self.kt64[(s ^ (i as u8)) as usize];
        }
        let sub = u64::from_le_bytes(bytes);
        let y = sub ^ acc;
        self.p0
            .wrapping_add(self.p1.wrapping_mul(y))
            .wrapping_add(self.p2.wrapping_mul(y).wrapping_mul(y))
            .rotate_left(13)
    }

    fn derive(&self, domain_tag: u64, context: &[u8]) -> [u8; 32] {
        let mut s0 = self.iv[0] ^ domain_tag;
        let mut s1 = self.iv[1].wrapping_add(domain_tag.rotate_left(17));
        let mut s2 = self.iv[2] ^ domain_tag.wrapping_mul(self.rk[0]);
        let mut s3 = self.iv[3].wrapping_sub(domain_tag.rotate_right(23));

        let len_u64 = context.len() as u64;
        s0 ^= len_u64.wrapping_mul(self.rk[1]);
        s2 = s2.wrapping_add(len_u64.rotate_left(29));
        for (idx, &b) in context.iter().enumerate() {
            let t = self.kt64[(b ^ (idx as u8)) as usize];
            let sb = self.ks[0][b.wrapping_add(idx as u8) as usize] as u64;
            s0 = s0.rotate_left(7) ^ t;
            s1 = s1.wrapping_add(t.rotate_right(19) ^ sb);
            s2 ^= s0.wrapping_mul(self.rk[2]);
            s3 = s3
                .rotate_right(11)
                .wrapping_add((s1 ^ s2).wrapping_mul(self.rk[3]));
        }

        for r in 0..8usize {
            let k_a = self.rk[4 + r];
            let k_b = self.rk[4 + ((r + 3) & 7)];
            let k_c = self.rk[4 + ((r + 5) & 7)];
            let k_d = self.rk[4 + ((r + 7) & 7)];
            s0 ^= self.round_f(s1, k_a);
            s2 = s2.wrapping_add(self.round_f(s3, k_b));
            s1 ^= self.round_f(s2, k_c);
            s3 = s3.wrapping_add(self.round_f(s0, k_d));
            let tmp = s0;
            s0 = s1;
            s1 = s2;
            s2 = s3;
            s3 = tmp;
        }

        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&s0.to_le_bytes());
        out[8..16].copy_from_slice(&s1.to_le_bytes());
        out[16..24].copy_from_slice(&s2.to_le_bytes());
        out[24..32].copy_from_slice(&s3.to_le_bytes());
        out
    }

    fn emit(&self, out: &mut String, attest_raw: &[u8; 32], rng: &mut BuildRng) {
        for (i, &v) in self.iv.iter().enumerate() {
            emit_split_u64(out, &format!("wb_iv{i}"), v, rng);
        }
        for (i, &v) in self.rk.iter().enumerate() {
            emit_split_u64(out, &format!("wb_rk{i}"), v, rng);
        }
        emit_split_u64(out, "wb_p0", self.p0, rng);
        emit_split_u64(out, "wb_p1", self.p1, rng);
        emit_split_u64(out, "wb_p2", self.p2, rng);

        for (i, tbl) in self.ks.iter().enumerate() {
            emit_masked_byte_table(out, &format!("wb_ks{i}"), tbl, rng);
        }

        let mut kt_s0 = [0u64; 256];
        let mut kt_s1 = [0u64; 256];
        let kt_rot = rng.next_range(5, 59);
        let kt_idx_mask = rng.next_u8() | 1;
        for (i, &val) in self.kt64.iter().enumerate() {
            let p = rng.next_u64();
            let slot = i ^ (kt_idx_mask as usize);
            kt_s1[slot] = p;
            kt_s0[slot] = val.rotate_left(kt_rot) ^ p;
        }
        out.push_str("static WB_KT64_S0: [u64; 256] = [\n");
        for chunk in kt_s0.chunks(4) {
            out.push_str("    ");
            for v in chunk {
                out.push_str(&format!("0x{v:016X}, "));
            }
            out.push('\n');
        }
        out.push_str("];\nstatic WB_KT64_S1: [u64; 256] = [\n");
        for chunk in kt_s1.chunks(4) {
            out.push_str("    ");
            for v in chunk {
                out.push_str(&format!("0x{v:016X}, "));
            }
            out.push('\n');
        }
        out.push_str(&format!(
            "];\n#[inline(always)]\nfn wb_kt64(idx: u8) -> u64 {{\n\
             \tlet slot = (idx ^ 0x{kt_idx_mask:02X}) as usize;\n\
             \tlet a = core::hint::black_box(WB_KT64_S0[slot]);\n\
             \tlet b = core::hint::black_box(WB_KT64_S1[slot]);\n\
             \tcore::hint::black_box((a ^ b).rotate_right({kt_rot}))\n\
             }}\n"
        ));

        let root_dom = rng.next_odd_u64();
        let mask_dom = rng.next_odd_u64();
        let mut root_ctx = [0u8; 16];
        for slot in &mut root_ctx {
            *slot = rng.next_u8();
        }
        let wb_root = self.derive(root_dom, &root_ctx);
        let wb_mask = self.derive(mask_dom, &wb_root);
        let mut res_words = [0u64; 4];
        for i in 0..4usize {
            let aw = u64::from_le_bytes(attest_raw[i * 8..i * 8 + 8].try_into().unwrap());
            let rw = u64::from_le_bytes(wb_root[i * 8..i * 8 + 8].try_into().unwrap());
            let mw = u64::from_le_bytes(wb_mask[i * 8..i * 8 + 8].try_into().unwrap());
            res_words[i] = aw ^ rw ^ mw;
        }

        emit_split_u64(out, "wb_root_dom", root_dom, rng);
        emit_split_u64(out, "wb_mask_dom", mask_dom, rng);
        for (i, &w) in res_words.iter().enumerate() {
            emit_split_u64(out, &format!("wb_res_w{i}"), w, rng);
        }
        emit_split_u64(
            out,
            "wb_ctx_lo",
            u64::from_le_bytes(root_ctx[0..8].try_into().unwrap()),
            rng,
        );
        emit_split_u64(
            out,
            "wb_ctx_hi",
            u64::from_le_bytes(root_ctx[8..16].try_into().unwrap()),
            rng,
        );

        out.push_str(
            "#[inline(always)]\nfn wb_rk_idx(idx: usize) -> u64 {\n\
             \tmatch idx {\n\
             \t\t0 => wb_rk4(),\n\
             \t\t1 => wb_rk5(),\n\
             \t\t2 => wb_rk6(),\n\
             \t\t3 => wb_rk7(),\n\
             \t\t4 => wb_rk8(),\n\
             \t\t5 => wb_rk9(),\n\
             \t\t6 => wb_rk10(),\n\
             \t\t_ => wb_rk11(),\n\
             \t}\n\
             }\n\
             #[inline(always)]\nfn wb_round_f(x: u64, rk: u64, p0: u64, p1: u64, p2: u64) -> u64 {\n\
             \tlet mut bytes = x.to_le_bytes();\n\
             \tlet mut acc = rk;\n\
             \tfor (i, b) in bytes.iter_mut().enumerate() {\n\
             \t\tlet s = match i & 3 {\n\
             \t\t\t0 => wb_ks0(*b as usize),\n\
             \t\t\t1 => wb_ks1(*b as usize),\n\
             \t\t\t2 => wb_ks2(*b as usize),\n\
             \t\t\t_ => wb_ks3(*b as usize),\n\
             \t\t};\n\
             \t\t*b = s;\n\
             \t\tacc = acc.rotate_left(9) ^ wb_kt64(s ^ (i as u8));\n\
             \t}\n\
             \tlet sub = u64::from_le_bytes(bytes);\n\
             \tlet y = sub ^ acc;\n\
             \tp0.wrapping_add(p1.wrapping_mul(y))\n\
             \t\t.wrapping_add(p2.wrapping_mul(y).wrapping_mul(y))\n\
             \t\t.rotate_left(13)\n\
             }\n\
             #[inline(never)]\npub fn derive_vm_attest_key(domain_tag: u64, context: &[u8]) -> zeroize::Zeroizing<[u8; 32]> {\n\
             \tlet rk0 = wb_rk0();\n\
             \tlet rk1 = wb_rk1();\n\
             \tlet rk2 = wb_rk2();\n\
             \tlet rk3 = wb_rk3();\n\
             \tlet p0 = wb_p0();\n\
             \tlet p1 = wb_p1();\n\
             \tlet p2 = wb_p2();\n\
             \tlet mut s0 = wb_iv0() ^ domain_tag;\n\
             \tlet mut s1 = wb_iv1().wrapping_add(domain_tag.rotate_left(17));\n\
             \tlet mut s2 = wb_iv2() ^ domain_tag.wrapping_mul(rk0);\n\
             \tlet mut s3 = wb_iv3().wrapping_sub(domain_tag.rotate_right(23));\n\
             \tlet len_u64 = context.len() as u64;\n\
             \ts0 ^= len_u64.wrapping_mul(rk1);\n\
             \ts2 = s2.wrapping_add(len_u64.rotate_left(29));\n\
             \tfor (idx, &b) in context.iter().enumerate() {\n\
             \t\tlet t = wb_kt64(b ^ (idx as u8));\n\
             \t\tlet sb = wb_ks0(b.wrapping_add(idx as u8) as usize) as u64;\n\
             \t\ts0 = s0.rotate_left(7) ^ t;\n\
             \t\ts1 = s1.wrapping_add(t.rotate_right(19) ^ sb);\n\
             \t\ts2 ^= s0.wrapping_mul(rk2);\n\
             \t\ts3 = s3.rotate_right(11).wrapping_add((s1 ^ s2).wrapping_mul(rk3));\n\
             \t}\n\
             \tfor r in 0..8usize {\n\
             \t\tlet k_a = wb_rk_idx(r);\n\
             \t\tlet k_b = wb_rk_idx((r + 3) & 7);\n\
             \t\tlet k_c = wb_rk_idx((r + 5) & 7);\n\
             \t\tlet k_d = wb_rk_idx((r + 7) & 7);\n\
             \t\ts0 ^= wb_round_f(s1, k_a, p0, p1, p2);\n\
             \t\ts2 = s2.wrapping_add(wb_round_f(s3, k_b, p0, p1, p2));\n\
             \t\ts1 ^= wb_round_f(s2, k_c, p0, p1, p2);\n\
             \t\ts3 = s3.wrapping_add(wb_round_f(s0, k_d, p0, p1, p2));\n\
             \t\tlet tmp = s0;\n\
             \t\ts0 = s1;\n\
             \t\ts1 = s2;\n\
             \t\ts2 = s3;\n\
             \t\ts3 = tmp;\n\
             \t}\n\
             \tlet mut out = zeroize::Zeroizing::new([0u8; 32]);\n\
             \tout[0..8].copy_from_slice(&s0.to_le_bytes());\n\
             \tout[8..16].copy_from_slice(&s1.to_le_bytes());\n\
             \tout[16..24].copy_from_slice(&s2.to_le_bytes());\n\
             \tout[24..32].copy_from_slice(&s3.to_le_bytes());\n\
             \tout\n\
             }\n\
             #[inline(never)]\npub fn unmask_vm_attest_key() -> zeroize::Zeroizing<[u8; 32]> {\n\
             \tlet mut ctx = zeroize::Zeroizing::new([0u8; 16]);\n\
             \tctx[0..8].copy_from_slice(&wb_ctx_lo().to_le_bytes());\n\
             \tctx[8..16].copy_from_slice(&wb_ctx_hi().to_le_bytes());\n\
             \tlet wb_root = derive_vm_attest_key(wb_root_dom(), &*ctx);\n\
             \tlet wb_mask = derive_vm_attest_key(wb_mask_dom(), &*wb_root);\n\
             \tlet res = [wb_res_w0(), wb_res_w1(), wb_res_w2(), wb_res_w3()];\n\
             \tlet mut out = zeroize::Zeroizing::new([0u8; 32]);\n\
             \tfor i in 0..4usize {\n\
             \t\tlet rw = u64::from_le_bytes(wb_root[i * 8..i * 8 + 8].try_into().unwrap());\n\
             \t\tlet mw = u64::from_le_bytes(wb_mask[i * 8..i * 8 + 8].try_into().unwrap());\n\
             \t\tlet w = core::hint::black_box(res[i] ^ rw ^ mw);\n\
             \t\tout[i * 8..i * 8 + 8].copy_from_slice(&w.to_le_bytes());\n\
             \t}\n\
             \tout\n\
             }\n",
        );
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
    println!("cargo:rerun-if-env-changed=KIWI_TRAILER_V3_MAGIC");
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
             using default PE markers (.kwsec/KWSIGV1!/KWSIGV2!/KWSIGV3!/KWSVLT1!)"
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

    let mut obf_sbox = [0u8; 256];
    for (i, slot) in obf_sbox.iter_mut().enumerate() {
        *slot = i as u8;
    }
    rng.shuffle(&mut obf_sbox);
    let mut obf_inv_sbox = [0u8; 256];
    for (i, &v) in obf_sbox.iter().enumerate() {
        obf_inv_sbox[v as usize] = i as u8;
    }
    let obf_sbox_idx_mask = rng.next_u8() | 1;
    let mut obf_inv_sbox_s0 = [0u8; 256];
    let mut obf_inv_sbox_s1 = [0u8; 256];
    for (i, &inv_val) in obf_inv_sbox.iter().enumerate() {
        let m = rng.next_u8() | 1;
        let slot = i ^ (obf_sbox_idx_mask as usize);
        obf_inv_sbox_s1[slot] = m;
        obf_inv_sbox_s0[slot] = inv_val ^ m;
    }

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

    let cff_pa0 = rng.next_u64();
    let cff_pa1 = rng.next_odd_u64();
    let cff_pa2 = (rng.next_u64() & !1u64) | 2u64;
    let cff_pa3 = (rng.next_u64() & !3u64) | 4u64;
    let cff_pd = rng.next_odd_u64();
    let cff_pd2 = cff_pd.wrapping_mul(cff_pd);
    let cff_pd3 = cff_pd2.wrapping_mul(cff_pd);
    let cff_pb0 = cff_pa0
        .wrapping_add(cff_pa1.wrapping_mul(cff_pd))
        .wrapping_add(cff_pa2.wrapping_mul(cff_pd2))
        .wrapping_add(cff_pa3.wrapping_mul(cff_pd3));
    let cff_pb1 = cff_pa1
        .wrapping_add(2u64.wrapping_mul(cff_pa2).wrapping_mul(cff_pd))
        .wrapping_add(3u64.wrapping_mul(cff_pa3).wrapping_mul(cff_pd2));
    let cff_pb2 = cff_pa2.wrapping_add(3u64.wrapping_mul(cff_pa3).wrapping_mul(cff_pd));
    let cff_pb3 = cff_pa3;
    let mut cff_nib = [0u8; 16];
    for (i, slot) in cff_nib.iter_mut().enumerate() {
        *slot = i as u8;
    }
    rng.shuffle(&mut cff_nib);
    let cff_nib_shift = 1 + ((rng.next_u64() % 15) as usize);
    let cff_nib_ma = rng.next_u8() | 1;
    let cff_nib_mb = rng.next_u8() | 1;
    let mut cff_sbox_a = [0u8; 16];
    let mut cff_sbox_b = [0u8; 16];
    for (i, (a, b)) in cff_sbox_a.iter_mut().zip(cff_sbox_b.iter_mut()).enumerate() {
        let shifted = (i + cff_nib_shift) & 15;
        *a = cff_nib[i] ^ cff_nib_ma;
        *b = cff_nib[shifted] ^ cff_nib_mb;
    }

    let mut cff_sbox_raw = [0u8; 256];
    for (i, slot) in cff_sbox_raw.iter_mut().enumerate() {
        *slot = i as u8;
    }
    rng.shuffle(&mut cff_sbox_raw);
    let mut cff_sbox256_s0 = [0u8; 256];
    let mut cff_sbox256_s1 = [0u8; 256];
    for i in 0..256usize {
        let m = rng.next_u8();
        cff_sbox256_s0[i] = m;
        cff_sbox256_s1[i] = cff_sbox_raw[i] ^ m;
    }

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
    let trailer_v3_magic = parse_8_bytes("KIWI_TRAILER_V3_MAGIC").unwrap_or_else(|| {
        secret
            .as_deref()
            .map(|s| derive_marker_bytes(s, b"trailer-v3"))
            .unwrap_or(*b"KWSIGV3!")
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

    let mut wb_rng = rng.derive_sub(b"kiwi-shield-wb-v2", &attest_raw);
    let wb_net = WhiteboxAttestNet::build(&mut wb_rng);

    let mut out = format!(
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
         pub const OBF_SBOX: [u8; 256] = {obf_sbox:?};\n\
         pub const OBF_SBOX_IDX_MASK: u8 = 0x{obf_sbox_idx_mask:02X};\n\
         pub static OBF_INV_SBOX_S0: [u8; 256] = {obf_inv_sbox_s0:?};\n\
         pub static OBF_INV_SBOX_S1: [u8; 256] = {obf_inv_sbox_s1:?};\n\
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
         pub const CFF_PA0: u64 = 0x{cff_pa0:016X};\n\
         pub const CFF_PA1: u64 = 0x{cff_pa1:016X};\n\
         pub const CFF_PA2: u64 = 0x{cff_pa2:016X};\n\
         pub const CFF_PA3: u64 = 0x{cff_pa3:016X};\n\
         pub const CFF_PB0: u64 = 0x{cff_pb0:016X};\n\
         pub const CFF_PB1: u64 = 0x{cff_pb1:016X};\n\
         pub const CFF_PB2: u64 = 0x{cff_pb2:016X};\n\
         pub const CFF_PB3: u64 = 0x{cff_pb3:016X};\n\
         pub static CFF_SBOX_A: [u8; 16] = {cff_sbox_a:?};\n\
         pub static CFF_SBOX_B: [u8; 16] = {cff_sbox_b:?};\n\
         pub static CFF_SBOX256_S0: [u8; 256] = {cff_sbox256_s0:?};\n\
         pub static CFF_SBOX256_S1: [u8; 256] = {cff_sbox256_s1:?};\n\
         pub const CFF_NIB_MA: u8 = 0x{cff_nib_ma:02X};\n\
         pub const CFF_NIB_MB: u8 = 0x{cff_nib_mb:02X};\n\
         pub const WD_JITTER_SEED: u64 = 0x{wd_jitter_seed:016X};\n\
         pub const WD_JITTER_MUL: u64 = 0x{wd_jitter_mul:016X};\n\
         pub const SHIELD_TRAILER_MAGIC: [u8; 8] = {trailer_magic:?};\n\
         pub const SHIELD_TRAILER_V2_MAGIC: [u8; 8] = {trailer_v2_magic:?};\n\
         pub const SHIELD_TRAILER_V3_MAGIC: [u8; 8] = {trailer_v3_magic:?};\n\
         pub const SHIELD_VAULT_MAGIC: [u8; 8] = {vault_magic:?};\n\
         pub const SHIELD_VAULT_SECTION: [u8; 8] = {vault_section:?};\n"
    );

    wb_net.emit(&mut out, &attest_raw, &mut rng);

    let out_dir = env::var("OUT_DIR").expect("OUT_DIR not set");
    fs::write(Path::new(&out_dir).join("shield_generated.rs"), out)
        .expect("failed to write shield_generated.rs");
}
