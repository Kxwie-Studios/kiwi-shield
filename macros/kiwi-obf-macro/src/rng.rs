use std::collections::hash_map::RandomState;
use std::collections::HashMap;
use std::hash::{BuildHasher, Hasher};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

type CallsiteKey = (String, Vec<u8>, usize, usize);
static CALLSITE_COUNTS: OnceLock<Mutex<HashMap<CallsiteKey, u64>>> = OnceLock::new();

fn next_callsite_seq(domain: &str, context: &[u8], line: usize, col: usize) -> u64 {
    let map = CALLSITE_COUNTS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
    let key = (domain.to_string(), context.to_vec(), line, col);
    let entry = guard.entry(key).or_insert(0);
    let seq = *entry;
    *entry = entry.wrapping_add(1);
    seq
}

/// Lazily initialized per-process random root key used ONLY when neither
/// `KIWI_SHIELD_BUILD_SECRET`, `KIWI_SHIELD_BUILD_SEED`, nor `KIWI_OBF_SEED` is set.
static PROCESS_ENTROPY: OnceLock<[u64; 4]> = OnceLock::new();

#[inline]
fn sip_round(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
    *v0 = v0.wrapping_add(*v1);
    *v1 = v1.rotate_left(13);
    *v1 ^= *v0;
    *v0 = v0.rotate_left(32);
    *v2 = v2.wrapping_add(*v3);
    *v3 = v3.rotate_left(16);
    *v3 ^= *v2;
    *v0 = v0.wrapping_add(*v3);
    *v3 = v3.rotate_left(21);
    *v3 ^= *v0;
    *v2 = v2.wrapping_add(*v1);
    *v1 = v1.rotate_left(17);
    *v1 ^= *v2;
    *v2 = v2.rotate_left(32);
}

/// Deterministic, dependency-free SipHash-2-4 implementation used for seed derivation.
struct SipHash24 {
    v0: u64,
    v1: u64,
    v2: u64,
    v3: u64,
    tail: u64,
    tail_len: usize,
    total_len: usize,
}

impl SipHash24 {
    fn new(k0: u64, k1: u64) -> Self {
        Self {
            v0: k0 ^ 0x736f_6d65_7073_6575,
            v1: k1 ^ 0x646f_7261_6e64_6f6d,
            v2: k0 ^ 0x6c79_6765_6e65_7261,
            v3: k1 ^ 0x7465_6462_7974_6573,
            tail: 0,
            tail_len: 0,
            total_len: 0,
        }
    }

    #[inline]
    fn compress(&mut self, m: u64) {
        self.v3 ^= m;
        sip_round(&mut self.v0, &mut self.v1, &mut self.v2, &mut self.v3);
        sip_round(&mut self.v0, &mut self.v1, &mut self.v2, &mut self.v3);
        self.v0 ^= m;
    }

    fn write(&mut self, bytes: &[u8]) {
        self.total_len = self.total_len.wrapping_add(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            self.tail |= (bytes[i] as u64) << (self.tail_len * 8);
            self.tail_len += 1;
            if self.tail_len == 8 {
                let m = self.tail;
                self.tail = 0;
                self.tail_len = 0;
                self.compress(m);
            }
            i += 1;
        }
    }

    fn write_u64(&mut self, v: u64) {
        self.write(&v.to_le_bytes());
    }

    fn write_len_prefixed(&mut self, bytes: &[u8]) {
        self.write_u64(bytes.len() as u64);
        self.write(bytes);
    }

    fn finish(mut self) -> u64 {
        let b = ((self.total_len as u64 & 0xff) << 56) | self.tail;
        self.compress(b);
        self.v2 ^= 0xff;
        for _ in 0..4 {
            sip_round(&mut self.v0, &mut self.v1, &mut self.v2, &mut self.v3);
        }
        self.v0 ^ self.v1 ^ self.v2 ^ self.v3
    }
}

fn read_non_empty_env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.trim().is_empty())
}

fn process_entropy_words() -> [u64; 4] {
    *PROCESS_ENTROPY.get_or_init(|| {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0xA11C_E551_CAFE_BABE_1234_5678_9ABC_DEF0);
        let pid = std::process::id() as u64;
        let mut out = [0u64; 4];
        for (idx, slot) in out.iter_mut().enumerate() {
            let mut h = RandomState::new().build_hasher();
            h.write(b"kiwi-obf-proc-entropy-v2");
            h.write_u64(idx as u64);
            h.write_u64(nanos as u64);
            h.write_u64((nanos >> 64) as u64);
            h.write_u64(pid);
            *slot = h.finish() ^ (nanos as u64).rotate_left(((idx as u32) * 13 + 7) & 63);
        }
        out
    })
}

/// Cryptographically strong, zero-dependency ChaCha12-based PRNG seeded via
/// deterministic SipHash-2-4 key derivation.
pub struct MacroRng {
    key: [u32; 8],
    nonce: [u32; 3],
    counter: u32,
    buf: [u64; 8],
    buf_idx: usize,
}

impl MacroRng {
    pub fn for_callsite(domain: &str, context: &[u8], line: usize, col: usize) -> Self {
        let seq = next_callsite_seq(domain, context, line, col);
        let secret = read_non_empty_env("KIWI_SHIELD_BUILD_SECRET");
        let build_seed = read_non_empty_env("KIWI_SHIELD_BUILD_SEED");
        let obf_seed = read_non_empty_env("KIWI_OBF_SEED");
        Self::for_callsite_with_inputs(
            domain,
            context,
            line,
            col,
            seq,
            secret.as_deref(),
            build_seed.as_deref(),
            obf_seed.as_deref(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn for_callsite_with_inputs(
        domain: &str,
        context: &[u8],
        line: usize,
        col: usize,
        seq: u64,
        secret: Option<&str>,
        build_seed: Option<&str>,
        obf_seed: Option<&str>,
    ) -> Self {
        // Derive 44 bytes (32-byte ChaCha key + 12-byte nonce) using 6 independent
        // keyed SipHash-2-4 invocations. When any explicit seed/secret env var is set,
        // derivation is 100% deterministic and reproducible across builds/machines.
        let mut words = [0u64; 6];
        for (lane, slot) in words.iter_mut().enumerate() {
            let k0 = 0x243F_6A88_85A3_08D3_u64
                .wrapping_add((lane as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
            let k1 = 0x1319_8A2E_0370_7344_u64
                .wrapping_add((lane as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9));
            let mut h = SipHash24::new(k0, k1);
            h.write_len_prefixed(b"kiwi-obf-macro-v2");
            h.write_len_prefixed(domain.as_bytes());
            h.write_u64(lane as u64);

            if secret.is_some() || build_seed.is_some() {
                h.write(b"explicit-shield");
                if let Some(s) = secret {
                    h.write(b"S");
                    h.write_len_prefixed(s.as_bytes());
                }
                if let Some(s) = build_seed {
                    h.write(b"D");
                    h.write_len_prefixed(s.trim().as_bytes());
                }
            } else if let Some(s) = obf_seed {
                h.write(b"explicit-obf");
                h.write_len_prefixed(s.trim().as_bytes());
            } else {
                h.write(b"ephemeral");
                for w in process_entropy_words() {
                    h.write_u64(w);
                }
            }

            h.write_u64(seq);
            h.write_u64(line as u64);
            h.write_u64(col as u64);
            h.write_len_prefixed(context);
            *slot = h.finish();
        }

        let key = [
            words[0] as u32,
            (words[0] >> 32) as u32,
            words[1] as u32,
            (words[1] >> 32) as u32,
            words[2] as u32,
            (words[2] >> 32) as u32,
            words[3] as u32,
            (words[3] >> 32) as u32,
        ];
        let nonce = [
            words[4] as u32,
            (words[4] >> 32) as u32,
            (words[5] ^ words[5].rotate_left(17)) as u32,
        ];

        Self {
            key,
            nonce,
            counter: 0,
            buf: [0u64; 8],
            buf_idx: 8,
        }
    }

    #[inline]
    fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        s[a] = s[a].wrapping_add(s[b]);
        s[d] ^= s[a];
        s[d] = s[d].rotate_left(16);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] ^= s[c];
        s[b] = s[b].rotate_left(12);
        s[a] = s[a].wrapping_add(s[b]);
        s[d] ^= s[a];
        s[d] = s[d].rotate_left(8);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] ^= s[c];
        s[b] = s[b].rotate_left(7);
    }

    fn refill(&mut self) {
        let initial: [u32; 16] = [
            0x6170_7865,
            0x3320_646e,
            0x7962_2d32,
            0x6b20_6574,
            self.key[0],
            self.key[1],
            self.key[2],
            self.key[3],
            self.key[4],
            self.key[5],
            self.key[6],
            self.key[7],
            self.counter,
            self.nonce[0],
            self.nonce[1],
            self.nonce[2],
        ];
        self.counter = self.counter.wrapping_add(1);

        let mut work = initial;
        for _ in 0..6 {
            Self::quarter_round(&mut work, 0, 4, 8, 12);
            Self::quarter_round(&mut work, 1, 5, 9, 13);
            Self::quarter_round(&mut work, 2, 6, 10, 14);
            Self::quarter_round(&mut work, 3, 7, 11, 15);
            Self::quarter_round(&mut work, 0, 5, 10, 15);
            Self::quarter_round(&mut work, 1, 6, 11, 12);
            Self::quarter_round(&mut work, 2, 7, 8, 13);
            Self::quarter_round(&mut work, 3, 4, 9, 14);
        }
        for i in 0..16 {
            work[i] = work[i].wrapping_add(initial[i]);
        }
        for i in 0..8 {
            self.buf[i] = (work[i * 2] as u64) | ((work[i * 2 + 1] as u64) << 32);
        }
        self.buf_idx = 0;
    }

    pub fn next_u64(&mut self) -> u64 {
        if self.buf_idx >= self.buf.len() {
            self.refill();
        }
        let v = self.buf[self.buf_idx];
        self.buf_idx += 1;
        v
    }

    pub fn next_u32(&mut self) -> u32 {
        (self.next_u64() & 0xFFFF_FFFF) as u32
    }

    pub fn next_odd_u64(&mut self) -> u64 {
        loop {
            let v = self.next_u64() | 1;
            if v != 1 && v != u64::MAX {
                return v;
            }
        }
    }

    pub fn next_odd_u32(&mut self) -> u32 {
        loop {
            let v = self.next_u32() | 1;
            if v != 1 && v != u32::MAX {
                return v;
            }
        }
    }

    pub fn next_range(&mut self, lo: u32, hi_inclusive: u32) -> u32 {
        debug_assert!(lo <= hi_inclusive);
        let span = (hi_inclusive - lo + 1) as u64;
        lo + (self.next_u64() % span) as u32
    }

    pub fn next_unique_state(&mut self, used: &mut Vec<u64>) -> u64 {
        loop {
            let cand = self.next_u64() | 1;
            if !used.contains(&cand) {
                used.push(cand);
                return cand;
            }
        }
    }

    pub fn shuffle<T>(&mut self, slice: &mut [T]) {
        for i in (1..slice.len()).rev() {
            let j = (self.next_u64() as usize) % (i + 1);
            slice.swap(i, j);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_secret_and_seed_are_deterministic() {
        let mut a = MacroRng::for_callsite_with_inputs(
            "obf_bytes",
            b"secret",
            42,
            10,
            7,
            Some("build-secret-v1"),
            Some("0xCAFEBABE"),
            None,
        );
        let mut b = MacroRng::for_callsite_with_inputs(
            "obf_bytes",
            b"secret",
            42,
            10,
            7,
            Some("build-secret-v1"),
            Some("0xCAFEBABE"),
            None,
        );
        for _ in 0..32 {
            assert_eq!(a.next_u64(), b.next_u64());
        }

        // Changing seed or fallback obf_seed changes output stream completely.
        let mut c = MacroRng::for_callsite_with_inputs(
            "obf_bytes",
            b"secret",
            42,
            10,
            7,
            None,
            None,
            Some("obf-fallback-seed"),
        );
        let mut d = MacroRng::for_callsite_with_inputs(
            "obf_bytes",
            b"secret",
            42,
            10,
            7,
            None,
            None,
            Some("obf-fallback-seed"),
        );
        let first_c = c.next_u64();
        let first_d = d.next_u64();
        assert_eq!(first_c, first_d);
        assert_ne!(first_c, a.next_u64());
    }

    #[test]
    fn same_line_col_invocations_never_collide() {
        let mut r1 = MacroRng::for_callsite("obf_u32", b"same", 10, 5);
        let mut r2 = MacroRng::for_callsite("obf_u32", b"same", 10, 5);
        assert_ne!(r1.next_u64(), r2.next_u64());
    }
}
