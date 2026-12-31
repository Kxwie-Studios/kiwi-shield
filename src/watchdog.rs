use crate::anti_debug::{
    hide_current_thread_from_debugger, probe_debug_flags, probe_soft_telemetry_flags,
    FLAG_IAT_HOOKED, FLAG_NTDLL_HOOKED, FLAG_RDATA_TAMPER, FLAG_WATCHDOG_FROZEN,
};
use crate::pe_integrity::{capture_live_pe_integrity, PeIntegritySnapshot};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub const WATCHDOG_FLAG_TEXT_DRIFT: u64 = 1 << 16;
pub const WATCHDOG_FLAG_RDATA_DRIFT: u64 = 1 << 17;

#[cfg(all(windows, target_arch = "x86_64"))]
fn read_kuser_interrupt_time_ms() -> u64 {
    unsafe {
        let base = kiwi_obf_macro::obf_u64!(0x7FFE_0008) as usize;
        for _ in 0..8 {
            let hi1 = core::ptr::read_volatile((base + 4) as *const u32);
            let lo = core::ptr::read_volatile(base as *const u32);
            let hi2 = core::ptr::read_volatile((base + 8) as *const u32);
            if hi1 == hi2 {
                let ticks_100ns = ((hi1 as u64) << 32) | (lo as u64);
                return ticks_100ns / 10_000;
            }
        }
    }
    0
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
fn read_kuser_interrupt_time_ms() -> u64 {
    0
}

fn step_chain(chain_key: &[u8; 32], prev: u64, beat_hash_seed: u64, beat_no: u64) -> u64 {
    let mut bh = blake3::Hasher::new_keyed(chain_key);
    bh.update(&prev.to_le_bytes());
    bh.update(&beat_hash_seed.to_le_bytes());
    bh.update(&beat_no.to_le_bytes());
    let digest = bh.finalize();
    u64::from_le_bytes(digest.as_bytes()[0..8].try_into().unwrap())
}

fn compute_beat_mac(
    chain_key: &[u8; 32],
    initial_seed: u64,
    beat_no: u64,
    chain_val: u64,
    elapsed_ms: u64,
    kuser_ms: u64,
) -> u64 {
    let dom = crate::obf_stack_str!("kw-wd-mac-v2");
    let mut bh = blake3::Hasher::new_keyed(chain_key);
    bh.update(dom.as_bytes());
    bh.update(&initial_seed.to_le_bytes());
    bh.update(&beat_no.to_le_bytes());
    bh.update(&chain_val.to_le_bytes());
    bh.update(&elapsed_ms.to_le_bytes());
    bh.update(&kuser_ms.to_le_bytes());
    let digest = bh.finalize();
    u64::from_le_bytes(digest.as_bytes()[0..8].try_into().unwrap())
}

struct BeatSnapshot {
    beat_no: u64,
    chain_val: u64,
    elapsed_ms: u64,
    kuser_ms: u64,
    beat_mac: u64,
}

pub struct IntegrityWatchdog {
    latched_tamper_mask: Arc<AtomicU64>,
    soft_telemetry_mask: Arc<AtomicU64>,
    stop_signal: Arc<(Mutex<bool>, Condvar)>,
    beat_seq: Arc<AtomicU64>,
    heartbeat_count: Arc<AtomicU64>,
    spawn_instant: Instant,
    spawn_kuser_ms: u64,
    last_beat_elapsed_ms: Arc<AtomicU64>,
    last_beat_kuser_ms: Arc<AtomicU64>,
    initial_chain_seed: u64,
    heartbeat_chain: Arc<AtomicU64>,
    heartbeat_mac: Arc<AtomicU64>,
    chain_key: Zeroizing<[u8; 32]>,
    verified_checkpoint: Mutex<(u64, u64)>,
    latest_snapshot: Arc<RwLock<Option<PeIntegritySnapshot>>>,
    join_handle: Option<JoinHandle<()>>,
}

impl IntegrityWatchdog {
    pub fn spawn(
        expected_pe_hash: [u8; 32],
        expected_rdata_hash: [u8; 32],
        initial_tamper_mask: u64,
        initial_snapshot: Option<PeIntegritySnapshot>,
    ) -> Self {
        let latched = Arc::new(AtomicU64::new(initial_tamper_mask));
        let soft_telemetry = Arc::new(AtomicU64::new(0));
        let stop_signal = Arc::new((Mutex::new(false), Condvar::new()));
        let beat_seq = Arc::new(AtomicU64::new(0));
        let heartbeats = Arc::new(AtomicU64::new(0));
        let spawn_instant = Instant::now();
        let spawn_kuser_ms = read_kuser_interrupt_time_ms();
        let last_beat = Arc::new(AtomicU64::new(0));
        let last_beat_kuser = Arc::new(AtomicU64::new(spawn_kuser_ms));
        let initial_chain_seed =
            u64::from_le_bytes(expected_pe_hash[0..8].try_into().unwrap_or([0; 8]));
        let mut chain_key_raw = Zeroizing::new([0u8; 32]);
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, chain_key_raw.as_mut());
        let thread_chain_key = Zeroizing::new(*chain_key_raw);
        let chain = Arc::new(AtomicU64::new(initial_chain_seed));
        let init_mac = compute_beat_mac(
            &chain_key_raw,
            initial_chain_seed,
            0,
            initial_chain_seed,
            0,
            spawn_kuser_ms,
        );
        let beat_mac = Arc::new(AtomicU64::new(init_mac));
        let latest_snapshot = Arc::new(RwLock::new(initial_snapshot));

        let l_clone = Arc::clone(&latched);
        let s_clone = Arc::clone(&soft_telemetry);
        let stop_clone = Arc::clone(&stop_signal);
        let seq_clone = Arc::clone(&beat_seq);
        let h_clone = Arc::clone(&heartbeats);
        let b_clone = Arc::clone(&last_beat);
        let bk_clone = Arc::clone(&last_beat_kuser);
        let c_clone = Arc::clone(&chain);
        let m_clone = Arc::clone(&beat_mac);
        let snap_clone = Arc::clone(&latest_snapshot);

        let join_handle = std::thread::Builder::new()
            .spawn(move || {
                let hide_ok = hide_current_thread_from_debugger();
                let mut jitter_state: u64 =
                    crate::shield_gen::WD_JITTER_SEED ^ (expected_pe_hash[0] as u64);

                loop {
                    let (ref lock, ref cvar) = *stop_clone;
                    if *lock.lock().unwrap_or_else(|e| e.into_inner()) {
                        break;
                    }

                    let mut hard_mask = 0u64;
                    let mut soft_mask = if cfg!(all(windows, not(debug_assertions))) && !hide_ok {
                        crate::anti_debug::FLAG_NT_DEBUG_FLAGS
                    } else {
                        0u64
                    };
                    let mut beat_hash_seed = 0u64;

                    match capture_live_pe_integrity() {
                        Ok(snap) => {
                            if snap.text_blake3 != expected_pe_hash
                                || snap.text_slack_tampered
                                || snap.cfg_pointer_tampered
                            {
                                hard_mask |= WATCHDOG_FLAG_TEXT_DRIFT;
                            }
                            if snap.rdata_size > 0 && snap.rdata_blake3 != expected_rdata_hash {
                                hard_mask |= WATCHDOG_FLAG_RDATA_DRIFT | FLAG_RDATA_TAMPER;
                            }
                            if snap.iat_hook_suspects > 0 {
                                hard_mask |= FLAG_IAT_HOOKED;
                            }

                            if snap.ntdll_antidebug_hook_suspects > 0 {
                                hard_mask |= FLAG_NTDLL_HOOKED;
                            }
                            hard_mask |= probe_debug_flags(snap.inline_hook_suspects);
                            let mon = crate::monitor_guard::check_active_monitors(false);
                            if mon.blocked || mon.flags != 0 {
                                hard_mask |= crate::monitor_flags_to_tamper_mask(mon.flags);
                            }

                            if snap.ntdll_hook_suspects > 0 {
                                soft_mask |= FLAG_NTDLL_HOOKED;
                            }
                            soft_mask |= probe_soft_telemetry_flags(snap.inline_hook_suspects);

                            beat_hash_seed =
                                u64::from_le_bytes(snap.text_blake3[0..8].try_into().unwrap());
                            if let Ok(mut w) = snap_clone.write() {
                                *w = Some(snap);
                            }
                        }
                        Err(_) => {
                            hard_mask |= WATCHDOG_FLAG_TEXT_DRIFT;
                        }
                    }

                    s_clone.store(soft_mask, Ordering::Relaxed);

                    #[cfg(not(debug_assertions))]
                    if hard_mask != 0 {
                        l_clone.fetch_or(hard_mask, Ordering::SeqCst);
                    }
                    #[cfg(debug_assertions)]
                    let _ = (&l_clone, hard_mask);

                    let elapsed_ms = spawn_instant.elapsed().as_millis() as u64;
                    let kuser_ms = read_kuser_interrupt_time_ms();

                    seq_clone.fetch_add(1, Ordering::AcqRel);
                    let prev_beats = h_clone.load(Ordering::Relaxed);
                    let beat_no = prev_beats.wrapping_add(1);
                    let prev_chain = c_clone.load(Ordering::Relaxed);
                    let next_chain =
                        step_chain(&thread_chain_key, prev_chain, beat_hash_seed, beat_no);
                    let next_mac = compute_beat_mac(
                        &thread_chain_key,
                        initial_chain_seed,
                        beat_no,
                        next_chain,
                        elapsed_ms,
                        kuser_ms,
                    );
                    h_clone.store(beat_no, Ordering::Relaxed);
                    b_clone.store(elapsed_ms, Ordering::Relaxed);
                    bk_clone.store(kuser_ms, Ordering::Relaxed);
                    c_clone.store(next_chain, Ordering::Relaxed);
                    m_clone.store(next_mac, Ordering::Relaxed);
                    seq_clone.fetch_add(1, Ordering::Release);

                    jitter_state = jitter_state
                        .wrapping_mul(crate::shield_gen::WD_JITTER_MUL)
                        .wrapping_add(1);
                    let sleep_ms = 4000 + ((jitter_state >> 32) % 3500);

                    let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                    if *guard {
                        break;
                    }
                    let (guard, _) = cvar
                        .wait_timeout(guard, Duration::from_millis(sleep_ms))
                        .unwrap_or_else(|e| e.into_inner());
                    if *guard {
                        break;
                    }
                }
            })
            .ok();

        Self {
            latched_tamper_mask: latched,
            soft_telemetry_mask: soft_telemetry,
            stop_signal,
            beat_seq,
            heartbeat_count: heartbeats,
            spawn_instant,
            spawn_kuser_ms,
            last_beat_elapsed_ms: last_beat,
            last_beat_kuser_ms: last_beat_kuser,
            initial_chain_seed,
            heartbeat_chain: chain,
            heartbeat_mac: beat_mac,
            chain_key: chain_key_raw,
            verified_checkpoint: Mutex::new((0, initial_chain_seed)),
            latest_snapshot,
            join_handle,
        }
    }

    fn read_beat_snapshot(&self) -> Option<BeatSnapshot> {
        for _ in 0..32 {
            let s1 = self.beat_seq.load(Ordering::Acquire);
            if (s1 & 1) != 0 {
                std::hint::spin_loop();
                continue;
            }
            let beat_no = self.heartbeat_count.load(Ordering::Relaxed);
            let chain_val = self.heartbeat_chain.load(Ordering::Relaxed);
            let elapsed_ms = self.last_beat_elapsed_ms.load(Ordering::Relaxed);
            let kuser_ms = self.last_beat_kuser_ms.load(Ordering::Relaxed);
            let beat_mac = self.heartbeat_mac.load(Ordering::Relaxed);
            core::sync::atomic::fence(Ordering::Acquire);
            let s2 = self.beat_seq.load(Ordering::Acquire);
            if s1 == s2 {
                return Some(BeatSnapshot {
                    beat_no,
                    chain_val,
                    elapsed_ms,
                    kuser_ms,
                    beat_mac,
                });
            }
        }
        None
    }

    fn verify_chain_and_ticks(&self, max_stale_ms: u64) -> bool {
        let Some(snap) = self.read_beat_snapshot() else {
            return false;
        };

        let expected_mac = compute_beat_mac(
            &self.chain_key,
            self.initial_chain_seed,
            snap.beat_no,
            snap.chain_val,
            snap.elapsed_ms,
            snap.kuser_ms,
        );
        if snap.beat_mac != expected_mac {
            return false;
        }

        let mut cp = self
            .verified_checkpoint
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (cp_beat, cp_chain) = *cp;
        if snap.beat_no < cp_beat {
            return false;
        }
        if snap.beat_no == cp_beat {
            if snap.chain_val != cp_chain {
                return false;
            }
        } else {
            let delta = snap.beat_no.saturating_sub(cp_beat);
            if delta > 4096 {
                return false;
            }
            let mut cur = cp_chain;
            for step in (cp_beat + 1)..=snap.beat_no {
                cur = step_chain(&self.chain_key, cur, self.initial_chain_seed, step);
            }
            if cur != snap.chain_val {
                return false;
            }
            *cp = (snap.beat_no, snap.chain_val);
        }
        drop(cp);

        let now_elapsed = self.spawn_instant.elapsed().as_millis() as u64;
        if snap.elapsed_ms > now_elapsed.saturating_add(2_000) {
            return false;
        }
        if now_elapsed.saturating_sub(snap.elapsed_ms) > max_stale_ms {
            return false;
        }

        let now_kuser = read_kuser_interrupt_time_ms();
        if now_kuser > 0 && self.spawn_kuser_ms > 0 {
            if snap.kuser_ms < self.spawn_kuser_ms
                || snap.kuser_ms > now_kuser.saturating_add(2_000)
            {
                return false;
            }
            if now_kuser.saturating_sub(snap.kuser_ms) > max_stale_ms {
                return false;
            }
        }

        true
    }

    #[cfg(test)]
    pub fn forge_heartbeat_for_test(&self, delta_beats: u64, forged_chain: u64) {
        self.heartbeat_count
            .fetch_add(delta_beats, Ordering::SeqCst);
        self.heartbeat_chain.store(forged_chain, Ordering::SeqCst);
    }

    pub fn tamper_mask(&self) -> u64 {
        self.latched_tamper_mask.load(Ordering::SeqCst)
    }

    pub fn soft_telemetry_mask(&self) -> u64 {
        self.soft_telemetry_mask.load(Ordering::Relaxed)
    }

    pub fn latest_snapshot(&self) -> Option<PeIntegritySnapshot> {
        self.latest_snapshot
            .read()
            .ok()
            .and_then(|guard| guard.clone())
    }

    pub fn heartbeats(&self) -> u64 {
        self.heartbeat_count.load(Ordering::Acquire)
    }

    pub fn heartbeat_chain(&self) -> u64 {
        self.heartbeat_chain.load(Ordering::Acquire)
    }

    pub fn live_epoch(&self) -> u64 {
        match self.read_beat_snapshot() {
            Some(snap) => core::hint::black_box(snap.beat_no ^ snap.chain_val),
            None => 0,
        }
    }

    pub fn wait_next_epoch(&self, timeout: Duration) -> Option<u64> {
        if self.ping_watchdog(timeout) {
            Some(self.live_epoch())
        } else {
            None
        }
    }

    pub fn live_health_poison(&self) -> u64 {
        let alive = matches!(self.join_handle, Some(ref h) if !h.is_finished());
        let tamper = self.latched_tamper_mask.load(Ordering::SeqCst);
        let chain_ok = alive && self.verify_chain_and_ticks(30_000);
        let frozen_bit = if chain_ok { 0 } else { FLAG_WATCHDOG_FROZEN };
        let combined = core::hint::black_box(tamper | frozen_bit);
        let nz = (combined | combined.wrapping_neg()) >> 63;
        let mask = 0u64.wrapping_sub(nz);
        let chain_mix = self.heartbeat_chain.load(Ordering::Acquire).rotate_left(13);
        core::hint::black_box(((combined ^ chain_mix) | 1) & mask)
    }

    pub fn is_frozen_fast(&self) -> bool {
        match self.join_handle {
            None => {
                #[cfg(not(debug_assertions))]
                self.latched_tamper_mask
                    .fetch_or(FLAG_WATCHDOG_FROZEN, Ordering::SeqCst);
                return true;
            }
            Some(ref h) if h.is_finished() => {
                #[cfg(not(debug_assertions))]
                self.latched_tamper_mask
                    .fetch_or(FLAG_WATCHDOG_FROZEN, Ordering::SeqCst);
                return true;
            }
            _ => {}
        }

        let valid = self.verify_chain_and_ticks(30_000);
        #[cfg(not(debug_assertions))]
        if !valid {
            self.latched_tamper_mask
                .fetch_or(FLAG_WATCHDOG_FROZEN, Ordering::SeqCst);
        }
        !valid
    }

    pub fn ping_watchdog(&self, timeout: Duration) -> bool {
        let before_beats = self.heartbeat_count.load(Ordering::Acquire);
        let (ref lock, ref cvar) = *self.stop_signal;
        {
            let _guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            cvar.notify_one();
        }
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if self.heartbeat_count.load(Ordering::Acquire) > before_beats {
                return true;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        false
    }

    pub fn is_frozen(&self) -> bool {
        match self.join_handle {
            None => {
                #[cfg(not(debug_assertions))]
                self.latched_tamper_mask
                    .fetch_or(FLAG_WATCHDOG_FROZEN, Ordering::SeqCst);
                return true;
            }
            Some(ref h) if h.is_finished() => {
                #[cfg(not(debug_assertions))]
                self.latched_tamper_mask
                    .fetch_or(FLAG_WATCHDOG_FROZEN, Ordering::SeqCst);
                return true;
            }
            _ => {}
        }

        let last = self.last_beat_elapsed_ms.load(Ordering::Acquire);
        let now = self.spawn_instant.elapsed().as_millis() as u64;
        if now.saturating_sub(last) > 12_000 && !self.ping_watchdog(Duration::from_millis(2_500)) {
            #[cfg(not(debug_assertions))]
            self.latched_tamper_mask
                .fetch_or(FLAG_WATCHDOG_FROZEN, Ordering::SeqCst);
            return true;
        }

        let frozen = !self.verify_chain_and_ticks(12_000);
        #[cfg(not(debug_assertions))]
        if frozen {
            self.latched_tamper_mask
                .fetch_or(FLAG_WATCHDOG_FROZEN, Ordering::SeqCst);
        }
        frozen
    }
}

impl Drop for IntegrityWatchdog {
    fn drop(&mut self) {
        let (ref lock, ref cvar) = *self.stop_signal;
        if let Ok(mut stopped) = lock.lock() {
            *stopped = true;
            cvar.notify_all();
        }
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn watchdog_detects_forged_heartbeat_count_and_chain_immediately() {
        let live = capture_live_pe_integrity().expect("live pe");
        let wd = IntegrityWatchdog::spawn(live.text_blake3, live.rdata_blake3, 0, Some(live));
        assert!(wd.ping_watchdog(Duration::from_secs(3)));
        assert!(!wd.is_frozen_fast());
        assert!(!wd.is_frozen());

        wd.forge_heartbeat_for_test(1, 1);
        assert!(wd.is_frozen_fast());
        assert!(wd.is_frozen());
        assert_ne!(wd.live_health_poison(), 0);
    }

    #[test]
    fn watchdog_live_epoch_advances_and_health_poison_stays_zero_when_clean() {
        let live = capture_live_pe_integrity().expect("live pe");
        let wd = IntegrityWatchdog::spawn(live.text_blake3, live.rdata_blake3, 0, Some(live));
        let e1 = wd.wait_next_epoch(Duration::from_secs(3)).expect("epoch 1");
        let e2 = wd.wait_next_epoch(Duration::from_secs(3)).expect("epoch 2");
        assert_ne!(e1, 0);
        assert_ne!(e1, e2);
        assert_eq!(wd.live_health_poison(), 0);
    }
}
