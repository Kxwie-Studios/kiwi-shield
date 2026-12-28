#[cfg(not(debug_assertions))]
use crate::anti_debug::FLAG_WATCHDOG_FROZEN;
use crate::anti_debug::{
    hide_current_thread_from_debugger, probe_debug_flags, probe_soft_telemetry_flags,
    FLAG_IAT_HOOKED, FLAG_NTDLL_HOOKED, FLAG_RDATA_TAMPER,
};
use crate::pe_integrity::{capture_live_pe_integrity, PeIntegritySnapshot};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub const WATCHDOG_FLAG_TEXT_DRIFT: u64 = 1 << 16;
pub const WATCHDOG_FLAG_RDATA_DRIFT: u64 = 1 << 17;

pub struct IntegrityWatchdog {
    latched_tamper_mask: Arc<AtomicU64>,
    soft_telemetry_mask: Arc<AtomicU64>,
    stop_signal: Arc<(Mutex<bool>, Condvar)>,
    heartbeat_count: Arc<AtomicU64>,
    spawn_instant: Instant,
    last_beat_elapsed_ms: Arc<AtomicU64>,
    initial_chain_seed: u64,
    heartbeat_chain: Arc<AtomicU64>,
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
        let heartbeats = Arc::new(AtomicU64::new(0));
        let spawn_instant = Instant::now();
        let last_beat = Arc::new(AtomicU64::new(0));
        let initial_chain_seed =
            u64::from_le_bytes(expected_pe_hash[0..8].try_into().unwrap_or([0; 8]));
        let mut chain_key = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut chain_key);
        let chain = Arc::new(AtomicU64::new(initial_chain_seed));
        let latest_snapshot = Arc::new(RwLock::new(initial_snapshot));

        let l_clone = Arc::clone(&latched);
        let s_clone = Arc::clone(&soft_telemetry);
        let stop_clone = Arc::clone(&stop_signal);
        let h_clone = Arc::clone(&heartbeats);
        let b_clone = Arc::clone(&last_beat);
        let c_clone = Arc::clone(&chain);
        let snap_clone = Arc::clone(&latest_snapshot);

        // Omit custom thread name so the integrity watchdog isn't trivially spotlighted in Process Hacker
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
                            // Tier-1 anti-debug ntdll hooks (ScyllaHide / TitanHide / Frida) are HARD tamper!
                            if snap.ntdll_antidebug_hook_suspects > 0 {
                                hard_mask |= FLAG_NTDLL_HOOKED;
                            }
                            hard_mask |= probe_debug_flags(snap.inline_hook_suspects);

                            // Tier-2 general ntdll hooks (AV/EDR memory hooks) remain soft telemetry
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

                    let beat_no = h_clone.fetch_add(1, Ordering::Release) + 1;
                    let elapsed_ms = spawn_instant.elapsed().as_millis() as u64;
                    b_clone.store(elapsed_ms, Ordering::Release);

                    let prev = c_clone.load(Ordering::Relaxed);
                    let mut bh = blake3::Hasher::new_keyed(&chain_key);
                    bh.update(&prev.to_le_bytes());
                    bh.update(&beat_hash_seed.to_le_bytes());
                    bh.update(&beat_no.to_le_bytes());
                    let digest = bh.finalize();
                    let next_chain =
                        u64::from_le_bytes(digest.as_bytes()[0..8].try_into().unwrap());
                    c_clone.store(next_chain, Ordering::Release);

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
            heartbeat_count: heartbeats,
            spawn_instant,
            last_beat_elapsed_ms: last_beat,
            initial_chain_seed,
            heartbeat_chain: chain,
            latest_snapshot,
            join_handle,
        }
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

        let last = self.last_beat_elapsed_ms.load(Ordering::Acquire);
        let now = self.spawn_instant.elapsed().as_millis() as u64;
        if now.saturating_sub(last) > 30_000 {
            return true;
        }

        let beats = self.heartbeat_count.load(Ordering::Acquire);
        beats > 1 && self.heartbeat_chain.load(Ordering::Acquire) == self.initial_chain_seed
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
        if now.saturating_sub(last) > 12_000 {
            // Wake the watchdog thread to distinguish Modern Standby (S0ix) resume from a suspended thread
            if self.ping_watchdog(Duration::from_millis(2_500)) {
                return false;
            }
            #[cfg(not(debug_assertions))]
            self.latched_tamper_mask
                .fetch_or(FLAG_WATCHDOG_FROZEN, Ordering::SeqCst);
            return true;
        }

        let beats = self.heartbeat_count.load(Ordering::Acquire);
        let frozen = beats > 1
            && self.heartbeat_chain.load(Ordering::Acquire) == self.initial_chain_seed;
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
