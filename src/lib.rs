pub mod anti_debug;
pub mod anti_re;
pub mod api_resolver;
pub mod cff;
pub mod dpapi;
pub mod envelope;
pub mod hwid;
pub mod mitigation;
pub mod monitor_guard;
pub mod obf;
pub mod pe_integrity;
pub mod pe_vault;
pub mod tpm_dpop;
pub mod watchdog;

pub use kiwi_obf_macro::kiwi_obf;

#[doc(hidden)]
pub mod shield_gen {
    include!(concat!(env!("OUT_DIR"), "/shield_generated.rs"));
}

use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD};
use base64::Engine;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use kiwi_vm::compiler::CompiledProgram;
use kiwi_vm::policy::precompiled_entitlement_policy_pair;
use kiwi_vm::{ExecutionProof, KiwiVm, VmError};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Deserialize)]
pub struct VerifiedJwtClaims {
    pub iss: String,
    pub aud: String,
    pub sub: String,
    pub email: String,
    pub role: String,
    pub tier: String,
    pub exp: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedActionLease {
    pub lease_id: String,
    pub subject_id: String,
    pub hwid_hash: String,
    pub issued_at: i64,
    pub ttl_secs: i64,
    pub payload_sha256: String,
    pub ed25519_sig_b64: String,
}

#[derive(Debug, Clone)]
pub struct ShieldConfig {
    pub release_signing_pubkey: Option<[u8; 32]>,
    pub device_key_name: String,
}

impl Default for ShieldConfig {
    fn default() -> Self {
        Self {
            release_signing_pubkey: None,
            device_key_name: tpm_dpop::DEFAULT_DEVICE_KEY_NAME.to_string(),
        }
    }
}

#[kiwi_obf_macro::kiwi_obf]
pub fn hmac_sha256_key32(key: &[u8; 32], message: &[u8]) -> [u8; 32] {
    let mut ipad = Zeroizing::new([0x36u8; 64]);
    let mut opad = Zeroizing::new([0x5cu8; 64]);
    for (i, &k) in key.iter().enumerate() {
        ipad[i] ^= k;
        opad[i] ^= k;
    }
    let mut inner = Sha256::new();
    inner.update(*ipad);
    inner.update(message);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(*opad);
    outer.update(inner_digest);
    let out = outer.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

#[kiwi_obf_macro::kiwi_obf]
pub fn verify_ed25519_jwt(
    token: &str,
    server_pubkey: &[u8; 32],
    expected_iss: &str,
    expected_aud: &str,
    now_epoch: u64,
) -> Option<VerifiedJwtClaims> {
    if server_pubkey == &[0u8; 32] || expected_iss.is_empty() || expected_aud.is_empty() {
        return None;
    }

    let mut parts_ok = false;
    let mut hdr_b64 = "";
    let mut pay_b64 = "";
    let mut sig_b64 = "";
    let mut sig_ok = false;
    let mut claims_out: Option<VerifiedJwtClaims> = None;

    crate::cff_flatten!(
        seed: 0xA1B2_C3D4_E5F6_0101,
        0 => {
            let mut parts = token.split('.');
            if let (Some(h), Some(p), Some(s), None) = (parts.next(), parts.next(), parts.next(), parts.next()) {
                hdr_b64 = h;
                pay_b64 = p;
                sig_b64 = s;
                parts_ok = true;
            }
        },
        1 => {
            if parts_ok {
                let alg_exp = crate::obf_str!("EdDSA");
                if let Ok(hdr_bytes) = URL_SAFE_NO_PAD.decode(hdr_b64) {
                    if let Ok(hdr_json) = serde_json::from_slice::<serde_json::Value>(&hdr_bytes) {
                        if hdr_json["alg"].as_str() == Some(alg_exp.as_str()) {
                            if let (Ok(sig_bytes), Ok(vk)) = (
                                URL_SAFE_NO_PAD.decode(sig_b64),
                                VerifyingKey::from_bytes(server_pubkey),
                            ) {
                                if let Ok(sig) = Signature::from_slice(&sig_bytes) {
                                    let signing_input = format!("{hdr_b64}.{pay_b64}");
                                    sig_ok = vk.verify(signing_input.as_bytes(), &sig).is_ok();
                                }
                            }
                        }
                    }
                }
            }
        },
        2 => {
            if sig_ok {
                if let Ok(pay_bytes) = URL_SAFE_NO_PAD.decode(pay_b64) {
                    if let Ok(claims) = serde_json::from_slice::<VerifiedJwtClaims>(&pay_bytes) {
                        if claims.iss == expected_iss
                            && claims.aud == expected_aud
                            && claims.exp > now_epoch
                        {
                            claims_out = Some(claims);
                        }
                    }
                }
            }
        },
    );

    claims_out
}

#[kiwi_obf_macro::kiwi_obf]
pub fn verify_action_lease(
    lease: &SignedActionLease,
    server_pubkey: &[u8; 32],
    domain_prefix: &str,
    expected_hwid: &str,
    expected_payload_sha256: &str,
    now_epoch: i64,
) -> bool {
    if server_pubkey == &[0u8; 32] || domain_prefix.is_empty() {
        return false;
    }

    let mut fresh_ok = false;
    let mut binding_ok = false;
    let mut sig_ok = false;

    crate::cff_flatten!(
        seed: 0xB2C3_D4E5_F601_0202,
        0 => {
            let max_valid = lease.issued_at.saturating_add(lease.ttl_secs).saturating_add(15);
            let max_issued = now_epoch.saturating_add(45);
            fresh_ok = lease.ttl_secs > 0
                && lease.ttl_secs <= 120
                && now_epoch <= max_valid
                && lease.issued_at <= max_issued;
        },
        1 => {
            if fresh_ok {
                binding_ok = lease.hwid_hash == expected_hwid
                    && lease.payload_sha256.eq_ignore_ascii_case(expected_payload_sha256)
                    && !lease.lease_id.is_empty();
            }
        },
        2 => {
            if binding_ok {
                if let (Ok(vk), Ok(sig_bytes)) = (
                    VerifyingKey::from_bytes(server_pubkey),
                    B64.decode(&lease.ed25519_sig_b64),
                ) {
                    if let Ok(sig) = Signature::from_slice(&sig_bytes) {
                        let transcript = format!(
                            "{}|{}|{}|{}|{}|{}|{}",
                            domain_prefix,
                            lease.lease_id,
                            lease.subject_id,
                            lease.hwid_hash,
                            lease.issued_at,
                            lease.ttl_secs,
                            lease.payload_sha256
                        );
                        sig_ok = vk.verify(transcript.as_bytes(), &sig).is_ok();
                    }
                }
            }
        },
    );

    fresh_ok && binding_ok && sig_ok
}

pub const FLAG_VAULT_EMBEDDED: u32 = 1 << 3;

pub const FLAG_MONITOR_PROCESS: u64 = 1 << 30;
pub const FLAG_MONITOR_WINDOW: u64 = 1 << 31;
pub const FLAG_MONITOR_DRIVER: u64 = 1 << 32;
pub const FLAG_MONITOR_ETW_REGISTRY: u64 = 1 << 33;
pub const FLAG_MONITOR_API_HOOK: u64 = 1 << 34;

pub fn classify_tamper_mask(mask: u64) -> &'static str {
    if mask == 0 {
        return "NONE";
    }

    const PE_OR_VAULT_MASK: u64 = anti_debug::FLAG_VAULT_TAMPER
        | anti_debug::FLAG_TRAILER_INVALID
        | anti_debug::FLAG_RDATA_TAMPER
        | anti_debug::FLAG_TEXT_PAGE_RWX
        | watchdog::WATCHDOG_FLAG_TEXT_DRIFT
        | watchdog::WATCHDOG_FLAG_RDATA_DRIFT;

    const HOOK_MASK: u64 = anti_debug::FLAG_IAT_HOOKED
        | anti_re::FLAG_CRITICAL_FN_HOOKED
        | anti_debug::FLAG_INLINE_HOOK
        | anti_debug::FLAG_NTDLL_HOOKED;

    const MONITOR_MASK: u64 = FLAG_MONITOR_PROCESS
        | FLAG_MONITOR_WINDOW
        | FLAG_MONITOR_DRIVER
        | FLAG_MONITOR_ETW_REGISTRY
        | FLAG_MONITOR_API_HOOK;

    const DEBUGGER_MASK: u64 = anti_debug::FLAG_IS_DEBUGGER_PRESENT
        | anti_debug::FLAG_REMOTE_DEBUGGER
        | anti_debug::FLAG_NT_DEBUG_PORT
        | anti_debug::FLAG_NT_DEBUG_FLAGS
        | anti_debug::FLAG_NT_DEBUG_OBJECT
        | anti_debug::FLAG_HARDWARE_BREAKPOINT
        | anti_debug::FLAG_PEB_NT_GLOBAL_FLAG
        | anti_debug::FLAG_DEBUGGER_PROCESS
        | anti_debug::FLAG_DEBUGGER_WINDOW
        | anti_debug::FLAG_SUSPICIOUS_MODULE
        | anti_debug::FLAG_WATCHDOG_FROZEN
        | anti_debug::FLAG_HEAP_DEBUG_FLAG
        | anti_debug::FLAG_RDTSC_ANOMALY
        | anti_debug::FLAG_TIMING_DRIFT
        | anti_debug::FLAG_MITM_ENV
        | anti_re::FLAG_KERNEL_DEBUGGER
        | anti_re::FLAG_INSTRUMENTATION_CB
        | anti_re::FLAG_UNBACKED_EXEC_THREAD
        | anti_re::FLAG_PAGE_GUARD_TRAP;

    if (mask & PE_OR_VAULT_MASK) != 0 {
        "PE_OR_VAULT_TAMPER"
    } else if (mask & HOOK_MASK) != 0 {
        "IAT_OR_PROLOGUE_HOOK"
    } else if (mask & DEBUGGER_MASK) != 0 {
        "DEBUGGER_ATTACHED"
    } else if (mask & MONITOR_MASK) != 0 {
        "MONITOR_CAPTURE_TOOL"
    } else {
        "PE_OR_VAULT_TAMPER"
    }
}

pub fn decode_tamper_flags(mask: u64) -> Vec<&'static str> {
    const TABLE: &[(u64, &str)] = &[
        (anti_debug::FLAG_IS_DEBUGGER_PRESENT, "IS_DEBUGGER_PRESENT"),
        (anti_debug::FLAG_REMOTE_DEBUGGER, "REMOTE_DEBUGGER"),
        (anti_debug::FLAG_NT_DEBUG_PORT, "NT_DEBUG_PORT"),
        (anti_debug::FLAG_NT_DEBUG_FLAGS, "NT_DEBUG_FLAGS"),
        (anti_debug::FLAG_NT_DEBUG_OBJECT, "NT_DEBUG_OBJECT"),
        (anti_debug::FLAG_HARDWARE_BREAKPOINT, "HARDWARE_BREAKPOINT"),
        (anti_debug::FLAG_RDTSC_ANOMALY, "RDTSC_ANOMALY"),
        (anti_debug::FLAG_INLINE_HOOK, "INLINE_HOOK"),
        (anti_debug::FLAG_TEXT_PAGE_RWX, "TEXT_PAGE_RWX"),
        (anti_debug::FLAG_SUSPICIOUS_MODULE, "SUSPICIOUS_MODULE"),
        (anti_debug::FLAG_TRAILER_INVALID, "TRAILER_INVALID"),
        (anti_debug::FLAG_RDATA_TAMPER, "RDATA_TAMPER"),
        (anti_debug::FLAG_TIMING_DRIFT, "TIMING_DRIFT"),
        (anti_debug::FLAG_PEB_NT_GLOBAL_FLAG, "PEB_NT_GLOBAL_FLAG"),
        (anti_debug::FLAG_DEBUGGER_PROCESS, "DEBUGGER_PROCESS"),
        (anti_debug::FLAG_WATCHDOG_FROZEN, "WATCHDOG_FROZEN"),
        (watchdog::WATCHDOG_FLAG_TEXT_DRIFT, "WATCHDOG_TEXT_DRIFT"),
        (watchdog::WATCHDOG_FLAG_RDATA_DRIFT, "WATCHDOG_RDATA_DRIFT"),
        (anti_debug::FLAG_NTDLL_HOOKED, "NTDLL_HOOKED"),
        (anti_debug::FLAG_DEBUGGER_WINDOW, "DEBUGGER_WINDOW"),
        (anti_debug::FLAG_MITM_ENV, "MITM_ENV"),
        (anti_debug::FLAG_IAT_HOOKED, "IAT_HOOKED"),
        (anti_debug::FLAG_HEAP_DEBUG_FLAG, "HEAP_DEBUG_FLAG"),
        (anti_debug::FLAG_VAULT_TAMPER, "VAULT_TAMPER"),
        (anti_re::FLAG_KERNEL_DEBUGGER, "KERNEL_DEBUGGER"),
        (anti_re::FLAG_INSTRUMENTATION_CB, "INSTRUMENTATION_CB"),
        (anti_re::FLAG_UNBACKED_EXEC_THREAD, "UNBACKED_EXEC_THREAD"),
        (anti_re::FLAG_PAGE_GUARD_TRAP, "PAGE_GUARD_TRAP"),
        (anti_re::FLAG_CRITICAL_FN_HOOKED, "CRITICAL_FN_HOOKED"),
        (FLAG_MONITOR_PROCESS, "MONITOR_PROCESS"),
        (FLAG_MONITOR_WINDOW, "MONITOR_WINDOW"),
        (FLAG_MONITOR_DRIVER, "MONITOR_DRIVER"),
        (FLAG_MONITOR_ETW_REGISTRY, "MONITOR_ETW_REGISTRY"),
        (FLAG_MONITOR_API_HOOK, "MONITOR_API_HOOK"),
    ];
    let mut out = Vec::new();
    for &(bit, name) in TABLE {
        if (mask & bit) != 0 {
            out.push(name);
        }
    }
    out
}

pub fn decode_monitor_flags(flags: u64) -> Vec<&'static str> {
    let mut out = Vec::new();
    if (flags & monitor_guard::MONITOR_FLAG_PROCESS) != 0 {
        out.push("MONITOR_PROCESS");
    }
    if (flags & monitor_guard::MONITOR_FLAG_WINDOW) != 0 {
        out.push("MONITOR_WINDOW");
    }
    if (flags & monitor_guard::MONITOR_FLAG_DRIVER) != 0 {
        out.push("MONITOR_DRIVER");
    }
    if (flags & monitor_guard::MONITOR_FLAG_ETW_REGISTRY) != 0 {
        out.push("MONITOR_ETW_REGISTRY");
    }
    if (flags & (1 << 4)) != 0 {
        out.push("MONITOR_API_HOOK");
    }
    out
}

#[derive(Debug, Clone, Serialize)]
pub struct ShieldStatus {
    pub mitigations_applied: Vec<&'static str>,
    pub pe_text_blake3_hex: String,
    pub pe_text_size: u32,
    pub pe_rdata_blake3_hex: String,
    pub pe_rdata_size: u32,
    pub trailer_verified: bool,
    pub vault_verified: bool,
    pub tpm_hardware_backed: bool,
    pub watchdog_heartbeats: u64,
    pub watchdog_alive: bool,
    pub ntdll_clean: bool,
    pub iat_clean: bool,
    pub tamper_mask: u64,
    pub soft_telemetry_mask: u64,
    pub hwid_composite: String,
    pub device_label: String,
}

pub struct ShieldRuntime {
    policy_prog_a: CompiledProgram,
    policy_prog_b: CompiledProgram,
    expected_pe_hash: [u8; 32],
    expected_rdata_hash: [u8; 32],
    trailer_verified: bool,
    vault_verified: bool,
    vault_policy_digest: [u8; 32],
    mitigations: Vec<&'static str>,
    watchdog: watchdog::IntegrityWatchdog,
    pub hwid: hwid::HardwareFingerprint,
    #[cfg(windows)]
    pub dpop_key: Option<tpm_dpop::DeviceIdentityKey>,
}

impl ShieldRuntime {
    pub fn initialize(release_signing_pubkey: Option<&[u8; 32]>) -> Self {
        Self::initialize_with_config(ShieldConfig {
            release_signing_pubkey: release_signing_pubkey.copied(),
            ..ShieldConfig::default()
        })
    }

    pub fn initialize_with_config(config: ShieldConfig) -> Self {
        let mitigations = mitigation::apply_process_mitigations();
        let hwid = hwid::collect_hwid();
        let live_pe = pe_integrity::capture_live_pe_integrity().ok();

        let mut expected_pe_hash = live_pe.as_ref().map(|p| p.text_blake3).unwrap_or([0u8; 32]);
        let mut expected_rdata_hash = live_pe
            .as_ref()
            .map(|p| p.rdata_blake3)
            .unwrap_or([0u8; 32]);
        let mut trailer_verified = false;
        let mut trailer_requires_vault = false;
        let mut vault_verified = false;
        let mut vault_policy_digest = [0u8; 32];
        #[allow(unused_mut)]
        let mut initial_tamper_mask = 0u64;

        if let Some(ref pubkey) = config.release_signing_pubkey {
            if let Some(trailer) = pe_integrity::read_embedded_trailer() {
                if let Ok(vk) = VerifyingKey::from_bytes(pubkey) {
                    let msg = trailer.canonical_payload();
                    let sig = Signature::from_bytes(&trailer.ed25519_sig);
                    if vk.verify(&msg, &sig).is_ok() {
                        let sizes_ok = live_pe.as_ref().is_some_and(|lp| {
                            lp.text_size == trailer.text_size && lp.rdata_size == trailer.rdata_size
                        });
                        if sizes_ok {
                            expected_pe_hash = trailer.expected_text_blake3;
                            expected_rdata_hash = trailer.expected_rdata_blake3;
                            trailer_verified = true;
                            trailer_requires_vault =
                                (trailer.build_flags & FLAG_VAULT_EMBEDDED) != 0;
                        }
                    }
                }
            }

            match pe_vault::read_live_kwsec_section() {
                Some(vault_blob) => {
                    if let Some(ref lp) = live_pe {
                        if let Ok(plaintext) = pe_vault::open_vault_blob(
                            &vault_blob,
                            &lp.text_blake3,
                            &lp.rdata_blake3,
                            pubkey,
                        ) {
                            vault_policy_digest = *blake3::hash(&plaintext).as_bytes();
                            vault_verified = true;
                        } else {
                            #[cfg(not(debug_assertions))]
                            {
                                initial_tamper_mask |= anti_debug::FLAG_VAULT_TAMPER;
                            }
                        }
                    }
                }
                None => {
                    #[cfg(not(debug_assertions))]
                    if trailer_verified && trailer_requires_vault {
                        initial_tamper_mask |= anti_debug::FLAG_VAULT_TAMPER;
                    }
                    #[cfg(debug_assertions)]
                    let _ = trailer_requires_vault;
                }
            }

            #[cfg(not(debug_assertions))]
            if !trailer_verified {
                initial_tamper_mask |= anti_debug::FLAG_TRAILER_INVALID;
                expected_pe_hash = [0xDE; 32];
                expected_rdata_hash = [0xAD; 32];
            }
        }

        let watchdog = watchdog::IntegrityWatchdog::spawn(
            expected_pe_hash,
            expected_rdata_hash,
            initial_tamper_mask,
            live_pe,
        );

        let (policy_prog_a, policy_prog_b) = precompiled_entitlement_policy_pair();

        #[cfg(windows)]
        let dpop_key = tpm_dpop::DeviceIdentityKey::load_or_create(&config.device_key_name).ok();

        Self {
            policy_prog_a,
            policy_prog_b,
            expected_pe_hash,
            expected_rdata_hash,
            trailer_verified,
            vault_verified,
            vault_policy_digest,
            mitigations,
            watchdog,
            hwid,
            #[cfg(windows)]
            dpop_key,
        }
    }

    pub fn vault_policy_digest(&self) -> &[u8; 32] {
        &self.vault_policy_digest
    }

    pub fn attest_execution(
        &self,
        user_tier_code: u64,
        required_tier_code: u64,
        now_epoch: u64,
        token_exp_epoch: u64,
        session_nonce: u64,
    ) -> Result<ExecutionProof, VmError> {
        let mut live_lo = 0u64;
        let mut live_hi = 0u64;
        let mut rdata_lo = 0u64;
        let mut rdata_hi = 0u64;
        let mut hook_suspects = 0u32;
        let mut iat_suspects = 1u32;
        let mut dbg_mask = 0u64;

        crate::cff_flatten!(
            seed: 0xC3D4_E5F6_0102_0303,
            0 => {
                if let Ok(snap) = pe_integrity::capture_live_pe_integrity() {
                    let (lo, hi) = snap.vm_words();
                    let (rlo, rhi) = snap.rdata_vm_words();
                    live_lo = lo;
                    live_hi = hi;
                    rdata_lo = rlo;
                    rdata_hi = rhi;
                    hook_suspects = snap.inline_hook_suspects;
                    iat_suspects = snap.iat_hook_suspects;
                }
            },
            1 => {
                dbg_mask = anti_debug::probe_debug_flags(hook_suspects) | self.watchdog.tamper_mask();
                #[cfg(not(debug_assertions))]
                {
                    if self.watchdog.is_frozen() {
                        dbg_mask |= anti_debug::FLAG_WATCHDOG_FROZEN;
                    }
                    if iat_suspects > 0 {
                        dbg_mask |= anti_debug::FLAG_IAT_HOOKED;
                    }
                }
                #[cfg(debug_assertions)]
                let _ = iat_suspects;
            },
        );

        let exp_lo = u64::from_le_bytes(self.expected_pe_hash[0..8].try_into().unwrap());
        let exp_hi = u64::from_le_bytes(self.expected_pe_hash[8..16].try_into().unwrap());
        let exp_rdata_lo = u64::from_le_bytes(self.expected_rdata_hash[0..8].try_into().unwrap());
        let exp_rdata_hi = u64::from_le_bytes(self.expected_rdata_hash[8..16].try_into().unwrap());

        let inputs = [
            user_tier_code,
            required_tier_code,
            dbg_mask,
            live_lo,
            live_hi,
            exp_lo,
            exp_hi,
            now_epoch,
            token_exp_epoch,
            session_nonce,
            rdata_lo,
            rdata_hi,
            exp_rdata_lo,
            exp_rdata_hi,
        ];

        let mut vm = KiwiVm::new();
        vm.execute_dual(&self.policy_prog_a, &self.policy_prog_b, &inputs)
    }

    pub fn compute_vm_attest_mac(
        &self,
        proof: &ExecutionProof,
        challenge_id: &str,
        challenge_nonce_hex: &str,
        subject_id: &str,
    ) -> String {
        let mut eff_key = shield_gen::unmask_vm_attest_key();
        let diff = proof.poison_diffusion_key();
        for (k, &d) in eff_key.iter_mut().zip(diff.iter()) {
            *k ^= d;
        }
        let domain = crate::obf_str!("kiwi-shield-vm-attest-v1");
        let msg = format!(
            "{}|{}|{}|{}|{}",
            domain.as_str(),
            challenge_id,
            challenge_nonce_hex,
            subject_id,
            self.hwid.composite_hash
        );
        hex::encode(hmac_sha256_key32(&eff_key, msg.as_bytes()))
    }

    pub fn client_integrity_header(&self) -> String {
        let st = self.status();
        let mon = monitor_guard::check_active_monitors(false);
        let pe_prefix = st.pe_text_blake3_hex.get(0..16).unwrap_or("0");
        let fmt_prefix = crate::obf_str!("v=1.0");
        format!(
            "{};clean={};trailer={};vault={};re={};tpm={};wd={};ntdll={};iat={};mon={};pe={}",
            fmt_prefix.as_str(),
            u8::from(st.tamper_mask == 0),
            u8::from(st.trailer_verified),
            u8::from(st.vault_verified),
            u8::from(anti_re::probe_re_environment() == 0),
            u8::from(st.tpm_hardware_backed),
            u8::from(st.watchdog_alive),
            u8::from(st.ntdll_clean),
            u8::from(st.iat_clean),
            u8::from(!mon.blocked && mon.flags == 0),
            pe_prefix
        )
    }

    pub fn check_execution_monitor_guard(&self) -> monitor_guard::MonitorGuardReport {
        let mut rep = monitor_guard::check_active_monitors(false);
        if pe_integrity::scan_registry_api_hooks() > 0 {
            rep.flags |= 1 << 4;
            rep.detected_tools.push("api_hook:registry".into());
            if !cfg!(debug_assertions) {
                rep.blocked = true;
                rep.user_message = Some(
                    "Active API hook on Windows Registry functions detected. Close instrumentation tools and retry."
                        .to_string(),
                );
            }
        }
        rep
    }

    pub fn derive_local_storage_key(&self, context: &str) -> Zeroizing<[u8; 32]> {
        let stable_ent = self.hwid.stable_session_entropy();
        let mut hasher = blake3::Hasher::new_derive_key(context);
        hasher.update(&stable_ent);
        hasher.update(&self.vault_policy_digest);
        Zeroizing::new(*hasher.finalize().as_bytes())
    }

    pub fn seal_session_blob(&self, json_bytes: &[u8]) -> Result<Vec<u8>, dpapi::DpapiError> {
        let stable_ent = self.hwid.stable_session_entropy();
        dpapi::seal_dpapi(json_bytes, &stable_ent)
    }

    pub fn unseal_session_blob(
        &self,
        cipher_bytes: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, dpapi::DpapiError> {
        let stable_ent = self.hwid.stable_session_entropy();
        dpapi::unseal_dpapi(cipher_bytes, &stable_ent)
            .or_else(|_| dpapi::unseal_dpapi(cipher_bytes, self.hwid.composite_hash.as_bytes()))
    }

    #[cfg(windows)]
    pub fn sign_dpop(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> Option<tpm_dpop::DpopProofHeader> {
        self.sign_dpop_with_integrity(method, path, body, None)
    }

    #[cfg(windows)]
    pub fn sign_dpop_with_integrity(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        integrity_header: Option<&str>,
    ) -> Option<tpm_dpop::DpopProofHeader> {
        let key = self.dpop_key.as_ref()?;
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_secs() as i64;
        let mut nonce_raw = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut nonce_raw);
        let nonce = hex::encode(nonce_raw);
        key.sign_request_with_integrity(method, path, ts, &nonce, body, integrity_header)
            .ok()
    }

    pub fn status(&self) -> ShieldStatus {
        let live = self
            .watchdog
            .latest_snapshot()
            .or_else(|| pe_integrity::capture_live_pe_integrity().ok());
        #[cfg(windows)]
        let tpm_hw = self
            .dpop_key
            .as_ref()
            .map(|k| k.is_hardware_backed())
            .unwrap_or(false);
        #[cfg(not(windows))]
        let tpm_hw = false;

        ShieldStatus {
            mitigations_applied: self.mitigations.clone(),
            pe_text_blake3_hex: live
                .as_ref()
                .map(|p| hex::encode(p.text_blake3))
                .unwrap_or_default(),
            pe_text_size: live.as_ref().map(|p| p.text_size).unwrap_or(0),
            pe_rdata_blake3_hex: live
                .as_ref()
                .map(|p| hex::encode(p.rdata_blake3))
                .unwrap_or_default(),
            pe_rdata_size: live.as_ref().map(|p| p.rdata_size).unwrap_or(0),
            trailer_verified: self.trailer_verified,
            vault_verified: self.vault_verified,
            tpm_hardware_backed: tpm_hw,
            watchdog_heartbeats: self.watchdog.heartbeats(),
            watchdog_alive: !self.watchdog.is_frozen(),
            ntdll_clean: live
                .as_ref()
                .map(|p| p.ntdll_hook_suspects == 0)
                .unwrap_or(false),
            iat_clean: live
                .as_ref()
                .map(|p| p.iat_hook_suspects == 0)
                .unwrap_or(false),
            tamper_mask: self.watchdog.tamper_mask(),
            soft_telemetry_mask: self.watchdog.soft_telemetry_mask(),
            hwid_composite: self.hwid.composite_hash.clone(),
            device_label: self.hwid.device_label.clone(),
        }
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn shield_runtime_initializes_hwid_dpop_watchdog_iat_vm_mac_and_action_lease() {
        let rt = ShieldRuntime::initialize(None);
        let st = rt.status();
        assert!(!st.hwid_composite.is_empty());
        assert!(!st.pe_text_blake3_hex.is_empty());
        assert!(!st.pe_rdata_blake3_hex.is_empty());
        assert!(st.watchdog_alive);
        assert!(st.ntdll_clean);
        assert!(st.iat_clean);
        assert!(rt.client_integrity_header().starts_with("v=1.0;"));
        assert!(rt.client_integrity_header().contains("iat=1"));
        assert!(rt.client_integrity_header().contains("mon=1"));
        assert!(rt.dpop_key.is_some());

        let proof_hdr = rt.sign_dpop("POST", "/api/v1/session", b"{}").unwrap();
        assert_eq!(proof_hdr.jwk.crv, "P-256");
        assert!(!proof_hdr.signature_b64.is_empty());

        let now = 1_760_000_000u64;
        let vm_ok = rt.attest_execution(1, 1, now, now + 900, 0xCAFE).unwrap();
        assert!(vm_ok.is_clean());

        let vm_free = rt.attest_execution(0, 1, now, now + 900, 0xCAFE).unwrap();
        assert!(!vm_free.is_clean());

        let mac_clean = rt.compute_vm_attest_mac(&vm_ok, "ch_123", "deadbeef01020304", "user_1");
        let mac_poison = rt.compute_vm_attest_mac(&vm_free, "ch_123", "deadbeef01020304", "user_1");
        assert_eq!(mac_clean.len(), 64);
        assert_ne!(mac_clean, mac_poison);

        let expected_key = shield_gen::unmask_vm_attest_key();
        let expected_mac = hex::encode(hmac_sha256_key32(
            &expected_key,
            format!(
                "kiwi-shield-vm-attest-v1|ch_123|deadbeef01020304|user_1|{}",
                rt.hwid.composite_hash
            )
            .as_bytes(),
        ));
        assert_eq!(mac_clean, expected_mac);

        let k1 = rt.derive_local_storage_key("app-storage-v1");
        let k2 = rt.derive_local_storage_key("app-storage-v2");
        assert_ne!(*k1, *k2);

        let sk = SigningKey::generate(&mut rand::rngs::OsRng);
        let pk = sk.verifying_key().to_bytes();
        let payload_sha = "abcd1234";
        let prefix = "lease-v1";
        let transcript = format!(
            "{prefix}|lease_1|user_1|{}|{}|90|{}",
            rt.hwid.composite_hash, now, payload_sha
        );
        let sig = sk.sign(transcript.as_bytes());
        let lease = SignedActionLease {
            lease_id: "lease_1".into(),
            subject_id: "user_1".into(),
            hwid_hash: rt.hwid.composite_hash.clone(),
            issued_at: now as i64,
            ttl_secs: 90,
            payload_sha256: payload_sha.into(),
            ed25519_sig_b64: B64.encode(sig.to_bytes()),
        };
        assert!(verify_action_lease(
            &lease,
            &pk,
            prefix,
            &rt.hwid.composite_hash,
            payload_sha,
            (now + 10) as i64
        ));
        assert!(!verify_action_lease(
            &lease,
            &pk,
            prefix,
            &rt.hwid.composite_hash,
            "tampered",
            (now + 10) as i64
        ));
        assert!(!verify_action_lease(
            &lease,
            &pk,
            prefix,
            &rt.hwid.composite_hash,
            payload_sha,
            (now + 200) as i64
        ));
    }

    #[test]
    fn ed25519_jwt_verifier_accepts_valid_and_rejects_forged_claims() {
        let sk = SigningKey::generate(&mut rand::rngs::OsRng);
        let pk = sk.verifying_key().to_bytes();
        let now = 1_760_000_000u64;
        let iss = "auth.example.internal";
        let aud = "desktop-clients";

        let hdr = URL_SAFE_NO_PAD.encode(br#"{"alg":"EdDSA","typ":"JWT"}"#);
        let pay = URL_SAFE_NO_PAD.encode(
            format!(
                r#"{{"iss":"{iss}","aud":"{aud}","sub":"u1","email":"a@b.com","role":"user","tier":"pro","exp":{}}}"#,
                now + 600
            )
            .as_bytes(),
        );
        let sig = sk.sign(format!("{hdr}.{pay}").as_bytes());
        let jwt = format!("{hdr}.{pay}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()));

        let claims = verify_ed25519_jwt(&jwt, &pk, iss, aud, now).expect("valid JWT");
        assert_eq!(claims.tier, "pro");
        assert!(verify_ed25519_jwt(&jwt, &pk, iss, aud, now + 700).is_none());
        assert!(verify_ed25519_jwt(&jwt, &pk, "wrong-iss", aud, now).is_none());

        let forged_pay = URL_SAFE_NO_PAD.encode(
            format!(
                r#"{{"iss":"{iss}","aud":"{aud}","sub":"u1","email":"a@b.com","role":"admin","tier":"pro","exp":{}}}"#,
                now + 600
            )
            .as_bytes(),
        );
        let forged_jwt = format!(
            "{hdr}.{forged_pay}.{}",
            URL_SAFE_NO_PAD.encode(sig.to_bytes())
        );
        assert!(verify_ed25519_jwt(&forged_jwt, &pk, iss, aud, now).is_none());
    }

    #[test]
    fn classify_and_decode_tamper_mask_covers_all_categories() {
        assert_eq!(classify_tamper_mask(0), "NONE");
        assert!(decode_tamper_flags(0).is_empty());

        let pe_mask = anti_debug::FLAG_VAULT_TAMPER | watchdog::WATCHDOG_FLAG_TEXT_DRIFT;
        assert_eq!(classify_tamper_mask(pe_mask), "PE_OR_VAULT_TAMPER");
        let pe_flags = decode_tamper_flags(pe_mask);
        assert!(pe_flags.contains(&"VAULT_TAMPER"));
        assert!(pe_flags.contains(&"WATCHDOG_TEXT_DRIFT"));

        let hook_mask = anti_debug::FLAG_IAT_HOOKED | anti_re::FLAG_CRITICAL_FN_HOOKED;
        assert_eq!(classify_tamper_mask(hook_mask), "IAT_OR_PROLOGUE_HOOK");
        let hook_flags = decode_tamper_flags(hook_mask);
        assert!(hook_flags.contains(&"IAT_HOOKED"));
        assert!(hook_flags.contains(&"CRITICAL_FN_HOOKED"));

        let dbg_mask = anti_debug::FLAG_IS_DEBUGGER_PRESENT | anti_re::FLAG_KERNEL_DEBUGGER;
        assert_eq!(classify_tamper_mask(dbg_mask), "DEBUGGER_ATTACHED");
        let dbg_flags = decode_tamper_flags(dbg_mask);
        assert!(dbg_flags.contains(&"IS_DEBUGGER_PRESENT"));
        assert!(dbg_flags.contains(&"KERNEL_DEBUGGER"));

        assert_eq!(
            classify_tamper_mask(FLAG_MONITOR_PROCESS),
            "MONITOR_CAPTURE_TOOL"
        );
        assert_eq!(
            decode_tamper_flags(FLAG_MONITOR_PROCESS),
            vec!["MONITOR_PROCESS"]
        );
    }
}
