#![allow(clippy::missing_safety_doc)]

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
pub mod pe_sealer;
pub mod pe_vault;
pub mod syscall;
pub mod tpm_dpop;
pub mod watchdog;

pub use kiwi_obf_macro::{kiwi_obf, obf_opaque_false, obf_opaque_true, obf_u32, obf_u64};
pub use obf::ObfStr;
pub use pe_integrity::{register_shield_integrity_snapshot, registered_shield_integrity_snapshot};

#[doc(hidden)]
pub mod shield_gen {
    include!(concat!(env!("OUT_DIR"), "/shield_generated.rs"));
}

use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD};
use base64::Engine;
use ed25519_dalek::{Signature, VerifyingKey};
use kiwi_vm::compiler::CompiledProgram;
use kiwi_vm::policy::{pack_entitlement_v2_inputs, precompiled_entitlement_policy_v2_pair};
use kiwi_vm::{dual_program_digest, ExecutionContext, ExecutionProof, KiwiVm, VmConfig, VmError};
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
    #[serde(default)]
    pub nbf: Option<u64>,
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

#[derive(Debug, Deserialize)]
struct VaultPolicyManifest {
    #[serde(default)]
    structural_blake3: Option<String>,
    #[serde(default)]
    text_blake3: Option<String>,
    #[serde(default)]
    rdata_blake3: Option<String>,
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
    let mut inner_digest = Zeroizing::new([0u8; 32]);
    inner_digest.copy_from_slice(&inner.finalize());

    let mut outer = Sha256::new();
    outer.update(*opad);
    outer.update(*inner_digest);
    let out = outer.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

fn json_object_has_no_duplicate_keys(bytes: &[u8]) -> bool {
    struct NoDupValue;
    struct NoDupVisitor;
    impl<'de> serde::de::Visitor<'de> for NoDupVisitor {
        type Value = NoDupValue;
        fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("JSON value without duplicate object keys")
        }
        fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
            Ok(NoDupValue)
        }
        fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
            Ok(NoDupValue)
        }
        fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
            Ok(NoDupValue)
        }
        fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
            Ok(NoDupValue)
        }
        fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
            Ok(NoDupValue)
        }
        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(NoDupValue)
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            while seq.next_element::<NoDupValue>()?.is_some() {}
            Ok(NoDupValue)
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut map: A,
        ) -> Result<Self::Value, A::Error> {
            let mut seen = std::collections::HashSet::new();
            while let Some((k, _v)) = map.next_entry::<String, NoDupValue>()? {
                if !seen.insert(k) {
                    return Err(serde::de::Error::custom("duplicate key"));
                }
            }
            Ok(NoDupValue)
        }
    }
    impl<'de> serde::Deserialize<'de> for NoDupValue {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            d.deserialize_any(NoDupVisitor)
        }
    }
    serde_json::from_slice::<NoDupValue>(bytes).is_ok()
}

#[kiwi_obf_macro::kiwi_obf]
pub fn verify_ed25519_jwt(
    token: &str,
    server_pubkey: &[u8; 32],
    expected_iss: &str,
    expected_aud: &str,
    now_epoch: u64,
) -> Option<VerifiedJwtClaims> {
    if server_pubkey == &[0u8; 32]
        || expected_iss.is_empty()
        || expected_aud.is_empty()
        || token.len() > 4096
    {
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
                    if json_object_has_no_duplicate_keys(&hdr_bytes) {
                        if let Ok(hdr_json) = serde_json::from_slice::<serde_json::Value>(&hdr_bytes) {
                            if hdr_json["alg"].as_str() == Some(alg_exp.as_str())
                                && hdr_json.get("crit").is_none()
                            {
                                if let (Ok(sig_bytes), Ok(vk)) = (
                                    URL_SAFE_NO_PAD.decode(sig_b64),
                                    VerifyingKey::from_bytes(server_pubkey),
                                ) {
                                    if !vk.is_weak() {
                                        if let Ok(sig) = Signature::from_slice(&sig_bytes) {
                                            let signing_input = format!("{hdr_b64}.{pay_b64}");
                                            sig_ok = vk
                                                .verify_strict(signing_input.as_bytes(), &sig)
                                                .is_ok();
                                        }
                                    }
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
                    if json_object_has_no_duplicate_keys(&pay_bytes) {
                        if let Ok(claims) = serde_json::from_slice::<VerifiedJwtClaims>(&pay_bytes) {
                            let nbf_ok = claims
                                .nbf
                                .map(|nbf| nbf <= now_epoch.saturating_add(30))
                                .unwrap_or(true);
                            if claims.iss == expected_iss
                                && claims.aud == expected_aud
                                && claims.exp > now_epoch
                                && nbf_ok
                            {
                                claims_out = Some(claims);
                            }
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
    if server_pubkey == &[0u8; 32]
        || domain_prefix.is_empty()
        || expected_hwid.is_empty()
        || expected_payload_sha256.is_empty()
        || lease.subject_id.is_empty()
        || domain_prefix.contains('|')
        || lease.lease_id.contains('|')
        || lease.subject_id.contains('|')
        || lease.hwid_hash.contains('|')
        || lease.payload_sha256.contains('|')
    {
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
                    if !vk.is_weak() {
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
                            sig_ok = vk.verify_strict(transcript.as_bytes(), &sig).is_ok();
                        }
                    }
                }
            }
        },
    );

    fresh_ok && binding_ok && sig_ok
}

pub const FLAG_VAULT_EMBEDDED: u32 = 1 << 3;
pub const FLAG_VAULT_V2: u32 = 1 << 4;

pub const FLAG_MONITOR_PROCESS: u64 = 1 << 30;
pub const FLAG_MONITOR_WINDOW: u64 = 1 << 31;
pub const FLAG_MONITOR_DRIVER: u64 = 1 << 32;
pub const FLAG_MONITOR_ETW_REGISTRY: u64 = 1 << 33;
pub const FLAG_MONITOR_API_HOOK: u64 = 1 << 34;
pub const FLAG_MONITOR_DOS_DEVICE: u64 = 1 << 35;

pub fn monitor_flags_to_tamper_mask(flags: u64) -> u64 {
    let mut out = 0u64;
    if (flags & monitor_guard::MONITOR_FLAG_PROCESS) != 0 {
        out |= FLAG_MONITOR_PROCESS;
    }
    if (flags & monitor_guard::MONITOR_FLAG_WINDOW) != 0 {
        out |= FLAG_MONITOR_WINDOW;
    }
    if (flags & monitor_guard::MONITOR_FLAG_DRIVER) != 0 {
        out |= FLAG_MONITOR_DRIVER;
    }
    if (flags & monitor_guard::MONITOR_FLAG_ETW_REGISTRY) != 0 {
        out |= FLAG_MONITOR_ETW_REGISTRY;
    }
    if (flags & monitor_guard::MONITOR_FLAG_API_HOOK) != 0 {
        out |= FLAG_MONITOR_API_HOOK;
    }
    if (flags & monitor_guard::MONITOR_FLAG_DOS_DEVICE) != 0 {
        out |= FLAG_MONITOR_DOS_DEVICE;
    }
    out
}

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
        | FLAG_MONITOR_API_HOOK
        | FLAG_MONITOR_DOS_DEVICE;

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

#[cfg(any(debug_assertions, test))]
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
        (FLAG_MONITOR_DOS_DEVICE, "MONITOR_DOS_DEVICE"),
    ];
    let mut out = Vec::new();
    for &(bit, name) in TABLE {
        if (mask & bit) != 0 {
            out.push(name);
        }
    }
    out
}

#[cfg(not(any(debug_assertions, test)))]
pub fn decode_tamper_flags(mask: u64) -> Vec<&'static str> {
    const COMPACT: &[(u64, &str)] = &[
        (anti_debug::FLAG_IS_DEBUGGER_PRESENT, "f00"),
        (anti_debug::FLAG_REMOTE_DEBUGGER, "f01"),
        (anti_debug::FLAG_NT_DEBUG_PORT, "f02"),
        (anti_debug::FLAG_NT_DEBUG_FLAGS, "f03"),
        (anti_debug::FLAG_NT_DEBUG_OBJECT, "f04"),
        (anti_debug::FLAG_HARDWARE_BREAKPOINT, "f05"),
        (anti_debug::FLAG_RDTSC_ANOMALY, "f06"),
        (anti_debug::FLAG_INLINE_HOOK, "f07"),
        (anti_debug::FLAG_TEXT_PAGE_RWX, "f08"),
        (anti_debug::FLAG_SUSPICIOUS_MODULE, "f09"),
        (anti_debug::FLAG_TRAILER_INVALID, "f10"),
        (anti_debug::FLAG_RDATA_TAMPER, "f11"),
        (anti_debug::FLAG_TIMING_DRIFT, "f12"),
        (anti_debug::FLAG_PEB_NT_GLOBAL_FLAG, "f13"),
        (anti_debug::FLAG_DEBUGGER_PROCESS, "f14"),
        (anti_debug::FLAG_WATCHDOG_FROZEN, "f15"),
        (watchdog::WATCHDOG_FLAG_TEXT_DRIFT, "f16"),
        (watchdog::WATCHDOG_FLAG_RDATA_DRIFT, "f17"),
        (anti_debug::FLAG_NTDLL_HOOKED, "f19"),
        (anti_debug::FLAG_DEBUGGER_WINDOW, "f20"),
        (anti_debug::FLAG_MITM_ENV, "f21"),
        (anti_debug::FLAG_IAT_HOOKED, "f22"),
        (anti_debug::FLAG_HEAP_DEBUG_FLAG, "f23"),
        (anti_debug::FLAG_VAULT_TAMPER, "f24"),
        (anti_re::FLAG_KERNEL_DEBUGGER, "f25"),
        (anti_re::FLAG_INSTRUMENTATION_CB, "f26"),
        (anti_re::FLAG_UNBACKED_EXEC_THREAD, "f27"),
        (anti_re::FLAG_PAGE_GUARD_TRAP, "f28"),
        (anti_re::FLAG_CRITICAL_FN_HOOKED, "f29"),
        (FLAG_MONITOR_PROCESS, "f30"),
        (FLAG_MONITOR_WINDOW, "f31"),
        (FLAG_MONITOR_DRIVER, "f32"),
        (FLAG_MONITOR_ETW_REGISTRY, "f33"),
        (FLAG_MONITOR_API_HOOK, "f34"),
        (FLAG_MONITOR_DOS_DEVICE, "f35"),
    ];
    let mut out = Vec::new();
    for &(bit, code) in COMPACT {
        if (mask & bit) != 0 {
            out.push(code);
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
    if (flags & monitor_guard::MONITOR_FLAG_API_HOOK) != 0 {
        out.push("MONITOR_API_HOOK");
    }
    if (flags & monitor_guard::MONITOR_FLAG_DOS_DEVICE) != 0 {
        out.push("MONITOR_DOS_DEVICE");
    }
    if (flags & monitor_guard::MONITOR_FLAG_MITM_PROXY) != 0 {
        out.push("MONITOR_MITM_PROXY");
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
    vm: std::sync::Mutex<KiwiVm>,
    policy_prog_a: CompiledProgram,
    policy_prog_b: CompiledProgram,
    expected_pe_hash: [u8; 32],
    expected_rdata_hash: [u8; 32],
    expected_structural_hash: [u8; 32],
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
        Self::initialize_with_vault_secret(config, None)
    }

    pub fn initialize_with_vault_secret(
        config: ShieldConfig,
        vault_secret_share: Option<[u8; 32]>,
    ) -> Self {
        let mitigations = mitigation::apply_process_mitigations();
        let hwid = hwid::collect_hwid();
        let live_pe = pe_integrity::capture_live_pe_integrity().ok();

        let mut expected_pe_hash = live_pe.as_ref().map(|p| p.text_blake3).unwrap_or([0u8; 32]);
        let mut expected_rdata_hash = live_pe
            .as_ref()
            .map(|p| p.rdata_blake3)
            .unwrap_or([0u8; 32]);
        let mut expected_structural_hash = live_pe
            .as_ref()
            .map(|p| p.pe_structural_blake3)
            .unwrap_or([0u8; 32]);
        let mut trailer_verified = false;
        let mut trailer_requires_vault = false;
        let mut vault_verified = false;
        let mut vault_policy_digest = [0u8; 32];
        #[allow(unused_mut)]
        let mut initial_tamper_mask = 0u64;

        let effective_vault_secret = Zeroizing::new(vault_secret_share.unwrap_or_else(|| {
            *shield_gen::derive_vm_attest_key(
                0x5641_554C_5432_5632,
                b"kiwi-shield-vault-v2-default",
            )
        }));

        if let Some(ref pubkey) = config.release_signing_pubkey {
            if pubkey != &[0u8; 32] {
                if let Ok(vk) = VerifyingKey::from_bytes(pubkey) {
                    if !vk.is_weak() {
                        if let Some(t3) = pe_integrity::read_embedded_trailer_v3() {
                            let msg = t3.canonical_payload();
                            let sig = Signature::from_bytes(&t3.ed25519_sig);
                            if vk.verify_strict(&msg, &sig).is_ok() {
                                if let Some(ref lp) = live_pe {
                                    let expected_commit =
                                        pe_integrity::compute_integrity_commitment(
                                            &t3.commitment_salt,
                                            lp.text_size,
                                            &lp.text_blake3,
                                            lp.rdata_size,
                                            &lp.rdata_blake3,
                                            &lp.pe_structural_blake3,
                                            t3.build_flags,
                                            &effective_vault_secret,
                                        );
                                    let mut diff = 0u8;
                                    for (&a, &b) in
                                        expected_commit.iter().zip(t3.integrity_commitment.iter())
                                    {
                                        diff |= core::hint::black_box(a ^ b);
                                    }
                                    if lp.text_size == t3.text_size
                                        && lp.rdata_size == t3.rdata_size
                                        && core::hint::black_box(diff) == 0
                                    {
                                        expected_pe_hash = lp.text_blake3;
                                        expected_rdata_hash = lp.rdata_blake3;
                                        expected_structural_hash = lp.pe_structural_blake3;
                                        trailer_verified = true;
                                        trailer_requires_vault =
                                            (t3.build_flags & FLAG_VAULT_EMBEDDED) != 0;
                                    }
                                }
                            }
                        } else if let Some(t2) = pe_integrity::read_embedded_trailer_v2() {
                            let msg = t2.canonical_payload();
                            let sig = Signature::from_bytes(&t2.ed25519_sig);
                            if vk.verify_strict(&msg, &sig).is_ok() {
                                let sizes_ok = live_pe.as_ref().is_some_and(|lp| {
                                    lp.text_size == t2.text_size
                                        && lp.rdata_size == t2.rdata_size
                                        && lp.pe_structural_blake3 == t2.expected_structural_blake3
                                });
                                if sizes_ok {
                                    expected_pe_hash = t2.expected_text_blake3;
                                    expected_rdata_hash = t2.expected_rdata_blake3;
                                    expected_structural_hash = t2.expected_structural_blake3;
                                    trailer_verified = true;
                                    trailer_requires_vault =
                                        (t2.build_flags & FLAG_VAULT_EMBEDDED) != 0;
                                }
                            }
                        } else if let Some(trailer) = pe_integrity::read_embedded_trailer() {
                            let msg = trailer.canonical_payload();
                            let sig = Signature::from_bytes(&trailer.ed25519_sig);
                            if vk.verify_strict(&msg, &sig).is_ok() {
                                let sizes_ok = live_pe.as_ref().is_some_and(|lp| {
                                    lp.text_size == trailer.text_size
                                        && lp.rdata_size == trailer.rdata_size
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
                }
            }

            match pe_vault::read_live_kwsec_section() {
                Some(vault_blob) => {
                    if let Some(ref lp) = live_pe {
                        let manifest_bytes_opt: Option<Zeroizing<Vec<u8>>> =
                            if pe_vault::vault_blob_version(&vault_blob)
                                == Some(pe_vault::VAULT_VERSION_V2)
                            {
                                pe_vault::open_vault_entry_v2(
                                    &vault_blob,
                                    pe_sealer::VAULT_V2_MANIFEST_ENTRY,
                                    &lp.text_blake3,
                                    &lp.rdata_blake3,
                                    &lp.pe_structural_blake3,
                                    &effective_vault_secret,
                                    pubkey,
                                )
                                .ok()
                                .map(|locked| Zeroizing::new(locked.to_vec()))
                            } else {
                                pe_vault::open_vault_blob(
                                    &vault_blob,
                                    &lp.text_blake3,
                                    &lp.rdata_blake3,
                                    pubkey,
                                )
                                .ok()
                            };

                        if let Some(plaintext) = manifest_bytes_opt {
                            let mut policy_ok = true;

                            match serde_json::from_slice::<VaultPolicyManifest>(&plaintext) {
                                Ok(manifest) => {
                                    if let Some(ref exp_struct) = manifest.structural_blake3 {
                                        if !exp_struct.eq_ignore_ascii_case(&hex::encode(
                                            lp.pe_structural_blake3,
                                        )) {
                                            policy_ok = false;
                                        }
                                    }
                                    if let Some(ref exp_text) = manifest.text_blake3 {
                                        if !exp_text
                                            .eq_ignore_ascii_case(&hex::encode(lp.text_blake3))
                                        {
                                            policy_ok = false;
                                        }
                                    }
                                    if let Some(ref exp_rdata) = manifest.rdata_blake3 {
                                        if lp.rdata_size > 0
                                            && !exp_rdata
                                                .eq_ignore_ascii_case(&hex::encode(lp.rdata_blake3))
                                        {
                                            policy_ok = false;
                                        }
                                    }
                                }
                                Err(_) => {
                                    policy_ok = false;
                                }
                            }

                            if policy_ok {
                                vault_policy_digest = *blake3::hash(&plaintext).as_bytes();
                                vault_verified = true;
                            } else {
                                #[cfg(not(debug_assertions))]
                                {
                                    initial_tamper_mask |= anti_debug::FLAG_VAULT_TAMPER;
                                }
                            }
                        } else {
                            #[cfg(not(debug_assertions))]
                            {
                                initial_tamper_mask |= anti_debug::FLAG_VAULT_TAMPER;
                            }
                        }
                    } else {
                        #[cfg(not(debug_assertions))]
                        {
                            initial_tamper_mask |= anti_debug::FLAG_VAULT_TAMPER;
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
                expected_structural_hash = [0xBE; 32];
            }
        }

        #[cfg(not(debug_assertions))]
        if let Some(ref lp) = live_pe {
            if lp.text_blake3 != expected_pe_hash
                || lp.text_slack_tampered
                || lp.cfg_pointer_tampered
            {
                initial_tamper_mask |= watchdog::WATCHDOG_FLAG_TEXT_DRIFT;
            }
            if lp.rdata_size > 0 && lp.rdata_blake3 != expected_rdata_hash {
                initial_tamper_mask |=
                    watchdog::WATCHDOG_FLAG_RDATA_DRIFT | anti_debug::FLAG_RDATA_TAMPER;
            }
            if lp.iat_hook_suspects > 0 {
                initial_tamper_mask |= anti_debug::FLAG_IAT_HOOKED;
            }
            if lp.ntdll_antidebug_hook_suspects > 0 {
                initial_tamper_mask |= anti_debug::FLAG_NTDLL_HOOKED;
            }
            initial_tamper_mask |= anti_debug::probe_debug_flags(lp.inline_hook_suspects);
        }

        let watchdog = watchdog::IntegrityWatchdog::spawn(
            expected_pe_hash,
            expected_rdata_hash,
            initial_tamper_mask,
            live_pe,
        );

        let (policy_prog_a, policy_prog_b) = precompiled_entitlement_policy_v2_pair();
        let code_bounds = unsafe { api_resolver::own_code_bounds() };
        let vm = std::sync::Mutex::new(KiwiVm::with_config(VmConfig {
            code_bounds,
            strict_inputs: true,
            ..VmConfig::default()
        }));

        #[cfg(windows)]
        let dpop_key = tpm_dpop::DeviceIdentityKey::load_or_create(&config.device_key_name).ok();

        Self {
            vm,
            policy_prog_a,
            policy_prog_b,
            expected_pe_hash,
            expected_rdata_hash,
            expected_structural_hash,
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

    pub fn policy_program_digest(&self) -> [u8; 32] {
        dual_program_digest(&self.policy_prog_a, &self.policy_prog_b)
    }

    pub fn build_execution_context(&self, session_nonce: u64) -> ExecutionContext<'_> {
        ExecutionContext {
            challenge_nonce: session_nonce,
            hwid_binding: self.hwid.composite_hash.as_bytes(),
            policy_digest: &self.vault_policy_digest,
            runtime_flags: 0,
        }
    }

    #[kiwi_obf_macro::kiwi_obf]
    pub fn attest_execution(
        &self,
        user_tier_code: u64,
        required_tier_code: u64,
        now_epoch: u64,
        token_exp_epoch: u64,
        session_nonce: u64,
    ) -> Result<ExecutionProof, VmError> {
        let mut live_text = [0u8; 32];
        let mut live_rdata = [0u8; 32];
        let mut live_structural = [0u8; 32];
        let mut hook_suspects = 0u32;
        let mut iat_suspects = 1u32;
        let mut ntdll_t1_suspects = 0u32;
        let mut slack_or_cfg = false;
        let mut dbg_mask = 0u64;

        crate::cff_flatten!(
            seed: 0xC3D4_E5F6_0102_0303,
            0 => {
                if let Ok(snap) = pe_integrity::capture_live_pe_integrity() {
                    live_text = snap.text_blake3;
                    live_rdata = snap.rdata_blake3;
                    live_structural = snap.pe_structural_blake3;
                    hook_suspects = snap.inline_hook_suspects;
                    iat_suspects = snap.iat_hook_suspects;
                    ntdll_t1_suspects = snap.ntdll_antidebug_hook_suspects;
                    slack_or_cfg = snap.text_slack_tampered || snap.cfg_pointer_tampered;
                }
            },
            1 => {
                dbg_mask = anti_debug::probe_debug_flags(hook_suspects) | self.watchdog.tamper_mask();
                #[cfg(not(debug_assertions))]
                {
                    if self.watchdog.is_frozen() {
                        dbg_mask |= anti_debug::FLAG_WATCHDOG_FROZEN;
                    }
                    dbg_mask |= self.watchdog.live_health_poison();
                    if iat_suspects > 0 {
                        dbg_mask |= anti_debug::FLAG_IAT_HOOKED;
                    }
                    if ntdll_t1_suspects > 0 {
                        dbg_mask |= anti_debug::FLAG_NTDLL_HOOKED;
                    }
                    if slack_or_cfg {
                        dbg_mask |= watchdog::WATCHDOG_FLAG_TEXT_DRIFT;
                    }
                    let mon = self.check_execution_monitor_guard();
                    if mon.blocked || mon.flags != 0 {
                        dbg_mask |= monitor_flags_to_tamper_mask(mon.flags);
                    }
                }
                #[cfg(debug_assertions)]
                let _ = (iat_suspects, ntdll_t1_suspects, slack_or_cfg);
            },
        );

        let inputs = pack_entitlement_v2_inputs(
            user_tier_code,
            required_tier_code,
            dbg_mask,
            &live_text,
            &self.expected_pe_hash,
            &live_rdata,
            &self.expected_rdata_hash,
            &live_structural,
            &self.expected_structural_hash,
            now_epoch,
            token_exp_epoch,
            session_nonce,
        );

        let ctx = ExecutionContext {
            challenge_nonce: session_nonce,
            hwid_binding: self.hwid.composite_hash.as_bytes(),
            policy_digest: &self.vault_policy_digest,
            runtime_flags: dbg_mask,
        };
        let mut vm = self.vm.lock().unwrap_or_else(|e| e.into_inner());
        vm.execute_interlocked_bound(&self.policy_prog_a, &self.policy_prog_b, &inputs, &ctx)
    }

    pub fn compute_vm_attest_mac(
        &self,
        proof: &ExecutionProof,
        challenge_id: &str,
        challenge_nonce_hex: &str,
        subject_id: &str,
    ) -> String {
        let mut eff_key = shield_gen::unmask_vm_attest_key();
        let diff = Zeroizing::new(proof.poison_diffusion_key());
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

    pub fn compute_vm_attest_mac_bound(
        &self,
        proof: &ExecutionProof,
        challenge_id: &str,
        challenge_nonce_hex: &str,
        subject_id: &str,
        session_nonce: u64,
    ) -> String {
        let mut eff_key = shield_gen::unmask_vm_attest_key();
        let expected_prog = self.policy_program_digest();
        let expected_ctx = self.build_execution_context(session_nonce);
        let diff = Zeroizing::new(proof.poison_diffusion_key_bound(&expected_prog, &expected_ctx));
        for (k, &d) in eff_key.iter_mut().zip(diff.iter()) {
            *k ^= d;
        }
        if challenge_id.contains('|')
            || challenge_nonce_hex.contains('|')
            || subject_id.contains('|')
        {
            for k in eff_key.iter_mut() {
                *k ^= 0xA5;
            }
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

    pub fn open_vault_v2_entry(
        &self,
        entry_name: &str,
        secret_share: &[u8; 32],
        verifying_pubkey: &[u8; 32],
    ) -> Result<envelope::LockedPlaintext, pe_vault::VaultError> {
        let blob =
            pe_vault::read_live_kwsec_section().ok_or(pe_vault::VaultError::SectionMissing)?;
        let lp = pe_integrity::capture_live_pe_integrity()
            .map_err(|_| pe_vault::VaultError::IntegrityKeyMismatch)?;
        pe_vault::open_vault_entry_v2(
            &blob,
            entry_name,
            &lp.text_blake3,
            &lp.rdata_blake3,
            &lp.pe_structural_blake3,
            secret_share,
            verifying_pubkey,
        )
    }

    pub fn watchdog_live_epoch(&self) -> u64 {
        self.watchdog.live_epoch()
    }

    pub fn probe_integrity_poison(&self, acc: &mut u64) {
        let mut fault: u64 = self.watchdog.tamper_mask() | self.watchdog.live_health_poison();
        fault |= u64::from(self.watchdog.is_frozen_fast()) << 15;
        fault |= anti_re::probe_re_environment();

        if let Ok(snap) = pe_integrity::capture_live_pe_integrity() {
            let mut diff_text = 0u64;
            for (&a, &b) in snap.text_blake3.iter().zip(self.expected_pe_hash.iter()) {
                diff_text |= core::hint::black_box((a ^ b) as u64);
            }
            let mut diff_struct = 0u64;
            for (&a, &b) in snap
                .pe_structural_blake3
                .iter()
                .zip(self.expected_structural_hash.iter())
            {
                diff_struct |= core::hint::black_box((a ^ b) as u64);
            }
            let mut diff_rdata = 0u64;
            let rdata_mask = u64::from(snap.rdata_size != 0).wrapping_neg();
            for (&a, &b) in snap
                .rdata_blake3
                .iter()
                .zip(self.expected_rdata_hash.iter())
            {
                diff_rdata |= core::hint::black_box((a ^ b) as u64) & rdata_mask;
            }
            let live_fault = diff_text
                | (diff_rdata << 8)
                | (diff_struct << 16)
                | (u64::from(snap.text_slack_tampered) << 24)
                | (u64::from(snap.cfg_pointer_tampered) << 25)
                | (u64::from(snap.iat_hook_suspects != 0) << 26)
                | (u64::from(snap.ntdll_antidebug_hook_suspects != 0) << 27);
            fault |= live_fault;
        } else {
            fault |= watchdog::WATCHDOG_FLAG_TEXT_DRIFT;
        }

        let nz = (fault | fault.wrapping_neg()) >> 63;
        let mask = nz.wrapping_neg();
        let mixed = ((*acc)
            .rotate_left(13)
            .wrapping_add(fault.wrapping_mul(shield_gen::SHIELD_BUILD_SALT | 1))
            ^ fault.rotate_right(7)
            ^ shield_gen::SHIELD_CFF_SALT)
            | 1;
        *acc = core::hint::black_box((*acc) | (mixed & mask));
    }

    pub fn derive_attested_release_key(
        &self,
        proof: &ExecutionProof,
        domain: &[u8],
        session_nonce: u64,
        poison_acc: u64,
    ) -> Zeroizing<[u8; 32]> {
        let expected_prog = self.policy_program_digest();
        let mut expected_ctx = self.build_execution_context(session_nonce);
        expected_ctx.runtime_flags = poison_acc | self.watchdog.live_health_poison();
        proof.derive_release_key(domain, &expected_prog, &expected_ctx)
    }

    pub fn unseal_attested_secret(
        &self,
        proof: &ExecutionProof,
        sealed_secret: &[u8; 32],
        domain: &[u8],
        session_nonce: u64,
        poison_acc: u64,
    ) -> Zeroizing<[u8; 32]> {
        let expected_prog = self.policy_program_digest();
        let mut expected_ctx = self.build_execution_context(session_nonce);
        expected_ctx.runtime_flags = poison_acc | self.watchdog.live_health_poison();
        proof.unseal_secret_with_proof(sealed_secret, domain, &expected_prog, &expected_ctx)
    }

    pub fn compute_vm_attest_mac_v2_bound(
        &self,
        proof: &ExecutionProof,
        challenge_id: &str,
        challenge_nonce_hex: &str,
        subject_id: &str,
        session_nonce: u64,
    ) -> String {
        let domain = crate::obf_stack_str!("kiwi-shield-vm-attest-v2");
        let attest_secret =
            shield_gen::derive_vm_attest_key(0x4B57_4154_5432_5632, domain.as_bytes());
        let expected_prog = self.policy_program_digest();
        let expected_ctx = self.build_execution_context(session_nonce);
        let release_key =
            proof.derive_release_key(domain.as_bytes(), &expected_prog, &expected_ctx);
        let commit = proof.challenge_commitment_bound(
            session_nonce,
            &self.hwid.composite_hash,
            &expected_prog,
            &expected_ctx,
        );
        let mut eff_key = Zeroizing::new([0u8; 32]);
        for i in 0..32 {
            eff_key[i] = attest_secret[i] ^ release_key[i];
        }
        if challenge_id.contains('|')
            || challenge_nonce_hex.contains('|')
            || subject_id.contains('|')
        {
            for k in eff_key.iter_mut() {
                *k ^= 0x5A;
            }
        }
        let msg = format!(
            "{}|{}|{}|{}|{}|{}",
            domain.as_str(),
            challenge_id,
            challenge_nonce_hex,
            subject_id,
            self.hwid.composite_hash,
            commit
        );
        hex::encode(hmac_sha256_key32(&eff_key, msg.as_bytes()))
    }

    pub fn client_integrity_header(&self) -> String {
        let st = self.status();
        let mon = self.check_execution_monitor_guard();
        let pe_prefix = st
            .pe_text_blake3_hex
            .get(0..16)
            .unwrap_or("0000000000000000");

        let k_ver = crate::obf_str!("v=1.0");
        let k_clean = crate::obf_str!(";clean=");
        let k_tr = crate::obf_str!(";trailer=");
        let k_vl = crate::obf_str!(";vault=");
        let k_re = crate::obf_str!(";re=");
        let k_tp = crate::obf_str!(";tpm=");
        let k_wd = crate::obf_str!(";wd=");
        let k_nt = crate::obf_str!(";ntdll=");
        let k_ia = crate::obf_str!(";iat=");
        let k_mn = crate::obf_str!(";mon=");
        let k_pe = crate::obf_str!(";pe=");

        format!(
            "{}{}{}{}{}{}{}{}{}{}{}{}{}{}{}{}{}{}{}{}{}{}",
            k_ver.as_str(),
            k_clean.as_str(),
            u8::from(st.tamper_mask == 0),
            k_tr.as_str(),
            u8::from(st.trailer_verified),
            k_vl.as_str(),
            u8::from(st.vault_verified),
            k_re.as_str(),
            u8::from(anti_re::probe_re_environment() == 0),
            k_tp.as_str(),
            u8::from(st.tpm_hardware_backed),
            k_wd.as_str(),
            u8::from(st.watchdog_alive),
            k_nt.as_str(),
            u8::from(st.ntdll_clean),
            k_ia.as_str(),
            u8::from(st.iat_clean),
            k_mn.as_str(),
            u8::from(!mon.blocked && mon.flags == 0),
            k_pe.as_str(),
            pe_prefix,
            ""
        )
    }

    pub fn check_execution_monitor_guard(&self) -> monitor_guard::MonitorGuardReport {
        let mut rep = monitor_guard::check_active_monitors(false);
        if pe_integrity::scan_registry_api_hooks() > 0 {
            rep.soft_flags |= monitor_guard::MONITOR_FLAG_API_HOOK;
            rep.detected_tools
                .push(crate::obf_str!("api_hook:registry").to_string());
        }
        rep
    }

    pub fn derive_local_storage_key(&self, context: &str) -> Zeroizing<[u8; 32]> {
        let stable_ent = self.hwid.stable_session_entropy();
        let pepper = crate::obf_str!("kiwi-shield-local-storage-v2");
        let mut hasher = blake3::Hasher::new_derive_key(context);
        hasher.update(pepper.as_bytes());
        hasher.update(&stable_ent);
        Zeroizing::new(*hasher.finalize().as_bytes())
    }

    pub fn derive_legacy_vault_storage_key(&self, context: &str) -> Zeroizing<[u8; 32]> {
        let stable_ent = self.hwid.stable_session_entropy();
        let mut hasher = blake3::Hasher::new_derive_key(context);
        hasher.update(&stable_ent);
        hasher.update(&self.vault_policy_digest);
        Zeroizing::new(*hasher.finalize().as_bytes())
    }

    pub fn seal_session_blob(&self, json_bytes: &[u8]) -> Result<Vec<u8>, dpapi::DpapiError> {
        let mut ent = Zeroizing::new(self.hwid.stable_session_entropy());
        let app_pepper = crate::obf_str!("kiwi-shield-session-dpapi-v2");
        ent.extend_from_slice(app_pepper.as_bytes());
        dpapi::seal_dpapi(json_bytes, &ent)
    }

    pub fn unseal_session_blob(
        &self,
        cipher_bytes: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, dpapi::DpapiError> {
        let mut ent_v2 = Zeroizing::new(self.hwid.stable_session_entropy());
        let app_pepper = crate::obf_str!("kiwi-shield-session-dpapi-v2");
        ent_v2.extend_from_slice(app_pepper.as_bytes());
        let stable_v1 = self.hwid.stable_session_entropy();
        dpapi::unseal_dpapi(cipher_bytes, &ent_v2)
            .or_else(|_| dpapi::unseal_dpapi(cipher_bytes, &stable_v1))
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
            watchdog_alive: !self.watchdog.is_frozen_fast(),
            ntdll_clean: live
                .as_ref()
                .map(|p| p.ntdll_hook_suspects == 0 && p.ntdll_antidebug_hook_suspects == 0)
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
        let mac_bound_ok =
            rt.compute_vm_attest_mac_bound(&vm_ok, "ch_123", "deadbeef01020304", "user_1", 0xCAFE);
        let mac_bound_wrong_nonce =
            rt.compute_vm_attest_mac_bound(&vm_ok, "ch_123", "deadbeef01020304", "user_1", 0xBEEF);
        let mac_poison = rt.compute_vm_attest_mac(&vm_free, "ch_123", "deadbeef01020304", "user_1");
        assert_eq!(mac_clean.len(), 64);
        assert_eq!(mac_clean, mac_bound_ok);
        assert_ne!(mac_clean, mac_bound_wrong_nonce);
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
            now as i64 + 5
        ));

        let mut injected = lease.clone();
        injected.subject_id = "user_1|evil".into();
        assert!(!verify_action_lease(
            &injected,
            &pk,
            prefix,
            &rt.hwid.composite_hash,
            payload_sha,
            now as i64 + 5
        ));

        let k_clean = rt.derive_attested_release_key(&vm_ok, b"wd-couple-v21", 0xCAFE, 0);
        assert_ne!(rt.watchdog_live_epoch(), 0);
        rt.watchdog.forge_heartbeat_for_test(1, 0xBAD);
        let k_forged_wd = rt.derive_attested_release_key(&vm_ok, b"wd-couple-v21", 0xCAFE, 0);
        assert_ne!(*k_clean, *k_forged_wd);
    }
}
