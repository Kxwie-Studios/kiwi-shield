use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub const DEFAULT_DEVICE_KEY_NAME: &str = "KiwiShield_DeviceKey";

#[derive(Debug, Error)]
pub enum DpopError {
    #[error("failed to initialize Windows CNG key provider: {0}")]
    ProviderError(String),
    #[error("failed to export public key coordinates: {0}")]
    ExportError(String),
    #[error("failed to sign DPoP payload: {0}")]
    SignError(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EcPublicJwk {
    pub kty: String,
    pub crv: String,
    pub x: String,
    pub y: String,
    pub hardware_backed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DpopProofHeader {
    pub jwk: EcPublicJwk,
    pub timestamp: i64,
    pub nonce: String,
    pub signature_b64: String,
}

const P256_ORDER_N: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
];

const P256_HALF_N: [u8; 32] = [
    0x7F, 0xFF, 0xFF, 0xFF, 0x80, 0x00, 0x00, 0x00, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xDE, 0x73, 0x7D, 0x56, 0xD3, 0x8B, 0xCF, 0x42, 0x79, 0xDC, 0xE5, 0x61, 0x7E, 0x31, 0x92, 0xA8,
];

pub fn normalize_p256_low_s(sig: &mut [u8]) {
    if sig.len() != 64 {
        return;
    }
    let s = &mut sig[32..64];
    if *s > P256_HALF_N[..] && *s < P256_ORDER_N[..] {
        let mut borrow = 0u16;
        for i in (0..32).rev() {
            let n_b = P256_ORDER_N[i] as u16;
            let s_b = s[i] as u16 + borrow;
            if n_b >= s_b {
                s[i] = (n_b - s_b) as u8;
                borrow = 0;
            } else {
                s[i] = (n_b + 256 - s_b) as u8;
                borrow = 1;
            }
        }
    }
}

pub fn is_p256_low_s(sig: &[u8]) -> bool {
    if sig.len() != 64 {
        return false;
    }
    let r = &sig[0..32];
    let s = &sig[32..64];
    let r_nonzero = r.iter().any(|&b| b != 0);
    let s_nonzero = s.iter().any(|&b| b != 0);
    r_nonzero && s_nonzero && r < &P256_ORDER_N[..] && s <= &P256_HALF_N[..]
}

#[cfg(windows)]
pub fn verify_dpop_proof_with_freshness(
    proof: &DpopProofHeader,
    method: &str,
    path: &str,
    body: &[u8],
    integrity_header: Option<&str>,
    now_unix: i64,
    max_skew_secs: u64,
) -> bool {
    if proof.timestamp.abs_diff(now_unix) > max_skew_secs {
        return false;
    }
    verify_dpop_proof(proof, method, path, body, integrity_header)
}

#[cfg(windows)]
pub fn verify_dpop_proof(
    proof: &DpopProofHeader,
    method: &str,
    path: &str,
    body: &[u8],
    integrity_header: Option<&str>,
) -> bool {
    use windows::Win32::Security::Cryptography::{
        BCryptCloseAlgorithmProvider, BCryptDestroyKey, BCryptImportKeyPair,
        BCryptOpenAlgorithmProvider, BCryptVerifySignature, BCRYPT_ALG_HANDLE,
        BCRYPT_ECCPUBLIC_BLOB, BCRYPT_ECDSA_P256_ALGORITHM, BCRYPT_FLAGS, BCRYPT_KEY_HANDLE,
        BCRYPT_OPEN_ALGORITHM_PROVIDER_FLAGS,
    };

    if proof.jwk.kty != "EC" || proof.jwk.crv != "P-256" {
        return false;
    }
    // Prevent canonical transcript delimiter injection
    if method.contains('|')
        || path.contains('|')
        || proof.nonce.is_empty()
        || proof.nonce.contains('|')
        || method.bytes().any(|b| !(0x21..=0x7E).contains(&b))
        || path.bytes().any(|b| b < 0x20 || b == 0x7F)
    {
        return false;
    }
    let Ok(x) = URL_SAFE_NO_PAD.decode(&proof.jwk.x) else {
        return false;
    };
    let Ok(y) = URL_SAFE_NO_PAD.decode(&proof.jwk.y) else {
        return false;
    };
    let Ok(sig) = URL_SAFE_NO_PAD.decode(&proof.signature_b64) else {
        return false;
    };
    if x.len() != 32 || y.len() != 32 || !is_p256_low_s(&sig) {
        return false;
    }

    let body_hash = hex::encode(Sha256::digest(body));
    let canonical = match integrity_header {
        Some(hdr) if !hdr.is_empty() => {
            let int_hash = hex::encode(Sha256::digest(hdr.as_bytes()));
            format!(
                "{method}|{path}|{}|{}|{body_hash}|{int_hash}",
                proof.timestamp, proof.nonce
            )
        }
        _ => format!(
            "{method}|{path}|{}|{}|{body_hash}",
            proof.timestamp, proof.nonce
        ),
    };
    let digest = Sha256::digest(canonical.as_bytes());

    let mut blob = Vec::with_capacity(72);
    blob.extend_from_slice(&0x3153_4345u32.to_le_bytes());
    blob.extend_from_slice(&32u32.to_le_bytes());
    blob.extend_from_slice(&x);
    blob.extend_from_slice(&y);

    unsafe {
        let mut halg = BCRYPT_ALG_HANDLE::default();
        if BCryptOpenAlgorithmProvider(
            &mut halg,
            BCRYPT_ECDSA_P256_ALGORITHM,
            None,
            BCRYPT_OPEN_ALGORITHM_PROVIDER_FLAGS(0),
        )
        .is_err()
        {
            return false;
        }
        let mut hkey = BCRYPT_KEY_HANDLE::default();
        let imported = BCryptImportKeyPair(
            halg,
            None,
            BCRYPT_ECCPUBLIC_BLOB,
            &mut hkey,
            &blob,
            0,
        )
        .is_ok();
        let verified = if imported {
            let ok = BCryptVerifySignature(hkey, None, &digest, &sig, BCRYPT_FLAGS(0)).is_ok();
            let _ = BCryptDestroyKey(hkey);
            ok
        } else {
            false
        };
        let _ = BCryptCloseAlgorithmProvider(halg, 0);
        verified
    }
}

#[cfg(windows)]
struct CachedCngHandles {
    hprov: windows::Win32::Security::Cryptography::NCRYPT_PROV_HANDLE,
    hkey: windows::Win32::Security::Cryptography::NCRYPT_KEY_HANDLE,
}

#[cfg(windows)]
unsafe impl Send for CachedCngHandles {}

#[cfg(windows)]
impl Drop for CachedCngHandles {
    fn drop(&mut self) {
        use windows::Win32::Security::Cryptography::{NCryptFreeObject, NCRYPT_HANDLE};
        unsafe {
            if self.hkey.0 != 0 {
                let _ = NCryptFreeObject(NCRYPT_HANDLE(self.hkey.0));
                self.hkey.0 = 0;
            }
            if self.hprov.0 != 0 {
                let _ = NCryptFreeObject(NCRYPT_HANDLE(self.hprov.0));
                self.hprov.0 = 0;
            }
        }
    }
}

#[cfg(windows)]
pub struct DeviceIdentityKey {
    provider_name: String,
    hardware_backed: bool,
    pub public_jwk: EcPublicJwk,
    handles: std::sync::Mutex<CachedCngHandles>,
}

#[cfg(windows)]
impl DeviceIdentityKey {
    #[kiwi_obf_macro::kiwi_obf]
    pub fn load_or_create(key_name: &str) -> Result<Self, DpopError> {
        let tpm_prov = crate::obf_str!("Microsoft Platform Crypto Provider");
        let sw_prov = crate::obf_str!("Microsoft Software Key Storage Provider");

        match Self::init_with_provider(tpm_prov.as_str(), key_name, true) {
            Ok(key) => Ok(key),
            Err(_) => {
                // Always fall back cleanly to Microsoft Software KSP when TPM is unavailable,
                // locked, disabled in BIOS, or returns NTE_DEVICE_NOT_READY / TPM_E_*.
                Self::init_with_provider(sw_prov.as_str(), key_name, false)
            }
        }
    }

    fn init_with_provider(
        provider: &str,
        key_name: &str,
        hardware_backed: bool,
    ) -> Result<Self, DpopError> {
        use windows::core::PCWSTR;
        use windows::Win32::Security::Cryptography::{
            NCryptCreatePersistedKey, NCryptExportKey, NCryptFinalizeKey, NCryptOpenKey,
            NCryptOpenStorageProvider, NCryptSetProperty, BCRYPT_ECCPUBLIC_BLOB,
            BCRYPT_ECDSA_P256_ALGORITHM, CERT_KEY_SPEC, NCRYPT_ALLOW_SIGNING_FLAG,
            NCRYPT_EXPORT_POLICY_PROPERTY, NCRYPT_FLAGS, NCRYPT_HANDLE, NCRYPT_KEY_HANDLE,
            NCRYPT_KEY_USAGE_PROPERTY, NCRYPT_PROV_HANDLE, NCRYPT_SILENT_FLAG,
        };

        let prov_w: Vec<u16> = provider.encode_utf16().chain(Some(0)).collect();
        let key_w: Vec<u16> = key_name.encode_utf16().chain(Some(0)).collect();

        unsafe {
            // RAII handles guard ensures zero handle leaks across every early return path
            let mut guard = CachedCngHandles {
                hprov: NCRYPT_PROV_HANDLE::default(),
                hkey: NCRYPT_KEY_HANDLE::default(),
            };

            NCryptOpenStorageProvider(&mut guard.hprov, PCWSTR(prov_w.as_ptr()), 0)
                .map_err(|e| DpopError::ProviderError(format!("{provider}: {e}")))?;

            let opened = NCryptOpenKey(
                guard.hprov,
                &mut guard.hkey,
                PCWSTR(key_w.as_ptr()),
                CERT_KEY_SPEC(0),
                NCRYPT_SILENT_FLAG,
            );
            if let Err(open_err) = opened {
                let code = open_err.code().0 as u32;
                const NTE_BAD_KEYSET: u32 = 0x8009_0016;
                const NTE_NO_KEY: u32 = 0x8009_000D;
                const NTE_NOT_FOUND: u32 = 0x8009_0011;
                if hardware_backed
                    && code != NTE_BAD_KEYSET
                    && code != NTE_NO_KEY
                    && code != NTE_NOT_FOUND
                {
                    return Err(DpopError::ProviderError(format!(
                        "TPM key open error: {open_err}"
                    )));
                }

                const NTE_EXISTS: u32 = 0x8009_000F;
                match NCryptCreatePersistedKey(
                    guard.hprov,
                    &mut guard.hkey,
                    BCRYPT_ECDSA_P256_ALGORITHM,
                    PCWSTR(key_w.as_ptr()),
                    CERT_KEY_SPEC(0),
                    NCRYPT_FLAGS(0),
                ) {
                    Ok(()) => {
                        let export_none = 0u32.to_le_bytes();
                        if let Err(e) = NCryptSetProperty(
                            NCRYPT_HANDLE(guard.hkey.0),
                            NCRYPT_EXPORT_POLICY_PROPERTY,
                            &export_none,
                            NCRYPT_SILENT_FLAG,
                        ) {
                            if !hardware_backed {
                                return Err(DpopError::ProviderError(format!(
                                    "SetProperty(ExportPolicy, {provider}): {e}"
                                )));
                            }
                        }
                        let usage_sign = NCRYPT_ALLOW_SIGNING_FLAG.to_le_bytes();
                        if let Err(e) = NCryptSetProperty(
                            NCRYPT_HANDLE(guard.hkey.0),
                            NCRYPT_KEY_USAGE_PROPERTY,
                            &usage_sign,
                            NCRYPT_SILENT_FLAG,
                        ) {
                            if !hardware_backed {
                                return Err(DpopError::ProviderError(format!(
                                    "SetProperty(KeyUsage, {provider}): {e}"
                                )));
                            }
                        }
                        NCryptFinalizeKey(guard.hkey, NCRYPT_SILENT_FLAG).map_err(|e| {
                            DpopError::ProviderError(format!("FinalizeKey({provider}): {e}"))
                        })?;
                    }
                    Err(create_err) if (create_err.code().0 as u32) == NTE_EXISTS => {
                        NCryptOpenKey(
                            guard.hprov,
                            &mut guard.hkey,
                            PCWSTR(key_w.as_ptr()),
                            CERT_KEY_SPEC(0),
                            NCRYPT_SILENT_FLAG,
                        )
                        .map_err(|e| {
                            DpopError::ProviderError(format!("ReOpenKey({provider}): {e}"))
                        })?;
                    }
                    Err(create_err) => {
                        return Err(DpopError::ProviderError(format!(
                            "CreatePersistedKey({provider}): {create_err}"
                        )));
                    }
                }
            }

            let mut blob_len = 0u32;
            NCryptExportKey(
                guard.hkey,
                NCRYPT_KEY_HANDLE::default(),
                BCRYPT_ECCPUBLIC_BLOB,
                None,
                None,
                &mut blob_len,
                NCRYPT_SILENT_FLAG,
            )
            .map_err(|e| DpopError::ExportError(e.to_string()))?;

            let mut blob = vec![0u8; blob_len as usize];
            NCryptExportKey(
                guard.hkey,
                NCRYPT_KEY_HANDLE::default(),
                BCRYPT_ECCPUBLIC_BLOB,
                None,
                Some(&mut blob),
                &mut blob_len,
                NCRYPT_SILENT_FLAG,
            )
            .map_err(|e| DpopError::ExportError(e.to_string()))?;

            // Validate BCRYPT_ECCKEY_BLOB header: dwMagic == 'ECS1' (0x31534345) & cbKey == 32
            const BCRYPT_ECDSA_PUBLIC_P256_MAGIC: u32 = 0x3153_4345;
            if blob.len() < 72 {
                return Err(DpopError::ExportError("unexpected ECC blob length".into()));
            }
            let magic = u32::from_le_bytes(blob[0..4].try_into().unwrap());
            let cb_key = u32::from_le_bytes(blob[4..8].try_into().unwrap());
            if magic != BCRYPT_ECDSA_PUBLIC_P256_MAGIC || cb_key != 32 {
                return Err(DpopError::ExportError(
                    "invalid P-256 ECC public blob header".into(),
                ));
            }

            let x = URL_SAFE_NO_PAD.encode(&blob[8..40]);
            let y = URL_SAFE_NO_PAD.encode(&blob[40..72]);

            Ok(Self {
                provider_name: provider.to_string(),
                hardware_backed,
                public_jwk: EcPublicJwk {
                    kty: "EC".into(),
                    crv: "P-256".into(),
                    x,
                    y,
                    hardware_backed,
                },
                handles: std::sync::Mutex::new(guard),
            })
        }
    }

    #[kiwi_obf_macro::kiwi_obf]
    pub fn sign_request(
        &self,
        method: &str,
        path: &str,
        timestamp: i64,
        nonce: &str,
        body: &[u8],
    ) -> Result<DpopProofHeader, DpopError> {
        self.sign_request_with_integrity(method, path, timestamp, nonce, body, None)
    }

    #[kiwi_obf_macro::kiwi_obf]
    pub fn sign_request_with_integrity(
        &self,
        method: &str,
        path: &str,
        timestamp: i64,
        nonce: &str,
        body: &[u8],
        integrity_header: Option<&str>,
    ) -> Result<DpopProofHeader, DpopError> {
        use windows::Win32::Security::Cryptography::{NCryptSignHash, NCRYPT_SILENT_FLAG};

        if method.contains('|') || path.contains('|') || nonce.contains('|') || nonce.is_empty() {
            return Err(DpopError::SignError("invalid transcript delimiter".into()));
        }

        let body_hash = hex::encode(Sha256::digest(body));
        let canonical = match integrity_header {
            Some(hdr) if !hdr.is_empty() => {
                let int_hash = hex::encode(Sha256::digest(hdr.as_bytes()));
                format!("{method}|{path}|{timestamp}|{nonce}|{body_hash}|{int_hash}")
            }
            _ => format!("{method}|{path}|{timestamp}|{nonce}|{body_hash}"),
        };
        let digest = Sha256::digest(canonical.as_bytes());

        let guard = self
            .handles
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let hkey = guard.hkey;

        unsafe {
            let mut sig_len = 0u32;
            NCryptSignHash(hkey, None, &digest, None, &mut sig_len, NCRYPT_SILENT_FLAG)
                .map_err(|e| DpopError::SignError(format!("{}: {e}", self.provider_name)))?;

            let mut sig = vec![0u8; sig_len as usize];
            NCryptSignHash(
                hkey,
                None,
                &digest,
                Some(&mut sig),
                &mut sig_len,
                NCRYPT_SILENT_FLAG,
            )
            .map_err(|e| DpopError::SignError(format!("{}: {e}", self.provider_name)))?;

            sig.truncate(sig_len as usize);
            normalize_p256_low_s(&mut sig);

            Ok(DpopProofHeader {
                jwk: self.public_jwk.clone(),
                timestamp,
                nonce: nonce.to_string(),
                signature_b64: URL_SAFE_NO_PAD.encode(&sig),
            })
        }
    }

    pub fn is_hardware_backed(&self) -> bool {
        self.hardware_backed
    }
}
