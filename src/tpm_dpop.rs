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
            }
            if self.hprov.0 != 0 {
                let _ = NCryptFreeObject(NCRYPT_HANDLE(self.hprov.0));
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
            Err(tpm_err) => {
                if matches!(tpm_err, DpopError::ExportError(_)) {
                    return Err(tpm_err);
                }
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
            NCryptCreatePersistedKey, NCryptExportKey, NCryptFinalizeKey, NCryptFreeObject,
            NCryptOpenKey, NCryptOpenStorageProvider, BCRYPT_ECCPUBLIC_BLOB,
            BCRYPT_ECDSA_P256_ALGORITHM, CERT_KEY_SPEC, NCRYPT_FLAGS, NCRYPT_HANDLE,
            NCRYPT_KEY_HANDLE, NCRYPT_PROV_HANDLE, NCRYPT_SILENT_FLAG,
        };

        let prov_w: Vec<u16> = provider.encode_utf16().chain(Some(0)).collect();
        let key_w: Vec<u16> = key_name.encode_utf16().chain(Some(0)).collect();

        unsafe {
            let mut hprov = NCRYPT_PROV_HANDLE::default();
            NCryptOpenStorageProvider(&mut hprov, PCWSTR(prov_w.as_ptr()), 0)
                .map_err(|e| DpopError::ProviderError(format!("{provider}: {e}")))?;

            let mut hkey = NCRYPT_KEY_HANDLE::default();
            let opened = NCryptOpenKey(
                hprov,
                &mut hkey,
                PCWSTR(key_w.as_ptr()),
                CERT_KEY_SPEC(0),
                NCRYPT_SILENT_FLAG,
            );
            if let Err(open_err) = opened {
                let code = open_err.code().0 as u32;
                const NTE_BAD_KEYSET: u32 = 0x8009_0016;
                const NTE_NO_KEY: u32 = 0x8009_000D;
                if hardware_backed && code != NTE_BAD_KEYSET && code != NTE_NO_KEY {
                    let _ = NCryptFreeObject(NCRYPT_HANDLE(hprov.0));
                    return Err(DpopError::ExportError(format!(
                        "TPM key open error: {open_err}"
                    )));
                }

                NCryptCreatePersistedKey(
                    hprov,
                    &mut hkey,
                    BCRYPT_ECDSA_P256_ALGORITHM,
                    PCWSTR(key_w.as_ptr()),
                    CERT_KEY_SPEC(0),
                    NCRYPT_FLAGS(0),
                )
                .map_err(|e| {
                    let _ = NCryptFreeObject(NCRYPT_HANDLE(hprov.0));
                    DpopError::ProviderError(format!("CreatePersistedKey({provider}): {e}"))
                })?;

                NCryptFinalizeKey(hkey, NCRYPT_SILENT_FLAG).map_err(|e| {
                    let _ = NCryptFreeObject(NCRYPT_HANDLE(hkey.0));
                    let _ = NCryptFreeObject(NCRYPT_HANDLE(hprov.0));
                    DpopError::ProviderError(format!("FinalizeKey({provider}): {e}"))
                })?;
            }

            let mut blob_len = 0u32;
            NCryptExportKey(
                hkey,
                NCRYPT_KEY_HANDLE::default(),
                BCRYPT_ECCPUBLIC_BLOB,
                None,
                None,
                &mut blob_len,
                NCRYPT_SILENT_FLAG,
            )
            .map_err(|e| {
                let _ = NCryptFreeObject(NCRYPT_HANDLE(hkey.0));
                let _ = NCryptFreeObject(NCRYPT_HANDLE(hprov.0));
                DpopError::ExportError(e.to_string())
            })?;

            let mut blob = vec![0u8; blob_len as usize];
            NCryptExportKey(
                hkey,
                NCRYPT_KEY_HANDLE::default(),
                BCRYPT_ECCPUBLIC_BLOB,
                None,
                Some(&mut blob),
                &mut blob_len,
                NCRYPT_SILENT_FLAG,
            )
            .map_err(|e| {
                let _ = NCryptFreeObject(NCRYPT_HANDLE(hkey.0));
                let _ = NCryptFreeObject(NCRYPT_HANDLE(hprov.0));
                DpopError::ExportError(e.to_string())
            })?;

            if blob.len() < 72 {
                let _ = NCryptFreeObject(NCRYPT_HANDLE(hkey.0));
                let _ = NCryptFreeObject(NCRYPT_HANDLE(hprov.0));
                return Err(DpopError::ExportError("unexpected ECC blob length".into()));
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
                handles: std::sync::Mutex::new(CachedCngHandles { hprov, hkey }),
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
