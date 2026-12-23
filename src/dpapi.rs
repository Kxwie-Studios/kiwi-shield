use thiserror::Error;
use zeroize::Zeroizing;

#[derive(Debug, Error)]
pub enum DpapiError {
    #[error("input exceeds DPAPI buffer length limit")]
    InputTooLarge,
    #[error("CryptProtectData failed: {0}")]
    ProtectFailed(String),
    #[error("CryptUnprotectData failed: {0}")]
    UnprotectFailed(String),
    #[error("DPAPI is only available on Windows")]
    Unsupported,
}

#[cfg(windows)]
struct LocalAllocGuard {
    ptr: *mut u8,
    len: usize,
    zeroize_on_drop: bool,
}

#[cfg(windows)]
impl Drop for LocalAllocGuard {
    fn drop(&mut self) {
        use windows::Win32::Foundation::{LocalFree, HLOCAL};
        if !self.ptr.is_null() {
            unsafe {
                if self.zeroize_on_drop && self.len > 0 {
                    let slice_mut = core::slice::from_raw_parts_mut(self.ptr, self.len);
                    zeroize::Zeroize::zeroize(slice_mut);
                    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
                }
                let _ = LocalFree(HLOCAL(self.ptr.cast()));
            }
            self.ptr = core::ptr::null_mut();
            self.len = 0;
        }
    }
}

#[cfg(windows)]
pub fn seal_dpapi(plaintext: &[u8], entropy: &[u8]) -> Result<Vec<u8>, DpapiError> {
    use windows::core::PCWSTR;
    use windows::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let data_len = u32::try_from(plaintext.len()).map_err(|_| DpapiError::InputTooLarge)?;
    let ent_len = u32::try_from(entropy.len()).map_err(|_| DpapiError::InputTooLarge)?;

    let mut empty_byte = 0u8;
    let data_in = CRYPT_INTEGER_BLOB {
        cbData: data_len,
        pbData: if plaintext.is_empty() {
            &mut empty_byte as *mut u8
        } else {
            plaintext.as_ptr() as *mut u8
        },
    };
    let ent_blob = CRYPT_INTEGER_BLOB {
        cbData: ent_len,
        pbData: if entropy.is_empty() {
            core::ptr::null_mut()
        } else {
            entropy.as_ptr() as *mut u8
        },
    };
    let mut data_out = CRYPT_INTEGER_BLOB::default();

    unsafe {
        CryptProtectData(
            &data_in,
            PCWSTR::null(),
            if entropy.is_empty() {
                None
            } else {
                Some(&ent_blob)
            },
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut data_out,
        )
        .map_err(|e| DpapiError::ProtectFailed(e.to_string()))?;

        let _guard = LocalAllocGuard {
            ptr: data_out.pbData,
            len: data_out.cbData as usize,
            zeroize_on_drop: false,
        };
        let out = if data_out.pbData.is_null() || data_out.cbData == 0 {
            Vec::new()
        } else {
            core::slice::from_raw_parts(data_out.pbData, data_out.cbData as usize).to_vec()
        };
        Ok(out)
    }
}

#[cfg(windows)]
pub fn unseal_dpapi(ciphertext: &[u8], entropy: &[u8]) -> Result<Zeroizing<Vec<u8>>, DpapiError> {
    use windows::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let data_len = u32::try_from(ciphertext.len()).map_err(|_| DpapiError::InputTooLarge)?;
    let ent_len = u32::try_from(entropy.len()).map_err(|_| DpapiError::InputTooLarge)?;

    let mut empty_byte = 0u8;
    let data_in = CRYPT_INTEGER_BLOB {
        cbData: data_len,
        pbData: if ciphertext.is_empty() {
            &mut empty_byte as *mut u8
        } else {
            ciphertext.as_ptr() as *mut u8
        },
    };
    let ent_blob = CRYPT_INTEGER_BLOB {
        cbData: ent_len,
        pbData: if entropy.is_empty() {
            core::ptr::null_mut()
        } else {
            entropy.as_ptr() as *mut u8
        },
    };
    let mut data_out = CRYPT_INTEGER_BLOB::default();

    unsafe {
        CryptUnprotectData(
            &data_in,
            None,
            if entropy.is_empty() {
                None
            } else {
                Some(&ent_blob)
            },
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut data_out,
        )
        .map_err(|e| DpapiError::UnprotectFailed(e.to_string()))?;

        let _guard = LocalAllocGuard {
            ptr: data_out.pbData,
            len: data_out.cbData as usize,
            zeroize_on_drop: true,
        };
        let out = if data_out.pbData.is_null() || data_out.cbData == 0 {
            Zeroizing::new(Vec::new())
        } else {
            let slice = core::slice::from_raw_parts(data_out.pbData, data_out.cbData as usize);
            Zeroizing::new(slice.to_vec())
        };
        Ok(out)
    }
}

#[cfg(not(windows))]
pub fn seal_dpapi(_plaintext: &[u8], _entropy: &[u8]) -> Result<Vec<u8>, DpapiError> {
    Err(DpapiError::Unsupported)
}

#[cfg(not(windows))]
pub fn unseal_dpapi(_ciphertext: &[u8], _entropy: &[u8]) -> Result<Zeroizing<Vec<u8>>, DpapiError> {
    Err(DpapiError::Unsupported)
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn dpapi_seal_unseal_empty_and_wrong_entropy_rejected() {
        let secret = b"shield_session_secret_payload_v1";
        let ent = b"machine_binding_entropy_1234";
        let sealed = seal_dpapi(secret, ent).unwrap();
        assert_ne!(sealed.as_slice(), secret);

        let unsealed = unseal_dpapi(&sealed, ent).unwrap();
        assert_eq!(unsealed.as_slice(), secret);
        assert!(unseal_dpapi(&sealed, b"different_machine_entropy").is_err());

        let empty_sealed = seal_dpapi(&[], ent).unwrap();
        let empty_unsealed = unseal_dpapi(&empty_sealed, ent).unwrap();
        assert!(empty_unsealed.is_empty());
    }
}
