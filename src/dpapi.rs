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
pub fn seal_dpapi(plaintext: &[u8], entropy: &[u8]) -> Result<Vec<u8>, DpapiError> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let data_len = u32::try_from(plaintext.len()).map_err(|_| DpapiError::InputTooLarge)?;
    let ent_len = u32::try_from(entropy.len()).map_err(|_| DpapiError::InputTooLarge)?;

    let data_in = CRYPT_INTEGER_BLOB {
        cbData: data_len,
        pbData: plaintext.as_ptr() as *mut u8,
    };
    let ent_blob = CRYPT_INTEGER_BLOB {
        cbData: ent_len,
        pbData: entropy.as_ptr() as *mut u8,
    };
    let mut data_out = CRYPT_INTEGER_BLOB::default();

    unsafe {
        CryptProtectData(
            &data_in,
            PCWSTR::null(),
            if entropy.is_empty() { None } else { Some(&ent_blob) },
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut data_out,
        )
        .map_err(|e| DpapiError::ProtectFailed(e.to_string()))?;

        let out = if data_out.pbData.is_null() || data_out.cbData == 0 {
            Vec::new()
        } else {
            core::slice::from_raw_parts(data_out.pbData, data_out.cbData as usize).to_vec()
        };
        if !data_out.pbData.is_null() {
            let _ = LocalFree(HLOCAL(data_out.pbData.cast()));
        }
        Ok(out)
    }
}

#[cfg(windows)]
pub fn unseal_dpapi(ciphertext: &[u8], entropy: &[u8]) -> Result<Zeroizing<Vec<u8>>, DpapiError> {
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let data_len = u32::try_from(ciphertext.len()).map_err(|_| DpapiError::InputTooLarge)?;
    let ent_len = u32::try_from(entropy.len()).map_err(|_| DpapiError::InputTooLarge)?;

    let data_in = CRYPT_INTEGER_BLOB {
        cbData: data_len,
        pbData: ciphertext.as_ptr() as *mut u8,
    };
    let ent_blob = CRYPT_INTEGER_BLOB {
        cbData: ent_len,
        pbData: entropy.as_ptr() as *mut u8,
    };
    let mut data_out = CRYPT_INTEGER_BLOB::default();

    unsafe {
        CryptUnprotectData(
            &data_in,
            None,
            if entropy.is_empty() { None } else { Some(&ent_blob) },
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut data_out,
        )
        .map_err(|e| DpapiError::UnprotectFailed(e.to_string()))?;

        let out = if data_out.pbData.is_null() || data_out.cbData == 0 {
            Zeroizing::new(Vec::new())
        } else {
            let slice_mut =
                core::slice::from_raw_parts_mut(data_out.pbData, data_out.cbData as usize);
            let copied = Zeroizing::new(slice_mut.to_vec());
            zeroize::Zeroize::zeroize(slice_mut);
            core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
            copied
        };
        if !data_out.pbData.is_null() {
            let _ = LocalFree(HLOCAL(data_out.pbData.cast()));
        }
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
