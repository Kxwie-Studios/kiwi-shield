use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::RngCore;
use thiserror::Error;
use zeroize::Zeroizing;

pub const VAULT_SECTION_NAME: &[u8; 8] = &crate::shield_gen::SHIELD_VAULT_SECTION;
pub const VAULT_WIRE_MAGIC: &[u8; 8] = &crate::shield_gen::SHIELD_VAULT_MAGIC;
pub const VAULT_VERSION: u32 = 1;
pub const VAULT_HEADER_LEN: usize = 128;

#[derive(Debug, Error)]
pub enum VaultError {
    #[cfg_attr(debug_assertions, error("PE vault section not present"))]
    #[cfg_attr(not(debug_assertions), error("v1"))]
    SectionMissing,
    #[cfg_attr(debug_assertions, error("malformed vault envelope"))]
    #[cfg_attr(not(debug_assertions), error("v2"))]
    MalformedEnvelope,
    #[cfg_attr(debug_assertions, error("Ed25519 vault signature verification failed"))]
    #[cfg_attr(not(debug_assertions), error("v3"))]
    InvalidSignature,
    #[cfg_attr(debug_assertions, error("AEAD decryption failed due to code integrity mismatch"))]
    #[cfg_attr(not(debug_assertions), error("v4"))]
    IntegrityKeyMismatch,
}

#[kiwi_obf_macro::kiwi_obf]
pub fn derive_vault_key(
    salt: &[u8; 32],
    text_blake3: &[u8; 32],
    rdata_blake3: &[u8; 32],
) -> Zeroizing<[u8; 32]> {
    let domain = crate::obf_str!("kiwi-shield-vault-v1");
    let mut hasher = blake3::Hasher::new_keyed(salt);
    hasher.update(domain.as_bytes());
    hasher.update(text_blake3);
    hasher.update(rdata_blake3);
    Zeroizing::new(*hasher.finalize().as_bytes())
}

pub fn seal_vault_blob(
    plaintext: &[u8],
    text_blake3: &[u8; 32],
    rdata_blake3: &[u8; 32],
    flags: u32,
    signing_key: &SigningKey,
) -> Result<Vec<u8>, VaultError> {
    let mut salt = [0u8; 32];
    let mut nonce_bytes = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);

    let key = derive_vault_key(&salt, text_blake3, rdata_blake3);
    let cipher = ChaCha20Poly1305::new((&*key).into());

    let mut header_prefix = Vec::with_capacity(64);
    header_prefix.extend_from_slice(VAULT_WIRE_MAGIC);
    header_prefix.extend_from_slice(&VAULT_VERSION.to_le_bytes());
    header_prefix.extend_from_slice(&flags.to_le_bytes());
    header_prefix.extend_from_slice(&salt);
    header_prefix.extend_from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad: &header_prefix,
            },
        )
        .map_err(|_| VaultError::MalformedEnvelope)?;

    let ct_len = u32::try_from(ciphertext.len()).map_err(|_| VaultError::MalformedEnvelope)?;
    header_prefix.extend_from_slice(&ct_len.to_le_bytes());

    let mut sig_input = Vec::with_capacity(64 + ciphertext.len());
    sig_input.extend_from_slice(&header_prefix);
    sig_input.extend_from_slice(&ciphertext);
    let sig = signing_key.sign(&sig_input);

    let mut out = Vec::with_capacity(VAULT_HEADER_LEN + ciphertext.len());
    out.extend_from_slice(&header_prefix);
    out.extend_from_slice(&sig.to_bytes());
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

#[kiwi_obf_macro::kiwi_obf]
pub fn open_vault_blob(
    blob: &[u8],
    text_blake3: &[u8; 32],
    rdata_blake3: &[u8; 32],
    verifying_pubkey: &[u8; 32],
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    if verifying_pubkey == &[0u8; 32] {
        return Err(VaultError::InvalidSignature);
    }
    if blob.len() < VAULT_HEADER_LEN + 16 {
        return Err(VaultError::MalformedEnvelope);
    }
    let expected_magic = crate::obf_bytes!(crate::shield_gen::SHIELD_VAULT_MAGIC);
    if blob[0..8] != expected_magic[..] {
        return Err(VaultError::MalformedEnvelope);
    }
    let version = u32::from_le_bytes(
        blob[8..12]
            .try_into()
            .map_err(|_| VaultError::MalformedEnvelope)?,
    );
    if version != VAULT_VERSION {
        return Err(VaultError::MalformedEnvelope);
    }
    let mut salt = [0u8; 32];
    salt.copy_from_slice(&blob[16..48]);
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes.copy_from_slice(&blob[48..60]);
    let ct_len = u32::from_le_bytes(
        blob[60..64]
            .try_into()
            .map_err(|_| VaultError::MalformedEnvelope)?,
    ) as usize;
    if VAULT_HEADER_LEN.saturating_add(ct_len) > blob.len() || ct_len < 16 {
        return Err(VaultError::MalformedEnvelope);
    }

    let sig_bytes: [u8; 64] = blob[64..128]
        .try_into()
        .map_err(|_| VaultError::MalformedEnvelope)?;
    let ciphertext = &blob[VAULT_HEADER_LEN..VAULT_HEADER_LEN + ct_len];

    let vk = VerifyingKey::from_bytes(verifying_pubkey).map_err(|_| VaultError::InvalidSignature)?;
    if vk.is_weak() {
        return Err(VaultError::InvalidSignature);
    }
    let mut sig_input = Vec::with_capacity(64 + ciphertext.len());
    sig_input.extend_from_slice(&blob[0..64]);
    sig_input.extend_from_slice(ciphertext);
    let sig = Signature::from_bytes(&sig_bytes);
    vk.verify_strict(&sig_input, &sig)
        .map_err(|_| VaultError::InvalidSignature)?;

    let key = derive_vault_key(&salt, text_blake3, rdata_blake3);
    let cipher = ChaCha20Poly1305::new((&*key).into());
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: ciphertext,
                aad: &blob[0..60],
            },
        )
        .map_err(|_| VaultError::IntegrityKeyMismatch)?;

    Ok(Zeroizing::new(plaintext))
}

#[cfg(windows)]
#[kiwi_obf_macro::kiwi_obf]
pub fn read_live_kwsec_section() -> Option<Vec<u8>> {
    unsafe {
        let base = crate::api_resolver::own_image_base()?;
        if *base != b'M' || *base.add(1) != b'Z' {
            return None;
        }
        let e_lfanew = u32::from_le_bytes(core::ptr::read_unaligned(
            base.add(0x3C) as *const [u8; 4],
        )) as usize;
        if !(0x40..=0x10_0000).contains(&e_lfanew) {
            return None;
        }
        let nt = base.add(e_lfanew);
        if *nt != b'P' || *nt.add(1) != b'E' || *nt.add(2) != 0 || *nt.add(3) != 0 {
            return None;
        }
        let size_of_image = u32::from_le_bytes(core::ptr::read_unaligned(
            nt.add(24 + 56) as *const [u8; 4],
        )) as usize;
        let num_sections =
            u16::from_le_bytes(core::ptr::read_unaligned(nt.add(6) as *const [u8; 2])) as usize;
        let opt_hdr_size =
            u16::from_le_bytes(core::ptr::read_unaligned(nt.add(20) as *const [u8; 2])) as usize;
        let sec_table = nt.add(24 + opt_hdr_size);
        let target_name = crate::obf_bytes!(crate::shield_gen::SHIELD_VAULT_SECTION);

        let mut found: Option<Vec<u8>> = None;
        for i in 0..num_sections {
            let sec = sec_table.add(i * 40);
            let name = core::slice::from_raw_parts(sec, 8);
            if name == &target_name[..] {
                // Reject duplicate vault section names (section-smuggling defense)
                if found.is_some() {
                    return None;
                }
                let vsize = u32::from_le_bytes(core::ptr::read_unaligned(
                    sec.add(8) as *const [u8; 4],
                )) as usize;
                let va = u32::from_le_bytes(core::ptr::read_unaligned(
                    sec.add(12) as *const [u8; 4],
                )) as usize;
                let rsize = u32::from_le_bytes(core::ptr::read_unaligned(
                    sec.add(16) as *const [u8; 4],
                )) as usize;
                let len = vsize.min(rsize);
                if len >= VAULT_HEADER_LEN && va.saturating_add(len) <= size_of_image {
                    found = Some(core::slice::from_raw_parts(base.add(va), len).to_vec());
                } else {
                    return None;
                }
            }
        }
        found
    }
}

#[cfg(not(windows))]
pub fn read_live_kwsec_section() -> Option<Vec<u8>> {
    None
}

pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let total = data.len() as f64;
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / total;
            entropy -= p * p.log2();
        }
    }
    entropy
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pe_vault_seals_opens_and_rejects_any_code_tampering() {
        let sk = SigningKey::generate(&mut rand::rngs::OsRng);
        let pk = sk.verifying_key().to_bytes();
        let text_h = *blake3::hash(b"clean-text-section").as_bytes();
        let rdata_h = *blake3::hash(b"clean-rdata-section").as_bytes();
        let payload = br#"{"schema":"kiwi-shield-vault-v1","policy":"strict"}"#;

        let sealed = seal_vault_blob(payload, &text_h, &rdata_h, 0x01, &sk).unwrap();
        let opened = open_vault_blob(&sealed, &text_h, &rdata_h, &pk).unwrap();
        assert_eq!(&*opened, payload);

        // Zero / weak pubkey must fail closed
        assert!(matches!(
            open_vault_blob(&sealed, &text_h, &rdata_h, &[0u8; 32]),
            Err(VaultError::InvalidSignature)
        ));

        let mut tampered_text = text_h;
        tampered_text[0] ^= 1;
        assert!(matches!(
            open_vault_blob(&sealed, &tampered_text, &rdata_h, &pk),
            Err(VaultError::IntegrityKeyMismatch)
        ));

        let mut tampered_blob = sealed.clone();
        let last = tampered_blob.len() - 1;
        tampered_blob[last] ^= 0xFF;
        assert!(matches!(
            open_vault_blob(&tampered_blob, &text_h, &rdata_h, &pk),
            Err(VaultError::InvalidSignature)
        ));

        let big = vec![0x41u8; 8192];
        let big_sealed = seal_vault_blob(&big, &text_h, &rdata_h, 0x01, &sk).unwrap();
        let ent = shannon_entropy(&big_sealed[VAULT_HEADER_LEN..]);
        assert!(ent > 7.8, "expected high ciphertext entropy, got {ent}");
    }
}
