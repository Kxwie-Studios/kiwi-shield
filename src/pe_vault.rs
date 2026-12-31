use crate::envelope::LockedPlaintext;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::RngCore;
use std::collections::HashSet;
use thiserror::Error;
use zeroize::Zeroizing;

pub const VAULT_SECTION_NAME: &[u8; 8] = &crate::shield_gen::SHIELD_VAULT_SECTION;
pub const VAULT_WIRE_MAGIC: &[u8; 8] = &crate::shield_gen::SHIELD_VAULT_MAGIC;
pub const VAULT_VERSION: u32 = 1;
pub const VAULT_VERSION_V2: u32 = 2;
pub const VAULT_HEADER_LEN: usize = 128;
const MAX_VAULT_V2_ENTRIES: usize = 1024;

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
    #[cfg_attr(
        debug_assertions,
        error("AEAD decryption failed due to code integrity mismatch")
    )]
    #[cfg_attr(not(debug_assertions), error("v4"))]
    IntegrityKeyMismatch,
    #[cfg_attr(debug_assertions, error("requested vault entry not found"))]
    #[cfg_attr(not(debug_assertions), error("v5"))]
    EntryNotFound,
}

#[inline(always)]
fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= core::hint::black_box(x ^ y);
    }
    core::hint::black_box(diff) == 0
}

pub fn vault_blob_version(blob: &[u8]) -> Option<u32> {
    if blob.len() < VAULT_HEADER_LEN {
        return None;
    }
    let expected_magic = crate::obf_bytes!(crate::shield_gen::SHIELD_VAULT_MAGIC);
    if blob[0..8] != expected_magic[..] {
        return None;
    }
    Some(u32::from_le_bytes(blob[8..12].try_into().ok()?))
}

#[kiwi_obf_macro::kiwi_obf]
pub fn derive_vault_key(
    salt: &[u8; 32],
    text_blake3: &[u8; 32],
    rdata_blake3: &[u8; 32],
) -> Zeroizing<[u8; 32]> {
    let domain = crate::obf_stack_str!("kiwi-shield-vault-v1");
    let mut hasher = blake3::Hasher::new_keyed(salt);
    hasher.update(domain.as_bytes());
    hasher.update(text_blake3);
    hasher.update(rdata_blake3);
    Zeroizing::new(*hasher.finalize().as_bytes())
}

#[kiwi_obf_macro::kiwi_obf]
pub fn derive_vault_key_v2(
    salt: &[u8; 32],
    text_blake3: &[u8; 32],
    rdata_blake3: &[u8; 32],
    structural_blake3: &[u8; 32],
    secret_share: &[u8; 32],
) -> Zeroizing<[u8; 32]> {
    let dom1 = crate::obf_stack_str!("kiwi-shield-vault-v2-k1");
    let mut h1 = blake3::Hasher::new_keyed(secret_share);
    h1.update(dom1.as_bytes());
    h1.update(salt);
    h1.update(text_blake3);
    h1.update(rdata_blake3);
    h1.update(structural_blake3);
    let mut acc = Zeroizing::new(*h1.finalize().as_bytes());

    let mut round = 0u32;
    while round < 256 {
        let mut hr = blake3::Hasher::new_keyed(&acc);
        hr.update(&round.to_le_bytes());
        hr.update(salt);
        hr.update(secret_share);
        if (round & 1) == 0 {
            hr.update(text_blake3);
            hr.update(structural_blake3);
        } else {
            hr.update(rdata_blake3);
            hr.update(text_blake3);
        }
        *acc = *hr.finalize().as_bytes();
        round += 1;
    }

    let dom2 = crate::obf_stack_str!("kiwi-shield-vault-v2-master");
    let mut h2 = blake3::Hasher::new_keyed(&acc);
    h2.update(dom2.as_bytes());
    h2.update(salt);
    h2.update(secret_share);
    Zeroizing::new(*h2.finalize().as_bytes())
}

fn vault_v2_key_check(vault_master: &[u8; 32], header_prefix_52: &[u8]) -> [u8; 8] {
    let dom = crate::obf_stack_str!("kiwi-vault-v2-kcv:");
    let mut h = blake3::Hasher::new_keyed(vault_master);
    h.update(dom.as_bytes());
    h.update(header_prefix_52);
    let digest = h.finalize();
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest.as_bytes()[0..8]);
    out
}

fn vault_v2_entry_tag(vault_master: &[u8; 32], entry_name: &str) -> [u8; 32] {
    let dom = crate::obf_stack_str!("kiwi-vault-v2-name-tag:");
    let mut h = blake3::Hasher::new_keyed(vault_master);
    h.update(dom.as_bytes());
    h.update(entry_name.as_bytes());
    *h.finalize().as_bytes()
}

fn vault_v2_entry_key(vault_master: &[u8; 32], entry_name: &str) -> Zeroizing<[u8; 32]> {
    let mut h = blake3::Hasher::new_keyed(vault_master);
    h.update(entry_name.as_bytes());
    Zeroizing::new(*h.finalize().as_bytes())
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

    let vk =
        VerifyingKey::from_bytes(verifying_pubkey).map_err(|_| VaultError::InvalidSignature)?;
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

pub fn seal_vault_tlv_v2(
    entries: &[(&str, &[u8])],
    text_blake3: &[u8; 32],
    rdata_blake3: &[u8; 32],
    structural_blake3: &[u8; 32],
    secret_share: &[u8; 32],
    flags: u32,
    signing_key: &SigningKey,
) -> Result<Vec<u8>, VaultError> {
    if entries.len() > MAX_VAULT_V2_ENTRIES {
        return Err(VaultError::MalformedEnvelope);
    }
    let mut seen_names = HashSet::with_capacity(entries.len());
    for &(name, _) in entries {
        if name.is_empty() || name.len() > 255 || !seen_names.insert(name) {
            return Err(VaultError::MalformedEnvelope);
        }
    }

    let mut salt = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut salt);

    let vault_master = derive_vault_key_v2(
        &salt,
        text_blake3,
        rdata_blake3,
        structural_blake3,
        secret_share,
    );

    let entry_count = u32::try_from(entries.len()).map_err(|_| VaultError::MalformedEnvelope)?;
    let mut header_prefix = Vec::with_capacity(64);
    header_prefix.extend_from_slice(VAULT_WIRE_MAGIC);
    header_prefix.extend_from_slice(&VAULT_VERSION_V2.to_le_bytes());
    header_prefix.extend_from_slice(&flags.to_le_bytes());
    header_prefix.extend_from_slice(&salt);
    header_prefix.extend_from_slice(&entry_count.to_le_bytes());
    let kcv = vault_v2_key_check(&vault_master, &header_prefix);
    header_prefix.extend_from_slice(&kcv);

    let mut tlv_body = Vec::new();
    for (idx, &(name, plain)) in entries.iter().enumerate() {
        let name_tag = vault_v2_entry_tag(&vault_master, name);
        let subkey = vault_v2_entry_key(&vault_master, name);
        let mut nonce_bytes = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);

        let mut aad = Vec::with_capacity(60 + 32 + 12 + 4);
        aad.extend_from_slice(&header_prefix[0..60]);
        aad.extend_from_slice(&name_tag);
        aad.extend_from_slice(&nonce_bytes);
        aad.extend_from_slice(&(idx as u32).to_le_bytes());

        let cipher = ChaCha20Poly1305::new((&*subkey).into());
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plain,
                    aad: &aad,
                },
            )
            .map_err(|_| VaultError::MalformedEnvelope)?;
        let ct_len = u32::try_from(ct.len()).map_err(|_| VaultError::MalformedEnvelope)?;

        tlv_body.extend_from_slice(&name_tag);
        tlv_body.extend_from_slice(&nonce_bytes);
        tlv_body.extend_from_slice(&ct_len.to_le_bytes());
        tlv_body.extend_from_slice(&ct);
    }

    let body_len = u32::try_from(tlv_body.len()).map_err(|_| VaultError::MalformedEnvelope)?;
    header_prefix.extend_from_slice(&body_len.to_le_bytes());

    let mut sig_input = Vec::with_capacity(64 + tlv_body.len());
    sig_input.extend_from_slice(&header_prefix);
    sig_input.extend_from_slice(&tlv_body);
    let sig = signing_key.sign(&sig_input);

    let mut out = Vec::with_capacity(VAULT_HEADER_LEN + tlv_body.len());
    out.extend_from_slice(&header_prefix);
    out.extend_from_slice(&sig.to_bytes());
    out.extend_from_slice(&tlv_body);
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
#[kiwi_obf_macro::kiwi_obf]
pub fn open_vault_entry_v2(
    blob: &[u8],
    entry_name: &str,
    text_blake3: &[u8; 32],
    rdata_blake3: &[u8; 32],
    structural_blake3: &[u8; 32],
    secret_share: &[u8; 32],
    verifying_pubkey: &[u8; 32],
) -> Result<LockedPlaintext, VaultError> {
    if verifying_pubkey == &[0u8; 32] {
        return Err(VaultError::InvalidSignature);
    }
    if entry_name.is_empty() || entry_name.len() > 255 || blob.len() < VAULT_HEADER_LEN {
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
    if version != VAULT_VERSION_V2 {
        return Err(VaultError::MalformedEnvelope);
    }
    let mut salt = [0u8; 32];
    salt.copy_from_slice(&blob[16..48]);
    let entry_count = u32::from_le_bytes(
        blob[48..52]
            .try_into()
            .map_err(|_| VaultError::MalformedEnvelope)?,
    ) as usize;
    if entry_count > MAX_VAULT_V2_ENTRIES {
        return Err(VaultError::MalformedEnvelope);
    }
    let body_len = u32::from_le_bytes(
        blob[60..64]
            .try_into()
            .map_err(|_| VaultError::MalformedEnvelope)?,
    ) as usize;
    if VAULT_HEADER_LEN.saturating_add(body_len) > blob.len() {
        return Err(VaultError::MalformedEnvelope);
    }

    let sig_bytes: [u8; 64] = blob[64..128]
        .try_into()
        .map_err(|_| VaultError::MalformedEnvelope)?;
    let body = &blob[VAULT_HEADER_LEN..VAULT_HEADER_LEN + body_len];

    let vk =
        VerifyingKey::from_bytes(verifying_pubkey).map_err(|_| VaultError::InvalidSignature)?;
    if vk.is_weak() {
        return Err(VaultError::InvalidSignature);
    }
    let mut sig_input = Vec::with_capacity(64 + body.len());
    sig_input.extend_from_slice(&blob[0..64]);
    sig_input.extend_from_slice(body);
    let sig = Signature::from_bytes(&sig_bytes);
    vk.verify_strict(&sig_input, &sig)
        .map_err(|_| VaultError::InvalidSignature)?;

    let vault_master = derive_vault_key_v2(
        &salt,
        text_blake3,
        rdata_blake3,
        structural_blake3,
        secret_share,
    );
    let expected_kcv = vault_v2_key_check(&vault_master, &blob[0..52]);
    let mut kcv_diff = 0u8;
    let mut kcv_xor = [0u8; 8];
    for i in 0..8usize {
        let d = core::hint::black_box(expected_kcv[i] ^ blob[52 + i]);
        kcv_xor[i] = d;
        kcv_diff |= d;
    }
    let mut effective_master = Zeroizing::new(*vault_master);
    for (idx, b) in effective_master.iter_mut().enumerate() {
        *b ^= core::hint::black_box(kcv_xor[idx & 7]);
    }
    if core::hint::black_box(kcv_diff) != 0 {
        return Err(VaultError::IntegrityKeyMismatch);
    }

    struct MatchedEntry<'a> {
        idx: usize,
        tag: &'a [u8; 32],
        nonce: &'a [u8; 12],
        ct: &'a [u8],
    }

    let wanted_tag = vault_v2_entry_tag(&effective_master, entry_name);
    let mut cursor = 0usize;
    let mut matched: Option<MatchedEntry<'_>> = None;

    for idx in 0..entry_count {
        if cursor.saturating_add(48) > body.len() {
            return Err(VaultError::MalformedEnvelope);
        }
        let rec_tag: &[u8; 32] = body[cursor..cursor + 32]
            .try_into()
            .map_err(|_| VaultError::MalformedEnvelope)?;
        let rec_nonce: &[u8; 12] = body[cursor + 32..cursor + 44]
            .try_into()
            .map_err(|_| VaultError::MalformedEnvelope)?;
        let ct_len = u32::from_le_bytes(
            body[cursor + 44..cursor + 48]
                .try_into()
                .map_err(|_| VaultError::MalformedEnvelope)?,
        ) as usize;
        cursor += 48;
        if ct_len < 16 || cursor.saturating_add(ct_len) > body.len() {
            return Err(VaultError::MalformedEnvelope);
        }
        let ct = &body[cursor..cursor + ct_len];
        cursor += ct_len;

        if ct_eq_bytes(rec_tag, &wanted_tag) {
            matched = Some(MatchedEntry {
                idx,
                tag: rec_tag,
                nonce: rec_nonce,
                ct,
            });
        }
    }

    if cursor != body.len() {
        return Err(VaultError::MalformedEnvelope);
    }

    let found = matched.ok_or(VaultError::EntryNotFound)?;
    let subkey = vault_v2_entry_key(&effective_master, entry_name);
    let cipher = ChaCha20Poly1305::new((&*subkey).into());

    let mut aad = Vec::with_capacity(60 + 32 + 12 + 4);
    aad.extend_from_slice(&blob[0..60]);
    aad.extend_from_slice(found.tag);
    aad.extend_from_slice(found.nonce);
    aad.extend_from_slice(&(found.idx as u32).to_le_bytes());

    LockedPlaintext::decrypt_in_place_locked_raw(
        &cipher,
        Nonce::from_slice(found.nonce),
        &aad,
        found.ct,
    )
    .map_err(|_| VaultError::IntegrityKeyMismatch)
}

#[cfg(windows)]
#[kiwi_obf_macro::kiwi_obf]
pub fn read_live_kwsec_section() -> Option<Vec<u8>> {
    unsafe {
        let base = crate::api_resolver::own_image_base()?;
        if *base != b'M' || *base.add(1) != b'Z' {
            return None;
        }
        let e_lfanew =
            u32::from_le_bytes(core::ptr::read_unaligned(base.add(0x3C) as *const [u8; 4]))
                as usize;
        if !(0x40..=0x10_0000).contains(&e_lfanew) {
            return None;
        }
        let nt = base.add(e_lfanew);
        if *nt != b'P' || *nt.add(1) != b'E' || *nt.add(2) != 0 || *nt.add(3) != 0 {
            return None;
        }
        let size_of_image =
            u32::from_le_bytes(core::ptr::read_unaligned(nt.add(24 + 56) as *const [u8; 4]))
                as usize;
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
                if found.is_some() {
                    return None;
                }
                let vsize =
                    u32::from_le_bytes(core::ptr::read_unaligned(sec.add(8) as *const [u8; 4]))
                        as usize;
                let va =
                    u32::from_le_bytes(core::ptr::read_unaligned(sec.add(12) as *const [u8; 4]))
                        as usize;
                let rsize =
                    u32::from_le_bytes(core::ptr::read_unaligned(sec.add(16) as *const [u8; 4]))
                        as usize;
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

    #[test]
    fn pe_vault_v2_multifactor_tlv_per_entry_locked_and_offline_resistant() {
        let sk = SigningKey::generate(&mut rand::rngs::OsRng);
        let pk = sk.verifying_key().to_bytes();
        let text_h = *blake3::hash(b"v2-text").as_bytes();
        let rdata_h = *blake3::hash(b"v2-rdata").as_bytes();
        let struct_h = *blake3::hash(b"v2-structural").as_bytes();
        let secret_share = *blake3::hash(b"vm-release-secret-share").as_bytes();

        let entries: [(&str, &[u8]); 3] = [
            ("api_endpoint", b"https://vault.internal/v2"),
            ("license_key", b"KW-SECRET-9999-XXXX"),
            ("policy_blob", br#"{"enforce":true}"#),
        ];

        let sealed = seal_vault_tlv_v2(
            &entries,
            &text_h,
            &rdata_h,
            &struct_h,
            &secret_share,
            0x18,
            &sk,
        )
        .unwrap();
        assert_eq!(vault_blob_version(&sealed), Some(VAULT_VERSION_V2));

        assert!(!sealed
            .windows(b"license_key".len())
            .any(|w| w == b"license_key"));
        assert!(!sealed
            .windows(b"KW-SECRET-9999-XXXX".len())
            .any(|w| w == b"KW-SECRET-9999-XXXX"));

        let locked = open_vault_entry_v2(
            &sealed,
            "license_key",
            &text_h,
            &rdata_h,
            &struct_h,
            &secret_share,
            &pk,
        )
        .unwrap();
        assert_eq!(&locked[..], b"KW-SECRET-9999-XXXX");

        let locked_ep = open_vault_entry_v2(
            &sealed,
            "api_endpoint",
            &text_h,
            &rdata_h,
            &struct_h,
            &secret_share,
            &pk,
        )
        .unwrap();
        assert_eq!(&locked_ep[..], b"https://vault.internal/v2");

        assert!(matches!(
            open_vault_entry_v2(
                &sealed,
                "nonexistent",
                &text_h,
                &rdata_h,
                &struct_h,
                &secret_share,
                &pk
            ),
            Err(VaultError::EntryNotFound)
        ));

        let mut wrong_share = secret_share;
        wrong_share[0] ^= 1;
        assert!(matches!(
            open_vault_entry_v2(
                &sealed,
                "license_key",
                &text_h,
                &rdata_h,
                &struct_h,
                &wrong_share,
                &pk
            ),
            Err(VaultError::IntegrityKeyMismatch)
        ));

        let mut wrong_struct = struct_h;
        wrong_struct[15] ^= 1;
        assert!(matches!(
            open_vault_entry_v2(
                &sealed,
                "license_key",
                &text_h,
                &rdata_h,
                &wrong_struct,
                &secret_share,
                &pk
            ),
            Err(VaultError::IntegrityKeyMismatch)
        ));

        let mut tampered_one_byte = sealed.clone();
        let mid = VAULT_HEADER_LEN + 10;
        tampered_one_byte[mid] ^= 0x01;
        assert!(matches!(
            open_vault_entry_v2(
                &tampered_one_byte,
                "license_key",
                &text_h,
                &rdata_h,
                &struct_h,
                &secret_share,
                &pk
            ),
            Err(VaultError::InvalidSignature)
        ));
    }
}
