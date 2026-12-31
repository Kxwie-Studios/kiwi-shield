use crate::pe_integrity::{
    compute_integrity_commitment, hash_pe_sections_from_bytes, parse_embedded_trailer_v2,
    parse_embedded_trailer_v3, SignedIntegrityCommitment, SignedIntegrityTrailerV2,
    TRAILER_V2_MAGIC, TRAILER_V3_MAGIC,
};
use crate::pe_vault::{
    open_vault_blob, open_vault_entry_v2, seal_vault_blob, seal_vault_tlv_v2, VAULT_HEADER_LEN,
    VAULT_SECTION_NAME,
};
use crate::{FLAG_VAULT_EMBEDDED, FLAG_VAULT_V2};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::RngCore;
use serde_json::{Map, Value};
use thiserror::Error;

const IMAGE_SCN_CNT_INITIALIZED_DATA: u32 = 0x0000_0040;
const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
pub const VAULT_V2_MANIFEST_ENTRY: &str = "__manifest";

#[derive(Debug, Error)]
pub enum SealError {
    #[error("input is not a valid PE32+ executable")]
    InvalidPe,
    #[error("PE image already contains the vault section")]
    VaultSectionExists,
    #[error("PE header lacks 40 bytes of slack for a new section header")]
    NoHeaderSlack,
    #[error("Authenticode signature directory present; seal before signing")]
    AlreadyAuthenticodeSigned,
    #[error("failed to hash PE sections: {0}")]
    Integrity(#[from] crate::pe_integrity::IntegrityError),
    #[error("failed to seal vault blob: {0}")]
    Vault(#[from] crate::pe_vault::VaultError),
    #[error("post-seal structural digest drifted unexpectedly")]
    StructuralDrift,
    #[error("verification failed: {0}")]
    VerificationFailed(&'static str),
}

#[derive(Debug, Clone)]
pub struct SealReport {
    pub text_blake3: [u8; 32],
    pub text_size: u32,
    pub rdata_blake3: [u8; 32],
    pub rdata_size: u32,
    pub structural_blake3: [u8; 32],
    pub vault_rva: u32,
    pub vault_raw_offset: usize,
    pub vault_size: u32,
    pub trailer_offset: usize,
    pub output_len: usize,
}

fn align_up(val: u32, align: u32) -> Option<u32> {
    if align == 0 {
        return Some(val);
    }
    let rem = val % align;
    if rem == 0 {
        Some(val)
    } else {
        val.checked_add(align - rem)
    }
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= core::hint::black_box(x ^ y);
    }
    core::hint::black_box(diff) == 0
}

fn find_section_slice<'a>(pe: &'a [u8], sec_name: &[u8; 8]) -> Option<&'a [u8]> {
    if pe.len() < 0x100 || pe[0] != b'M' || pe[1] != b'Z' {
        return None;
    }
    let e_lfanew = u32::from_le_bytes(pe[0x3C..0x40].try_into().ok()?) as usize;
    let opt_off = e_lfanew.checked_add(24)?;
    if opt_off + 120 > pe.len() || &pe[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return None;
    }
    let num_sec = u16::from_le_bytes(pe[e_lfanew + 6..e_lfanew + 8].try_into().ok()?) as usize;
    let opt_sz = u16::from_le_bytes(pe[e_lfanew + 20..e_lfanew + 22].try_into().ok()?) as usize;
    let sec_off = opt_off.checked_add(opt_sz)?;
    let mut found: Option<&'a [u8]> = None;
    for i in 0..num_sec {
        let off = sec_off.checked_add(i * 40)?;
        if off + 40 > pe.len() {
            return None;
        }
        if &pe[off..off + 8] == sec_name {
            if found.is_some() {
                return None;
            }
            let vsize = u32::from_le_bytes(pe[off + 8..off + 12].try_into().ok()?) as usize;
            let rsize = u32::from_le_bytes(pe[off + 16..off + 20].try_into().ok()?) as usize;
            let rptr = u32::from_le_bytes(pe[off + 20..off + 24].try_into().ok()?) as usize;
            let len = vsize.min(rsize);
            if len >= VAULT_HEADER_LEN && rptr.checked_add(len)? <= pe.len() {
                found = Some(&pe[rptr..rptr + len]);
            } else {
                return None;
            }
        }
    }
    found
}

struct PeLayout {
    e_lfanew: usize,
    opt_off: usize,
    num_sections: u16,
    section_align: u32,
    file_align: u32,
    new_sec_hdr_off: usize,
    max_va_end: u32,
}

fn inspect_pe_for_seal(input_pe: &[u8]) -> Result<PeLayout, SealError> {
    if input_pe.len() < 0x100 || input_pe[0] != b'M' || input_pe[1] != b'Z' {
        return Err(SealError::InvalidPe);
    }
    let e_lfanew = u32::from_le_bytes(
        input_pe[0x3C..0x40]
            .try_into()
            .map_err(|_| SealError::InvalidPe)?,
    ) as usize;
    let opt_off = e_lfanew.checked_add(24).ok_or(SealError::InvalidPe)?;
    if opt_off + 160 > input_pe.len() || &input_pe[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return Err(SealError::InvalidPe);
    }
    let opt_magic = u16::from_le_bytes(input_pe[opt_off..opt_off + 2].try_into().unwrap());
    if opt_magic != 0x20B {
        return Err(SealError::InvalidPe);
    }
    let num_sections = u16::from_le_bytes(input_pe[e_lfanew + 6..e_lfanew + 8].try_into().unwrap());
    let opt_hdr_size =
        u16::from_le_bytes(input_pe[e_lfanew + 20..e_lfanew + 22].try_into().unwrap()) as usize;
    let section_align =
        u32::from_le_bytes(input_pe[opt_off + 32..opt_off + 36].try_into().unwrap());
    let file_align = u32::from_le_bytes(input_pe[opt_off + 36..opt_off + 40].try_into().unwrap());
    let size_of_headers =
        u32::from_le_bytes(input_pe[opt_off + 60..opt_off + 64].try_into().unwrap()) as usize;
    let dd_off = opt_off + 112;
    let num_dd = u32::from_le_bytes(input_pe[dd_off - 4..dd_off].try_into().unwrap()) as usize;
    if num_dd > 4 && dd_off + 40 <= input_pe.len() {
        let sec_dir_rva =
            u32::from_le_bytes(input_pe[dd_off + 32..dd_off + 36].try_into().unwrap());
        let sec_dir_sz = u32::from_le_bytes(input_pe[dd_off + 36..dd_off + 40].try_into().unwrap());
        if sec_dir_rva != 0 || sec_dir_sz != 0 {
            return Err(SealError::AlreadyAuthenticodeSigned);
        }
    }

    let sec_table_off = opt_off
        .checked_add(opt_hdr_size)
        .ok_or(SealError::InvalidPe)?;
    let new_sec_hdr_off = sec_table_off
        .checked_add(
            (num_sections as usize)
                .checked_mul(40)
                .ok_or(SealError::InvalidPe)?,
        )
        .ok_or(SealError::InvalidPe)?;
    if new_sec_hdr_off + 40 > size_of_headers || new_sec_hdr_off + 40 > input_pe.len() {
        return Err(SealError::NoHeaderSlack);
    }
    if input_pe[new_sec_hdr_off..new_sec_hdr_off + 40]
        .iter()
        .any(|&b| b != 0)
    {
        return Err(SealError::NoHeaderSlack);
    }

    let mut max_va_end: u32 = 0;
    for i in 0..num_sections as usize {
        let off = sec_table_off + i * 40;
        if &input_pe[off..off + 8] == VAULT_SECTION_NAME {
            return Err(SealError::VaultSectionExists);
        }
        let vsize = u32::from_le_bytes(input_pe[off + 8..off + 12].try_into().unwrap());
        let rva = u32::from_le_bytes(input_pe[off + 12..off + 16].try_into().unwrap());
        let rsize = u32::from_le_bytes(input_pe[off + 16..off + 20].try_into().unwrap());
        let end = rva.saturating_add(vsize.max(rsize));
        if end > max_va_end {
            max_va_end = end;
        }
    }

    Ok(PeLayout {
        e_lfanew,
        opt_off,
        num_sections,
        section_align,
        file_align,
        new_sec_hdr_off,
        max_va_end,
    })
}

fn append_vault_section(
    input_pe: &[u8],
    layout: &PeLayout,
    vault_blob: &[u8],
) -> Result<(Vec<u8>, u32, usize, u32), SealError> {
    let vault_rva =
        align_up(layout.max_va_end, layout.section_align).ok_or(SealError::InvalidPe)?;
    let raw_ptr = align_up(
        u32::try_from(input_pe.len()).map_err(|_| SealError::InvalidPe)?,
        layout.file_align,
    )
    .ok_or(SealError::InvalidPe)?;
    let vault_vsize = u32::try_from(vault_blob.len()).map_err(|_| SealError::InvalidPe)?;
    let vault_rsize = align_up(vault_vsize, layout.file_align).ok_or(SealError::InvalidPe)?;
    let new_size_of_image = align_up(
        vault_rva
            .checked_add(vault_vsize.max(vault_rsize))
            .ok_or(SealError::InvalidPe)?,
        layout.section_align,
    )
    .ok_or(SealError::InvalidPe)?;

    let mut out = Vec::with_capacity(raw_ptr as usize + vault_rsize as usize + 256);
    out.extend_from_slice(input_pe);
    if out.len() < raw_ptr as usize {
        out.resize(raw_ptr as usize, 0);
    }
    out.extend_from_slice(vault_blob);
    let sec_end = raw_ptr as usize + vault_rsize as usize;
    if out.len() < sec_end {
        out.resize(sec_end, 0);
    }

    let new_num_sections = layout
        .num_sections
        .checked_add(1)
        .ok_or(SealError::InvalidPe)?;
    out[layout.e_lfanew + 6..layout.e_lfanew + 8].copy_from_slice(&new_num_sections.to_le_bytes());
    out[layout.opt_off + 56..layout.opt_off + 60].copy_from_slice(&new_size_of_image.to_le_bytes());
    out[layout.opt_off + 64..layout.opt_off + 68].copy_from_slice(&0u32.to_le_bytes());

    let mut sh = [0u8; 40];
    sh[0..8].copy_from_slice(VAULT_SECTION_NAME);
    sh[8..12].copy_from_slice(&vault_vsize.to_le_bytes());
    sh[12..16].copy_from_slice(&vault_rva.to_le_bytes());
    sh[16..20].copy_from_slice(&vault_rsize.to_le_bytes());
    sh[20..24].copy_from_slice(&raw_ptr.to_le_bytes());
    let chars = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;
    sh[36..40].copy_from_slice(&chars.to_le_bytes());
    out[layout.new_sec_hdr_off..layout.new_sec_hdr_off + 40].copy_from_slice(&sh);

    Ok((out, vault_rva, raw_ptr as usize, vault_vsize))
}

pub fn seal_pe_bytes(
    input_pe: &[u8],
    signing_key: &SigningKey,
    extra_vault_fields: Option<Map<String, Value>>,
    extra_build_flags: u32,
) -> Result<(Vec<u8>, SealReport), SealError> {
    let layout = inspect_pe_for_seal(input_pe)?;
    let hashes = hash_pe_sections_from_bytes(input_pe)?;
    let mut manifest = extra_vault_fields.unwrap_or_default();
    manifest.insert(
        "text_blake3".to_string(),
        Value::String(hex::encode(hashes.text_blake3)),
    );
    manifest.insert(
        "rdata_blake3".to_string(),
        Value::String(hex::encode(hashes.rdata_blake3)),
    );
    manifest.insert(
        "structural_blake3".to_string(),
        Value::String(hex::encode(hashes.pe_structural_blake3)),
    );
    let manifest_bytes =
        serde_json::to_vec(&Value::Object(manifest)).map_err(|_| SealError::InvalidPe)?;

    let build_flags = extra_build_flags | FLAG_VAULT_EMBEDDED;
    let vault_blob = seal_vault_blob(
        &manifest_bytes,
        &hashes.text_blake3,
        &hashes.rdata_blake3,
        build_flags,
        signing_key,
    )?;

    let (mut out, vault_rva, vault_raw_offset, vault_vsize) =
        append_vault_section(input_pe, &layout, &vault_blob)?;

    let post_hashes = hash_pe_sections_from_bytes(&out)?;
    if post_hashes.text_blake3 != hashes.text_blake3
        || post_hashes.rdata_blake3 != hashes.rdata_blake3
        || post_hashes.pe_structural_blake3 != hashes.pe_structural_blake3
    {
        return Err(SealError::StructuralDrift);
    }

    let mut trailer = SignedIntegrityTrailerV2 {
        magic: *TRAILER_V2_MAGIC,
        expected_text_blake3: hashes.text_blake3,
        text_size: hashes.text_size,
        expected_rdata_blake3: hashes.rdata_blake3,
        rdata_size: hashes.rdata_size,
        expected_structural_blake3: hashes.pe_structural_blake3,
        build_flags,
        ed25519_sig: [0u8; 64],
    };
    let payload = trailer.canonical_payload();
    let sig = signing_key.sign(&payload);
    trailer.ed25519_sig = sig.to_bytes();

    let trailer_offset = out.len();
    out.extend_from_slice(&payload);
    out.extend_from_slice(&trailer.ed25519_sig);
    let output_len = out.len();

    Ok((
        out,
        SealReport {
            text_blake3: hashes.text_blake3,
            text_size: hashes.text_size,
            rdata_blake3: hashes.rdata_blake3,
            rdata_size: hashes.rdata_size,
            structural_blake3: hashes.pe_structural_blake3,
            vault_rva,
            vault_raw_offset,
            vault_size: vault_vsize,
            trailer_offset,
            output_len,
        },
    ))
}

pub fn seal_pe_bytes_v2(
    input_pe: &[u8],
    signing_key: &SigningKey,
    entries: &[(&str, &[u8])],
    secret_share: &[u8; 32],
    extra_build_flags: u32,
) -> Result<(Vec<u8>, SealReport), SealError> {
    let layout = inspect_pe_for_seal(input_pe)?;
    let hashes = hash_pe_sections_from_bytes(input_pe)?;

    let manifest_bytes = serde_json::to_vec(&serde_json::json!({
        "text_blake3": hex::encode(hashes.text_blake3),
        "rdata_blake3": hex::encode(hashes.rdata_blake3),
        "structural_blake3": hex::encode(hashes.pe_structural_blake3),
    }))
    .map_err(|_| SealError::InvalidPe)?;

    let mut all_entries: Vec<(&str, &[u8])> = Vec::with_capacity(entries.len() + 1);
    all_entries.push((VAULT_V2_MANIFEST_ENTRY, &manifest_bytes));
    for &(k, v) in entries {
        if k != VAULT_V2_MANIFEST_ENTRY {
            all_entries.push((k, v));
        }
    }

    let build_flags = extra_build_flags | FLAG_VAULT_EMBEDDED | FLAG_VAULT_V2;
    let vault_blob = seal_vault_tlv_v2(
        &all_entries,
        &hashes.text_blake3,
        &hashes.rdata_blake3,
        &hashes.pe_structural_blake3,
        secret_share,
        build_flags,
        signing_key,
    )?;

    let (mut out, vault_rva, vault_raw_offset, vault_vsize) =
        append_vault_section(input_pe, &layout, &vault_blob)?;

    let post_hashes = hash_pe_sections_from_bytes(&out)?;
    if post_hashes.text_blake3 != hashes.text_blake3
        || post_hashes.rdata_blake3 != hashes.rdata_blake3
        || post_hashes.pe_structural_blake3 != hashes.pe_structural_blake3
    {
        return Err(SealError::StructuralDrift);
    }

    let mut commitment_salt = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut commitment_salt);
    let integrity_commitment = compute_integrity_commitment(
        &commitment_salt,
        hashes.text_size,
        &hashes.text_blake3,
        hashes.rdata_size,
        &hashes.rdata_blake3,
        &hashes.pe_structural_blake3,
        build_flags,
        secret_share,
    );

    let mut trailer = SignedIntegrityCommitment {
        magic: *TRAILER_V3_MAGIC,
        commitment_salt,
        integrity_commitment,
        text_size: hashes.text_size,
        rdata_size: hashes.rdata_size,
        build_flags,
        ed25519_sig: [0u8; 64],
    };
    let payload = trailer.canonical_payload();
    let sig = signing_key.sign(&payload);
    trailer.ed25519_sig = sig.to_bytes();

    let trailer_offset = out.len();
    out.extend_from_slice(&payload);
    out.extend_from_slice(&trailer.ed25519_sig);
    let output_len = out.len();

    Ok((
        out,
        SealReport {
            text_blake3: hashes.text_blake3,
            text_size: hashes.text_size,
            rdata_blake3: hashes.rdata_blake3,
            rdata_size: hashes.rdata_size,
            structural_blake3: hashes.pe_structural_blake3,
            vault_rva,
            vault_raw_offset,
            vault_size: vault_vsize,
            trailer_offset,
            output_len,
        },
    ))
}

pub fn verify_sealed_pe_bytes(pe: &[u8], pubkey: &[u8; 32]) -> Result<SealReport, SealError> {
    if pubkey == &[0u8; 32] {
        return Err(SealError::VerificationFailed("zero verifying key"));
    }
    let vk = VerifyingKey::from_bytes(pubkey)
        .map_err(|_| SealError::VerificationFailed("invalid verifying key"))?;
    if vk.is_weak() {
        return Err(SealError::VerificationFailed("weak verifying key"));
    }
    let (trailer, trailer_offset) =
        parse_embedded_trailer_v2(pe).ok_or(SealError::VerificationFailed("missing v2 trailer"))?;
    let sig = Signature::from_bytes(&trailer.ed25519_sig);
    vk.verify_strict(&trailer.canonical_payload(), &sig)
        .map_err(|_| SealError::VerificationFailed("invalid trailer signature"))?;

    let hashes = hash_pe_sections_from_bytes(pe)?;
    if hashes.text_size != trailer.text_size
        || hashes.text_blake3 != trailer.expected_text_blake3
        || hashes.rdata_size != trailer.rdata_size
        || hashes.rdata_blake3 != trailer.expected_rdata_blake3
        || hashes.pe_structural_blake3 != trailer.expected_structural_blake3
    {
        return Err(SealError::VerificationFailed(
            "section or structural hash mismatch",
        ));
    }

    let vault_slice = find_section_slice(pe, VAULT_SECTION_NAME)
        .ok_or(SealError::VerificationFailed("missing vault section"))?;
    let plaintext = open_vault_blob(
        vault_slice,
        &hashes.text_blake3,
        &hashes.rdata_blake3,
        pubkey,
    )?;
    let parsed: Value = serde_json::from_slice(&plaintext)
        .map_err(|_| SealError::VerificationFailed("invalid vault JSON"))?;
    if parsed["text_blake3"].as_str() != Some(hex::encode(hashes.text_blake3).as_str())
        || parsed["rdata_blake3"].as_str() != Some(hex::encode(hashes.rdata_blake3).as_str())
        || parsed["structural_blake3"].as_str()
            != Some(hex::encode(hashes.pe_structural_blake3).as_str())
    {
        return Err(SealError::VerificationFailed(
            "vault manifest digest mismatch",
        ));
    }

    Ok(SealReport {
        text_blake3: hashes.text_blake3,
        text_size: hashes.text_size,
        rdata_blake3: hashes.rdata_blake3,
        rdata_size: hashes.rdata_size,
        structural_blake3: hashes.pe_structural_blake3,
        vault_rva: 0,
        vault_raw_offset: 0,
        vault_size: vault_slice.len() as u32,
        trailer_offset,
        output_len: pe.len(),
    })
}

pub fn verify_sealed_pe_bytes_v2(
    pe: &[u8],
    pubkey: &[u8; 32],
    secret_share: &[u8; 32],
) -> Result<SealReport, SealError> {
    if pubkey == &[0u8; 32] {
        return Err(SealError::VerificationFailed("zero verifying key"));
    }
    let vk = VerifyingKey::from_bytes(pubkey)
        .map_err(|_| SealError::VerificationFailed("invalid verifying key"))?;
    if vk.is_weak() {
        return Err(SealError::VerificationFailed("weak verifying key"));
    }
    let (trailer, trailer_offset) = parse_embedded_trailer_v3(pe).ok_or(
        SealError::VerificationFailed("missing v3 commitment trailer"),
    )?;
    let sig = Signature::from_bytes(&trailer.ed25519_sig);
    vk.verify_strict(&trailer.canonical_payload(), &sig)
        .map_err(|_| SealError::VerificationFailed("invalid commitment signature"))?;

    let hashes = hash_pe_sections_from_bytes(pe)?;
    if hashes.text_size != trailer.text_size || hashes.rdata_size != trailer.rdata_size {
        return Err(SealError::VerificationFailed("section size mismatch"));
    }
    let expected_commit = compute_integrity_commitment(
        &trailer.commitment_salt,
        hashes.text_size,
        &hashes.text_blake3,
        hashes.rdata_size,
        &hashes.rdata_blake3,
        &hashes.pe_structural_blake3,
        trailer.build_flags,
        secret_share,
    );
    if !ct_eq_32(&expected_commit, &trailer.integrity_commitment) {
        return Err(SealError::VerificationFailed(
            "keyed integrity commitment mismatch",
        ));
    }

    let vault_slice = find_section_slice(pe, VAULT_SECTION_NAME)
        .ok_or(SealError::VerificationFailed("missing vault section"))?;
    let manifest_locked = open_vault_entry_v2(
        vault_slice,
        VAULT_V2_MANIFEST_ENTRY,
        &hashes.text_blake3,
        &hashes.rdata_blake3,
        &hashes.pe_structural_blake3,
        secret_share,
        pubkey,
    )?;
    let parsed: Value = serde_json::from_slice(&manifest_locked)
        .map_err(|_| SealError::VerificationFailed("invalid vault v2 manifest"))?;
    if parsed["text_blake3"].as_str() != Some(hex::encode(hashes.text_blake3).as_str())
        || parsed["rdata_blake3"].as_str() != Some(hex::encode(hashes.rdata_blake3).as_str())
        || parsed["structural_blake3"].as_str()
            != Some(hex::encode(hashes.pe_structural_blake3).as_str())
    {
        return Err(SealError::VerificationFailed(
            "vault v2 manifest digest mismatch",
        ));
    }

    Ok(SealReport {
        text_blake3: hashes.text_blake3,
        text_size: hashes.text_size,
        rdata_blake3: hashes.rdata_blake3,
        rdata_size: hashes.rdata_size,
        structural_blake3: hashes.pe_structural_blake3,
        vault_rva: 0,
        vault_raw_offset: 0,
        vault_size: vault_slice.len() as u32,
        trailer_offset,
        output_len: pe.len(),
    })
}
