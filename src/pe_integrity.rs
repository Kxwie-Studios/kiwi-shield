use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum IntegrityError {
    #[error("failed to locate own PE image base")]
    MissingModuleBase,
    #[error("invalid PE header signature")]
    InvalidPeHeader,
    #[error(".text section not found in loaded image")]
    MissingTextSection,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeIntegritySnapshot {
    pub text_blake3: [u8; 32],
    pub text_size: u32,
    pub rdata_blake3: [u8; 32],
    pub rdata_size: u32,
    pub inline_hook_suspects: u32,
    pub ntdll_hook_suspects: u32,
    pub iat_hook_suspects: u32,
    #[serde(default)]
    pub ntdll_antidebug_hook_suspects: u32,
    #[serde(default)]
    pub pe_structural_blake3: [u8; 32],
    #[serde(default)]
    pub text_slack_tampered: bool,
    #[serde(default)]
    pub cfg_pointer_tampered: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct PeDiskSectionHashes {
    pub text_rva: u32,
    pub text_size: u32,
    pub text_blake3: [u8; 32],
    pub rdata_rva: u32,
    pub rdata_size: u32,
    pub rdata_blake3: [u8; 32],
    pub pe_structural_blake3: [u8; 32],
    pub has_rwx_section: bool,
}

pub const TRAILER_MAGIC: &[u8; 8] = &crate::shield_gen::SHIELD_TRAILER_MAGIC;
pub const TRAILER_V2_MAGIC: &[u8; 8] = &crate::shield_gen::SHIELD_TRAILER_V2_MAGIC;
pub const TRAILER_V3_MAGIC: &[u8; 8] = &crate::shield_gen::SHIELD_TRAILER_V3_MAGIC;
pub const TRAILER_WIRE_LEN: usize = 8 + 32 + 4 + 32 + 4 + 4 + 64;
pub const TRAILER_V2_WIRE_LEN: usize = 8 + 32 + 4 + 32 + 4 + 32 + 4 + 64;
pub const TRAILER_V3_WIRE_LEN: usize = 8 + 32 + 32 + 4 + 4 + 4 + 64;

#[derive(Debug, Clone, Copy)]
pub struct SignedIntegrityCommitment {
    pub magic: [u8; 8],
    pub commitment_salt: [u8; 32],
    pub integrity_commitment: [u8; 32],
    pub text_size: u32,
    pub rdata_size: u32,
    pub build_flags: u32,
    pub ed25519_sig: [u8; 64],
}

impl SignedIntegrityCommitment {
    pub fn canonical_payload(&self) -> Vec<u8> {
        let mut msg = Vec::with_capacity(84);
        msg.extend_from_slice(&self.magic);
        msg.extend_from_slice(&self.commitment_salt);
        msg.extend_from_slice(&self.integrity_commitment);
        msg.extend_from_slice(&self.text_size.to_le_bytes());
        msg.extend_from_slice(&self.rdata_size.to_le_bytes());
        msg.extend_from_slice(&self.build_flags.to_le_bytes());
        msg
    }
}

#[allow(clippy::too_many_arguments)]
pub fn compute_integrity_commitment(
    commitment_salt: &[u8; 32],
    text_size: u32,
    text_blake3: &[u8; 32],
    rdata_size: u32,
    rdata_blake3: &[u8; 32],
    structural_blake3: &[u8; 32],
    build_flags: u32,
    secret_share: &[u8; 32],
) -> [u8; 32] {
    let dom1 = crate::obf_stack_str!("kiwi-shield-commit-v3-k1");
    let mut hk = blake3::Hasher::new_keyed(secret_share);
    hk.update(dom1.as_bytes());
    hk.update(commitment_salt);
    let commit_key = zeroize::Zeroizing::new(*hk.finalize().as_bytes());

    let dom2 = crate::obf_stack_str!("kiwi-shield-commit-v3-mac");
    let mut h = blake3::Hasher::new_keyed(&commit_key);
    h.update(dom2.as_bytes());
    h.update(&text_size.to_le_bytes());
    h.update(text_blake3);
    h.update(&rdata_size.to_le_bytes());
    h.update(rdata_blake3);
    h.update(structural_blake3);
    h.update(&build_flags.to_le_bytes());
    *h.finalize().as_bytes()
}

static REGISTERED_SNAPSHOT: std::sync::OnceLock<PeIntegritySnapshot> = std::sync::OnceLock::new();

pub fn register_shield_integrity_snapshot() -> Result<PeIntegritySnapshot, IntegrityError> {
    crate::anti_re::register_critical_fn_baselines();
    let snap = capture_live_pe_integrity()?;
    let _ = REGISTERED_SNAPSHOT.set(snap.clone());
    Ok(snap)
}

pub fn registered_shield_integrity_snapshot() -> Option<&'static PeIntegritySnapshot> {
    REGISTERED_SNAPSHOT.get()
}

#[derive(Debug, Clone, Copy)]
pub struct SignedIntegrityTrailer {
    pub magic: [u8; 8],
    pub expected_text_blake3: [u8; 32],
    pub text_size: u32,
    pub expected_rdata_blake3: [u8; 32],
    pub rdata_size: u32,
    pub build_flags: u32,
    pub ed25519_sig: [u8; 64],
}

#[derive(Debug, Clone, Copy)]
pub struct SignedIntegrityTrailerV2 {
    pub magic: [u8; 8],
    pub expected_text_blake3: [u8; 32],
    pub text_size: u32,
    pub expected_rdata_blake3: [u8; 32],
    pub rdata_size: u32,
    pub expected_structural_blake3: [u8; 32],
    pub build_flags: u32,
    pub ed25519_sig: [u8; 64],
}

impl SignedIntegrityTrailerV2 {
    pub fn canonical_payload(&self) -> Vec<u8> {
        let mut msg = Vec::with_capacity(116);
        msg.extend_from_slice(&self.magic);
        msg.extend_from_slice(&self.expected_text_blake3);
        msg.extend_from_slice(&self.text_size.to_le_bytes());
        msg.extend_from_slice(&self.expected_rdata_blake3);
        msg.extend_from_slice(&self.rdata_size.to_le_bytes());
        msg.extend_from_slice(&self.expected_structural_blake3);
        msg.extend_from_slice(&self.build_flags.to_le_bytes());
        msg
    }
}

impl SignedIntegrityTrailer {
    pub fn canonical_payload(&self) -> Vec<u8> {
        let mut msg = Vec::with_capacity(84);
        msg.extend_from_slice(&self.magic);
        msg.extend_from_slice(&self.expected_text_blake3);
        msg.extend_from_slice(&self.text_size.to_le_bytes());
        msg.extend_from_slice(&self.expected_rdata_blake3);
        msg.extend_from_slice(&self.rdata_size.to_le_bytes());
        msg.extend_from_slice(&self.build_flags.to_le_bytes());
        msg
    }
}

impl PeIntegritySnapshot {
    pub fn vm_words(&self) -> (u64, u64) {
        let lo = u64::from_le_bytes(self.text_blake3[0..8].try_into().unwrap());
        let hi = u64::from_le_bytes(self.text_blake3[8..16].try_into().unwrap());
        (lo, hi)
    }

    pub fn rdata_vm_words(&self) -> (u64, u64) {
        let lo = u64::from_le_bytes(self.rdata_blake3[0..8].try_into().unwrap());
        let hi = u64::from_le_bytes(self.rdata_blake3[8..16].try_into().unwrap());
        (lo, hi)
    }
}

#[derive(Clone, Copy)]
struct SectionRec {
    name: [u8; 8],
    vsize: u32,
    rva: u32,
    raw_size: u32,
    raw_ptr: u32,
    characteristics: u32,
}

const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

fn rva_to_file_off(sections: &[SectionRec], rva: u32) -> Option<usize> {
    for s in sections {
        let span = s.vsize.max(s.raw_size);
        if rva >= s.rva && rva < s.rva.saturating_add(span) {
            let off = rva - s.rva;
            if off < s.raw_size {
                return Some((s.raw_ptr as usize).saturating_add(off as usize));
            }
        }
    }
    None
}

fn section_needs_patch(
    sec_rva: u32,
    sec_len: usize,
    reloc_bytes: &[u8],
    zero_ranges: &[(u32, u32)],
) -> bool {
    let sec_start = sec_rva as u64;
    let sec_end = sec_start.saturating_add(sec_len as u64);
    for &(zrva, zsz) in zero_ranges {
        if zrva != 0 && zsz != 0 {
            let t_start = zrva as u64;
            let t_end = t_start.saturating_add(zsz as u64);
            if t_start < sec_end && t_end > sec_start {
                return true;
            }
        }
    }
    let mut off = 0usize;
    while off + 8 <= reloc_bytes.len() {
        let page_rva = u32::from_le_bytes(reloc_bytes[off..off + 4].try_into().unwrap()) as u64;
        let block_size =
            u32::from_le_bytes(reloc_bytes[off + 4..off + 8].try_into().unwrap()) as usize;
        if block_size < 8 || off.saturating_add(block_size) > reloc_bytes.len() {
            break;
        }
        if page_rva < sec_end && page_rva.saturating_add(0x1000) > sec_start {
            return true;
        }
        off += block_size;
    }
    false
}

fn zero_rva_range(buf: &mut [u8], sec_rva: u32, target_rva: u32, target_size: u32) {
    if target_rva == 0 || target_size == 0 || buf.is_empty() {
        return;
    }
    let sec_start = sec_rva as u64;
    let sec_end = sec_start.saturating_add(buf.len() as u64);
    let t_start = target_rva as u64;
    let t_end = t_start.saturating_add(target_size as u64);
    let ov_start = sec_start.max(t_start);
    let ov_end = sec_end.min(t_end);
    if ov_end > ov_start {
        let s = (ov_start - sec_start) as usize;
        let e = (ov_end - sec_start) as usize;
        buf[s..e].fill(0);
    }
}

fn apply_reloc_undo(buf: &mut [u8], sec_rva: u32, reloc_bytes: &[u8], delta: u64) {
    if delta == 0 || reloc_bytes.len() < 8 || buf.is_empty() {
        return;
    }
    let sec_start = sec_rva as u64;
    let sec_end = sec_start.saturating_add(buf.len() as u64);
    let mut off = 0usize;
    while off + 8 <= reloc_bytes.len() {
        let page_rva = u32::from_le_bytes(reloc_bytes[off..off + 4].try_into().unwrap());
        let block_size =
            u32::from_le_bytes(reloc_bytes[off + 4..off + 8].try_into().unwrap()) as usize;
        if block_size < 8 || off.saturating_add(block_size) > reloc_bytes.len() {
            break;
        }
        let entries_start = off + 8;
        let entries_end = off + block_size;
        let mut eoff = entries_start;
        while eoff + 2 <= entries_end {
            let entry = u16::from_le_bytes([reloc_bytes[eoff], reloc_bytes[eoff + 1]]);
            eoff += 2;
            let ty = entry >> 12;
            let page_off = (entry & 0x0FFF) as u64;
            let target_rva = (page_rva as u64).wrapping_add(page_off);
            if target_rva < sec_start || target_rva >= sec_end {
                continue;
            }
            let rel = (target_rva - sec_start) as usize;
            if ty == 10 && rel + 8 <= buf.len() {
                let v = u64::from_le_bytes(buf[rel..rel + 8].try_into().unwrap());
                buf[rel..rel + 8].copy_from_slice(&v.wrapping_sub(delta).to_le_bytes());
            } else if ty == 3 && rel + 4 <= buf.len() {
                let v = u32::from_le_bytes(buf[rel..rel + 4].try_into().unwrap());
                buf[rel..rel + 4].copy_from_slice(&v.wrapping_sub(delta as u32).to_le_bytes());
            }
        }
        off += block_size;
    }
}

fn compute_structural_digest(
    entry_rva: u32,
    dll_chars: u16,
    dirs: [(u32, u32); 6],
    sections: &[SectionRec],
    pdata_bytes: &[u8],
    vault_sec_name: &[u8; 8],
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    let tag = crate::obf_bytes!(*b"KWSTRUCT2");
    h.update(&*tag);
    h.update(&entry_rva.to_le_bytes());
    h.update(&dll_chars.to_le_bytes());
    for (rva, sz) in dirs {
        h.update(&rva.to_le_bytes());
        h.update(&sz.to_le_bytes());
    }
    let mut non_vault_count: u32 = 0;
    for s in sections {
        if &s.name == vault_sec_name {
            continue;
        }
        non_vault_count += 1;
        h.update(&s.name);
        h.update(&s.vsize.to_le_bytes());
        h.update(&s.rva.to_le_bytes());
        h.update(&s.characteristics.to_le_bytes());
    }
    h.update(&non_vault_count.to_le_bytes());
    h.update(&(pdata_bytes.len() as u32).to_le_bytes());
    h.update(pdata_bytes);
    *h.finalize().as_bytes()
}

pub fn hash_pe_sections_from_bytes(pe: &[u8]) -> Result<PeDiskSectionHashes, IntegrityError> {
    if pe.len() < 0x100 || pe[0] != b'M' || pe[1] != b'Z' {
        return Err(IntegrityError::InvalidPeHeader);
    }
    let e_lfanew = u32::from_le_bytes(
        pe[0x3C..0x40]
            .try_into()
            .map_err(|_| IntegrityError::InvalidPeHeader)?,
    ) as usize;
    let opt_off = e_lfanew
        .checked_add(24)
        .ok_or(IntegrityError::InvalidPeHeader)?;
    if opt_off > pe.len() || &pe[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return Err(IntegrityError::InvalidPeHeader);
    }
    let num_sections =
        u16::from_le_bytes(pe[e_lfanew + 6..e_lfanew + 8].try_into().unwrap()) as usize;
    let opt_hdr_size =
        u16::from_le_bytes(pe[e_lfanew + 20..e_lfanew + 22].try_into().unwrap()) as usize;
    let sec_table_off = opt_off
        .checked_add(opt_hdr_size)
        .ok_or(IntegrityError::InvalidPeHeader)?;
    if sec_table_off > pe.len() || opt_hdr_size < 120 {
        return Err(IntegrityError::InvalidPeHeader);
    }
    let magic = u16::from_le_bytes(pe[opt_off..opt_off + 2].try_into().unwrap());
    let is_pe32_plus = magic == 0x20B;
    let entry_rva = u32::from_le_bytes(pe[opt_off + 16..opt_off + 20].try_into().unwrap());
    let dll_chars = u16::from_le_bytes(pe[opt_off + 70..opt_off + 72].try_into().unwrap());
    let preferred_base = if is_pe32_plus {
        u64::from_le_bytes(pe[opt_off + 24..opt_off + 32].try_into().unwrap())
    } else {
        u32::from_le_bytes(pe[opt_off + 28..opt_off + 32].try_into().unwrap()) as u64
    };
    let dd_off = opt_off + if is_pe32_plus { 112 } else { 96 };
    let num_dd = u32::from_le_bytes(pe[dd_off - 4..dd_off].try_into().unwrap()) as usize;

    let read_dd = |idx: usize| -> (u32, u32) {
        if idx < num_dd && dd_off + (idx + 1) * 8 <= pe.len() {
            let rva = u32::from_le_bytes(
                pe[dd_off + idx * 8..dd_off + idx * 8 + 4]
                    .try_into()
                    .unwrap(),
            );
            let sz = u32::from_le_bytes(
                pe[dd_off + idx * 8 + 4..dd_off + idx * 8 + 8]
                    .try_into()
                    .unwrap(),
            );
            (rva, sz)
        } else {
            (0, 0)
        }
    };

    let (imp_rva, imp_size) = read_dd(1);
    let (reloc_rva, reloc_size) = read_dd(5);
    let (tls_rva, tls_size) = read_dd(9);
    let (lc_rva, lc_size) = read_dd(10);
    let (iat_rva, iat_size) = read_dd(12);
    let (delay_rva, delay_size) = read_dd(13);

    let mut sections = Vec::with_capacity(num_sections);
    let mut has_rwx_section = false;
    for i in 0..num_sections {
        let s = sec_table_off.saturating_add(i * 40);
        if s + 40 > pe.len() {
            break;
        }
        let mut name = [0u8; 8];
        name.copy_from_slice(&pe[s..s + 8]);
        let chars = u32::from_le_bytes(pe[s + 36..s + 40].try_into().unwrap());
        if (chars & (IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE))
            == (IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE)
        {
            has_rwx_section = true;
        }
        sections.push(SectionRec {
            name,
            vsize: u32::from_le_bytes(pe[s + 8..s + 12].try_into().unwrap()),
            rva: u32::from_le_bytes(pe[s + 12..s + 16].try_into().unwrap()),
            raw_size: u32::from_le_bytes(pe[s + 16..s + 20].try_into().unwrap()),
            raw_ptr: u32::from_le_bytes(pe[s + 20..s + 24].try_into().unwrap()),
            characteristics: chars,
        });
    }

    let reloc_slice: &[u8] = if reloc_rva != 0 && reloc_size >= 8 {
        if let Some(off) = rva_to_file_off(&sections, reloc_rva) {
            if off.saturating_add(reloc_size as usize) <= pe.len() {
                &pe[off..off + reloc_size as usize]
            } else {
                &[]
            }
        } else {
            &[]
        }
    } else {
        &[]
    };

    let mut zero_ranges: Vec<(u32, u32)> = Vec::new();
    if iat_rva != 0 && iat_size != 0 {
        zero_ranges.push((iat_rva, iat_size));
    }
    if is_pe32_plus && imp_rva != 0 && imp_size >= 20 {
        if let Some(mut desc_off) = rva_to_file_off(&sections, imp_rva) {
            let max_descs = (imp_size as usize / 20).min(256);
            for _ in 0..max_descs {
                if desc_off + 20 > pe.len() {
                    break;
                }
                let name_rva =
                    u32::from_le_bytes(pe[desc_off + 12..desc_off + 16].try_into().unwrap());
                let ft_rva =
                    u32::from_le_bytes(pe[desc_off + 16..desc_off + 20].try_into().unwrap());
                if name_rva == 0 && ft_rva == 0 {
                    break;
                }
                if ft_rva != 0 {
                    if let Some(ft_off) = rva_to_file_off(&sections, ft_rva) {
                        let mut count = 0u32;
                        while ft_off + (count as usize + 1) * 8 <= pe.len() && count < 8192 {
                            let val = u64::from_le_bytes(
                                pe[ft_off + count as usize * 8..ft_off + (count as usize + 1) * 8]
                                    .try_into()
                                    .unwrap(),
                            );
                            if val == 0 {
                                break;
                            }
                            count += 1;
                        }
                        if count > 0 {
                            zero_ranges.push((ft_rva, count * 8));
                        }
                    }
                }
                desc_off += 20;
            }
        }
    }
    if is_pe32_plus && lc_rva != 0 && lc_size >= 4 {
        if let Some(lc_off) = rva_to_file_off(&sections, lc_rva) {
            let lc_struct_sz = if lc_off + 4 <= pe.len() {
                u32::from_le_bytes(pe[lc_off..lc_off + 4].try_into().unwrap()) as usize
            } else {
                0
            };

            let lc_avail = lc_struct_sz
                .max(lc_size as usize)
                .min(pe.len().saturating_sub(lc_off));
            for field_off in [112usize, 120usize, 280usize, 288usize, 296usize, 312usize] {
                if field_off + 8 <= lc_avail && lc_off + field_off + 8 <= pe.len() {
                    let va = u64::from_le_bytes(
                        pe[lc_off + field_off..lc_off + field_off + 8]
                            .try_into()
                            .unwrap(),
                    );
                    if va > preferred_base && va - preferred_base <= u32::MAX as u64 {
                        zero_ranges.push(((va - preferred_base) as u32, 8));
                    }
                }
            }
        }
    }

    let mut text_info: Option<(u32, u32, [u8; 32])> = None;
    let mut rdata_info: Option<(u32, u32, [u8; 32])> = None;
    let mut pdata_slice: &[u8] = &[];

    for s in &sections {
        let is_text = s.name.starts_with(b".text\0") || &s.name == b".text\0\0\0";
        let is_rdata = s.name.starts_with(b".rdata\0") || &s.name == b".rdata\0\0";
        let is_pdata = s.name.starts_with(b".pdata\0") || &s.name == b".pdata\0\0";

        if is_pdata {
            let plen = s.vsize.min(s.raw_size) as usize;
            let raw_ptr = s.raw_ptr as usize;
            if raw_ptr.saturating_add(plen) <= pe.len() {
                pdata_slice = &pe[raw_ptr..raw_ptr + plen];
            }
            continue;
        }
        if !is_text && !is_rdata {
            continue;
        }

        if (is_text && text_info.is_some()) || (is_rdata && rdata_info.is_some()) {
            return Err(IntegrityError::InvalidPeHeader);
        }

        let hash_len = s.vsize.min(s.raw_size) as usize;
        let raw_ptr = s.raw_ptr as usize;
        if raw_ptr.saturating_add(hash_len) > pe.len() {
            return Err(IntegrityError::InvalidPeHeader);
        }
        let mut buf = pe[raw_ptr..raw_ptr + hash_len].to_vec();
        apply_reloc_undo(&mut buf, s.rva, reloc_slice, preferred_base);
        for &(zrva, zsz) in &zero_ranges {
            zero_rva_range(&mut buf, s.rva, zrva, zsz);
        }
        let digest = *blake3::hash(&buf).as_bytes();
        if is_text {
            text_info = Some((s.rva, hash_len as u32, digest));
        } else {
            rdata_info = Some((s.rva, hash_len as u32, digest));
        }
    }

    let vault_name = crate::obf_bytes!(crate::shield_gen::SHIELD_VAULT_SECTION);
    let pe_structural_blake3 = compute_structural_digest(
        entry_rva,
        dll_chars,
        [
            (imp_rva, imp_size),
            (reloc_rva, reloc_size),
            (tls_rva, tls_size),
            (lc_rva, lc_size),
            (iat_rva, iat_size),
            (delay_rva, delay_size),
        ],
        &sections,
        pdata_slice,
        &vault_name,
    );

    let (text_rva, text_size, text_blake3) = text_info.ok_or(IntegrityError::MissingTextSection)?;
    let (rdata_rva, rdata_size, rdata_blake3) = rdata_info.unwrap_or((0, 0, [0u8; 32]));
    Ok(PeDiskSectionHashes {
        text_rva,
        text_size,
        text_blake3,
        rdata_rva,
        rdata_size,
        rdata_blake3,
        pe_structural_blake3,
        has_rwx_section,
    })
}

#[cfg(windows)]
unsafe fn validate_cfg_pointer_in_ntdll(fn_ptr: usize, own_start: usize, own_end: usize) -> bool {
    use windows::Win32::System::Memory::{VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_IMAGE};
    if fn_ptr == 0 {
        return true;
    }
    if fn_ptr >= own_start && fn_ptr < own_end {
        return true;
    }
    let mut mbi = MEMORY_BASIC_INFORMATION::default();
    let sz = VirtualQuery(
        Some(fn_ptr as *const core::ffi::c_void),
        &mut mbi,
        core::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
    );
    if sz == 0 || mbi.Type != MEM_IMAGE || mbi.AllocationBase.is_null() {
        return false;
    }
    #[cfg(target_arch = "x86_64")]
    {
        if let Some(ntdll) =
            crate::api_resolver::find_module_base_by_hash(crate::mod_hash!("ntdll.dll"))
        {
            return mbi.AllocationBase as *const u8 == ntdll;
        }
    }
    true
}

#[cfg(windows)]
pub fn capture_live_pe_integrity() -> Result<PeIntegritySnapshot, IntegrityError> {
    use windows::Win32::System::Memory::{
        VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_NOACCESS,
    };

    unsafe {
        let base =
            crate::api_resolver::own_image_base().ok_or(IntegrityError::MissingModuleBase)?;
        if *base != b'M' || *base.add(1) != b'Z' {
            return Err(IntegrityError::InvalidPeHeader);
        }

        let e_lfanew =
            u32::from_le_bytes(core::ptr::read_unaligned(base.add(0x3C) as *const [u8; 4]))
                as usize;
        if !(0x40..=0x10_0000).contains(&e_lfanew) {
            return Err(IntegrityError::InvalidPeHeader);
        }
        let nt = base.add(e_lfanew);
        if *nt != b'P' || *nt.add(1) != b'E' || *nt.add(2) != 0 || *nt.add(3) != 0 {
            return Err(IntegrityError::InvalidPeHeader);
        }

        let num_sections =
            u16::from_le_bytes(core::ptr::read_unaligned(nt.add(6) as *const [u8; 2])) as usize;
        let opt_hdr_size =
            u16::from_le_bytes(core::ptr::read_unaligned(nt.add(20) as *const [u8; 2])) as usize;
        if num_sections > 96 || opt_hdr_size < 120 {
            return Err(IntegrityError::InvalidPeHeader);
        }
        let opt = nt.add(24);
        let magic = u16::from_le_bytes(core::ptr::read_unaligned(opt as *const [u8; 2]));
        let is_pe32_plus = magic == 0x20B;
        let entry_rva =
            u32::from_le_bytes(core::ptr::read_unaligned(opt.add(16) as *const [u8; 4]));
        let size_of_image =
            u32::from_le_bytes(core::ptr::read_unaligned(opt.add(56) as *const [u8; 4])) as usize;
        let sec_table_off = e_lfanew.saturating_add(24).saturating_add(opt_hdr_size);
        if size_of_image < 0x200
            || sec_table_off.saturating_add(num_sections.saturating_mul(40)) > size_of_image
        {
            return Err(IntegrityError::InvalidPeHeader);
        }
        let dll_chars =
            u16::from_le_bytes(core::ptr::read_unaligned(opt.add(70) as *const [u8; 2]));
        let live_base = base as usize as u64;
        let own_start = base as usize;
        let own_end = own_start.saturating_add(size_of_image);

        let dd_off_in_opt = if is_pe32_plus { 112 } else { 96 };
        let dd_base = opt.add(dd_off_in_opt);
        let num_dd =
            (u32::from_le_bytes(core::ptr::read_unaligned(dd_base.sub(4) as *const [u8; 4]))
                as usize)
                .min(16);
        let read_dd = |idx: usize| -> (u32, u32) {
            if idx < num_dd && dd_off_in_opt + (idx + 1) * 8 <= opt_hdr_size {
                let rva = u32::from_le_bytes(core::ptr::read_unaligned(
                    dd_base.add(idx * 8) as *const [u8; 4]
                ));
                let sz = u32::from_le_bytes(core::ptr::read_unaligned(
                    dd_base.add(idx * 8 + 4) as *const [u8; 4]
                ));
                (rva, sz)
            } else {
                (0, 0)
            }
        };

        let (imp_rva, imp_size) = read_dd(1);
        let (reloc_rva, reloc_size) = read_dd(5);
        let (tls_rva, tls_size) = read_dd(9);
        let (lc_rva, lc_size) = read_dd(10);
        let (iat_rva, iat_size) = read_dd(12);
        let (delay_rva, delay_size) = read_dd(13);

        let reloc_slice: &[u8] = if reloc_rva != 0
            && reloc_size >= 8
            && (reloc_rva as usize).saturating_add(reloc_size as usize) <= size_of_image
        {
            let reloc_ptr = base.add(reloc_rva as usize);
            let mut mbi = MEMORY_BASIC_INFORMATION::default();
            let q = VirtualQuery(
                Some(reloc_ptr.cast()),
                &mut mbi,
                core::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            );
            let region_end = (mbi.BaseAddress as usize).saturating_add(mbi.RegionSize);
            let rem_in_region = region_end.saturating_sub(reloc_ptr as usize);
            if q > 0
                && mbi.State == MEM_COMMIT
                && (mbi.Protect.0 & 0xFF) != PAGE_NOACCESS.0
                && rem_in_region >= reloc_size as usize
            {
                core::slice::from_raw_parts(reloc_ptr, reloc_size as usize)
            } else {
                &[]
            }
        } else {
            &[]
        };

        let mut zero_ranges: Vec<(u32, u32)> = Vec::new();
        if iat_rva != 0 && iat_size != 0 {
            zero_ranges.push((iat_rva, iat_size));
        }
        if is_pe32_plus
            && imp_rva != 0
            && imp_size >= 20
            && (imp_rva as usize).saturating_add(imp_size as usize) <= size_of_image
        {
            let max_descs = (imp_size as usize / 20).min(256);
            for d in 0..max_descs {
                let desc = base.add(imp_rva as usize + d * 20);
                let name_rva =
                    u32::from_le_bytes(core::ptr::read_unaligned(desc.add(12) as *const [u8; 4]));
                let ft_rva =
                    u32::from_le_bytes(core::ptr::read_unaligned(desc.add(16) as *const [u8; 4]));
                if name_rva == 0 && ft_rva == 0 {
                    break;
                }
                if ft_rva != 0 && (ft_rva as usize) < size_of_image {
                    let thunk_ptr = base.add(ft_rva as usize) as *const u64;
                    let max_t = ((size_of_image - ft_rva as usize) / 8).min(8192);
                    let mut count = 0u32;
                    while (count as usize) < max_t
                        && core::ptr::read_unaligned(thunk_ptr.add(count as usize)) != 0
                    {
                        count += 1;
                    }
                    if count > 0 {
                        zero_ranges.push((ft_rva, count * 8));
                    }
                }
            }
        }

        let mut cfg_pointer_tampered = false;
        if is_pe32_plus
            && lc_rva != 0
            && lc_size >= 4
            && (lc_rva as usize).saturating_add(4) <= size_of_image
        {
            let lc_ptr = base.add(lc_rva as usize);
            let lc_struct_sz =
                u32::from_le_bytes(core::ptr::read_unaligned(lc_ptr as *const [u8; 4])) as usize;
            let lc_avail = lc_struct_sz
                .max(lc_size as usize)
                .min(size_of_image.saturating_sub(lc_rva as usize));
            for field_off in [112usize, 120usize, 280usize, 288usize, 296usize, 312usize] {
                if field_off + 8 > lc_avail {
                    continue;
                }
                let va = u64::from_le_bytes(core::ptr::read_unaligned(
                    lc_ptr.add(field_off) as *const [u8; 8]
                ));
                if va > live_base && va - live_base <= u32::MAX as u64 {
                    let ptr_rva = (va - live_base) as usize;
                    if ptr_rva.saturating_add(8) <= size_of_image {
                        let target_fn =
                            core::ptr::read_unaligned(base.add(ptr_rva) as *const usize);
                        if !validate_cfg_pointer_in_ntdll(target_fn, own_start, own_end) {
                            cfg_pointer_tampered = true;
                        }
                    }
                    zero_ranges.push(((va - live_base) as u32, 8));
                }
            }
        }

        let sec_table = nt.add(24 + opt_hdr_size);
        let mut sec_recs = Vec::with_capacity(num_sections);
        let mut text_res: Option<([u8; 32], u32)> = None;
        let mut rdata_res: Option<([u8; 32], u32)> = None;
        let mut pdata_slice: &[u8] = &[];
        let mut text_slack_tampered = false;

        for i in 0..num_sections {
            let sec = sec_table.add(i * 40);
            let mut name = [0u8; 8];
            name.copy_from_slice(core::slice::from_raw_parts(sec, 8));
            let virtual_size =
                u32::from_le_bytes(core::ptr::read_unaligned(sec.add(8) as *const [u8; 4]));
            let virtual_addr =
                u32::from_le_bytes(core::ptr::read_unaligned(sec.add(12) as *const [u8; 4]));
            let raw_size =
                u32::from_le_bytes(core::ptr::read_unaligned(sec.add(16) as *const [u8; 4]));
            let raw_ptr =
                u32::from_le_bytes(core::ptr::read_unaligned(sec.add(20) as *const [u8; 4]));
            let chars =
                u32::from_le_bytes(core::ptr::read_unaligned(sec.add(36) as *const [u8; 4]));

            sec_recs.push(SectionRec {
                name,
                vsize: virtual_size,
                rva: virtual_addr,
                raw_size,
                raw_ptr,
                characteristics: chars,
            });

            let is_text = name.starts_with(b".text\0") || &name == b".text\0\0\0";
            let is_rdata = name.starts_with(b".rdata\0") || &name == b".rdata\0\0";
            let is_pdata = name.starts_with(b".pdata\0") || &name == b".pdata\0\0";

            if is_pdata {
                let plen = virtual_size.min(raw_size) as usize;
                if (virtual_addr as usize).saturating_add(plen) <= size_of_image {
                    pdata_slice =
                        core::slice::from_raw_parts(base.add(virtual_addr as usize), plen);
                }
                continue;
            }
            if !is_text && !is_rdata {
                continue;
            }
            if (is_text && text_res.is_some()) || (is_rdata && rdata_res.is_some()) {
                return Err(IntegrityError::InvalidPeHeader);
            }

            let hash_len = virtual_size.min(raw_size) as usize;
            if (virtual_addr as usize).saturating_add(hash_len) > size_of_image {
                return Err(IntegrityError::InvalidPeHeader);
            }
            let live_slice = core::slice::from_raw_parts(base.add(virtual_addr as usize), hash_len);

            if is_text {
                let page_end = (virtual_addr as usize)
                    .saturating_add(hash_len)
                    .saturating_add(4095)
                    & !4095;
                let slack_start = (virtual_addr as usize).saturating_add(hash_len);
                let slack_end = page_end.min(size_of_image);
                if slack_end > slack_start {
                    let slack =
                        core::slice::from_raw_parts(base.add(slack_start), slack_end - slack_start);
                    if !is_clean_text_slack(slack) {
                        text_slack_tampered = true;
                    }
                }
            }

            let digest = if !section_needs_patch(virtual_addr, hash_len, reloc_slice, &zero_ranges)
            {
                *blake3::hash(live_slice).as_bytes()
            } else {
                let mut buf = live_slice.to_vec();
                apply_reloc_undo(&mut buf, virtual_addr, reloc_slice, live_base);
                for &(zrva, zsz) in &zero_ranges {
                    zero_rva_range(&mut buf, virtual_addr, zrva, zsz);
                }
                *blake3::hash(&buf).as_bytes()
            };
            if is_text {
                text_res = Some((digest, hash_len as u32));
            } else {
                rdata_res = Some((digest, hash_len as u32));
            }
        }

        let vault_name = crate::obf_bytes!(crate::shield_gen::SHIELD_VAULT_SECTION);
        let pe_structural_blake3 = compute_structural_digest(
            entry_rva,
            dll_chars,
            [
                (imp_rva, imp_size),
                (reloc_rva, reloc_size),
                (tls_rva, tls_size),
                (lc_rva, lc_size),
                (iat_rva, iat_size),
                (delay_rva, delay_size),
            ],
            &sec_recs,
            pdata_slice,
            &vault_name,
        );

        let (text_blake3, text_size) = text_res.ok_or(IntegrityError::MissingTextSection)?;
        let (rdata_blake3, rdata_size) = rdata_res.unwrap_or(([0u8; 32], 0));
        let suspects = scan_prologue_hooks();
        let (ntdll_antidebug_suspects, ntdll_total_suspects) = verify_ntdll_syscall_stubs_tiered();
        let iat_suspects = verify_iat_integrity(base, nt, size_of_image);

        Ok(PeIntegritySnapshot {
            text_blake3,
            text_size,
            rdata_blake3,
            rdata_size,
            inline_hook_suspects: suspects,
            ntdll_hook_suspects: ntdll_total_suspects,
            iat_hook_suspects: iat_suspects,
            ntdll_antidebug_hook_suspects: ntdll_antidebug_suspects,
            pe_structural_blake3,
            text_slack_tampered,
            cfg_pointer_tampered,
        })
    }
}

pub fn is_clean_text_slack(slack: &[u8]) -> bool {
    let mut i = 0usize;
    while i < slack.len() {
        match slack[i] {
            0x00 | 0xCC | 0x90 => i += 1,
            0x66 => {
                let mut p = i;
                while p < slack.len() && slack[p] == 0x66 {
                    p += 1;
                }
                if p < slack.len() && slack[p] == 0x90 {
                    i = p + 1;
                } else if p + 2 < slack.len() && slack[p] == 0x0F && slack[p + 1] == 0x1F {
                    if let Some(n) = x64_nop_0f1f_len(&slack[p..]) {
                        i = p + n;
                    } else {
                        return false;
                    }
                } else {
                    return false;
                }
            }
            0x0F if i + 2 < slack.len() && slack[i + 1] == 0x1F => {
                if let Some(n) = x64_nop_0f1f_len(&slack[i..]) {
                    i += n;
                } else {
                    return false;
                }
            }
            _ => return false,
        }
    }
    true
}

fn x64_nop_0f1f_len(b: &[u8]) -> Option<usize> {
    if b.len() < 3 || b[0] != 0x0F || b[1] != 0x1F {
        return None;
    }
    let modrm = b[2];
    if ((modrm >> 3) & 7) != 0 {
        return None;
    }
    let modu = modrm >> 6;
    let rm = modrm & 7;
    let mut len = 3usize;
    if modu != 3 && rm == 4 {
        len += 1;
    }
    len += match modu {
        0 if rm == 5 => 4,
        1 => 1,
        2 => 4,
        _ => 0,
    };
    (len <= b.len()).then_some(len)
}

#[cfg(windows)]
unsafe fn check_iat_thunk_address(
    fn_addr: usize,
    is_security_dll: bool,
    trusted_sys_bases: &[*const u8],
    last_region: &mut Option<(usize, usize, bool)>,
) -> bool {
    if let Some((r_start, r_end, r_sec_ok)) = *last_region {
        if fn_addr >= r_start && fn_addr < r_end && (!is_security_dll || r_sec_ok) {
            return true;
        }
    }
    use windows::Win32::System::Memory::{
        VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_IMAGE, PAGE_EXECUTE_READWRITE,
        PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOACCESS,
    };

    let mut mbi = MEMORY_BASIC_INFORMATION::default();
    let sz = VirtualQuery(
        Some(fn_addr as *const core::ffi::c_void),
        &mut mbi,
        core::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
    );
    if sz == 0 || mbi.Type != MEM_IMAGE {
        return false;
    }
    let raw_prot = mbi.Protect.0;
    let base_prot = raw_prot & 0xFF;
    if (raw_prot & PAGE_GUARD.0) != 0
        || base_prot == PAGE_EXECUTE_READWRITE.0
        || base_prot == PAGE_EXECUTE_WRITECOPY.0
        || base_prot == PAGE_NOACCESS.0
    {
        return false;
    }

    let sec_ok = trusted_sys_bases.is_empty()
        || trusted_sys_bases.contains(&(mbi.AllocationBase as *const u8));
    if is_security_dll && !sec_ok {
        return false;
    }
    let r_start = mbi.BaseAddress as usize;
    let r_end = r_start.saturating_add(mbi.RegionSize);
    *last_region = Some((r_start, r_end, sec_ok));
    true
}

#[cfg(windows)]
unsafe fn collect_trusted_sys_module_bases() -> Vec<*const u8> {
    #[cfg(target_arch = "x86_64")]
    {
        crate::api_resolver::collect_system32_module_bases()
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        Vec::new()
    }
}

#[cfg(windows)]
unsafe fn verify_iat_integrity(base: *const u8, nt: *const u8, size_of_image: usize) -> u32 {
    let opt = nt.add(24);
    let opt_magic = u16::from_le_bytes(core::ptr::read_unaligned(opt as *const [u8; 2]));
    if opt_magic != 0x20B {
        return 0;
    }
    let dd_base = opt.add(112);
    let num_dd =
        u32::from_le_bytes(core::ptr::read_unaligned(dd_base.sub(4) as *const [u8; 4])) as usize;
    let trusted_sys = collect_trusted_sys_module_bases();
    let salt = crate::shield_gen::SHIELD_BUILD_SALT;

    let security_dll_hashes: [u64; 6] = [
        crate::mod_hash!("kernel32.dll"),
        crate::mod_hash!("ntdll.dll"),
        crate::mod_hash!("advapi32.dll"),
        crate::mod_hash!("bcrypt.dll"),
        crate::mod_hash!("ncrypt.dll"),
        crate::mod_hash!("crypt32.dll"),
    ];

    let mut suspects = 0u32;
    let mut last_region: Option<(usize, usize, bool)> = None;

    if num_dd > 1 {
        let import_dir_rva =
            u32::from_le_bytes(core::ptr::read_unaligned(dd_base.add(8) as *const [u8; 4]))
                as usize;
        let import_dir_size =
            u32::from_le_bytes(core::ptr::read_unaligned(dd_base.add(12) as *const [u8; 4]))
                as usize;
        if import_dir_rva != 0
            && import_dir_size >= 20
            && import_dir_rva.saturating_add(import_dir_size) <= size_of_image
        {
            let max_descs = (import_dir_size / 20).min(256);
            for d in 0..max_descs {
                let desc = base.add(import_dir_rva + d * 20);
                let name_rva =
                    u32::from_le_bytes(core::ptr::read_unaligned(desc.add(12) as *const [u8; 4]))
                        as usize;
                let first_thunk_rva =
                    u32::from_le_bytes(core::ptr::read_unaligned(desc.add(16) as *const [u8; 4]))
                        as usize;
                if name_rva == 0 && first_thunk_rva == 0 {
                    break;
                }
                if first_thunk_rva == 0 || first_thunk_rva >= size_of_image {
                    continue;
                }

                let is_sec_dll = if name_rva != 0 && name_rva < size_of_image {
                    let nptr = base.add(name_rva);
                    let max_n = (size_of_image - name_rva).min(128);
                    let mut nlen = 0usize;
                    while nlen < max_n && *nptr.add(nlen) != 0 {
                        nlen += 1;
                    }
                    let mod_h = crate::api_resolver::hash_module_name(
                        core::slice::from_raw_parts(nptr, nlen),
                        salt,
                    );
                    security_dll_hashes.contains(&mod_h)
                } else {
                    false
                };

                let max_thunks = ((size_of_image - first_thunk_rva) / 8).min(8192);
                let thunk_ptr = base.add(first_thunk_rva) as *const usize;
                for j in 0..max_thunks {
                    let fn_addr = core::ptr::read_unaligned(thunk_ptr.add(j));
                    if fn_addr == 0 {
                        break;
                    }
                    if !check_iat_thunk_address(fn_addr, is_sec_dll, &trusted_sys, &mut last_region)
                    {
                        suspects = suspects.saturating_add(1);
                    }
                }
            }
        }
    }

    if num_dd > 13 {
        let delay_rva = u32::from_le_bytes(core::ptr::read_unaligned(
            dd_base.add(13 * 8) as *const [u8; 4]
        )) as usize;
        let delay_size = u32::from_le_bytes(core::ptr::read_unaligned(
            dd_base.add(13 * 8 + 4) as *const [u8; 4]
        )) as usize;
        if delay_rva != 0
            && delay_size >= 32
            && delay_rva.saturating_add(delay_size) <= size_of_image
        {
            let own_start = base as usize;
            let own_end = own_start.saturating_add(size_of_image);
            let max_delay = (delay_size / 32).min(128);
            for d in 0..max_delay {
                let desc = base.add(delay_rva + d * 32);
                let attrs = u32::from_le_bytes(core::ptr::read_unaligned(desc as *const [u8; 4]));
                let dll_name_rva =
                    u32::from_le_bytes(core::ptr::read_unaligned(desc.add(4) as *const [u8; 4]))
                        as usize;
                let iat_rva =
                    u32::from_le_bytes(core::ptr::read_unaligned(desc.add(12) as *const [u8; 4]))
                        as usize;
                if attrs == 0 && iat_rva == 0 {
                    break;
                }
                if (attrs & 1) == 0 || iat_rva == 0 || iat_rva >= size_of_image {
                    continue;
                }
                let is_sec_dll = if dll_name_rva != 0 && dll_name_rva < size_of_image {
                    let nptr = base.add(dll_name_rva);
                    let max_n = (size_of_image - dll_name_rva).min(128);
                    let mut nlen = 0usize;
                    while nlen < max_n && *nptr.add(nlen) != 0 {
                        nlen += 1;
                    }
                    let mod_h = crate::api_resolver::hash_module_name(
                        core::slice::from_raw_parts(nptr, nlen),
                        salt,
                    );
                    security_dll_hashes.contains(&mod_h)
                } else {
                    false
                };
                let max_t = ((size_of_image - iat_rva) / 8).min(2048);
                let thunk_ptr = base.add(iat_rva) as *const usize;
                for j in 0..max_t {
                    let fn_addr = core::ptr::read_unaligned(thunk_ptr.add(j));
                    if fn_addr == 0 {
                        break;
                    }
                    if fn_addr >= own_start && fn_addr < own_end {
                        continue;
                    }
                    if !check_iat_thunk_address(fn_addr, is_sec_dll, &trusted_sys, &mut last_region)
                    {
                        suspects = suspects.saturating_add(1);
                    }
                }
            }
        }
    }

    suspects
}

#[cfg(windows)]
const NTDLL_STUB_LEN: usize = 24;

#[cfg(windows)]
#[derive(Clone, Copy)]
struct NtdllStubRec {
    live_addr: usize,
    disk_stub: [u8; NTDLL_STUB_LEN],
    is_tier1_antidebug: bool,
}

#[cfg(windows)]
static CACHED_NTDLL_STUBS: std::sync::Mutex<Option<Vec<NtdllStubRec>>> =
    std::sync::Mutex::new(None);

#[cfg(windows)]
fn load_clean_ntdll_stubs() -> Vec<NtdllStubRec> {
    if let Ok(guard) = CACHED_NTDLL_STUBS.lock() {
        if let Some(ref cached) = *guard {
            if !cached.is_empty() {
                return cached.clone();
            }
        }
    }

    use windows::Win32::System::SystemInformation::GetSystemDirectoryW;
    let mut sys_buf = [0u16; 260];
    let sys_len = unsafe { GetSystemDirectoryW(Some(&mut sys_buf)) } as usize;
    let sys_dir = if sys_len > 0 && sys_len < sys_buf.len() {
        String::from_utf16_lossy(&sys_buf[..sys_len])
    } else {
        crate::obf_str!("C:\\Windows\\System32").to_string()
    };
    let ntdll_name = crate::obf_str!("\\ntdll.dll");
    let disk_path = format!("{sys_dir}{}", ntdll_name.as_str());
    let Ok(disk) = std::fs::read(&disk_path) else {
        return Vec::new();
    };
    if disk.len() < 0x200 || disk[0] != b'M' || disk[1] != b'Z' {
        return Vec::new();
    }
    let e_lfanew = u32::from_le_bytes(disk[0x3C..0x40].try_into().unwrap_or([0; 4])) as usize;
    if e_lfanew + 0x108 >= disk.len() || &disk[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return Vec::new();
    }
    let num_sections =
        u16::from_le_bytes(disk[e_lfanew + 6..e_lfanew + 8].try_into().unwrap()) as usize;
    let opt_hdr_size =
        u16::from_le_bytes(disk[e_lfanew + 20..e_lfanew + 22].try_into().unwrap()) as usize;
    let magic = u16::from_le_bytes(disk[e_lfanew + 24..e_lfanew + 26].try_into().unwrap());
    if magic != 0x20B {
        return Vec::new();
    }
    let export_dir_rva = u32::from_le_bytes(
        disk[e_lfanew + 24 + 112..e_lfanew + 24 + 116]
            .try_into()
            .unwrap(),
    ) as usize;
    let sec_table_off = e_lfanew + 24 + opt_hdr_size;

    let rva_to_off = |rva: usize| -> Option<usize> {
        for i in 0..num_sections {
            let s = sec_table_off + i * 40;
            if s + 40 > disk.len() {
                break;
            }
            let va = u32::from_le_bytes(disk[s + 12..s + 16].try_into().unwrap()) as usize;
            let raw_sz = u32::from_le_bytes(disk[s + 16..s + 20].try_into().unwrap()) as usize;
            let raw_ptr = u32::from_le_bytes(disk[s + 20..s + 24].try_into().unwrap()) as usize;
            if rva >= va && rva < va.saturating_add(raw_sz) {
                return Some(raw_ptr.saturating_add(rva - va));
            }
        }
        None
    };

    let Some(exp_off) = rva_to_off(export_dir_rva) else {
        return Vec::new();
    };
    if exp_off + 40 > disk.len() {
        return Vec::new();
    }
    let num_names =
        u32::from_le_bytes(disk[exp_off + 24..exp_off + 28].try_into().unwrap()) as usize;
    let funcs_rva =
        u32::from_le_bytes(disk[exp_off + 28..exp_off + 32].try_into().unwrap()) as usize;
    let names_rva =
        u32::from_le_bytes(disk[exp_off + 32..exp_off + 36].try_into().unwrap()) as usize;
    let ords_rva =
        u32::from_le_bytes(disk[exp_off + 36..exp_off + 40].try_into().unwrap()) as usize;

    let (Some(funcs_off), Some(names_off), Some(ords_off)) = (
        rva_to_off(funcs_rva),
        rva_to_off(names_rva),
        rva_to_off(ords_rva),
    ) else {
        return Vec::new();
    };

    let salt = crate::shield_gen::SHIELD_BUILD_SALT;

    let tier1_hashes: [u64; 7] = [
        crate::api_hash!("NtQueryInformationProcess"),
        crate::api_hash!("NtSetInformationThread"),
        crate::api_hash!("NtGetContextThread"),
        crate::api_hash!("NtSetContextThread"),
        crate::api_hash!("NtQuerySystemInformation"),
        crate::api_hash!("NtQueryInformationThread"),
        crate::api_hash!("NtQueryObject"),
    ];

    let tier2_hashes: [u64; 11] = [
        crate::api_hash!("NtQueryVirtualMemory"),
        crate::api_hash!("NtClose"),
        crate::api_hash!("NtProtectVirtualMemory"),
        crate::api_hash!("NtAllocateVirtualMemory"),
        crate::api_hash!("NtReadVirtualMemory"),
        crate::api_hash!("NtWriteVirtualMemory"),
        crate::api_hash!("NtCreateKey"),
        crate::api_hash!("NtOpenKey"),
        crate::api_hash!("NtOpenKeyEx"),
        crate::api_hash!("NtSetValueKey"),
        crate::api_hash!("NtDeleteValueKey"),
    ];

    let mut pairs = Vec::with_capacity(tier1_hashes.len() + tier2_hashes.len());
    for idx in 0..num_names {
        let n_ptr_off = names_off.saturating_add(idx * 4);
        if n_ptr_off + 4 > disk.len() {
            break;
        }
        let name_rva =
            u32::from_le_bytes(disk[n_ptr_off..n_ptr_off + 4].try_into().unwrap()) as usize;
        let Some(name_off) = rva_to_off(name_rva) else {
            continue;
        };
        if name_off >= disk.len() {
            continue;
        }
        let end = disk[name_off..].iter().position(|&b| b == 0).unwrap_or(0);
        let sym_bytes = &disk[name_off..name_off + end];
        let sym_hash = crate::api_resolver::hash_export_name(sym_bytes, salt);
        let is_t1 = tier1_hashes.contains(&sym_hash);
        if !is_t1 && !tier2_hashes.contains(&sym_hash) {
            continue;
        }
        let ord_off = ords_off.saturating_add(idx * 2);
        if ord_off + 2 > disk.len() {
            continue;
        }
        let ord = u16::from_le_bytes(disk[ord_off..ord_off + 2].try_into().unwrap()) as usize;
        let fn_rva_off = funcs_off.saturating_add(ord * 4);
        if fn_rva_off + 4 > disk.len() {
            continue;
        }
        let fn_rva =
            u32::from_le_bytes(disk[fn_rva_off..fn_rva_off + 4].try_into().unwrap()) as usize;
        let Some(fn_disk_off) = rva_to_off(fn_rva) else {
            continue;
        };
        if fn_disk_off + NTDLL_STUB_LEN > disk.len() {
            continue;
        }
        let mut stub = [0u8; NTDLL_STUB_LEN];
        stub.copy_from_slice(&disk[fn_disk_off..fn_disk_off + NTDLL_STUB_LEN]);
        let live_opt = unsafe {
            crate::api_resolver::resolve_export_by_hash(crate::mod_hash!("ntdll.dll"), sym_hash)
        };
        if let Some(live_ptr) = live_opt {
            pairs.push(NtdllStubRec {
                live_addr: live_ptr as usize,
                disk_stub: stub,
                is_tier1_antidebug: is_t1,
            });
        }
    }

    if !pairs.is_empty() {
        if let Ok(mut guard) = CACHED_NTDLL_STUBS.lock() {
            *guard = Some(pairs.clone());
        }
    }
    pairs
}

#[cfg(windows)]
#[kiwi_obf_macro::kiwi_obf]
pub fn verify_ntdll_syscall_stubs_tiered() -> (u32, u32) {
    #[cfg(not(target_arch = "x86_64"))]
    {
        return (0, 0);
    }
    #[cfg(target_arch = "x86_64")]
    {
        let stubs = load_clean_ntdll_stubs();
        let t1_resolved = stubs.iter().filter(|r| r.is_tier1_antidebug).count();
        if stubs.is_empty() || t1_resolved < 7 {
            return (1, 1);
        }
        let mut t1 = 0u32;
        let mut total = 0u32;
        for rec in &stubs {
            let mem_stub =
                unsafe { core::slice::from_raw_parts(rec.live_addr as *const u8, NTDLL_STUB_LEN) };
            if mem_stub != rec.disk_stub {
                total += 1;
                if rec.is_tier1_antidebug {
                    t1 += 1;
                }
            }
        }
        (t1, total)
    }
}

#[cfg(windows)]
pub fn verify_ntdll_syscall_stubs() -> u32 {
    verify_ntdll_syscall_stubs_tiered().1
}

#[cfg(not(windows))]
pub fn verify_ntdll_syscall_stubs_tiered() -> (u32, u32) {
    (0, 0)
}

#[cfg(not(windows))]
pub fn verify_ntdll_syscall_stubs() -> u32 {
    0
}

#[cfg(windows)]
unsafe fn is_legit_system_target(target_addr: usize, sys_bases: &[*const u8]) -> bool {
    use windows::Win32::System::Memory::{VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_IMAGE};
    if target_addr == 0 {
        return false;
    }
    let mut mbi = MEMORY_BASIC_INFORMATION::default();
    let sz = VirtualQuery(
        Some(target_addr as *const core::ffi::c_void),
        &mut mbi,
        core::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
    );
    if sz == 0 || mbi.Type != MEM_IMAGE || mbi.AllocationBase.is_null() {
        return false;
    }
    sys_bases.contains(&(mbi.AllocationBase as *const u8))
}

#[cfg(all(windows, target_arch = "x86_64"))]
unsafe fn read_readable_usize(addr: usize) -> Option<usize> {
    use windows::Win32::System::Memory::{
        VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_GUARD, PAGE_NOACCESS,
    };
    if addr == 0 {
        return None;
    }
    let mut mbi = MEMORY_BASIC_INFORMATION::default();
    let sz = VirtualQuery(
        Some(addr as *const core::ffi::c_void),
        &mut mbi,
        core::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
    );
    if sz == 0 || mbi.State != MEM_COMMIT {
        return None;
    }
    let raw_prot = mbi.Protect.0;
    if (raw_prot & PAGE_GUARD.0) != 0 || (raw_prot & 0xFF) == PAGE_NOACCESS.0 {
        return None;
    }
    let region_end = (mbi.BaseAddress as usize).saturating_add(mbi.RegionSize);
    if region_end.saturating_sub(addr) < core::mem::size_of::<usize>() {
        return None;
    }
    Some(core::ptr::read_unaligned(addr as *const usize))
}

#[cfg(all(windows, target_arch = "x86_64"))]
unsafe fn is_api_prologue_detoured(ptr: *const u8, sys_bases: &[*const u8]) -> bool {
    let b0 = *ptr;
    let b1 = *ptr.add(1);
    let b2 = *ptr.add(2);
    if b0 == 0xCC
        || (b0 == 0xCD && b1 == 0x03)
        || (b0 == 0x0F && b1 == 0x0B)
        || b0 == 0xEB
        || (b0 == 0x48 && b1 == 0xB8)
        || (b0 == 0x49 && b1 == 0xBA)
        || (b0 == 0x50 && b1 == 0x48 && b2 == 0xB8)
    {
        return true;
    }
    if b0 == 0xE9 {
        let rel = i32::from_le_bytes([*ptr.add(1), *ptr.add(2), *ptr.add(3), *ptr.add(4)]) as isize;
        let target = (ptr as usize).wrapping_add(5).wrapping_add_signed(rel);
        return !is_legit_system_target(target, sys_bases);
    }
    if b0 == 0xFF && b1 == 0x25 {
        let disp =
            i32::from_le_bytes([*ptr.add(2), *ptr.add(3), *ptr.add(4), *ptr.add(5)]) as isize;
        let slot = (ptr as usize).wrapping_add(6).wrapping_add_signed(disp);
        let Some(target) = read_readable_usize(slot) else {
            return true;
        };
        return !is_legit_system_target(target, sys_bases);
    }
    if b0 == 0x48 && b1 == 0xFF && b2 == 0x25 {
        let disp =
            i32::from_le_bytes([*ptr.add(3), *ptr.add(4), *ptr.add(5), *ptr.add(6)]) as isize;
        let slot = (ptr as usize).wrapping_add(7).wrapping_add_signed(disp);
        let Some(target) = read_readable_usize(slot) else {
            return true;
        };
        return !is_legit_system_target(target, sys_bases);
    }
    false
}

#[cfg(all(windows, target_arch = "x86_64"))]
unsafe fn scan_prologue_hooks() -> u32 {
    let sys_bases = collect_trusted_sys_module_bases();
    let targets: [(u64, u64); 10] = [
        (
            crate::mod_hash!("kernel32.dll"),
            crate::api_hash!("IsDebuggerPresent"),
        ),
        (
            crate::mod_hash!("kernel32.dll"),
            crate::api_hash!("CheckRemoteDebuggerPresent"),
        ),
        (
            crate::mod_hash!("kernel32.dll"),
            crate::api_hash!("GetThreadContext"),
        ),
        (
            crate::mod_hash!("ntdll.dll"),
            crate::api_hash!("NtQueryInformationProcess"),
        ),
        (
            crate::mod_hash!("ntdll.dll"),
            crate::api_hash!("NtSetInformationThread"),
        ),
        (
            crate::mod_hash!("ntdll.dll"),
            crate::api_hash!("NtGetContextThread"),
        ),
        (
            crate::mod_hash!("advapi32.dll"),
            crate::api_hash!("RegSetValueExW"),
        ),
        (
            crate::mod_hash!("kernelbase.dll"),
            crate::api_hash!("RegSetValueExW"),
        ),
        (
            crate::mod_hash!("advapi32.dll"),
            crate::api_hash!("ChangeServiceConfigW"),
        ),
        (
            crate::mod_hash!("bcrypt.dll"),
            crate::api_hash!("BCryptSignHash"),
        ),
    ];

    let mut suspects = 0u32;
    for (mod_h, fn_h) in targets {
        if let Some(proc_fn) = crate::api_resolver::resolve_export_by_hash(mod_h, fn_h) {
            if is_api_prologue_detoured(proc_fn as *const u8, &sys_bases) {
                suspects += 1;
            }
        }
    }
    suspects
}

#[cfg(all(windows, not(target_arch = "x86_64")))]
unsafe fn scan_prologue_hooks() -> u32 {
    0
}

#[cfg(all(windows, target_arch = "x86_64"))]
pub fn scan_registry_api_hooks() -> u32 {
    unsafe {
        let mut sys_bases = collect_trusted_sys_module_bases();
        if let Some(pp) =
            crate::api_resolver::find_module_base_by_hash(crate::mod_hash!("powrprof.dll"))
        {
            sys_bases.push(pp);
        }

        let targets: [(u64, u64); 8] = [
            (
                crate::mod_hash!("kernelbase.dll"),
                crate::api_hash!("RegSetValueExW"),
            ),
            (
                crate::mod_hash!("kernelbase.dll"),
                crate::api_hash!("RegCreateKeyExW"),
            ),
            (
                crate::mod_hash!("kernelbase.dll"),
                crate::api_hash!("RegDeleteValueW"),
            ),
            (
                crate::mod_hash!("advapi32.dll"),
                crate::api_hash!("RegSetValueExW"),
            ),
            (
                crate::mod_hash!("advapi32.dll"),
                crate::api_hash!("ChangeServiceConfigW"),
            ),
            (
                crate::mod_hash!("ntdll.dll"),
                crate::api_hash!("NtSetValueKey"),
            ),
            (
                crate::mod_hash!("ntdll.dll"),
                crate::api_hash!("NtCreateKey"),
            ),
            (
                crate::mod_hash!("powrprof.dll"),
                crate::api_hash!("PowerWriteACValueIndex"),
            ),
        ];
        let mut suspects = 0u32;
        for (mod_h, fn_h) in targets {
            if let Some(proc_fn) = crate::api_resolver::resolve_export_by_hash(mod_h, fn_h) {
                if is_api_prologue_detoured(proc_fn as *const u8, &sys_bases) {
                    suspects += 1;
                }
            }
        }
        suspects
    }
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
pub fn scan_registry_api_hooks() -> u32 {
    0
}

#[cfg(not(windows))]
pub fn capture_live_pe_integrity() -> Result<PeIntegritySnapshot, IntegrityError> {
    Ok(PeIntegritySnapshot {
        text_blake3: *blake3::hash(b"non-windows-dev-text").as_bytes(),
        text_size: 0,
        rdata_blake3: *blake3::hash(b"non-windows-dev-rdata").as_bytes(),
        rdata_size: 0,
        inline_hook_suspects: 0,
        ntdll_hook_suspects: 0,
        iat_hook_suspects: 0,
        ntdll_antidebug_hook_suspects: 0,
        pe_structural_blake3: [0u8; 32],
        text_slack_tampered: false,
        cfg_pointer_tampered: false,
    })
}

fn decode_trailer_slice(tail: &[u8], expected_magic: &[u8; 8]) -> Option<SignedIntegrityTrailer> {
    if tail.len() < TRAILER_WIRE_LEN || &tail[0..8] != expected_magic {
        return None;
    }
    let mut expected_text_blake3 = [0u8; 32];
    expected_text_blake3.copy_from_slice(&tail[8..40]);
    let text_size = u32::from_le_bytes(tail[40..44].try_into().ok()?);

    let mut expected_rdata_blake3 = [0u8; 32];
    expected_rdata_blake3.copy_from_slice(&tail[44..76]);
    let rdata_size = u32::from_le_bytes(tail[76..80].try_into().ok()?);
    let build_flags = u32::from_le_bytes(tail[80..84].try_into().ok()?);

    let mut ed25519_sig = [0u8; 64];
    ed25519_sig.copy_from_slice(&tail[84..148]);

    Some(SignedIntegrityTrailer {
        magic: *expected_magic,
        expected_text_blake3,
        text_size,
        expected_rdata_blake3,
        rdata_size,
        build_flags,
        ed25519_sig,
    })
}

#[kiwi_obf_macro::kiwi_obf]
pub fn parse_embedded_trailer(data: &[u8]) -> Option<(SignedIntegrityTrailer, usize)> {
    if data.len() < TRAILER_WIRE_LEN {
        return None;
    }
    let magic = crate::obf_bytes!(crate::shield_gen::SHIELD_TRAILER_MAGIC);

    let try_decode_at = |start: usize| -> Option<SignedIntegrityTrailer> {
        if start + TRAILER_WIRE_LEN > data.len() {
            return None;
        }
        decode_trailer_slice(&data[start..start + TRAILER_WIRE_LEN], &magic)
    };

    if data.len() >= 0x100 && data[0] == b'M' && data[1] == b'Z' {
        if let Ok(lf_bytes) = data[0x3C..0x40].try_into() {
            let e_lfanew = u32::from_le_bytes(lf_bytes) as usize;
            if e_lfanew.saturating_add(24 + 120) <= data.len()
                && &data[e_lfanew..e_lfanew + 4] == b"PE\0\0"
            {
                let opt_off = e_lfanew + 24;
                let opt_magic =
                    u16::from_le_bytes(data[opt_off..opt_off + 2].try_into().unwrap_or([0; 2]));
                let dd_off = opt_off + if opt_magic == 0x20B { 112 } else { 96 };
                let num_dd = if dd_off >= 4 && dd_off <= data.len() {
                    u32::from_le_bytes(data[dd_off - 4..dd_off].try_into().unwrap_or([0; 4]))
                        as usize
                } else {
                    0
                };
                if num_dd > 4 && dd_off + 5 * 8 <= data.len() {
                    let sec_file_off = u32::from_le_bytes(
                        data[dd_off + 4 * 8..dd_off + 4 * 8 + 4]
                            .try_into()
                            .unwrap_or([0; 4]),
                    ) as usize;
                    let sec_size = u32::from_le_bytes(
                        data[dd_off + 4 * 8 + 4..dd_off + 4 * 8 + 8]
                            .try_into()
                            .unwrap_or([0; 4]),
                    ) as usize;
                    if sec_file_off >= TRAILER_WIRE_LEN
                        && sec_size > 0
                        && sec_file_off <= data.len()
                    {
                        for pad in 0..=8usize {
                            if sec_file_off >= TRAILER_WIRE_LEN + pad {
                                let cand = sec_file_off - pad - TRAILER_WIRE_LEN;
                                if let Some(tr) = try_decode_at(cand) {
                                    return Some((tr, cand));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let eof_start = data.len() - TRAILER_WIRE_LEN;
    try_decode_at(eof_start).map(|tr| (tr, eof_start))
}

#[kiwi_obf_macro::kiwi_obf]
pub fn read_embedded_trailer() -> Option<SignedIntegrityTrailer> {
    use std::io::{Read, Seek, SeekFrom};

    let exe = crate::api_resolver::own_module_path()?;
    let mut f = std::fs::File::open(exe).ok()?;
    let file_len = f.metadata().ok()?.len() as usize;
    if file_len < TRAILER_WIRE_LEN {
        return None;
    }

    let magic = crate::obf_bytes!(crate::shield_gen::SHIELD_TRAILER_MAGIC);
    let hdr_len = file_len.min(4096);
    let mut hdr = vec![0u8; hdr_len];
    f.read_exact(&mut hdr).ok()?;

    if hdr.len() >= 0x100 && hdr[0] == b'M' && hdr[1] == b'Z' {
        let e_lfanew = u32::from_le_bytes(hdr[0x3C..0x40].try_into().ok()?) as usize;
        if e_lfanew.saturating_add(24 + 120) <= hdr.len()
            && &hdr[e_lfanew..e_lfanew + 4] == b"PE\0\0"
        {
            let opt_off = e_lfanew + 24;
            let opt_magic = u16::from_le_bytes(hdr[opt_off..opt_off + 2].try_into().ok()?);
            let dd_off = opt_off + if opt_magic == 0x20B { 112 } else { 96 };
            let num_dd = if dd_off >= 4 && dd_off <= hdr.len() {
                u32::from_le_bytes(hdr[dd_off - 4..dd_off].try_into().unwrap_or([0; 4])) as usize
            } else {
                0
            };
            if num_dd > 4 && dd_off + 5 * 8 <= hdr.len() {
                let sec_file_off =
                    u32::from_le_bytes(hdr[dd_off + 32..dd_off + 36].try_into().ok()?) as usize;
                let sec_size =
                    u32::from_le_bytes(hdr[dd_off + 36..dd_off + 40].try_into().ok()?) as usize;
                if sec_file_off >= TRAILER_WIRE_LEN && sec_size > 0 && sec_file_off <= file_len {
                    let win_start = sec_file_off.saturating_sub(TRAILER_WIRE_LEN + 8);
                    let win_len = sec_file_off - win_start;
                    let mut win = vec![0u8; win_len];
                    if f.seek(SeekFrom::Start(win_start as u64)).is_ok()
                        && f.read_exact(&mut win).is_ok()
                    {
                        for pad in 0..=8usize {
                            if win_len >= TRAILER_WIRE_LEN + pad {
                                let rel = win_len - pad - TRAILER_WIRE_LEN;
                                if let Some(tr) =
                                    decode_trailer_slice(&win[rel..rel + TRAILER_WIRE_LEN], &magic)
                                {
                                    return Some(tr);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let mut eof_buf = [0u8; TRAILER_WIRE_LEN];
    f.seek(SeekFrom::Start((file_len - TRAILER_WIRE_LEN) as u64))
        .ok()?;
    f.read_exact(&mut eof_buf).ok()?;
    decode_trailer_slice(&eof_buf, &magic)
}

fn decode_trailer_v2_slice(
    tail: &[u8],
    expected_magic: &[u8; 8],
) -> Option<SignedIntegrityTrailerV2> {
    if tail.len() < TRAILER_V2_WIRE_LEN || &tail[0..8] != expected_magic {
        return None;
    }
    let mut expected_text_blake3 = [0u8; 32];
    expected_text_blake3.copy_from_slice(&tail[8..40]);
    let text_size = u32::from_le_bytes(tail[40..44].try_into().ok()?);

    let mut expected_rdata_blake3 = [0u8; 32];
    expected_rdata_blake3.copy_from_slice(&tail[44..76]);
    let rdata_size = u32::from_le_bytes(tail[76..80].try_into().ok()?);

    let mut expected_structural_blake3 = [0u8; 32];
    expected_structural_blake3.copy_from_slice(&tail[80..112]);
    let build_flags = u32::from_le_bytes(tail[112..116].try_into().ok()?);

    let mut ed25519_sig = [0u8; 64];
    ed25519_sig.copy_from_slice(&tail[116..180]);

    Some(SignedIntegrityTrailerV2 {
        magic: *expected_magic,
        expected_text_blake3,
        text_size,
        expected_rdata_blake3,
        rdata_size,
        expected_structural_blake3,
        build_flags,
        ed25519_sig,
    })
}

pub fn parse_embedded_trailer_v2(data: &[u8]) -> Option<(SignedIntegrityTrailerV2, usize)> {
    if data.len() < TRAILER_V2_WIRE_LEN {
        return None;
    }
    let magic = crate::obf_bytes!(crate::shield_gen::SHIELD_TRAILER_V2_MAGIC);
    let try_decode_at = |start: usize| -> Option<SignedIntegrityTrailerV2> {
        if start + TRAILER_V2_WIRE_LEN > data.len() {
            return None;
        }
        decode_trailer_v2_slice(&data[start..start + TRAILER_V2_WIRE_LEN], &magic)
    };

    if data.len() >= 0x100 && data[0] == b'M' && data[1] == b'Z' {
        if let Ok(lf_bytes) = data[0x3C..0x40].try_into() {
            let e_lfanew = u32::from_le_bytes(lf_bytes) as usize;
            if e_lfanew.saturating_add(24 + 120) <= data.len()
                && &data[e_lfanew..e_lfanew + 4] == b"PE\0\0"
            {
                let opt_off = e_lfanew + 24;
                let opt_magic =
                    u16::from_le_bytes(data[opt_off..opt_off + 2].try_into().unwrap_or([0; 2]));
                let dd_off = opt_off + if opt_magic == 0x20B { 112 } else { 96 };
                let num_dd = if dd_off >= 4 && dd_off <= data.len() {
                    u32::from_le_bytes(data[dd_off - 4..dd_off].try_into().unwrap_or([0; 4]))
                        as usize
                } else {
                    0
                };
                if num_dd > 4 && dd_off + 5 * 8 <= data.len() {
                    let sec_file_off = u32::from_le_bytes(
                        data[dd_off + 32..dd_off + 36].try_into().unwrap_or([0; 4]),
                    ) as usize;
                    let sec_size = u32::from_le_bytes(
                        data[dd_off + 36..dd_off + 40].try_into().unwrap_or([0; 4]),
                    ) as usize;
                    if sec_file_off >= TRAILER_V2_WIRE_LEN
                        && sec_size > 0
                        && sec_file_off <= data.len()
                    {
                        for pad in 0..=8usize {
                            if sec_file_off >= TRAILER_V2_WIRE_LEN + pad {
                                let cand = sec_file_off - pad - TRAILER_V2_WIRE_LEN;
                                if let Some(tr) = try_decode_at(cand) {
                                    return Some((tr, cand));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let eof_start = data.len() - TRAILER_V2_WIRE_LEN;
    try_decode_at(eof_start).map(|tr| (tr, eof_start))
}

pub fn read_embedded_trailer_v2() -> Option<SignedIntegrityTrailerV2> {
    use std::io::{Read, Seek, SeekFrom};

    let exe = crate::api_resolver::own_module_path()?;
    let mut f = std::fs::File::open(exe).ok()?;
    let file_len = f.metadata().ok()?.len() as usize;
    if file_len < TRAILER_V2_WIRE_LEN {
        return None;
    }

    let magic = crate::obf_bytes!(crate::shield_gen::SHIELD_TRAILER_V2_MAGIC);
    let hdr_len = file_len.min(4096);
    let mut hdr = vec![0u8; hdr_len];
    f.read_exact(&mut hdr).ok()?;

    if hdr.len() >= 0x100 && hdr[0] == b'M' && hdr[1] == b'Z' {
        let e_lfanew = u32::from_le_bytes(hdr[0x3C..0x40].try_into().ok()?) as usize;
        if e_lfanew.saturating_add(24 + 120) <= hdr.len()
            && &hdr[e_lfanew..e_lfanew + 4] == b"PE\0\0"
        {
            let opt_off = e_lfanew + 24;
            let opt_magic = u16::from_le_bytes(hdr[opt_off..opt_off + 2].try_into().ok()?);
            let dd_off = opt_off + if opt_magic == 0x20B { 112 } else { 96 };
            let num_dd = if dd_off >= 4 && dd_off <= hdr.len() {
                u32::from_le_bytes(hdr[dd_off - 4..dd_off].try_into().unwrap_or([0; 4])) as usize
            } else {
                0
            };
            if num_dd > 4 && dd_off + 5 * 8 <= hdr.len() {
                let sec_file_off =
                    u32::from_le_bytes(hdr[dd_off + 32..dd_off + 36].try_into().ok()?) as usize;
                let sec_size =
                    u32::from_le_bytes(hdr[dd_off + 36..dd_off + 40].try_into().ok()?) as usize;
                if sec_file_off >= TRAILER_V2_WIRE_LEN && sec_size > 0 && sec_file_off <= file_len {
                    let win_start = sec_file_off.saturating_sub(TRAILER_V2_WIRE_LEN + 8);
                    let win_len = sec_file_off - win_start;
                    let mut win = vec![0u8; win_len];
                    if f.seek(SeekFrom::Start(win_start as u64)).is_ok()
                        && f.read_exact(&mut win).is_ok()
                    {
                        for pad in 0..=8usize {
                            if win_len >= TRAILER_V2_WIRE_LEN + pad {
                                let rel = win_len - pad - TRAILER_V2_WIRE_LEN;
                                if let Some(tr) = decode_trailer_v2_slice(
                                    &win[rel..rel + TRAILER_V2_WIRE_LEN],
                                    &magic,
                                ) {
                                    return Some(tr);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let mut eof_buf = [0u8; TRAILER_V2_WIRE_LEN];
    f.seek(SeekFrom::Start((file_len - TRAILER_V2_WIRE_LEN) as u64))
        .ok()?;
    f.read_exact(&mut eof_buf).ok()?;
    decode_trailer_v2_slice(&eof_buf, &magic)
}

fn decode_trailer_v3_slice(
    tail: &[u8],
    expected_magic: &[u8; 8],
) -> Option<SignedIntegrityCommitment> {
    if tail.len() < TRAILER_V3_WIRE_LEN || &tail[0..8] != expected_magic {
        return None;
    }
    let mut commitment_salt = [0u8; 32];
    commitment_salt.copy_from_slice(&tail[8..40]);
    let mut integrity_commitment = [0u8; 32];
    integrity_commitment.copy_from_slice(&tail[40..72]);
    let text_size = u32::from_le_bytes(tail[72..76].try_into().ok()?);
    let rdata_size = u32::from_le_bytes(tail[76..80].try_into().ok()?);
    let build_flags = u32::from_le_bytes(tail[80..84].try_into().ok()?);
    let mut ed25519_sig = [0u8; 64];
    ed25519_sig.copy_from_slice(&tail[84..148]);

    Some(SignedIntegrityCommitment {
        magic: *expected_magic,
        commitment_salt,
        integrity_commitment,
        text_size,
        rdata_size,
        build_flags,
        ed25519_sig,
    })
}

pub fn parse_embedded_trailer_v3(data: &[u8]) -> Option<(SignedIntegrityCommitment, usize)> {
    if data.len() < TRAILER_V3_WIRE_LEN {
        return None;
    }
    let magic = crate::obf_bytes!(crate::shield_gen::SHIELD_TRAILER_V3_MAGIC);
    let try_decode_at = |start: usize| -> Option<SignedIntegrityCommitment> {
        if start + TRAILER_V3_WIRE_LEN > data.len() {
            return None;
        }
        decode_trailer_v3_slice(&data[start..start + TRAILER_V3_WIRE_LEN], &magic)
    };

    if data.len() >= 0x100 && data[0] == b'M' && data[1] == b'Z' {
        if let Ok(lf_bytes) = data[0x3C..0x40].try_into() {
            let e_lfanew = u32::from_le_bytes(lf_bytes) as usize;
            if e_lfanew.saturating_add(24 + 120) <= data.len()
                && &data[e_lfanew..e_lfanew + 4] == b"PE\0\0"
            {
                let opt_off = e_lfanew + 24;
                let opt_magic =
                    u16::from_le_bytes(data[opt_off..opt_off + 2].try_into().unwrap_or([0; 2]));
                let dd_off = opt_off + if opt_magic == 0x20B { 112 } else { 96 };
                let num_dd = if dd_off >= 4 && dd_off <= data.len() {
                    u32::from_le_bytes(data[dd_off - 4..dd_off].try_into().unwrap_or([0; 4]))
                        as usize
                } else {
                    0
                };
                if num_dd > 4 && dd_off + 5 * 8 <= data.len() {
                    let sec_file_off = u32::from_le_bytes(
                        data[dd_off + 32..dd_off + 36].try_into().unwrap_or([0; 4]),
                    ) as usize;
                    let sec_size = u32::from_le_bytes(
                        data[dd_off + 36..dd_off + 40].try_into().unwrap_or([0; 4]),
                    ) as usize;
                    if sec_file_off >= TRAILER_V3_WIRE_LEN
                        && sec_size > 0
                        && sec_file_off <= data.len()
                    {
                        for pad in 0..=8usize {
                            if sec_file_off >= TRAILER_V3_WIRE_LEN + pad {
                                let cand = sec_file_off - pad - TRAILER_V3_WIRE_LEN;
                                if let Some(tr) = try_decode_at(cand) {
                                    return Some((tr, cand));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let eof_start = data.len() - TRAILER_V3_WIRE_LEN;
    try_decode_at(eof_start).map(|tr| (tr, eof_start))
}

pub fn read_embedded_trailer_v3() -> Option<SignedIntegrityCommitment> {
    use std::io::{Read, Seek, SeekFrom};

    let exe = crate::api_resolver::own_module_path()?;
    let mut f = std::fs::File::open(exe).ok()?;
    let file_len = f.metadata().ok()?.len() as usize;
    if file_len < TRAILER_V3_WIRE_LEN {
        return None;
    }

    let magic = crate::obf_bytes!(crate::shield_gen::SHIELD_TRAILER_V3_MAGIC);
    let hdr_len = file_len.min(4096);
    let mut hdr = vec![0u8; hdr_len];
    f.read_exact(&mut hdr).ok()?;

    if hdr.len() >= 0x100 && hdr[0] == b'M' && hdr[1] == b'Z' {
        let e_lfanew = u32::from_le_bytes(hdr[0x3C..0x40].try_into().ok()?) as usize;
        if e_lfanew.saturating_add(24 + 120) <= hdr.len()
            && &hdr[e_lfanew..e_lfanew + 4] == b"PE\0\0"
        {
            let opt_off = e_lfanew + 24;
            let opt_magic = u16::from_le_bytes(hdr[opt_off..opt_off + 2].try_into().ok()?);
            let dd_off = opt_off + if opt_magic == 0x20B { 112 } else { 96 };
            let num_dd = if dd_off >= 4 && dd_off <= hdr.len() {
                u32::from_le_bytes(hdr[dd_off - 4..dd_off].try_into().unwrap_or([0; 4])) as usize
            } else {
                0
            };
            if num_dd > 4 && dd_off + 5 * 8 <= hdr.len() {
                let sec_file_off =
                    u32::from_le_bytes(hdr[dd_off + 32..dd_off + 36].try_into().ok()?) as usize;
                let sec_size =
                    u32::from_le_bytes(hdr[dd_off + 36..dd_off + 40].try_into().ok()?) as usize;
                if sec_file_off >= TRAILER_V3_WIRE_LEN && sec_size > 0 && sec_file_off <= file_len {
                    let win_start = sec_file_off.saturating_sub(TRAILER_V3_WIRE_LEN + 8);
                    let win_len = sec_file_off - win_start;
                    let mut win = vec![0u8; win_len];
                    if f.seek(SeekFrom::Start(win_start as u64)).is_ok()
                        && f.read_exact(&mut win).is_ok()
                    {
                        for pad in 0..=8usize {
                            if win_len >= TRAILER_V3_WIRE_LEN + pad {
                                let rel = win_len - pad - TRAILER_V3_WIRE_LEN;
                                if let Some(tr) = decode_trailer_v3_slice(
                                    &win[rel..rel + TRAILER_V3_WIRE_LEN],
                                    &magic,
                                ) {
                                    return Some(tr);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let mut eof_buf = [0u8; TRAILER_V3_WIRE_LEN];
    f.seek(SeekFrom::Start((file_len - TRAILER_V3_WIRE_LEN) as u64))
        .ok()?;
    f.read_exact(&mut eof_buf).ok()?;
    decode_trailer_v3_slice(&eof_buf, &magic)
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn normalized_live_and_disk_text_rdata_and_structural_hashes_match_bit_for_bit() {
        let exe_path = std::env::current_exe().expect("current_exe");
        let disk_bytes = std::fs::read(&exe_path).expect("read current_exe");
        let disk = hash_pe_sections_from_bytes(&disk_bytes).expect("disk PE hashes");
        let live = capture_live_pe_integrity().expect("live PE hashes");

        assert_eq!(live.text_size, disk.text_size);
        assert_eq!(live.text_blake3, disk.text_blake3);
        assert_eq!(live.rdata_size, disk.rdata_size);
        assert_eq!(live.rdata_blake3, disk.rdata_blake3);
        assert_eq!(live.pe_structural_blake3, disk.pe_structural_blake3);
        assert!(!disk.has_rwx_section);
        assert!(!live.text_slack_tampered);
        assert!(!live.cfg_pointer_tampered);
        assert_eq!(live.ntdll_antidebug_hook_suspects, 0);
    }

    #[test]
    fn trailer_parses_cleanly_even_with_authenticode_pkcs7_appended() {
        let exe_path = std::env::current_exe().expect("current_exe");
        let mut pe = std::fs::read(&exe_path).expect("read current_exe");
        let e_lfanew = u32::from_le_bytes(pe[0x3C..0x40].try_into().unwrap()) as usize;
        let opt_off = e_lfanew + 24;
        let dd_off = opt_off + 112;

        pe[dd_off + 32..dd_off + 40].fill(0);

        let trailer = SignedIntegrityTrailer {
            magic: *TRAILER_MAGIC,
            expected_text_blake3: [0x11; 32],
            text_size: 4096,
            expected_rdata_blake3: [0x22; 32],
            rdata_size: 8192,
            build_flags: 0x0F,
            ed25519_sig: [0x33; 64],
        };
        let payload = trailer.canonical_payload();
        let trailer_pos = pe.len();
        pe.extend_from_slice(&payload);
        pe.extend_from_slice(&trailer.ed25519_sig);

        let (parsed_unsigned, pos_u) = parse_embedded_trailer(&pe).expect("unsigned trailer");
        assert_eq!(pos_u, trailer_pos);
        assert_eq!(parsed_unsigned.expected_rdata_blake3, [0x22; 32]);

        pe.extend_from_slice(&[0u8; 4]);
        let cert_off = pe.len() as u32;
        let fake_pkcs7 = vec![0x30u8; 512];
        let cert_len = fake_pkcs7.len() as u32;
        pe.extend_from_slice(&fake_pkcs7);
        pe[dd_off + 32..dd_off + 36].copy_from_slice(&cert_off.to_le_bytes());
        pe[dd_off + 36..dd_off + 40].copy_from_slice(&cert_len.to_le_bytes());

        let (parsed_signed, pos_s) =
            parse_embedded_trailer(&pe).expect("authenticode-signed trailer");
        assert_eq!(pos_s, trailer_pos);
        assert_eq!(parsed_signed.expected_text_blake3, [0x11; 32]);
        assert_eq!(parsed_signed.expected_rdata_blake3, [0x22; 32]);
        assert_eq!(parsed_signed.ed25519_sig, [0x33; 64]);
    }
}
