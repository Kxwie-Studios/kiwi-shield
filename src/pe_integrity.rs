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
}

#[derive(Debug, Clone, Copy)]
pub struct PeDiskSectionHashes {
    pub text_rva: u32,
    pub text_size: u32,
    pub text_blake3: [u8; 32],
    pub rdata_rva: u32,
    pub rdata_size: u32,
    pub rdata_blake3: [u8; 32],
}

pub const TRAILER_MAGIC: &[u8; 8] = &crate::shield_gen::SHIELD_TRAILER_MAGIC;
pub const TRAILER_WIRE_LEN: usize = 8 + 32 + 4 + 32 + 4 + 4 + 64;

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
}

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
    let preferred_base = if is_pe32_plus {
        u64::from_le_bytes(pe[opt_off + 24..opt_off + 32].try_into().unwrap())
    } else {
        u32::from_le_bytes(pe[opt_off + 28..opt_off + 32].try_into().unwrap()) as u64
    };
    let dd_off = opt_off + if is_pe32_plus { 112 } else { 96 };
    let num_dd = u32::from_le_bytes(pe[dd_off - 4..dd_off].try_into().unwrap()) as usize;

    let read_dd = |idx: usize| -> (u32, u32) {
        if idx < num_dd && dd_off + (idx + 1) * 8 <= pe.len() {
            let rva = u32::from_le_bytes(pe[dd_off + idx * 8..dd_off + idx * 8 + 4].try_into().unwrap());
            let sz = u32::from_le_bytes(pe[dd_off + idx * 8 + 4..dd_off + idx * 8 + 8].try_into().unwrap());
            (rva, sz)
        } else {
            (0, 0)
        }
    };

    let (imp_rva, imp_size) = read_dd(1);
    let (reloc_rva, reloc_size) = read_dd(5);
    let (lc_rva, lc_size) = read_dd(10);
    let (iat_rva, iat_size) = read_dd(12);

    let mut sections = Vec::with_capacity(num_sections);
    for i in 0..num_sections {
        let s = sec_table_off.saturating_add(i * 40);
        if s + 40 > pe.len() {
            break;
        }
        let mut name = [0u8; 8];
        name.copy_from_slice(&pe[s..s + 8]);
        sections.push(SectionRec {
            name,
            vsize: u32::from_le_bytes(pe[s + 8..s + 12].try_into().unwrap()),
            rva: u32::from_le_bytes(pe[s + 12..s + 16].try_into().unwrap()),
            raw_size: u32::from_le_bytes(pe[s + 16..s + 20].try_into().unwrap()),
            raw_ptr: u32::from_le_bytes(pe[s + 20..s + 24].try_into().unwrap()),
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
                        while ft_off + (count as usize + 1) * 8 <= pe.len() && count < 4096 {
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
    if is_pe32_plus && lc_rva != 0 && lc_size >= 128 {
        if let Some(lc_off) = rva_to_file_off(&sections, lc_rva) {
            for field_off in [112usize, 120usize] {
                if lc_off + field_off + 8 <= pe.len() {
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

    for s in &sections {
        let is_text = s.name.starts_with(b".text\0") || &s.name == b".text\0\0\0";
        let is_rdata = s.name.starts_with(b".rdata\0") || &s.name == b".rdata\0\0";
        if !is_text && !is_rdata {
            continue;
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

    let (text_rva, text_size, text_blake3) = text_info.ok_or(IntegrityError::MissingTextSection)?;
    let (rdata_rva, rdata_size, rdata_blake3) = rdata_info.unwrap_or((0, 0, [0u8; 32]));
    Ok(PeDiskSectionHashes {
        text_rva,
        text_size,
        text_blake3,
        rdata_rva,
        rdata_size,
        rdata_blake3,
    })
}

#[cfg(windows)]
pub fn capture_live_pe_integrity() -> Result<PeIntegritySnapshot, IntegrityError> {
    use windows::core::PCWSTR;
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::System::Memory::{
        VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_NOACCESS,
    };

    unsafe {
        let hmod =
            GetModuleHandleW(PCWSTR::null()).map_err(|_| IntegrityError::MissingModuleBase)?;
        let base = hmod.0 as *const u8;
        if base.is_null() {
            return Err(IntegrityError::MissingModuleBase);
        }
        if *base != b'M' || *base.add(1) != b'Z' {
            return Err(IntegrityError::InvalidPeHeader);
        }

        let e_lfanew = u32::from_le_bytes(*(base.add(0x3C) as *const [u8; 4])) as usize;
        if e_lfanew > 0x10_0000 {
            return Err(IntegrityError::InvalidPeHeader);
        }
        let nt = base.add(e_lfanew);
        if *nt != b'P' || *nt.add(1) != b'E' || *nt.add(2) != 0 || *nt.add(3) != 0 {
            return Err(IntegrityError::InvalidPeHeader);
        }

        let num_sections = u16::from_le_bytes(*(nt.add(6) as *const [u8; 2])) as usize;
        let opt_hdr_size = u16::from_le_bytes(*(nt.add(20) as *const [u8; 2])) as usize;
        let opt = nt.add(24);
        let magic = u16::from_le_bytes(*(opt as *const [u8; 2]));
        let is_pe32_plus = magic == 0x20B;
        let size_of_image = u32::from_le_bytes(*(opt.add(56) as *const [u8; 4])) as usize;
        let live_base = base as usize as u64;

        let dd_base = opt.add(if is_pe32_plus { 112 } else { 96 });
        let num_dd = u32::from_le_bytes(*(dd_base.sub(4) as *const [u8; 4])) as usize;
        let read_dd = |idx: usize| -> (u32, u32) {
            if idx < num_dd {
                let rva = u32::from_le_bytes(*(dd_base.add(idx * 8) as *const [u8; 4]));
                let sz = u32::from_le_bytes(*(dd_base.add(idx * 8 + 4) as *const [u8; 4]));
                (rva, sz)
            } else {
                (0, 0)
            }
        };

        let (imp_rva, imp_size) = read_dd(1);
        let (reloc_rva, reloc_size) = read_dd(5);
        let (lc_rva, lc_size) = read_dd(10);
        let (iat_rva, iat_size) = read_dd(12);

        let reloc_slice: &[u8] = if reloc_rva != 0 && reloc_size >= 8 {
            let mut mbi = MEMORY_BASIC_INFORMATION::default();
            let q = VirtualQuery(
                Some(base.add(reloc_rva as usize).cast()),
                &mut mbi,
                core::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            );
            if q > 0 && mbi.State == MEM_COMMIT && mbi.Protect != PAGE_NOACCESS {
                core::slice::from_raw_parts(base.add(reloc_rva as usize), reloc_size as usize)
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
            let max_descs = (imp_size as usize / 20).min(256);
            for d in 0..max_descs {
                let desc = base.add(imp_rva as usize + d * 20);
                let name_rva = u32::from_le_bytes(*(desc.add(12) as *const [u8; 4]));
                let ft_rva = u32::from_le_bytes(*(desc.add(16) as *const [u8; 4]));
                if name_rva == 0 && ft_rva == 0 {
                    break;
                }
                if ft_rva != 0 {
                    let thunk_ptr = base.add(ft_rva as usize) as *const u64;
                    let mut count = 0u32;
                    while count < 4096 && *thunk_ptr.add(count as usize) != 0 {
                        count += 1;
                    }
                    if count > 0 {
                        zero_ranges.push((ft_rva, count * 8));
                    }
                }
            }
        }
        if is_pe32_plus && lc_rva != 0 && lc_size >= 128 {
            let lc_ptr = base.add(lc_rva as usize);
            for field_off in [112usize, 120usize] {
                let va = u64::from_le_bytes(*(lc_ptr.add(field_off) as *const [u8; 8]));
                if va > live_base && va - live_base <= u32::MAX as u64 {
                    zero_ranges.push(((va - live_base) as u32, 8));
                }
            }
        }

        let sec_table = nt.add(24 + opt_hdr_size);
        let mut text_res: Option<([u8; 32], u32)> = None;
        let mut rdata_res: Option<([u8; 32], u32)> = None;

        for i in 0..num_sections {
            let sec = sec_table.add(i * 40);
            let name = core::slice::from_raw_parts(sec, 8);
            let is_text = name.starts_with(b".text\0") || name == b".text\0\0\0";
            let is_rdata = name.starts_with(b".rdata\0") || name == b".rdata\0\0";
            if !is_text && !is_rdata {
                continue;
            }
            let virtual_size = u32::from_le_bytes(*(sec.add(8) as *const [u8; 4]));
            let virtual_addr = u32::from_le_bytes(*(sec.add(12) as *const [u8; 4]));
            let raw_size = u32::from_le_bytes(*(sec.add(16) as *const [u8; 4]));
            let hash_len = virtual_size.min(raw_size) as usize;
            if (virtual_addr as usize).saturating_add(hash_len) > size_of_image {
                return Err(IntegrityError::InvalidPeHeader);
            }
            let live_slice =
                core::slice::from_raw_parts(base.add(virtual_addr as usize), hash_len);

            let mut buf = live_slice.to_vec();
            apply_reloc_undo(&mut buf, virtual_addr, reloc_slice, live_base);
            for &(zrva, zsz) in &zero_ranges {
                zero_rva_range(&mut buf, virtual_addr, zrva, zsz);
            }
            let digest = *blake3::hash(&buf).as_bytes();
            if is_text {
                text_res = Some((digest, hash_len as u32));
            } else {
                rdata_res = Some((digest, hash_len as u32));
            }
        }

        let (text_blake3, text_size) = text_res.ok_or(IntegrityError::MissingTextSection)?;
        let (rdata_blake3, rdata_size) = rdata_res.unwrap_or(([0u8; 32], 0));
        let suspects = scan_prologue_hooks();
        let ntdll_suspects = verify_ntdll_syscall_stubs();
        let iat_suspects = verify_iat_integrity(base, nt);

        Ok(PeIntegritySnapshot {
            text_blake3,
            text_size,
            rdata_blake3,
            rdata_size,
            inline_hook_suspects: suspects,
            ntdll_hook_suspects: ntdll_suspects,
            iat_hook_suspects: iat_suspects,
        })
    }
}

#[cfg(windows)]
unsafe fn verify_iat_integrity(base: *const u8, nt: *const u8) -> u32 {
    use windows::Win32::System::Memory::{
        VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_IMAGE, PAGE_EXECUTE_READWRITE, PAGE_READWRITE,
    };

    let opt_magic = u16::from_le_bytes(*(nt.add(24) as *const [u8; 2]));
    if opt_magic != 0x20B {
        return 0;
    }
    let import_dir_rva = u32::from_le_bytes(*(nt.add(24 + 112 + 8) as *const [u8; 4])) as usize;
    let import_dir_size = u32::from_le_bytes(*(nt.add(24 + 112 + 12) as *const [u8; 4])) as usize;
    if import_dir_rva == 0 || import_dir_size < 20 {
        return 0;
    }

    let mut suspects = 0u32;
    let mut desc_off = 0usize;
    let max_descs = (import_dir_size / 20).min(128);
    for _ in 0..max_descs {
        let desc = base.add(import_dir_rva + desc_off);
        let name_rva = u32::from_le_bytes(*(desc.add(12) as *const [u8; 4])) as usize;
        let first_thunk_rva = u32::from_le_bytes(*(desc.add(16) as *const [u8; 4])) as usize;
        if name_rva == 0 && first_thunk_rva == 0 {
            break;
        }
        desc_off += 20;
        if first_thunk_rva == 0 {
            continue;
        }

        let thunk_ptr = base.add(first_thunk_rva) as *const usize;
        for j in 0..512usize {
            let fn_addr = *thunk_ptr.add(j);
            if fn_addr == 0 {
                break;
            }
            let mut mbi = MEMORY_BASIC_INFORMATION::default();
            let sz = VirtualQuery(
                Some(fn_addr as *const core::ffi::c_void),
                &mut mbi,
                core::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            );
            if sz == 0
                || mbi.Type != MEM_IMAGE
                || mbi.Protect == PAGE_EXECUTE_READWRITE
                || mbi.Protect == PAGE_READWRITE
            {
                suspects = suspects.saturating_add(1);
            }
        }
    }
    suspects
}

#[cfg(windows)]
static CACHED_NTDLL_STUBS: std::sync::OnceLock<Vec<(usize, [u8; 12])>> = std::sync::OnceLock::new();

#[cfg(windows)]
fn load_clean_ntdll_stubs_once() -> &'static [(usize, [u8; 12])] {
    CACHED_NTDLL_STUBS.get_or_init(|| {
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
        let target_hashes: [u64; 15] = [
            crate::api_hash!("NtQueryInformationProcess"),
            crate::api_hash!("NtSetInformationThread"),
            crate::api_hash!("NtGetContextThread"),
            crate::api_hash!("NtQueryVirtualMemory"),
            crate::api_hash!("NtClose"),
            crate::api_hash!("NtProtectVirtualMemory"),
            crate::api_hash!("NtQuerySystemInformation"),
            crate::api_hash!("NtAllocateVirtualMemory"),
            crate::api_hash!("NtReadVirtualMemory"),
            crate::api_hash!("NtWriteVirtualMemory"),
            crate::api_hash!("NtCreateKey"),
            crate::api_hash!("NtOpenKey"),
            crate::api_hash!("NtOpenKeyEx"),
            crate::api_hash!("NtSetValueKey"),
            crate::api_hash!("NtDeleteValueKey"),
        ];

        let mut pairs = Vec::with_capacity(target_hashes.len());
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
            if !target_hashes.contains(&sym_hash) {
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
            if fn_disk_off + 12 > disk.len() {
                continue;
            }
            let mut stub = [0u8; 12];
            stub.copy_from_slice(&disk[fn_disk_off..fn_disk_off + 12]);
            let live_opt = unsafe {
                crate::api_resolver::resolve_export_by_hash(crate::mod_hash!("ntdll.dll"), sym_hash)
            };
            if let Some(live_ptr) = live_opt {
                pairs.push((live_ptr as usize, stub));
            }
        }
        pairs
    })
}

#[cfg(windows)]
#[kiwi_obf_macro::kiwi_obf]
pub fn verify_ntdll_syscall_stubs() -> u32 {
    let stubs = load_clean_ntdll_stubs_once();
    if stubs.is_empty() {
        return 1;
    }
    let mut mismatches = 0u32;
    for &(live_addr, ref disk_stub) in stubs {
        let mem_stub = unsafe { core::slice::from_raw_parts(live_addr as *const u8, 12) };
        if mem_stub != disk_stub {
            mismatches += 1;
        }
    }
    mismatches
}

#[cfg(not(windows))]
pub fn verify_ntdll_syscall_stubs() -> u32 {
    0
}

#[cfg(windows)]
unsafe fn scan_prologue_hooks() -> u32 {
    let targets: [(u64, u64); 14] = [
        (crate::mod_hash!("kernel32.dll"), crate::api_hash!("IsDebuggerPresent")),
        (crate::mod_hash!("kernel32.dll"), crate::api_hash!("CheckRemoteDebuggerPresent")),
        (crate::mod_hash!("kernel32.dll"), crate::api_hash!("VirtualProtect")),
        (crate::mod_hash!("kernel32.dll"), crate::api_hash!("GetThreadContext")),
        (crate::mod_hash!("kernel32.dll"), crate::api_hash!("CreateFileW")),
        (crate::mod_hash!("ntdll.dll"), crate::api_hash!("NtQueryInformationProcess")),
        (crate::mod_hash!("ntdll.dll"), crate::api_hash!("NtSetInformationThread")),
        (crate::mod_hash!("ntdll.dll"), crate::api_hash!("NtClose")),
        (crate::mod_hash!("advapi32.dll"), crate::api_hash!("RegSetValueExW")),
        (crate::mod_hash!("kernelbase.dll"), crate::api_hash!("RegSetValueExW")),
        (crate::mod_hash!("kernelbase.dll"), crate::api_hash!("RegCreateKeyExW")),
        (crate::mod_hash!("advapi32.dll"), crate::api_hash!("ChangeServiceConfigW")),
        (crate::mod_hash!("powrprof.dll"), crate::api_hash!("PowerWriteACValueIndex")),
        (crate::mod_hash!("bcrypt.dll"), crate::api_hash!("BCryptSignHash")),
    ];

    let mut suspects = 0u32;
    for (mod_h, fn_h) in targets {
        if let Some(proc_fn) = crate::api_resolver::resolve_export_by_hash(mod_h, fn_h) {
            let ptr = proc_fn as *const u8;
            let b0 = *ptr;
            let b1 = *ptr.add(1);
            let is_hooked = b0 == 0xCC || b0 == 0xE9 || b0 == 0xEB || (b0 == 0x48 && b1 == 0xB8);
            if is_hooked {
                suspects += 1;
            }
        }
    }
    suspects
}

#[cfg(windows)]
pub fn scan_registry_api_hooks() -> u32 {
    unsafe {
        let targets: [(u64, u64); 8] = [
            (crate::mod_hash!("kernelbase.dll"), crate::api_hash!("RegSetValueExW")),
            (crate::mod_hash!("kernelbase.dll"), crate::api_hash!("RegCreateKeyExW")),
            (crate::mod_hash!("kernelbase.dll"), crate::api_hash!("RegDeleteValueW")),
            (crate::mod_hash!("advapi32.dll"), crate::api_hash!("RegSetValueExW")),
            (crate::mod_hash!("advapi32.dll"), crate::api_hash!("ChangeServiceConfigW")),
            (crate::mod_hash!("ntdll.dll"), crate::api_hash!("NtSetValueKey")),
            (crate::mod_hash!("ntdll.dll"), crate::api_hash!("NtCreateKey")),
            (crate::mod_hash!("powrprof.dll"), crate::api_hash!("PowerWriteACValueIndex")),
        ];
        let mut suspects = 0u32;
        for (mod_h, fn_h) in targets {
            if let Some(proc_fn) = crate::api_resolver::resolve_export_by_hash(mod_h, fn_h) {
                let ptr = proc_fn as *const u8;
                let b0 = *ptr;
                let b1 = *ptr.add(1);
                let b5 = *ptr.add(5);
                let is_detour = b0 == 0xCC
                    || b0 == 0xE9
                    || b0 == 0xEB
                    || (b0 == 0x48 && b1 == 0xB8)
                    || (b0 == 0xFF && b1 == 0x25)
                    || (b0 == 0x68 && b5 == 0xC3);
                if is_detour {
                    suspects += 1;
                }
            }
        }
        suspects
    }
}

#[cfg(not(windows))]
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
        let tail = &data[start..start + TRAILER_WIRE_LEN];
        if tail[0..8] != magic[..] {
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
            magic: *magic,
            expected_text_blake3,
            text_size,
            expected_rdata_blake3,
            rdata_size,
            build_flags,
            ed25519_sig,
        })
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
                if dd_off + 5 * 8 <= data.len() {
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
    let exe = std::env::current_exe().ok()?;
    let data = std::fs::read(exe).ok()?;
    parse_embedded_trailer(&data).map(|(tr, _)| tr)
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn normalized_live_and_disk_text_and_rdata_hashes_match_bit_for_bit() {
        let exe_path = std::env::current_exe().expect("current_exe");
        let disk_bytes = std::fs::read(&exe_path).expect("read current_exe");
        let disk = hash_pe_sections_from_bytes(&disk_bytes).expect("disk PE hashes");
        let live = capture_live_pe_integrity().expect("live PE hashes");

        assert_eq!(live.text_size, disk.text_size);
        assert_eq!(live.text_blake3, disk.text_blake3);
        assert_eq!(live.rdata_size, disk.rdata_size);
        assert_eq!(live.rdata_blake3, disk.rdata_blake3);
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
