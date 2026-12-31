#[cfg(all(windows, target_arch = "x86_64"))]
mod imp {
    use core::ffi::c_void;
    use std::sync::OnceLock;
    use windows::Win32::System::SystemInformation::GetSystemDirectoryW;

    #[repr(C)]
    struct SyscallFrame {
        ssn: u32,
        _pad: u32,
        gadget: usize,
        a1: usize,
        a2: usize,
        a3: usize,
        a4: usize,
        a5: usize,
    }

    core::arch::global_asm!(
        ".globl kiwi_indirect_syscall",
        "kiwi_indirect_syscall:",
        "sub rsp, 0x38",
        "mov eax, dword ptr [rcx]",
        "mov r11, qword ptr [rcx + 8]",
        "mov r10, qword ptr [rcx + 16]",
        "mov rdx, qword ptr [rcx + 24]",
        "mov r8,  qword ptr [rcx + 32]",
        "mov r9,  qword ptr [rcx + 40]",
        "mov rcx, qword ptr [rcx + 48]",
        "mov qword ptr [rsp + 0x20], rcx",
        "mov rcx, r10",
        "call r11",
        "add rsp, 0x38",
        "ret",
    );

    extern "C" {
        fn kiwi_indirect_syscall(frame: *const SyscallFrame) -> i32;
    }

    struct ResolvedTable {
        gadget: usize,
        ssn_qip: Option<u32>,
        ssn_sit: Option<u32>,
        ssn_qit: Option<u32>,
    }

    static SYSCALL_TABLE: OnceLock<Option<ResolvedTable>> = OnceLock::new();

    fn rva_to_file_offset(pe: &[u8], rva: u32) -> Option<usize> {
        if pe.len() < 0x100 || pe[0] != b'M' || pe[1] != b'Z' {
            return None;
        }
        let e_lfanew = u32::from_le_bytes(pe[0x3C..0x40].try_into().ok()?) as usize;
        if e_lfanew + 24 > pe.len() || &pe[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
            return None;
        }
        let num_sec = u16::from_le_bytes(pe[e_lfanew + 6..e_lfanew + 8].try_into().ok()?) as usize;
        let opt_sz = u16::from_le_bytes(pe[e_lfanew + 20..e_lfanew + 22].try_into().ok()?) as usize;
        let sec_off = e_lfanew + 24 + opt_sz;
        for i in 0..num_sec {
            let off = sec_off + i * 40;
            if off + 40 > pe.len() {
                break;
            }
            let vsize = u32::from_le_bytes(pe[off + 8..off + 12].try_into().ok()?);
            let va = u32::from_le_bytes(pe[off + 12..off + 16].try_into().ok()?);
            let rsize = u32::from_le_bytes(pe[off + 16..off + 20].try_into().ok()?);
            let rptr = u32::from_le_bytes(pe[off + 20..off + 24].try_into().ok()?);
            let span = vsize.max(rsize);
            if rva >= va && rva < va.saturating_add(span) {
                let rel = (rva - va) as usize;
                if rel < rsize as usize {
                    return (rptr as usize).checked_add(rel).filter(|&p| p < pe.len());
                }
            }
        }
        None
    }

    fn extract_ssn_from_disk_pe(pe: &[u8], export_hash: u64) -> Option<u32> {
        let e_lfanew = u32::from_le_bytes(pe.get(0x3C..0x40)?.try_into().ok()?) as usize;
        let opt_off = e_lfanew + 24;
        let magic = u16::from_le_bytes(pe.get(opt_off..opt_off + 2)?.try_into().ok()?);
        if magic != 0x20B {
            return None;
        }
        let dd_off = opt_off + 112;
        let exp_rva = u32::from_le_bytes(pe.get(dd_off..dd_off + 4)?.try_into().ok()?);
        let exp_sz = u32::from_le_bytes(pe.get(dd_off + 4..dd_off + 8)?.try_into().ok()?);
        if exp_rva == 0 || exp_sz < 40 {
            return None;
        }
        let exp_off = rva_to_file_offset(pe, exp_rva)?;
        if exp_off + 40 > pe.len() {
            return None;
        }
        let num_names =
            u32::from_le_bytes(pe[exp_off + 24..exp_off + 28].try_into().ok()?) as usize;
        let funcs_rva = u32::from_le_bytes(pe[exp_off + 28..exp_off + 32].try_into().ok()?);
        let names_rva = u32::from_le_bytes(pe[exp_off + 32..exp_off + 36].try_into().ok()?);
        let ords_rva = u32::from_le_bytes(pe[exp_off + 36..exp_off + 40].try_into().ok()?);
        let funcs_off = rva_to_file_offset(pe, funcs_rva)?;
        let names_off = rva_to_file_offset(pe, names_rva)?;
        let ords_off = rva_to_file_offset(pe, ords_rva)?;
        let salt = crate::shield_gen::SHIELD_BUILD_SALT;

        for i in 0..num_names {
            let n_rva_pos = names_off.checked_add(i * 4)?;
            let o_pos = ords_off.checked_add(i * 2)?;
            if n_rva_pos + 4 > pe.len() || o_pos + 2 > pe.len() {
                break;
            }
            let name_rva = u32::from_le_bytes(pe[n_rva_pos..n_rva_pos + 4].try_into().ok()?);
            let name_off = rva_to_file_offset(pe, name_rva)?;
            let end = pe[name_off..]
                .iter()
                .position(|&b| b == 0)
                .map(|p| name_off + p)?;
            let name_bytes = &pe[name_off..end];
            if crate::api_resolver::hash_export_name(name_bytes, salt) != export_hash {
                continue;
            }
            let ord = u16::from_le_bytes(pe[o_pos..o_pos + 2].try_into().ok()?) as usize;
            let f_pos = funcs_off.checked_add(ord * 4)?;
            if f_pos + 4 > pe.len() {
                return None;
            }
            let fn_rva = u32::from_le_bytes(pe[f_pos..f_pos + 4].try_into().ok()?);
            let fn_off = rva_to_file_offset(pe, fn_rva)?;
            if fn_off + 24 > pe.len() {
                return None;
            }
            let stub = &pe[fn_off..fn_off + 24];
            if stub[0] == 0x4C && stub[1] == 0x8B && stub[2] == 0xD1 && stub[3] == 0xB8 {
                let ssn = u32::from_le_bytes([stub[4], stub[5], stub[6], stub[7]]);
                if ssn < 0x4000 && stub.windows(2).any(|w| w == [0x0F, 0x05]) {
                    return Some(ssn);
                }
            }
            return None;
        }
        None
    }

    unsafe fn find_ntdll_syscall_ret_gadget() -> Option<usize> {
        let base = crate::api_resolver::find_module_base_by_hash(crate::mod_hash!("ntdll.dll"))?;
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
        let num_sec =
            u16::from_le_bytes(core::ptr::read_unaligned(nt.add(6) as *const [u8; 2])) as usize;
        let opt_sz =
            u16::from_le_bytes(core::ptr::read_unaligned(nt.add(20) as *const [u8; 2])) as usize;
        let size_of_image =
            u32::from_le_bytes(core::ptr::read_unaligned(nt.add(24 + 56) as *const [u8; 4]))
                as usize;
        let sec_table = nt.add(24 + opt_sz);
        for i in 0..num_sec.min(64) {
            let sec = sec_table.add(i * 40);
            let name = core::slice::from_raw_parts(sec, 8);
            if !name.starts_with(b".text\0") {
                continue;
            }
            let vsize = u32::from_le_bytes(core::ptr::read_unaligned(sec.add(8) as *const [u8; 4]))
                as usize;
            let va = u32::from_le_bytes(core::ptr::read_unaligned(sec.add(12) as *const [u8; 4]))
                as usize;
            let span = vsize.min(size_of_image.saturating_sub(va));
            if span < 3 {
                return None;
            }
            let text = core::slice::from_raw_parts(base.add(va), span);
            if let Some(pos) = text.windows(3).position(|w| w == [0x0F, 0x05, 0xC3]) {
                return Some(base.add(va + pos) as usize);
            }
        }
        None
    }

    fn resolve_table() -> Option<&'static ResolvedTable> {
        SYSCALL_TABLE
            .get_or_init(|| unsafe {
                let gadget = find_ntdll_syscall_ret_gadget()?;
                let mut sys_dir = [0u16; 260];
                let len = GetSystemDirectoryW(Some(&mut sys_dir)) as usize;
                if len == 0 || len >= sys_dir.len() {
                    return None;
                }
                let dir = String::from_utf16_lossy(&sys_dir[..len]);
                let ntdll_name = crate::obf_str!("ntdll.dll");
                let path = std::path::PathBuf::from(dir).join(ntdll_name.as_str());
                let pe = std::fs::read(path).ok()?;
                let ssn_qip =
                    extract_ssn_from_disk_pe(&pe, crate::api_hash!("NtQueryInformationProcess"));
                let ssn_sit =
                    extract_ssn_from_disk_pe(&pe, crate::api_hash!("NtSetInformationThread"));
                let ssn_qit =
                    extract_ssn_from_disk_pe(&pe, crate::api_hash!("NtQueryInformationThread"));
                Some(ResolvedTable {
                    gadget,
                    ssn_qip,
                    ssn_sit,
                    ssn_qit,
                })
            })
            .as_ref()
    }

    pub fn is_available() -> bool {
        resolve_table().is_some_and(|t| t.ssn_qip.is_some() && t.ssn_sit.is_some())
    }

    pub fn indirect_syscall_stub_addr() -> usize {
        kiwi_indirect_syscall as *const () as usize
    }

    pub unsafe fn indirect_nt_query_information_process(
        process_handle: *mut c_void,
        info_class: u32,
        info_buf: *mut c_void,
        info_len: u32,
        ret_len: *mut u32,
    ) -> Option<i32> {
        let tbl = resolve_table()?;
        let ssn = tbl.ssn_qip?;
        let frame = SyscallFrame {
            ssn,
            _pad: 0,
            gadget: tbl.gadget,
            a1: process_handle as usize,
            a2: info_class as usize,
            a3: info_buf as usize,
            a4: info_len as usize,
            a5: ret_len as usize,
        };
        Some(kiwi_indirect_syscall(&frame))
    }

    pub unsafe fn indirect_nt_set_information_thread(
        thread_handle: *mut c_void,
        info_class: u32,
        info_buf: *const c_void,
        info_len: u32,
    ) -> Option<i32> {
        let tbl = resolve_table()?;
        let ssn = tbl.ssn_sit?;
        let frame = SyscallFrame {
            ssn,
            _pad: 0,
            gadget: tbl.gadget,
            a1: thread_handle as usize,
            a2: info_class as usize,
            a3: info_buf as usize,
            a4: info_len as usize,
            a5: 0,
        };
        Some(kiwi_indirect_syscall(&frame))
    }

    pub unsafe fn indirect_nt_query_information_thread(
        thread_handle: *mut c_void,
        info_class: u32,
        info_buf: *mut c_void,
        info_len: u32,
        ret_len: *mut u32,
    ) -> Option<i32> {
        let tbl = resolve_table()?;
        let ssn = tbl.ssn_qit?;
        let frame = SyscallFrame {
            ssn,
            _pad: 0,
            gadget: tbl.gadget,
            a1: thread_handle as usize,
            a2: info_class as usize,
            a3: info_buf as usize,
            a4: info_len as usize,
            a5: ret_len as usize,
        };
        Some(kiwi_indirect_syscall(&frame))
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
pub use imp::{
    indirect_nt_query_information_process, indirect_nt_query_information_thread,
    indirect_nt_set_information_thread, indirect_syscall_stub_addr, is_available,
};

#[cfg(not(all(windows, target_arch = "x86_64")))]
pub fn is_available() -> bool {
    false
}

#[cfg(all(test, windows, target_arch = "x86_64"))]
mod tests {
    use super::*;
    use windows::Win32::System::Threading::{GetCurrentProcess, GetCurrentThread};

    #[test]
    fn indirect_syscall_queries_process_debug_classes_cleanly() {
        assert!(is_available());
        unsafe {
            let cur = GetCurrentProcess().0;
            let mut port: usize = 0xDEAD;
            let mut ret_len: u32 = 0;
            let st_port = indirect_nt_query_information_process(
                cur,
                0x07,
                (&mut port as *mut usize).cast(),
                core::mem::size_of::<usize>() as u32,
                &mut ret_len,
            )
            .expect("indirect QIP DebugPort");
            assert_eq!(st_port, 0);
            assert_eq!(ret_len, core::mem::size_of::<usize>() as u32);
            assert_eq!(port, 0);

            let mut flags: u32 = 0;
            let mut ret_len2: u32 = 0;
            let st_flags = indirect_nt_query_information_process(
                cur,
                0x1F,
                (&mut flags as *mut u32).cast(),
                core::mem::size_of::<u32>() as u32,
                &mut ret_len2,
            )
            .expect("indirect QIP DebugFlags");
            assert_eq!(st_flags, 0);
            assert_eq!(ret_len2, 4);
            assert_ne!(flags, 0);

            let mut obj: usize = 0;
            let mut ret_len3: u32 = 0;
            let st_obj = indirect_nt_query_information_process(
                cur,
                0x1E,
                (&mut obj as *mut usize).cast(),
                core::mem::size_of::<usize>() as u32,
                &mut ret_len3,
            )
            .expect("indirect QIP DebugObjectHandle");
            assert_eq!(st_obj, 0xC000_0353u32 as i32);

            let bogus: u8 = 0;
            let st_bad = indirect_nt_set_information_thread(
                GetCurrentThread().0,
                0x11,
                (&bogus as *const u8).cast(),
                1,
            )
            .expect("indirect SIT bogus len");
            assert_ne!(st_bad, 0);
        }
    }
}
