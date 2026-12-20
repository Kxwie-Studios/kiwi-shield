pub const FLAG_KERNEL_DEBUGGER: u64 = 1 << 25;
pub const FLAG_INSTRUMENTATION_CB: u64 = 1 << 26;
pub const FLAG_UNBACKED_EXEC_THREAD: u64 = 1 << 27;
pub const FLAG_PAGE_GUARD_TRAP: u64 = 1 << 28;
pub const FLAG_CRITICAL_FN_HOOKED: u64 = 1 << 29;

#[cfg(all(windows, target_arch = "x86_64"))]
pub fn probe_re_soft_telemetry() -> u64 {
    use core::ffi::c_void;
    use windows::Win32::System::Threading::GetCurrentProcess;

    unsafe {
        type NtQueryInfoProcFn =
            unsafe extern "system" fn(*mut c_void, u32, *mut c_void, u32, *mut u32) -> i32;
        if let Some(raw) = crate::api_resolver::resolve_export_by_hash(
            crate::mod_hash!("ntdll.dll"),
            crate::api_hash!("NtQueryInformationProcess"),
        ) {
            let nt_qip: NtQueryInfoProcFn = core::mem::transmute(raw);
            #[repr(C)]
            struct InstrCbInfo {
                version: u32,
                reserved: u32,
                callback: usize,
            }
            let mut info = InstrCbInfo {
                version: 0,
                reserved: 0,
                callback: 0,
            };
            let mut ret_len = 0u32;
            if nt_qip(
                GetCurrentProcess().0,
                0x28,
                (&mut info as *mut InstrCbInfo).cast(),
                core::mem::size_of::<InstrCbInfo>() as u32,
                &mut ret_len,
            ) == 0
                && info.callback != 0
            {
                return FLAG_INSTRUMENTATION_CB;
            }
        }
    }
    0
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
pub fn probe_re_soft_telemetry() -> u64 {
    0
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[kiwi_obf_macro::kiwi_obf]
pub fn probe_re_environment() -> u64 {
    use core::ffi::c_void;
    use windows::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows::Win32::System::Diagnostics::ToolHelp::{THREADENTRY32, TH32CS_SNAPTHREAD};
    use windows::Win32::System::Memory::{
        VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_IMAGE, PAGE_GUARD,
    };
    use windows::Win32::System::Threading::{GetCurrentProcessId, GetCurrentThread};

    let mut mask = 0u64;

    unsafe {
        type NtQuerySystemInfoFn = unsafe extern "system" fn(u32, *mut c_void, u32, *mut u32) -> i32;
        if let Some(raw) = crate::api_resolver::resolve_export_by_hash(
            crate::mod_hash!("ntdll.dll"),
            crate::api_hash!("NtQuerySystemInformation"),
        ) {
            let nt_qsi: NtQuerySystemInfoFn = core::mem::transmute(raw);
            #[repr(C)]
            struct KernelDbgInfo {
                enabled: u8,
                not_present: u8,
            }
            let mut kdi = KernelDbgInfo {
                enabled: 0,
                not_present: 1,
            };
            let mut ret_len = 0u32;
            if nt_qsi(
                0x23,
                (&mut kdi as *mut KernelDbgInfo).cast(),
                core::mem::size_of::<KernelDbgInfo>() as u32,
                &mut ret_len,
            ) == 0
                && kdi.enabled != 0
                && kdi.not_present == 0
            {
                mask |= FLAG_KERNEL_DEBUGGER;
            }
        }

        type NtQueryInfoThreadFn =
            unsafe extern "system" fn(*mut c_void, u32, *mut c_void, u32, *mut u32) -> i32;
        if let Some(raw_qit) = crate::api_resolver::resolve_export_by_hash(
            crate::mod_hash!("ntdll.dll"),
            crate::api_hash!("NtQueryInformationThread"),
        ) {
            let nt_qit: NtQueryInfoThreadFn = core::mem::transmute(raw_qit);
            let check_thread_handle = |th: *mut c_void| -> bool {
                let mut start_addr: usize = 0;
                let mut ret_len = 0u32;
                if nt_qit(
                    th,
                    0x09,
                    (&mut start_addr as *mut usize).cast(),
                    core::mem::size_of::<usize>() as u32,
                    &mut ret_len,
                ) == 0
                    && start_addr != 0
                {
                    let mut mbi = MEMORY_BASIC_INFORMATION::default();
                    let sz = VirtualQuery(
                        Some(start_addr as *const c_void),
                        &mut mbi,
                        core::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
                    );
                    if sz > 0 && mbi.Type != MEM_IMAGE {
                        return true;
                    }
                }
                false
            };

            if check_thread_handle(GetCurrentThread().0) {
                mask |= FLAG_UNBACKED_EXEC_THREAD;
            } else {
                type CreateSnapFn = unsafe extern "system" fn(u32, u32) -> *mut c_void;
                type Thread32Fn = unsafe extern "system" fn(*mut c_void, *mut THREADENTRY32) -> i32;
                type OpenThreadFn = unsafe extern "system" fn(u32, i32, u32) -> *mut c_void;

                if let (Some(r_snap), Some(r_first), Some(r_next), Some(r_open)) = (
                    crate::api_resolver::resolve_export_by_hash(
                        crate::mod_hash!("kernel32.dll"),
                        crate::api_hash!("CreateToolhelp32Snapshot"),
                    ),
                    crate::api_resolver::resolve_export_by_hash(
                        crate::mod_hash!("kernel32.dll"),
                        crate::api_hash!("Thread32First"),
                    ),
                    crate::api_resolver::resolve_export_by_hash(
                        crate::mod_hash!("kernel32.dll"),
                        crate::api_hash!("Thread32Next"),
                    ),
                    crate::api_resolver::resolve_export_by_hash(
                        crate::mod_hash!("kernel32.dll"),
                        crate::api_hash!("OpenThread"),
                    ),
                ) {
                    let create_snap: CreateSnapFn = core::mem::transmute(r_snap);
                    let t_first: Thread32Fn = core::mem::transmute(r_first);
                    let t_next: Thread32Fn = core::mem::transmute(r_next);
                    let open_thread: OpenThreadFn = core::mem::transmute(r_open);

                    let my_pid = GetCurrentProcessId();
                    let snap = create_snap(TH32CS_SNAPTHREAD.0, 0);
                    if !snap.is_null() && snap != INVALID_HANDLE_VALUE.0 {
                        let mut te = THREADENTRY32 {
                            dwSize: core::mem::size_of::<THREADENTRY32>() as u32,
                            ..Default::default()
                        };
                        let mut inspected = 0usize;
                        if t_first(snap, &mut te) != 0 {
                            loop {
                                if te.th32OwnerProcessID == my_pid {
                                    let th = open_thread(0x0800, 0, te.th32ThreadID);
                                    if !th.is_null() {
                                        let unbacked = check_thread_handle(th);
                                        let _ = CloseHandle(HANDLE(th));
                                        if unbacked {
                                            mask |= FLAG_UNBACKED_EXEC_THREAD;
                                            break;
                                        }
                                    }
                                    inspected += 1;
                                    if inspected >= 64 {
                                        break;
                                    }
                                }
                                if t_next(snap, &mut te) == 0 {
                                    break;
                                }
                            }
                        }
                        let _ = CloseHandle(HANDLE(snap));
                    }
                }
            }
        }

        let mut own_image_start = 0usize;
        let mut own_image_end = 0usize;
        let peb = crate::api_resolver::current_peb();
        if !peb.is_null() {
            let base = *(peb.add(0x10) as *const *const u8);
            if !base.is_null() && *base == b'M' && *base.add(1) == b'Z' {
                let e_lfanew = u32::from_le_bytes(*(base.add(0x3C) as *const [u8; 4])) as usize;
                if e_lfanew <= 0x10_0000 {
                    let nt = base.add(e_lfanew);
                    let size_of_image =
                        u32::from_le_bytes(*(nt.add(24 + 56) as *const [u8; 4])) as usize;
                    own_image_start = base as usize;
                    own_image_end = own_image_start.saturating_add(size_of_image);

                    let num_sec = u16::from_le_bytes(*(nt.add(6) as *const [u8; 2])) as usize;
                    let opt_size = u16::from_le_bytes(*(nt.add(20) as *const [u8; 2])) as usize;
                    let sec_tab = nt.add(24 + opt_size);
                    'sec_loop: for i in 0..num_sec {
                        let sec = sec_tab.add(i * 40);
                        let name = core::slice::from_raw_parts(sec, 8);
                        if name.starts_with(b".text\0") || name.starts_with(b".rdata\0") {
                            let vsize =
                                u32::from_le_bytes(*(sec.add(8) as *const [u8; 4])) as usize;
                            let va =
                                u32::from_le_bytes(*(sec.add(12) as *const [u8; 4])) as usize;
                            let sec_start = base.add(va) as usize;
                            let sec_end = sec_start.saturating_add(vsize.max(4096));
                            let mut cursor = sec_start;

                            while cursor < sec_end {
                                let mut mbi = MEMORY_BASIC_INFORMATION::default();
                                let sz = VirtualQuery(
                                    Some(cursor as *const c_void),
                                    &mut mbi,
                                    core::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
                                );
                                if sz == 0 || mbi.RegionSize == 0 {
                                    break;
                                }
                                if (mbi.Protect.0 & PAGE_GUARD.0) != 0 {
                                    mask |= FLAG_PAGE_GUARD_TRAP;
                                    break 'sec_loop;
                                }
                                let next_cursor =
                                    (mbi.BaseAddress as usize).saturating_add(mbi.RegionSize);
                                cursor = if next_cursor > cursor {
                                    next_cursor
                                } else {
                                    cursor.saturating_add(4096)
                                };
                            }
                        }
                    }
                }
            }
        }

        let critical_fns: [usize; 8] = [
            crate::verify_ed25519_jwt as *const () as usize,
            crate::verify_action_lease as *const () as usize,
            crate::hmac_sha256_key32 as *const () as usize,
            crate::envelope::canonical_transcript as *const () as usize,
            crate::pe_vault::open_vault_blob as *const () as usize,
            crate::pe_vault::derive_vault_key as *const () as usize,
            crate::api_resolver::resolve_export_by_hash as *const () as usize,
            probe_re_environment as *const () as usize,
        ];
        for addr in critical_fns {
            let p = addr as *const u8;
            let b0 = *p;
            let b1 = *p.add(1);
            let out_of_module_jmp = if b0 == 0xE9 && own_image_end > own_image_start {
                let rel =
                    i32::from_le_bytes([*p.add(1), *p.add(2), *p.add(3), *p.add(4)]) as isize;
                let target = addr.wrapping_add(5).wrapping_add_signed(rel);
                target < own_image_start || target >= own_image_end
            } else {
                false
            };
            if b0 == 0xCC || (b0 == 0xFF && b1 == 0x25) || out_of_module_jmp {
                mask |= FLAG_CRITICAL_FN_HOOKED;
                break;
            }
        }
    }

    #[cfg(debug_assertions)]
    {
        let _ = mask;
        0
    }
    #[cfg(not(debug_assertions))]
    {
        mask
    }
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
pub fn probe_re_environment() -> u64 {
    0
}

#[cfg(all(test, windows, target_arch = "x86_64"))]
mod tests {
    use super::*;

    #[test]
    fn anti_re_probe_runs_cleanly_on_legit_machine() {
        assert_eq!(probe_re_environment(), 0);
    }
}
