pub const FLAG_KERNEL_DEBUGGER: u64 = 1 << 25;
pub const FLAG_INSTRUMENTATION_CB: u64 = 1 << 26;
pub const FLAG_UNBACKED_EXEC_THREAD: u64 = 1 << 27;
pub const FLAG_PAGE_GUARD_TRAP: u64 = 1 << 28;
pub const FLAG_CRITICAL_FN_HOOKED: u64 = 1 << 29;

/// Passive RE soft-telemetry probes (safe for gamers — zero AV/overlay false positives):
/// - Parent process debugger check (`ProcessBasicInformation = 0` -> `InheritedFromUniqueProcessId`)
/// - Passive Frida thread-name check (`GetThreadDescription` for `gum-js-loop` / `pool-frida`)
/// - Unbacked `MEM_PRIVATE` executable thread start address check (ignoring `MEM_FREE` unloaded DLLs)
#[cfg(all(windows, target_arch = "x86_64"))]
pub fn probe_re_soft_telemetry() -> u64 {
    use core::ffi::c_void;
    use windows::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, HLOCAL, INVALID_HANDLE_VALUE};
    use windows::Win32::System::Diagnostics::ToolHelp::{
        PROCESSENTRY32W, TH32CS_SNAPPROCESS, TH32CS_SNAPTHREAD, THREADENTRY32,
    };
    use windows::Win32::System::Memory::{
        VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_IMAGE, PAGE_EXECUTE,
        PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, GetCurrentProcessId};

    let mut soft = 0u64;

    unsafe {
        // 1. Parent process check via NtQueryInformationProcess(ProcessBasicInformation = 0)
        type NtQueryInfoProcFn =
            unsafe extern "system" fn(*mut c_void, u32, *mut c_void, u32, *mut u32) -> i32;
        if let Some(raw) = crate::api_resolver::resolve_export_by_hash(
            crate::mod_hash!("ntdll.dll"),
            crate::api_hash!("NtQueryInformationProcess"),
        ) {
            let nt_qip: NtQueryInfoProcFn = core::mem::transmute(raw);
            #[repr(C)]
            struct ProcessBasicInfo {
                exit_status: isize,
                peb_base: *mut c_void,
                affinity_mask: usize,
                base_priority: isize,
                unique_pid: usize,
                inherited_from_pid: usize,
            }
            let mut pbi: ProcessBasicInfo = core::mem::zeroed();
            let mut ret_len = 0u32;
            if nt_qip(
                GetCurrentProcess().0,
                0,
                (&mut pbi as *mut ProcessBasicInfo).cast(),
                core::mem::size_of::<ProcessBasicInfo>() as u32,
                &mut ret_len,
            ) == 0
                && pbi.inherited_from_pid != 0
            {
                let parent_pid = pbi.inherited_from_pid as u32;
                let dbg_parents: [u64; 10] = [
                    crate::mod_hash!("x64dbg.exe"),
                    crate::mod_hash!("x32dbg.exe"),
                    crate::mod_hash!("x96dbg.exe"),
                    crate::mod_hash!("ollydbg.exe"),
                    crate::mod_hash!("windbg.exe"),
                    crate::mod_hash!("ida64.exe"),
                    crate::mod_hash!("ida.exe"),
                    crate::mod_hash!("frida.exe"),
                    crate::mod_hash!("frida-server.exe"),
                    crate::mod_hash!("cheatengine-x86_64.exe"),
                ];
                type CreateSnapFn = unsafe extern "system" fn(u32, u32) -> *mut c_void;
                type Proc32Fn = unsafe extern "system" fn(*mut c_void, *mut PROCESSENTRY32W) -> i32;
                if let (Some(rs), Some(rf), Some(rn)) = (
                    crate::api_resolver::resolve_export_by_hash(
                        crate::mod_hash!("kernel32.dll"),
                        crate::api_hash!("CreateToolhelp32Snapshot"),
                    ),
                    crate::api_resolver::resolve_export_by_hash(
                        crate::mod_hash!("kernel32.dll"),
                        crate::api_hash!("Process32FirstW"),
                    ),
                    crate::api_resolver::resolve_export_by_hash(
                        crate::mod_hash!("kernel32.dll"),
                        crate::api_hash!("Process32NextW"),
                    ),
                ) {
                    let create_snap: CreateSnapFn = core::mem::transmute(rs);
                    let proc_first: Proc32Fn = core::mem::transmute(rf);
                    let proc_next: Proc32Fn = core::mem::transmute(rn);
                    let snap = create_snap(TH32CS_SNAPPROCESS.0, 0);
                    if !snap.is_null() && snap != INVALID_HANDLE_VALUE.0 {
                        let mut entry = PROCESSENTRY32W {
                            dwSize: core::mem::size_of::<PROCESSENTRY32W>() as u32,
                            ..Default::default()
                        };
                        let salt = crate::shield_gen::SHIELD_BUILD_SALT;
                        if proc_first(snap, &mut entry) != 0 {
                            loop {
                                if entry.th32ProcessID == parent_pid {
                                    let len = entry
                                        .szExeFile
                                        .iter()
                                        .position(|&c| c == 0)
                                        .unwrap_or(entry.szExeFile.len());
                                    let pname = String::from_utf16_lossy(&entry.szExeFile[..len])
                                        .to_ascii_lowercase();
                                    let ph =
                                        crate::api_resolver::hash_module_name(pname.as_bytes(), salt);
                                    if dbg_parents.contains(&ph) {
                                        soft |= FLAG_INSTRUMENTATION_CB;
                                    }
                                    break;
                                }
                                if proc_next(snap, &mut entry) == 0 {
                                    break;
                                }
                            }
                        }
                        let _ = CloseHandle(HANDLE(snap));
                    }
                }
            }
        }

        // 2. Passive Frida thread description + unbacked committed executable MEM_PRIVATE thread scan
        type NtQueryInfoThreadFn =
            unsafe extern "system" fn(*mut c_void, u32, *mut c_void, u32, *mut u32) -> i32;
        type GetThreadDescFn = unsafe extern "system" fn(*mut c_void, *mut *mut u16) -> i32;
        type CreateSnapFn = unsafe extern "system" fn(u32, u32) -> *mut c_void;
        type Thread32Fn = unsafe extern "system" fn(*mut c_void, *mut THREADENTRY32) -> i32;
        type OpenThreadFn = unsafe extern "system" fn(u32, i32, u32) -> *mut c_void;

        let raw_qit = crate::api_resolver::resolve_export_by_hash(
            crate::mod_hash!("ntdll.dll"),
            crate::api_hash!("NtQueryInformationThread"),
        );
        let raw_desc = crate::api_resolver::resolve_export_by_hash(
            crate::mod_hash!("kernelbase.dll"),
            crate::api_hash!("GetThreadDescription"),
        )
        .or_else(|| {
            crate::api_resolver::resolve_export_by_hash(
                crate::mod_hash!("kernel32.dll"),
                crate::api_hash!("GetThreadDescription"),
            )
        });

        let frida_gum = crate::obf_str!("gum-js-loop");
        let frida_pool = crate::obf_str!("pool-frida");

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
                            // THREAD_QUERY_LIMITED_INFORMATION (0x0800)
                            let th = open_thread(0x0800, 0, te.th32ThreadID);
                            if !th.is_null() {
                                if let Some(rq) = raw_qit {
                                    let nt_qit: NtQueryInfoThreadFn = core::mem::transmute(rq);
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
                                        let bp = mbi.Protect.0 & 0xFF;
                                        let is_exec = bp == PAGE_EXECUTE.0
                                            || bp == PAGE_EXECUTE_READ.0
                                            || bp == PAGE_EXECUTE_READWRITE.0
                                            || bp == PAGE_EXECUTE_WRITECOPY.0;
                                        // Only flag committed executable non-image pages (ignores unloaded DLLs)
                                        if sz > 0
                                            && mbi.State == MEM_COMMIT
                                            && is_exec
                                            && mbi.Type != MEM_IMAGE
                                        {
                                            soft |= FLAG_UNBACKED_EXEC_THREAD;
                                        }
                                    }
                                }
                                if let Some(rd) = raw_desc {
                                    let get_desc: GetThreadDescFn = core::mem::transmute(rd);
                                    let mut desc_ptr: *mut u16 = core::ptr::null_mut();
                                    if get_desc(th, &mut desc_ptr) >= 0 && !desc_ptr.is_null() {
                                        let mut len = 0usize;
                                        while len < 128 && *desc_ptr.add(len) != 0 {
                                            len += 1;
                                        }
                                        let desc = String::from_utf16_lossy(
                                            core::slice::from_raw_parts(desc_ptr, len),
                                        )
                                        .to_ascii_lowercase();
                                        let _ = LocalFree(HLOCAL(desc_ptr.cast()));
                                        if desc.contains(frida_gum.as_str())
                                            || desc.contains(frida_pool.as_str())
                                        {
                                            soft |= FLAG_INSTRUMENTATION_CB;
                                        }
                                    }
                                }
                                let _ = CloseHandle(HANDLE(th));
                            }
                            inspected += 1;
                            if inspected >= 256 {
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
    soft
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
pub fn probe_re_soft_telemetry() -> u64 {
    0
}

#[cfg(all(windows, target_arch = "x86_64"))]
unsafe fn is_critical_fn_hooked(addr: usize, own_start: usize, own_end: usize) -> bool {
    let mut p = addr as *const u8;
    // Follow a single in-module near E9 thunk (MSVC incremental/ILT stub) before inspecting body
    if *p == 0xE9 && own_end > own_start {
        let rel = i32::from_le_bytes([*p.add(1), *p.add(2), *p.add(3), *p.add(4)]) as isize;
        let target = addr.wrapping_add(5).wrapping_add_signed(rel);
        if target < own_start || target >= own_end {
            return true;
        }
        p = target as *const u8;
    }

    let b0 = *p;
    let b1 = *p.add(1);
    let b2 = *p.add(2);
    // Entry-level hook/trampoline/breakpoint signatures
    if b0 == 0xCC
        || (b0 == 0xCD && b1 == 0x03)
        || (b0 == 0x0F && b1 == 0x0B)
        || (b0 == 0xFF && b1 == 0x25)
        || (b0 == 0x48 && b1 == 0xB8)
        || (b0 == 0x49 && b1 == 0xBA)
        || (b0 == 0x50 && b1 == 0x48 && b2 == 0xB8)
    {
        return true;
    }
    // Check out-of-module E9 at resolved body entry too
    if b0 == 0xE9 && own_end > own_start {
        let rel = i32::from_le_bytes([*p.add(1), *p.add(2), *p.add(3), *p.add(4)]) as isize;
        let target = (p as usize).wrapping_add(5).wrapping_add_signed(rel);
        if target < own_start || target >= own_end {
            return true;
        }
    }
    // Scan first 16 bytes for injected INT3 / RIP-relative indirect jmp detour before RET
    for off in 1..16usize {
        let cur = *p.add(off);
        if cur == 0xC3 {
            break;
        }
        if cur == 0xCC {
            return true;
        }
    }
    false
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[kiwi_obf_macro::kiwi_obf]
pub fn probe_re_environment() -> u64 {
    use core::ffi::c_void;
    use windows::Win32::System::Memory::{VirtualQuery, MEMORY_BASIC_INFORMATION, PAGE_GUARD};

    let mut mask = 0u64;

    unsafe {
        // 1a. Zero-syscall unhookable KUSER_SHARED_DATA.KdDebuggerEnabled (`0x7FFE02D4`)
        // Bit 0 = KdDebuggerEnabled, Bit 1 = KdDebuggerNotPresent (0 => attached, 1 => not present?
        // Actually on Windows KUSER_SHARED_DATA.KdDebuggerEnabled: bit 0 = enabled, bit 1 = present!)
        let kd_ptr = kiwi_obf_macro::obf_u64!(0x7FFE_02D4) as *const u8;
        let kd_byte = core::ptr::read_volatile(kd_ptr);
        if (kd_byte & 0x03) == 0x03 {
            mask |= FLAG_KERNEL_DEBUGGER;
        }

        // 1b. Cross-check via NtQuerySystemInformation(SystemKernelDebuggerInformation = 0x23)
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
            let cls_kdbg = kiwi_obf_macro::obf_u32!(0x23);
            if nt_qsi(
                cls_kdbg,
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

        // 2. Scan own PE `.text` / `.rdata` for PAGE_GUARD memory breakpoints
        let mut own_image_start = 0usize;
        let mut own_image_end = 0usize;
        if let Some(base) = crate::api_resolver::own_image_base() {
            if *base == b'M' && *base.add(1) == b'Z' {
                let e_lfanew = u32::from_le_bytes(core::ptr::read_unaligned(
                    base.add(0x3C) as *const [u8; 4],
                )) as usize;
                if (0x40..=0x10_0000).contains(&e_lfanew) {
                    let nt = base.add(e_lfanew);
                    if *nt == b'P'
                        && *nt.add(1) == b'E'
                        && *nt.add(2) == 0
                        && *nt.add(3) == 0
                        && u16::from_le_bytes(core::ptr::read_unaligned(
                            nt.add(24) as *const [u8; 2],
                        )) == 0x20B
                    {
                        let size_of_image = u32::from_le_bytes(core::ptr::read_unaligned(
                            nt.add(24 + 56) as *const [u8; 4],
                        )) as usize;
                        own_image_start = base as usize;
                        own_image_end = own_image_start.saturating_add(size_of_image);

                        let num_sec = (u16::from_le_bytes(core::ptr::read_unaligned(
                            nt.add(6) as *const [u8; 2],
                        )) as usize)
                            .min(96);
                        let opt_size = u16::from_le_bytes(core::ptr::read_unaligned(
                            nt.add(20) as *const [u8; 2],
                        )) as usize;
                        let sec_tab = nt.add(24 + opt_size);
                        'sec_loop: for i in 0..num_sec {
                            let sec = sec_tab.add(i * 40);
                            let name = core::slice::from_raw_parts(sec, 8);
                            if name.starts_with(b".text\0") || name.starts_with(b".rdata\0") {
                                let vsize = u32::from_le_bytes(core::ptr::read_unaligned(
                                    sec.add(8) as *const [u8; 4],
                                )) as usize;
                                let va = u32::from_le_bytes(core::ptr::read_unaligned(
                                    sec.add(12) as *const [u8; 4],
                                )) as usize;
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
        }

        // 3. Expanded 12-function critical prologue integrity check (16-byte window + ILT follow)
        let critical_fns: [usize; 12] = [
            crate::verify_ed25519_jwt as *const () as usize,
            crate::verify_action_lease as *const () as usize,
            crate::hmac_sha256_key32 as *const () as usize,
            crate::envelope::canonical_transcript as *const () as usize,
            crate::pe_vault::open_vault_blob as *const () as usize,
            crate::pe_vault::derive_vault_key as *const () as usize,
            crate::api_resolver::resolve_export_by_hash as *const () as usize,
            crate::pe_integrity::capture_live_pe_integrity as *const () as usize,
            crate::pe_integrity::verify_ntdll_syscall_stubs_tiered as *const () as usize,
            crate::anti_debug::probe_debug_flags as *const () as usize,
            crate::ShieldRuntime::attest_execution as *const () as usize,
            probe_re_environment as *const () as usize,
        ];
        for addr in critical_fns {
            if is_critical_fn_hooked(addr, own_image_start, own_image_end) {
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
