use std::sync::atomic::{AtomicU32, Ordering};

pub const FLAG_IS_DEBUGGER_PRESENT: u64 = 1 << 0;
pub const FLAG_REMOTE_DEBUGGER: u64 = 1 << 1;
pub const FLAG_NT_DEBUG_PORT: u64 = 1 << 2;
pub const FLAG_NT_DEBUG_FLAGS: u64 = 1 << 3;
pub const FLAG_NT_DEBUG_OBJECT: u64 = 1 << 4;
pub const FLAG_HARDWARE_BREAKPOINT: u64 = 1 << 5;
pub const FLAG_RDTSC_ANOMALY: u64 = 1 << 6;
pub const FLAG_INLINE_HOOK: u64 = 1 << 7;
pub const FLAG_TEXT_PAGE_RWX: u64 = 1 << 8;
pub const FLAG_SUSPICIOUS_MODULE: u64 = 1 << 9;
pub const FLAG_TRAILER_INVALID: u64 = 1 << 10;
pub const FLAG_RDATA_TAMPER: u64 = 1 << 11;
pub const FLAG_TIMING_DRIFT: u64 = 1 << 12;
pub const FLAG_PEB_NT_GLOBAL_FLAG: u64 = 1 << 13;
pub const FLAG_DEBUGGER_PROCESS: u64 = 1 << 14;
pub const FLAG_WATCHDOG_FROZEN: u64 = 1 << 15;
pub const FLAG_NTDLL_HOOKED: u64 = 1 << 19;
pub const FLAG_DEBUGGER_WINDOW: u64 = 1 << 20;
pub const FLAG_MITM_ENV: u64 = 1 << 21;
pub const FLAG_IAT_HOOKED: u64 = 1 << 22;
pub const FLAG_HEAP_DEBUG_FLAG: u64 = 1 << 23;
pub const FLAG_VAULT_TAMPER: u64 = 1 << 24;

static CONSECUTIVE_TIMING_SPIKES: AtomicU32 = AtomicU32::new(0);

#[cfg(windows)]
pub fn hide_current_thread_from_debugger() -> bool {
    #[cfg(debug_assertions)]
    {
        false
    }

    #[cfg(not(debug_assertions))]
    unsafe {
        use core::ffi::c_void;
        use windows::Win32::System::Threading::GetCurrentThread;

        type NtSetInfoThreadFn =
            unsafe extern "system" fn(*mut c_void, u32, *const c_void, u32) -> i32;
        type NtQueryInfoThreadFn =
            unsafe extern "system" fn(*mut c_void, u32, *mut c_void, u32, *mut u32) -> i32;

        let class_hide = kiwi_obf_macro::obf_u32!(0x11);
        let cur = GetCurrentThread().0;

        let call_set = |buf: *const c_void, len: u32| -> Option<i32> {
            #[cfg(target_arch = "x86_64")]
            if let Some(st) =
                crate::syscall::indirect_nt_set_information_thread(cur, class_hide, buf, len)
            {
                return Some(st);
            }
            let raw_set = crate::api_resolver::resolve_export_by_hash(
                crate::mod_hash!("ntdll.dll"),
                crate::api_hash!("NtSetInformationThread"),
            )?;
            let set_fn: NtSetInfoThreadFn = core::mem::transmute(raw_set);
            Some(set_fn(cur, class_hide, buf, len))
        };

        let bogus: u8 = 0;
        if call_set((&bogus as *const u8).cast(), 1) == Some(0) {
            return false;
        }

        if call_set(core::ptr::null(), 0) != Some(0) {
            return false;
        }

        let mut is_hidden: u8 = 0;
        let mut ret_len: u32 = 0;
        #[cfg(target_arch = "x86_64")]
        let qry_res = crate::syscall::indirect_nt_query_information_thread(
            cur,
            class_hide,
            (&mut is_hidden as *mut u8).cast(),
            1,
            &mut ret_len,
        );
        #[cfg(not(target_arch = "x86_64"))]
        let qry_res: Option<i32> = None;

        if let Some(st) = qry_res {
            if st == 0 {
                return is_hidden != 0;
            }
        } else if let Some(raw_qry) = crate::api_resolver::resolve_export_by_hash(
            crate::mod_hash!("ntdll.dll"),
            crate::api_hash!("NtQueryInformationThread"),
        ) {
            let qry_fn: NtQueryInfoThreadFn = core::mem::transmute(raw_qry);
            if qry_fn(
                cur,
                class_hide,
                (&mut is_hidden as *mut u8).cast(),
                1,
                &mut ret_len,
            ) == 0
            {
                return is_hidden != 0;
            }
        }
        true
    }
}

#[cfg(not(windows))]
pub fn hide_current_thread_from_debugger() -> bool {
    false
}

#[cfg(windows)]
#[kiwi_obf_macro::kiwi_obf]
pub fn check_text_page_rwx_tamper() -> bool {
    use windows::Win32::System::Memory::{
        VirtualQuery, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE, PAGE_EXECUTE_READ,
        PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_READWRITE, PAGE_WRITECOPY,
    };

    unsafe {
        let Some(base) = crate::api_resolver::own_image_base() else {
            return false;
        };
        if *base != b'M' || *base.add(1) != b'Z' {
            return false;
        }
        let e_lfanew =
            u32::from_le_bytes(core::ptr::read_unaligned(base.add(0x3C) as *const [u8; 4]))
                as usize;
        if !(0x40..=0x10_0000).contains(&e_lfanew) {
            return false;
        }
        let nt = base.add(e_lfanew);
        if *nt != b'P' || *nt.add(1) != b'E' {
            return false;
        }
        let num_sections =
            u16::from_le_bytes(core::ptr::read_unaligned(nt.add(6) as *const [u8; 2])) as usize;
        let opt_size =
            u16::from_le_bytes(core::ptr::read_unaligned(nt.add(20) as *const [u8; 2])) as usize;
        if num_sections > 96 || opt_size < 120 {
            return false;
        }
        let size_of_image =
            u32::from_le_bytes(core::ptr::read_unaligned(nt.add(24 + 56) as *const [u8; 4]))
                as usize;
        let sec_table_off = e_lfanew.saturating_add(24).saturating_add(opt_size);
        if size_of_image < 0x200
            || sec_table_off.saturating_add(num_sections.saturating_mul(40)) > size_of_image
        {
            return false;
        }
        let sec_table = nt.add(24 + opt_size);

        for i in 0..num_sections {
            let sec = sec_table.add(i * 40);
            let name = core::slice::from_raw_parts(sec, 8);
            let is_text = name.starts_with(b".text\0");
            let is_rdata = name.starts_with(b".rdata\0");
            if is_text || is_rdata {
                let vsize =
                    u32::from_le_bytes(core::ptr::read_unaligned(sec.add(8) as *const [u8; 4]))
                        as usize;
                let va =
                    u32::from_le_bytes(core::ptr::read_unaligned(sec.add(12) as *const [u8; 4]))
                        as usize;
                if va >= size_of_image {
                    continue;
                }
                let span = vsize.max(4096).min(size_of_image - va);
                let sec_start = base.add(va) as usize;
                let sec_end = sec_start.saturating_add(span);
                let mut cursor = sec_start;

                while cursor < sec_end {
                    let mut mbi = MEMORY_BASIC_INFORMATION::default();
                    let sz = VirtualQuery(
                        Some(cursor as *const core::ffi::c_void),
                        &mut mbi,
                        core::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
                    );
                    if sz == 0 || mbi.RegionSize == 0 {
                        break;
                    }

                    let base_prot = mbi.Protect.0 & 0xFF;
                    if base_prot == PAGE_EXECUTE_READWRITE.0
                        || base_prot == PAGE_EXECUTE_WRITECOPY.0
                        || base_prot == PAGE_READWRITE.0
                        || base_prot == PAGE_WRITECOPY.0
                    {
                        return true;
                    }

                    if is_rdata && (base_prot == PAGE_EXECUTE.0 || base_prot == PAGE_EXECUTE_READ.0)
                    {
                        return true;
                    }
                    let next_cursor = (mbi.BaseAddress as usize).saturating_add(mbi.RegionSize);
                    cursor = if next_cursor > cursor {
                        next_cursor
                    } else {
                        cursor.saturating_add(4096)
                    };
                }
            }
        }
        false
    }
}

#[cfg(not(windows))]
pub fn check_text_page_rwx_tamper() -> bool {
    false
}

#[cfg(windows)]
#[kiwi_obf_macro::kiwi_obf]
pub fn scan_suspicious_modules() -> bool {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let hashes = [
            crate::mod_hash!("frida-agent.dll"),
            crate::mod_hash!("frida-agent-64.dll"),
            crate::mod_hash!("frida-gadget.dll"),
            crate::mod_hash!("vehdebug-x86_64.dll"),
            crate::mod_hash!("luaclient-x86_64.dll"),
            crate::mod_hash!("allochook-x86_64.dll"),
            crate::mod_hash!("ScyllaHide.dll"),
            crate::mod_hash!("SharpODx64.dll"),
            crate::mod_hash!("HyperHide.dll"),
            crate::mod_hash!("HookLibraryx64.dll"),
            crate::mod_hash!("TitanEngine.dll"),
            crate::mod_hash!("speedhack-x86_64.dll"),
            crate::mod_hash!("x64dbg.dll"),
        ];
        for h in hashes {
            if crate::api_resolver::find_module_base_by_hash(h).is_some() {
                return true;
            }
        }
    }
    false
}

#[cfg(not(windows))]
pub fn scan_suspicious_modules() -> bool {
    false
}

#[cfg(windows)]
#[kiwi_obf_macro::kiwi_obf]
fn scan_process_categories() -> (bool, bool) {
    use core::ffi::c_void;
    use windows::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows::Win32::System::Diagnostics::ToolHelp::{PROCESSENTRY32W, TH32CS_SNAPPROCESS};

    type CreateSnapFn = unsafe extern "system" fn(u32, u32) -> *mut c_void;
    type Proc32Fn = unsafe extern "system" fn(*mut c_void, *mut PROCESSENTRY32W) -> i32;

    let hard_hashes: [u64; 14] = [
        crate::mod_hash!("x64dbg.exe"),
        crate::mod_hash!("x32dbg.exe"),
        crate::mod_hash!("x96dbg.exe"),
        crate::mod_hash!("ollydbg.exe"),
        crate::mod_hash!("cheatengine-x86_64.exe"),
        crate::mod_hash!("cheatengine-x86_64-sse4-avx2.exe"),
        crate::mod_hash!("cheatengine-i386.exe"),
        crate::mod_hash!("httpdebuggerui.exe"),
        crate::mod_hash!("httpdebuggerpro.exe"),
        crate::mod_hash!("frida-server.exe"),
        crate::mod_hash!("scylla_x64.exe"),
        crate::mod_hash!("reclass.net.exe"),
        crate::mod_hash!("mitmproxy.exe"),
        crate::mod_hash!("mitmdump.exe"),
    ];
    let soft_hashes: [u64; 6] = [
        crate::mod_hash!("ida64.exe"),
        crate::mod_hash!("ida.exe"),
        crate::mod_hash!("windbg.exe"),
        crate::mod_hash!("dnspy.exe"),
        crate::mod_hash!("fiddler.exe"),
        crate::mod_hash!("charles.exe"),
    ];

    unsafe {
        let (Some(raw_snap), Some(raw_first), Some(raw_next)) = (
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
        ) else {
            return (false, false);
        };

        let create_snap: CreateSnapFn = core::mem::transmute(raw_snap);
        let proc_first: Proc32Fn = core::mem::transmute(raw_first);
        let proc_next: Proc32Fn = core::mem::transmute(raw_next);

        let raw_h = create_snap(TH32CS_SNAPPROCESS.0, 0);
        if raw_h.is_null() || raw_h == INVALID_HANDLE_VALUE.0 {
            return (false, false);
        }
        let mut entry = PROCESSENTRY32W {
            dwSize: core::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut hard_found = false;
        let mut soft_found = false;
        let salt = crate::shield_gen::SHIELD_BUILD_SALT;
        if proc_first(raw_h, &mut entry) != 0 {
            loop {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let proc_name =
                    String::from_utf16_lossy(&entry.szExeFile[..len]).to_ascii_lowercase();
                let h = crate::api_resolver::hash_module_name(proc_name.as_bytes(), salt);
                if hard_hashes.contains(&h) {
                    hard_found = true;
                }
                if soft_hashes.contains(&h) {
                    soft_found = true;
                }
                if hard_found && soft_found {
                    break;
                }
                if proc_next(raw_h, &mut entry) == 0 {
                    break;
                }
            }
        }
        let _ = CloseHandle(HANDLE(raw_h));
        (hard_found, soft_found)
    }
}

#[cfg(windows)]
pub fn scan_debugger_processes() -> bool {
    scan_process_categories().0
}

#[cfg(not(windows))]
pub fn scan_debugger_processes() -> bool {
    false
}

#[cfg(windows)]
#[kiwi_obf_macro::kiwi_obf]
pub fn scan_debugger_windows() -> bool {
    use core::ffi::c_void;

    type FindWindowAFn = unsafe extern "system" fn(*const u8, *const u8) -> *mut c_void;

    unsafe {
        #[cfg(target_arch = "x86_64")]
        let Some(pinned) = crate::api_resolver::resolve_pinned_export_by_hash(
            crate::mod_hash!("user32.dll"),
            crate::api_hash!("FindWindowA"),
        ) else {
            return false;
        };
        #[cfg(target_arch = "x86_64")]
        let find_win: FindWindowAFn = core::mem::transmute(pinned.as_ptr());
        #[cfg(not(target_arch = "x86_64"))]
        let find_win: FindWindowAFn = {
            let Some(raw) = crate::api_resolver::resolve_export_by_hash(
                crate::mod_hash!("user32.dll"),
                crate::api_hash!("FindWindowA"),
            ) else {
                return false;
            };
            core::mem::transmute(raw)
        };
        let c0 = crate::obf_cstr!("OLLYDBG");
        let c1 = crate::obf_cstr!("PROCMON_WINDOW_CLASS");
        for cls in [&c0[..], &c1[..]] {
            if !find_win(cls.as_ptr(), core::ptr::null()).is_null() {
                return true;
            }
        }
        false
    }
}

#[cfg(not(windows))]
pub fn scan_debugger_windows() -> bool {
    false
}

#[kiwi_obf_macro::kiwi_obf]
pub fn scan_mitm_env_vars() -> bool {
    let vars = [
        crate::obf_str!("SSLKEYLOGFILE"),
        crate::obf_str!("FRIDA_SCRIPT"),
        crate::obf_str!("NODE_TLS_REJECT_UNAUTHORIZED"),
    ];
    vars.iter().any(|k| std::env::var_os(k.as_str()).is_some())
}

#[cfg(all(windows, target_arch = "x86_64"))]
unsafe fn read_kuser_interrupt_time_100ns() -> u64 {
    let base = kiwi_obf_macro::obf_u64!(0x7FFE_0008) as usize;
    for _ in 0..8 {
        let hi1 = core::ptr::read_volatile((base + 4) as *const u32);
        let lo = core::ptr::read_volatile(base as *const u32);
        let hi2 = core::ptr::read_volatile((base + 8) as *const u32);
        if hi1 == hi2 {
            return ((hi1 as u64) << 32) | (lo as u64);
        }
    }
    0
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn probe_timing_anomaly_soft() -> u64 {
    use windows::Win32::System::Performance::{QueryPerformanceCounter, QueryPerformanceFrequency};

    unsafe {
        let mut freq = 0i64;
        let mut q0 = 0i64;
        let mut q1 = 0i64;
        let _ = QueryPerformanceFrequency(&mut freq);
        let k0 = read_kuser_interrupt_time_100ns();
        let _ = QueryPerformanceCounter(&mut q0);
        core::arch::x86_64::_mm_lfence();
        let t0 = core::arch::x86_64::_rdtsc();
        let mut acc = 0x1337_5A5Au64;
        for i in 0..128u64 {
            acc = core::hint::black_box(acc.wrapping_mul(31).wrapping_add(i ^ 0xA5));
        }
        core::arch::x86_64::_mm_lfence();
        let t1 = core::arch::x86_64::_rdtsc();
        let _ = QueryPerformanceCounter(&mut q1);
        let k1 = read_kuser_interrupt_time_100ns();
        core::hint::black_box(acc);

        let mut raw_flags = 0u64;
        if t1.saturating_sub(t0) > 40_000_000 {
            raw_flags |= FLAG_RDTSC_ANOMALY;
        }
        if freq > 0 {
            let elapsed_ms = ((q1 - q0).max(0) as u128 * 1000) / (freq as u128);

            if elapsed_ms > 50 {
                raw_flags |= FLAG_TIMING_DRIFT;
            }
            if k0 != 0 && k1 >= k0 {
                let kuser_ms = k1.saturating_sub(k0) / 10_000;
                if kuser_ms > 50 && elapsed_ms == 0 {
                    raw_flags |= FLAG_TIMING_DRIFT;
                }
            }
        }
        if raw_flags != 0 {
            let strikes = CONSECUTIVE_TIMING_SPIKES.fetch_add(1, Ordering::Relaxed) + 1;
            if strikes >= 3 {
                raw_flags
            } else {
                0
            }
        } else {
            CONSECUTIVE_TIMING_SPIKES.store(0, Ordering::Relaxed);
            0
        }
    }
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
fn probe_timing_anomaly_soft() -> u64 {
    0
}

#[cfg(all(windows, target_arch = "x86_64"))]
unsafe fn scan_all_threads_hardware_breakpoints() -> bool {
    use core::ffi::c_void;
    use windows::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows::Win32::System::Diagnostics::Debug::{CONTEXT, CONTEXT_FLAGS};
    use windows::Win32::System::Diagnostics::ToolHelp::{TH32CS_SNAPTHREAD, THREADENTRY32};
    use windows::Win32::System::Threading::{GetCurrentProcessId, GetCurrentThread};

    type NtGetCtxFn = unsafe extern "system" fn(*mut c_void, *mut CONTEXT) -> i32;
    let Some(raw_ctx) = crate::api_resolver::resolve_export_by_hash(
        crate::mod_hash!("ntdll.dll"),
        crate::api_hash!("NtGetContextThread"),
    ) else {
        return false;
    };
    let nt_get_ctx: NtGetCtxFn = core::mem::transmute(raw_ctx);
    let ctx_dbg_flags = kiwi_obf_macro::obf_u32!(0x0010_0010);

    let check_handle = |th: *mut c_void| -> bool {
        let mut ctx: CONTEXT = core::mem::zeroed();
        ctx.ContextFlags = CONTEXT_FLAGS(ctx_dbg_flags);
        nt_get_ctx(th, &mut ctx) == 0
            && ((ctx.Dr0 | ctx.Dr1 | ctx.Dr2 | ctx.Dr3) != 0 || (ctx.Dr7 & 0xFF) != 0)
    };

    if check_handle(GetCurrentThread().0) {
        return true;
    }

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
                        let th = open_thread(0x0008, 0, te.th32ThreadID);
                        if !th.is_null() {
                            let hit = check_handle(th);
                            let _ = CloseHandle(HANDLE(th));
                            if hit {
                                let _ = CloseHandle(HANDLE(snap));
                                return true;
                            }
                        }
                        inspected += 1;
                        if inspected >= 128 {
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
    false
}

#[cfg(windows)]
pub fn probe_soft_telemetry_flags(inline_hook_suspects: u32) -> u64 {
    let mut soft = 0u64;
    if inline_hook_suspects > 0 {
        soft |= FLAG_INLINE_HOOK;
    }
    if scan_mitm_env_vars() {
        soft |= FLAG_MITM_ENV;
    }
    if scan_process_categories().1 {
        soft |= FLAG_DEBUGGER_PROCESS;
    }
    soft |= probe_timing_anomaly_soft();
    soft |= crate::anti_re::probe_re_soft_telemetry();
    soft
}

#[cfg(not(windows))]
pub fn probe_soft_telemetry_flags(_inline_hook_suspects: u32) -> u64 {
    0
}

#[cfg(windows)]
pub fn probe_debug_flags(_inline_hook_suspects: u32) -> u64 {
    use core::ffi::c_void;
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::System::Threading::GetCurrentProcess;

    let mut mask = 0u64;

    unsafe {
        #[cfg(target_arch = "x86_64")]
        {
            let peb = crate::api_resolver::current_peb();
            if !peb.is_null() {
                if *peb.add(2) != 0 {
                    mask |= FLAG_IS_DEBUGGER_PRESENT;
                }
                let nt_global_off = kiwi_obf_macro::obf_u32!(0xBC) as usize;
                let nt_global_flag = u32::from_le_bytes(core::ptr::read_unaligned(
                    peb.add(nt_global_off) as *const [u8; 4],
                ));
                if (nt_global_flag & 0x70) != 0 {
                    mask |= FLAG_PEB_NT_GLOBAL_FLAG;
                }

                let os_major =
                    u32::from_le_bytes(core::ptr::read_unaligned(peb.add(0x118) as *const [u8; 4]));
                if os_major >= 6 {
                    let proc_heap = core::ptr::read_unaligned(peb.add(0x30) as *const *const u8);
                    if !proc_heap.is_null() {
                        let seg_sig = u32::from_le_bytes(core::ptr::read_unaligned(
                            proc_heap.add(0x10) as *const [u8; 4],
                        ));
                        if seg_sig == 0xFFEE_FFEE {
                            const DEBUG_HEAP_BITS: u32 = 0x4000_0060;
                            let h_flags = u32::from_le_bytes(core::ptr::read_unaligned(
                                proc_heap.add(0x70) as *const [u8; 4],
                            ));
                            let h_force = u32::from_le_bytes(core::ptr::read_unaligned(
                                proc_heap.add(0x74) as *const [u8; 4],
                            ));
                            if (h_flags & DEBUG_HEAP_BITS) != 0 || (h_force & DEBUG_HEAP_BITS) != 0
                            {
                                mask |= FLAG_HEAP_DEBUG_FLAG;
                            }
                        }
                    }
                }
            }
        }

        type CheckRemoteDbgFn = unsafe extern "system" fn(*mut c_void, *mut i32) -> i32;
        if let Some(raw) = crate::api_resolver::resolve_export_by_hash(
            crate::mod_hash!("kernel32.dll"),
            crate::api_hash!("CheckRemoteDebuggerPresent"),
        ) {
            let check_remote: CheckRemoteDbgFn = core::mem::transmute(raw);
            let mut remote = 0i32;
            if check_remote(GetCurrentProcess().0, &mut remote) != 0 && remote != 0 {
                mask |= FLAG_REMOTE_DEBUGGER;
            }
        }

        type NtQueryInfoFn =
            unsafe extern "system" fn(*mut c_void, u32, *mut c_void, u32, *mut u32) -> i32;
        let nt_query_fallback: Option<NtQueryInfoFn> = crate::api_resolver::resolve_export_by_hash(
            crate::mod_hash!("ntdll.dll"),
            crate::api_hash!("NtQueryInformationProcess"),
        )
        .map(|raw_fn| core::mem::transmute(raw_fn));

        let call_qip = |cls: u32, buf: *mut c_void, len: u32, out_len: *mut u32| -> Option<i32> {
            let proc_h = GetCurrentProcess().0;
            #[cfg(target_arch = "x86_64")]
            if let Some(st) = crate::syscall::indirect_nt_query_information_process(
                proc_h, cls, buf, len, out_len,
            ) {
                return Some(st);
            }
            nt_query_fallback.map(|f| f(proc_h, cls, buf, len, out_len))
        };

        let mut ret_len: u32 = 0;

        let cls_port = kiwi_obf_macro::obf_u32!(0x07);
        let mut debug_port: usize = 0;
        if call_qip(
            cls_port,
            (&mut debug_port as *mut usize).cast(),
            core::mem::size_of::<usize>() as u32,
            &mut ret_len,
        ) == Some(0)
            && debug_port != 0
        {
            mask |= FLAG_NT_DEBUG_PORT;
        }

        let cls_flags = kiwi_obf_macro::obf_u32!(0x1F);
        let mut debug_flags: u32 = 1;
        if call_qip(
            cls_flags,
            (&mut debug_flags as *mut u32).cast(),
            core::mem::size_of::<u32>() as u32,
            &mut ret_len,
        ) == Some(0)
            && debug_flags == 0
        {
            mask |= FLAG_NT_DEBUG_FLAGS;
        }

        let cls_obj = kiwi_obf_macro::obf_u32!(0x1E);
        let mut dbg_obj: usize = 0;
        if let Some(st_obj) = call_qip(
            cls_obj,
            (&mut dbg_obj as *mut usize).cast(),
            core::mem::size_of::<usize>() as u32,
            &mut ret_len,
        ) {
            if st_obj == 0 {
                if dbg_obj != 0 {
                    let _ = CloseHandle(HANDLE(dbg_obj as *mut c_void));
                }
                mask |= FLAG_NT_DEBUG_OBJECT;
            }
        }

        #[cfg(target_arch = "x86_64")]
        if scan_all_threads_hardware_breakpoints() {
            mask |= FLAG_HARDWARE_BREAKPOINT;
        }
    }

    crate::cff_flatten!(
        seed: 0xE5F6_0102_0304_0505,
        0 => {
            if check_text_page_rwx_tamper() {
                mask |= FLAG_TEXT_PAGE_RWX;
            }
        },
        1 => {
            if scan_suspicious_modules() {
                mask |= FLAG_SUSPICIOUS_MODULE;
            }
            if scan_debugger_processes() {
                mask |= FLAG_DEBUGGER_PROCESS;
            }
        },
        2 => {
            if scan_debugger_windows() {
                mask |= FLAG_DEBUGGER_WINDOW;
            }
            mask |= crate::anti_re::probe_re_environment();
        },
    );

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

#[cfg(all(windows, target_arch = "x86_64"))]
unsafe fn check_current_thread_hardware_breakpoints() -> bool {
    use core::ffi::c_void;
    use windows::Win32::System::Diagnostics::Debug::{CONTEXT, CONTEXT_FLAGS};
    use windows::Win32::System::Threading::GetCurrentThread;

    type NtGetCtxFn = unsafe extern "system" fn(*mut c_void, *mut CONTEXT) -> i32;
    let Some(raw_ctx) = crate::api_resolver::resolve_export_by_hash(
        crate::mod_hash!("ntdll.dll"),
        crate::api_hash!("NtGetContextThread"),
    ) else {
        return false;
    };
    let nt_get_ctx: NtGetCtxFn = core::mem::transmute(raw_ctx);
    let ctx_dbg_flags = kiwi_obf_macro::obf_u32!(0x0010_0010);
    let mut ctx: CONTEXT = core::mem::zeroed();
    ctx.ContextFlags = CONTEXT_FLAGS(ctx_dbg_flags);
    nt_get_ctx(GetCurrentThread().0, &mut ctx) == 0
        && ((ctx.Dr0 | ctx.Dr1 | ctx.Dr2 | ctx.Dr3) != 0 || (ctx.Dr7 & 0xFF) != 0)
}

#[cfg(windows)]
pub fn probe_debug_flags_fast(_inline_hook_suspects: u32) -> u64 {
    use core::ffi::c_void;
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::System::Threading::GetCurrentProcess;

    let mut mask = 0u64;

    unsafe {
        #[cfg(target_arch = "x86_64")]
        {
            let peb = crate::api_resolver::current_peb();
            if !peb.is_null() {
                if *peb.add(2) != 0 {
                    mask |= FLAG_IS_DEBUGGER_PRESENT;
                }
                let nt_global_off = kiwi_obf_macro::obf_u32!(0xBC) as usize;
                let nt_global_flag = u32::from_le_bytes(core::ptr::read_unaligned(
                    peb.add(nt_global_off) as *const [u8; 4],
                ));
                if (nt_global_flag & 0x70) != 0 {
                    mask |= FLAG_PEB_NT_GLOBAL_FLAG;
                }
            }
        }

        type NtQueryInfoFn =
            unsafe extern "system" fn(*mut c_void, u32, *mut c_void, u32, *mut u32) -> i32;
        let nt_query_fallback: Option<NtQueryInfoFn> = crate::api_resolver::resolve_export_by_hash(
            crate::mod_hash!("ntdll.dll"),
            crate::api_hash!("NtQueryInformationProcess"),
        )
        .map(|raw_fn| core::mem::transmute(raw_fn));

        let call_qip = |cls: u32, buf: *mut c_void, len: u32, out_len: *mut u32| -> Option<i32> {
            let proc_h = GetCurrentProcess().0;
            #[cfg(target_arch = "x86_64")]
            if let Some(st) = crate::syscall::indirect_nt_query_information_process(
                proc_h, cls, buf, len, out_len,
            ) {
                return Some(st);
            }
            nt_query_fallback.map(|f| f(proc_h, cls, buf, len, out_len))
        };

        let mut ret_len: u32 = 0;

        let cls_port = kiwi_obf_macro::obf_u32!(0x07);
        let mut debug_port: usize = 0;
        if call_qip(
            cls_port,
            (&mut debug_port as *mut usize).cast(),
            core::mem::size_of::<usize>() as u32,
            &mut ret_len,
        ) == Some(0)
            && debug_port != 0
        {
            mask |= FLAG_NT_DEBUG_PORT;
        }

        let cls_flags = kiwi_obf_macro::obf_u32!(0x1F);
        let mut debug_flags: u32 = 1;
        if call_qip(
            cls_flags,
            (&mut debug_flags as *mut u32).cast(),
            core::mem::size_of::<u32>() as u32,
            &mut ret_len,
        ) == Some(0)
            && debug_flags == 0
        {
            mask |= FLAG_NT_DEBUG_FLAGS;
        }

        let cls_obj = kiwi_obf_macro::obf_u32!(0x1E);
        let mut dbg_obj: usize = 0;
        if let Some(st_obj) = call_qip(
            cls_obj,
            (&mut dbg_obj as *mut usize).cast(),
            core::mem::size_of::<usize>() as u32,
            &mut ret_len,
        ) {
            if st_obj == 0 {
                if dbg_obj != 0 {
                    let _ = CloseHandle(HANDLE(dbg_obj as *mut c_void));
                }
                mask |= FLAG_NT_DEBUG_OBJECT;
            }
        }

        #[cfg(target_arch = "x86_64")]
        if check_current_thread_hardware_breakpoints() {
            mask |= FLAG_HARDWARE_BREAKPOINT;
        }
    }

    if check_text_page_rwx_tamper() {
        mask |= FLAG_TEXT_PAGE_RWX;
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

#[cfg(not(windows))]
pub fn probe_debug_flags_fast(_inline_hook_suspects: u32) -> u64 {
    0
}

#[cfg(not(windows))]
pub fn probe_debug_flags(_inline_hook_suspects: u32) -> u64 {
    0
}
