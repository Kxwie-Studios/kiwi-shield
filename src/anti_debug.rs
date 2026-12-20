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

        type NtSetInfoThreadFn = unsafe extern "system" fn(*mut c_void, u32, *const c_void, u32) -> i32;
        if let Some(raw) = crate::api_resolver::resolve_export_by_hash(
            crate::mod_hash!("ntdll.dll"),
            crate::api_hash!("NtSetInformationThread"),
        ) {
            let f: NtSetInfoThreadFn = core::mem::transmute(raw);
            return f(GetCurrentThread().0, 0x11, core::ptr::null(), 0) == 0;
        }
        false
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
        VirtualQuery, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY,
        PAGE_READWRITE,
    };

    unsafe {
        #[cfg(target_arch = "x86_64")]
        let base = {
            let peb = crate::api_resolver::current_peb();
            if peb.is_null() {
                return false;
            }
            *(peb.add(0x10) as *const *const u8)
        };
        #[cfg(not(target_arch = "x86_64"))]
        let base: *const u8 = core::ptr::null();

        if base.is_null() || *base != b'M' || *base.add(1) != b'Z' {
            return false;
        }
        let e_lfanew = u32::from_le_bytes(*(base.add(0x3C) as *const [u8; 4])) as usize;
        if e_lfanew > 0x10_0000 {
            return false;
        }
        let nt = base.add(e_lfanew);
        let num_sections = u16::from_le_bytes(*(nt.add(6) as *const [u8; 2])) as usize;
        let opt_size = u16::from_le_bytes(*(nt.add(20) as *const [u8; 2])) as usize;
        let sec_table = nt.add(24 + opt_size);

        for i in 0..num_sections {
            let sec = sec_table.add(i * 40);
            let name = core::slice::from_raw_parts(sec, 8);
            if name.starts_with(b".text\0") || name.starts_with(b".rdata\0") {
                let vsize = u32::from_le_bytes(*(sec.add(8) as *const [u8; 4])) as usize;
                let va = u32::from_le_bytes(*(sec.add(12) as *const [u8; 4])) as usize;
                let sec_start = base.add(va) as usize;
                let sec_end = sec_start.saturating_add(vsize.max(4096));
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
                    let prot = mbi.Protect;
                    if prot == PAGE_EXECUTE_READWRITE
                        || prot == PAGE_EXECUTE_WRITECOPY
                        || prot == PAGE_READWRITE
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
            crate::mod_hash!("frida-gadget.dll"),
            crate::mod_hash!("vehdebug-x86_64.dll"),
            crate::mod_hash!("ScyllaHide.dll"),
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

    let hard_targets = [
        crate::obf_str!("x64dbg.exe"),
        crate::obf_str!("x32dbg.exe"),
        crate::obf_str!("ollydbg.exe"),
        crate::obf_str!("cheatengine-x86_64.exe"),
        crate::obf_str!("cheatengine-i386.exe"),
        crate::obf_str!("httpdebuggerui.exe"),
        crate::obf_str!("frida-server.exe"),
    ];
    let soft_dev_tools = [
        crate::obf_str!("ida64.exe"),
        crate::obf_str!("ida.exe"),
        crate::obf_str!("windbg.exe"),
        crate::obf_str!("dnspy.exe"),
        crate::obf_str!("fiddler.exe"),
        crate::obf_str!("charles.exe"),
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
        if proc_first(raw_h, &mut entry) != 0 {
            loop {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let proc_name =
                    String::from_utf16_lossy(&entry.szExeFile[..len]).to_ascii_lowercase();
                if hard_targets.iter().any(|t| proc_name == t.as_str()) {
                    hard_found = true;
                }
                if soft_dev_tools.iter().any(|t| proc_name == t.as_str()) {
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
        let Some(raw) = crate::api_resolver::resolve_export_by_hash(
            crate::mod_hash!("user32.dll"),
            crate::api_hash!("FindWindowA"),
        ) else {
            return false;
        };
        let find_win: FindWindowAFn = core::mem::transmute(raw);
        let classes = [crate::obf_str!("OLLYDBG\0")];
        for cls in &classes {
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
fn probe_timing_anomaly_soft() -> u64 {
    use windows::Win32::System::Performance::{
        QueryPerformanceCounter, QueryPerformanceFrequency,
    };

    unsafe {
        let mut freq = 0i64;
        let mut q0 = 0i64;
        let mut q1 = 0i64;
        let _ = QueryPerformanceFrequency(&mut freq);
        let _ = QueryPerformanceCounter(&mut q0);
        let t0 = core::arch::x86_64::_rdtsc();
        let mut acc = 0x1337_5A5Au64;
        for i in 0..128u64 {
            acc = core::hint::black_box(acc.wrapping_mul(31).wrapping_add(i ^ 0xA5));
        }
        let t1 = core::arch::x86_64::_rdtsc();
        let _ = QueryPerformanceCounter(&mut q1);
        core::hint::black_box(acc);

        let mut raw_flags = 0u64;
        if t1.saturating_sub(t0) > 25_000_000 {
            raw_flags |= FLAG_RDTSC_ANOMALY;
        }
        if freq > 0 {
            let elapsed_ms = ((q1 - q0).max(0) as u128 * 1000) / (freq as u128);
            if elapsed_ms > 20 {
                raw_flags |= FLAG_TIMING_DRIFT;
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
    use windows::Win32::System::Diagnostics::Debug::{CONTEXT, CONTEXT_FLAGS};
    use windows::Win32::System::Threading::{GetCurrentProcess, GetCurrentThread};

    let mut mask = 0u64;

    unsafe {
        #[cfg(target_arch = "x86_64")]
        {
            let peb = crate::api_resolver::current_peb();
            if !peb.is_null() {
                if *peb.add(2) != 0 {
                    mask |= FLAG_IS_DEBUGGER_PRESENT;
                }
                let nt_global_flag = u32::from_le_bytes(*(peb.add(0xBC) as *const [u8; 4]));
                if (nt_global_flag & 0x70) != 0 {
                    mask |= FLAG_PEB_NT_GLOBAL_FLAG;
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
        if let Some(raw_fn) = crate::api_resolver::resolve_export_by_hash(
            crate::mod_hash!("ntdll.dll"),
            crate::api_hash!("NtQueryInformationProcess"),
        ) {
            let nt_query: NtQueryInfoFn = core::mem::transmute(raw_fn);
            let mut ret_len: u32 = 0;

            let mut debug_port: usize = 0;
            if nt_query(
                GetCurrentProcess().0,
                0x07,
                (&mut debug_port as *mut usize).cast(),
                core::mem::size_of::<usize>() as u32,
                &mut ret_len,
            ) == 0
                && debug_port != 0
            {
                mask |= FLAG_NT_DEBUG_PORT;
            }

            let mut debug_flags: u32 = 1;
            if nt_query(
                GetCurrentProcess().0,
                0x1F,
                (&mut debug_flags as *mut u32).cast(),
                core::mem::size_of::<u32>() as u32,
                &mut ret_len,
            ) == 0
                && debug_flags == 0
            {
                mask |= FLAG_NT_DEBUG_FLAGS;
            }

            let mut dbg_obj: usize = 0;
            if nt_query(
                GetCurrentProcess().0,
                0x1E,
                (&mut dbg_obj as *mut usize).cast(),
                core::mem::size_of::<usize>() as u32,
                &mut ret_len,
            ) == 0
                && dbg_obj != 0
            {
                mask |= FLAG_NT_DEBUG_OBJECT;
            }
        }

        #[cfg(target_arch = "x86_64")]
        {
            type NtGetCtxFn = unsafe extern "system" fn(*mut c_void, *mut CONTEXT) -> i32;
            if let Some(raw_ctx) = crate::api_resolver::resolve_export_by_hash(
                crate::mod_hash!("ntdll.dll"),
                crate::api_hash!("NtGetContextThread"),
            ) {
                let nt_get_ctx: NtGetCtxFn = core::mem::transmute(raw_ctx);
                const CONTEXT_DEBUG_REGISTERS_AMD64: u32 = 0x0010_0010;
                let mut ctx: CONTEXT = core::mem::zeroed();
                ctx.ContextFlags = CONTEXT_FLAGS(CONTEXT_DEBUG_REGISTERS_AMD64);
                if nt_get_ctx(GetCurrentThread().0, &mut ctx) == 0
                    && (ctx.Dr0 | ctx.Dr1 | ctx.Dr2 | ctx.Dr3) != 0
                {
                    mask |= FLAG_HARDWARE_BREAKPOINT;
                }
            }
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

#[cfg(not(windows))]
pub fn probe_debug_flags(_inline_hook_suspects: u32) -> u64 {
    0
}
