use serde::Serialize;

pub const MONITOR_FLAG_PROCESS: u64 = 1 << 0;
pub const MONITOR_FLAG_WINDOW: u64 = 1 << 1;
pub const MONITOR_FLAG_DRIVER: u64 = 1 << 2;
pub const MONITOR_FLAG_ETW_REGISTRY: u64 = 1 << 3;
pub const MONITOR_FLAG_API_HOOK: u64 = 1 << 4;
pub const MONITOR_FLAG_DOS_DEVICE: u64 = 1 << 5;
pub const MONITOR_FLAG_MITM_PROXY: u64 = 1 << 6;

#[derive(Debug, Clone, Default, Serialize)]
pub struct MonitorGuardReport {
    pub blocked: bool,
    pub flags: u64,
    pub soft_flags: u64,
    pub detected_tools: Vec<String>,
    pub user_message: Option<String>,
}

pub fn check_active_monitors(enforce_in_debug: bool) -> MonitorGuardReport {
    let mut report = MonitorGuardReport::default();

    #[cfg(windows)]
    {
        scan_capture_processes(&mut report);
        scan_capture_windows(&mut report);
        scan_capture_drivers(&mut report);
        scan_capture_dos_devices(&mut report);
        scan_registry_etw_sessions(&mut report);
        scan_local_mitm_proxy_soft(&mut report);
    }

    let should_block = if cfg!(debug_assertions) {
        enforce_in_debug && report.flags != 0
    } else {
        report.flags != 0
    };

    if should_block {
        report.blocked = true;
        report.user_message = Some(
            crate::obf_str!(
                "Active system monitoring or capture software was detected. Close capture utilities and retry."
            )
            .to_string(),
        );
    }

    report
}

#[cfg(windows)]
unsafe fn dynamic_load_library_pinned_w(name_w: *const u16) -> *mut core::ffi::c_void {
    use core::ffi::c_void;
    type LoadLibraryWFn = unsafe extern "system" fn(*const u16) -> *mut c_void;
    let Some(raw) = crate::api_resolver::resolve_export_by_hash(
        crate::mod_hash!("kernel32.dll"),
        crate::api_hash!("LoadLibraryW"),
    ) else {
        return core::ptr::null_mut();
    };
    let f: LoadLibraryWFn = core::mem::transmute(raw);
    f(name_w)
}

#[cfg(windows)]
#[kiwi_obf_macro::kiwi_obf]
fn scan_capture_processes(report: &mut MonitorGuardReport) {
    use core::ffi::c_void;
    use windows::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows::Win32::System::Diagnostics::ToolHelp::{PROCESSENTRY32W, TH32CS_SNAPPROCESS};

    type CreateSnapFn = unsafe extern "system" fn(u32, u32) -> *mut c_void;
    type Proc32Fn = unsafe extern "system" fn(*mut c_void, *mut PROCESSENTRY32W) -> i32;

    // All tool names are compile-time hashed (zero plaintext tool strings in .rdata!)
    let monitor_hashes: [u64; 30] = [
        crate::mod_hash!("procmon.exe"),
        crate::mod_hash!("procmon64.exe"),
        crate::mod_hash!("procmon64a.exe"),
        crate::mod_hash!("regshot.exe"),
        crate::mod_hash!("regshot-x64-unicode.exe"),
        crate::mod_hash!("regshot-x64-ansi.exe"),
        crate::mod_hash!("regshot-x86-unicode.exe"),
        crate::mod_hash!("regshot-x86-ansi.exe"),
        crate::mod_hash!("registrychangesview.exe"),
        crate::mod_hash!("regfromapp.exe"),
        crate::mod_hash!("apimonitor-x64.exe"),
        crate::mod_hash!("apimonitor-x86.exe"),
        crate::mod_hash!("processhacker.exe"),
        crate::mod_hash!("systeminformer.exe"),
        crate::mod_hash!("procdump.exe"),
        crate::mod_hash!("procdump64.exe"),
        crate::mod_hash!("pe-sieve64.exe"),
        crate::mod_hash!("hollows_hunter64.exe"),
        crate::mod_hash!("silketw.exe"),
        crate::mod_hash!("ksdumperclient.exe"),
        crate::mod_hash!("frida.exe"),
        crate::mod_hash!("frida-server.exe"),
        crate::mod_hash!("x64dbg.exe"),
        crate::mod_hash!("x32dbg.exe"),
        crate::mod_hash!("x96dbg.exe"),
        crate::mod_hash!("httpdebuggerpro.exe"),
        crate::mod_hash!("httpdebuggerui.exe"),
        crate::mod_hash!("mitmproxy.exe"),
        crate::mod_hash!("mitmdump.exe"),
        crate::mod_hash!("mitmweb.exe"),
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
            return;
        };

        let create_snap: CreateSnapFn = core::mem::transmute(raw_snap);
        let proc_first: Proc32Fn = core::mem::transmute(raw_first);
        let proc_next: Proc32Fn = core::mem::transmute(raw_next);

        let snap = create_snap(TH32CS_SNAPPROCESS.0, 0);
        if snap.is_null() || snap == INVALID_HANDLE_VALUE.0 {
            return;
        }
        let mut entry = PROCESSENTRY32W {
            dwSize: core::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let salt = crate::shield_gen::SHIELD_BUILD_SALT;
        if proc_first(snap, &mut entry) != 0 {
            loop {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..len]).to_ascii_lowercase();
                let h = crate::api_resolver::hash_module_name(name.as_bytes(), salt);
                if monitor_hashes.contains(&h) {
                    report.flags |= MONITOR_FLAG_PROCESS;
                    if !report.detected_tools.contains(&name) {
                        report.detected_tools.push(name);
                    }
                }
                if proc_next(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        let _ = CloseHandle(HANDLE(snap));
    }
}

#[cfg(windows)]
#[kiwi_obf_macro::kiwi_obf]
fn scan_capture_windows(report: &mut MonitorGuardReport) {
    use core::ffi::c_void;
    type FindWindowWFn = unsafe extern "system" fn(*const u16, *const u16) -> *mut c_void;

    unsafe {
        #[cfg(target_arch = "x86_64")]
        let Some(pinned) = crate::api_resolver::resolve_pinned_export_by_hash(
            crate::mod_hash!("user32.dll"),
            crate::api_hash!("FindWindowW"),
        ) else {
            return;
        };
        #[cfg(target_arch = "x86_64")]
        let find_win: FindWindowWFn = core::mem::transmute(pinned.as_ptr());
        #[cfg(not(target_arch = "x86_64"))]
        let find_win: FindWindowWFn = {
            let Some(raw) = crate::api_resolver::resolve_export_by_hash(
                crate::mod_hash!("user32.dll"),
                crate::api_hash!("FindWindowW"),
            ) else {
                return;
            };
            core::mem::transmute(raw)
        };

        let c0 = crate::obf_wstr!("PROCMON_WINDOW_CLASS");
        let c1 = crate::obf_wstr!("ProcessHacker");
        let c2 = crate::obf_wstr!("Regshot");
        let c3 = crate::obf_wstr!("SystemInformer");
        let checks: [(&[u16], &str); 4] = [
            (&c0[..], "w0"),
            (&c1[..], "w1"),
            (&c2[..], "w2"),
            (&c3[..], "w3"),
        ];
        for (cls_w, tag_id) in checks {
            if !find_win(cls_w.as_ptr(), core::ptr::null()).is_null() {
                report.flags |= MONITOR_FLAG_WINDOW;
                let tag = format!("win:{tag_id}");
                if !report.detected_tools.contains(&tag) {
                    report.detected_tools.push(tag);
                }
            }
        }
    }
}

#[cfg(windows)]
#[kiwi_obf_macro::kiwi_obf]
fn scan_capture_drivers(report: &mut MonitorGuardReport) {
    use core::ffi::c_void;

    type EnumDeviceDriversFn = unsafe extern "system" fn(*mut *mut c_void, u32, *mut u32) -> i32;
    type GetDriverBaseNameWFn = unsafe extern "system" fn(*mut c_void, *mut u16, u32) -> u32;

    let hard_driver_hashes: [u64; 6] = [
        crate::mod_hash!("kprocesshacker.sys"),
        crate::mod_hash!("ksysteminformer.sys"),
        crate::mod_hash!("dbk64.sys"),
        crate::mod_hash!("dbk32.sys"),
        crate::mod_hash!("titanhide.sys"),
        crate::mod_hash!("hyperhide.sys"),
    ];
    let soft_driver_hashes: [u64; 1] = [crate::mod_hash!("sysmondrv.sys")];

    let pfx_procmon = crate::obf_str!("procmon");
    let pfx_httpdbg = crate::obf_str!("httpdebugger");
    let pfx_cedrv = crate::obf_str!("cedriver");
    let sfx_sys = crate::obf_str!(".sys");

    unsafe {
        static DRIVER_API_CACHE: std::sync::OnceLock<Option<(usize, usize)>> =
            std::sync::OnceLock::new();
        let cached = *DRIVER_API_CACHE.get_or_init(|| {
            let resolve_pair = || {
                let e = crate::api_resolver::resolve_export_by_hash(
                    crate::mod_hash!("kernel32.dll"),
                    crate::api_hash!("K32EnumDeviceDrivers"),
                )
                .or_else(|| {
                    crate::api_resolver::resolve_export_by_hash(
                        crate::mod_hash!("psapi.dll"),
                        crate::api_hash!("EnumDeviceDrivers"),
                    )
                });
                let g = crate::api_resolver::resolve_export_by_hash(
                    crate::mod_hash!("kernel32.dll"),
                    crate::api_hash!("K32GetDeviceDriverBaseNameW"),
                )
                .or_else(|| {
                    crate::api_resolver::resolve_export_by_hash(
                        crate::mod_hash!("psapi.dll"),
                        crate::api_hash!("GetDeviceDriverBaseNameW"),
                    )
                });
                (e, g)
            };
            let (mut raw_enum, mut raw_name) = resolve_pair();
            if raw_enum.is_none() || raw_name.is_none() {
                let psapi_w = crate::obf_wstr!("psapi.dll");
                let _ = dynamic_load_library_pinned_w(psapi_w.as_ptr());
                let (e2, g2) = resolve_pair();
                raw_enum = e2;
                raw_name = g2;
            }
            match (raw_enum, raw_name) {
                (Some(e), Some(g)) => Some((e as usize, g as usize)),
                _ => None,
            }
        });

        let Some((raw_e, raw_g)) = cached else {
            return;
        };
        let enum_drivers: EnumDeviceDriversFn = core::mem::transmute(raw_e);
        let get_name: GetDriverBaseNameWFn = core::mem::transmute(raw_g);

        let mut drivers: Vec<*mut c_void> = vec![core::ptr::null_mut(); 1024];
        let mut needed: u32 = 0;
        let bytes = (drivers.len() * core::mem::size_of::<*mut c_void>()) as u32;
        if enum_drivers(drivers.as_mut_ptr(), bytes, &mut needed) == 0 {
            return;
        }
        let count = ((needed as usize) / core::mem::size_of::<*mut c_void>()).min(drivers.len());
        let mut name_buf = [0u16; 260];
        let salt = crate::shield_gen::SHIELD_BUILD_SALT;

        for &drv in &drivers[..count] {
            if drv.is_null() {
                continue;
            }
            let len = get_name(drv, name_buf.as_mut_ptr(), name_buf.len() as u32) as usize;
            if len == 0 {
                continue;
            }
            let base = String::from_utf16_lossy(&name_buf[..len.min(name_buf.len())])
                .to_ascii_lowercase();
            let h = crate::api_resolver::hash_module_name(base.as_bytes(), salt);
            let is_hard = hard_driver_hashes.contains(&h)
                || (base.ends_with(sfx_sys.as_str())
                    && (base.starts_with(pfx_procmon.as_str())
                        || base.starts_with(pfx_httpdbg.as_str())
                        || base.starts_with(pfx_cedrv.as_str())));

            if is_hard {
                report.flags |= MONITOR_FLAG_DRIVER;
                let tag = format!("drv:{base}");
                if !report.detected_tools.contains(&tag) {
                    report.detected_tools.push(tag);
                }
            } else if soft_driver_hashes.contains(&h) {
                // Defensive Sysmon installations are soft telemetry so dev/power-user PCs are not falsely blocked
                report.soft_flags |= MONITOR_FLAG_DRIVER;
            }
        }
    }
}

/// Passive read-only `QueryDosDeviceW` check for symbolic links exposed by known capture /
/// kernel RE drivers (catches renamed binaries even when driver enumeration is restricted).
#[cfg(windows)]
#[kiwi_obf_macro::kiwi_obf]
fn scan_capture_dos_devices(report: &mut MonitorGuardReport) {
    type QueryDosDeviceWFn = unsafe extern "system" fn(*const u16, *mut u16, u32) -> u32;

    unsafe {
        let Some(raw) = crate::api_resolver::resolve_export_by_hash(
            crate::mod_hash!("kernel32.dll"),
            crate::api_hash!("QueryDosDeviceW"),
        ) else {
            return;
        };
        let query_dos: QueryDosDeviceWFn = core::mem::transmute(raw);

        let d0 = crate::obf_wstr!("ProcmonDebugLogger");
        let d1 = crate::obf_wstr!("CEDRIVER73");
        let d2 = crate::obf_wstr!("DBKProcList60");
        let d3 = crate::obf_wstr!("TitanHide");
        let d4 = crate::obf_wstr!("KProcessHacker3");
        let d5 = crate::obf_wstr!("KSystemInformer");

        let symlinks: [(&[u16], &str); 6] = [
            (&d0[..], "dos0"),
            (&d1[..], "dos1"),
            (&d2[..], "dos2"),
            (&d3[..], "dos3"),
            (&d4[..], "dos4"),
            (&d5[..], "dos5"),
        ];

        let mut target_buf = [0u16; 260];
        for (sym_w, id) in symlinks {
            let written = query_dos(sym_w.as_ptr(), target_buf.as_mut_ptr(), target_buf.len() as u32);
            let exists = written > 0
                || windows::Win32::Foundation::GetLastError()
                    == windows::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
            if exists {
                report.flags |= MONITOR_FLAG_DOS_DEVICE | MONITOR_FLAG_DRIVER;
                let tag = format!("dev:{id}");
                if !report.detected_tools.contains(&tag) {
                    report.detected_tools.push(tag);
                }
            }
        }
    }
}

#[cfg(windows)]
#[kiwi_obf_macro::kiwi_obf]
fn scan_registry_etw_sessions(report: &mut MonitorGuardReport) {
    use core::ffi::c_void;

    #[repr(C)]
    struct WnodeHeader {
        buffer_size: u32,
        provider_id: u32,
        historical_context: u64,
        timestamp: i64,
        guid: [u8; 16],
        client_context: u32,
        flags: u32,
    }

    #[repr(C)]
    struct EventTraceProperties {
        wnode: WnodeHeader,
        buffer_size: u32,
        minimum_buffers: u32,
        maximum_buffers: u32,
        maximum_file_size: u32,
        log_file_mode: u32,
        flush_timer: u32,
        enable_flags: u32,
        age_limit: i32,
        number_of_buffers: u32,
        free_buffers: u32,
        events_lost: u32,
        buffers_written: u32,
        log_buffers_lost: u32,
        real_time_buffers_lost: u32,
        logger_thread_id: *mut c_void,
        log_file_name_offset: u32,
        logger_name_offset: u32,
    }

    type QueryAllTracesWFn =
        unsafe extern "system" fn(*mut *mut EventTraceProperties, u32, *mut u32) -> u32;

    const INITIAL_SESSIONS: usize = 128;
    const MAX_SESSIONS_CAP: usize = 512;
    const ERROR_MORE_DATA: u32 = 234;
    const STR_BUF_BYTES: usize = 512;
    const EVENT_TRACE_FLAG_REGISTRY: u32 = 0x0002_0000;

    // Known capture-session denylist (eliminates false positives on Defender/Bitdefender/Kaspersky/
    // Malwarebytes/ESET/Win11 PerfDiag/GameBar ETW sessions while catching real capture tools!)
    let s0 = crate::obf_str!("procmon");
    let s1 = crate::obf_str!("silketw");
    let s2 = crate::obf_str!("regmon");
    let s3 = crate::obf_str!("regshot");
    let s4 = crate::obf_str!("etw_reg");
    let s5 = crate::obf_str!("frida");
    let nt_kernel = crate::obf_str!("nt kernel logger");
    let suspicious_substrs = [
        s0.as_str(),
        s1.as_str(),
        s2.as_str(),
        s3.as_str(),
        s4.as_str(),
        s5.as_str(),
    ];

    unsafe {
        static ETW_QUERY_CACHE: std::sync::OnceLock<Option<usize>> = std::sync::OnceLock::new();
        let raw_opt = *ETW_QUERY_CACHE.get_or_init(|| {
            let mut f = crate::api_resolver::resolve_export_by_hash(
                crate::mod_hash!("advapi32.dll"),
                crate::api_hash!("QueryAllTracesW"),
            )
            .or_else(|| {
                crate::api_resolver::resolve_export_by_hash(
                    crate::mod_hash!("sechost.dll"),
                    crate::api_hash!("QueryAllTracesW"),
                )
            });
            if f.is_none() {
                let adv_w = crate::obf_wstr!("advapi32.dll");
                let _ = dynamic_load_library_pinned_w(adv_w.as_ptr());
                f = crate::api_resolver::resolve_export_by_hash(
                    crate::mod_hash!("advapi32.dll"),
                    crate::api_hash!("QueryAllTracesW"),
                )
                .or_else(|| {
                    crate::api_resolver::resolve_export_by_hash(
                        crate::mod_hash!("sechost.dll"),
                        crate::api_hash!("QueryAllTracesW"),
                    )
                });
            }
            f.map(|p| p as usize)
        });
        let Some(raw) = raw_opt else {
            return;
        };
        let query_all: QueryAllTracesWFn = core::mem::transmute(raw);

        // Allocate `Vec<u64>` per entry to guarantee 8-byte alignment for `EventTraceProperties` (no UB!)
        let prop_size = core::mem::size_of::<EventTraceProperties>() + STR_BUF_BYTES * 2;
        let prop_u64s = prop_size.div_ceil(core::mem::size_of::<u64>());
        let aligned_prop_bytes = prop_u64s * core::mem::size_of::<u64>();

        let mut cap = INITIAL_SESSIONS;
        let mut backing: Vec<Vec<u64>>;
        let mut ptrs: Vec<*mut EventTraceProperties>;
        let mut count: u32 = 0;

        loop {
            backing = (0..cap).map(|_| vec![0u64; prop_u64s]).collect();
            ptrs = Vec::with_capacity(cap);
            for buf in &mut backing {
                let p = buf.as_mut_ptr() as *mut EventTraceProperties;
                (*p).wnode.buffer_size = aligned_prop_bytes as u32;
                (*p).logger_name_offset = core::mem::size_of::<EventTraceProperties>() as u32;
                (*p).log_file_name_offset =
                    (core::mem::size_of::<EventTraceProperties>() + STR_BUF_BYTES) as u32;
                ptrs.push(p);
            }
            let rc = query_all(ptrs.as_mut_ptr(), cap as u32, &mut count);
            if rc == 0 {
                break;
            }
            if rc == ERROR_MORE_DATA && cap < MAX_SESSIONS_CAP {
                cap = (cap * 2).min(MAX_SESSIONS_CAP);
                continue;
            }
            return;
        }

        let n = (count as usize).min(cap);
        for (p, buf) in ptrs.iter().zip(backing.iter()).take(n) {
            let name_off = (**p).logger_name_offset as usize;
            let enable_flags = (**p).enable_flags;
            if name_off == 0 || (name_off & 1) != 0 || name_off >= aligned_prop_bytes {
                continue;
            }
            let raw_bytes_ptr = buf.as_ptr() as *const u8;
            let raw_u16 = core::slice::from_raw_parts(
                raw_bytes_ptr.add(name_off) as *const u16,
                (aligned_prop_bytes - name_off) / 2,
            );
            let len = raw_u16
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(raw_u16.len());
            let session_name = String::from_utf16_lossy(&raw_u16[..len]);
            let lower = session_name.to_ascii_lowercase();

            let explicitly_suspicious = suspicious_substrs.iter().any(|s| lower.contains(s));
            let is_nt_kernel_reg =
                lower == nt_kernel.as_str() && (enable_flags & EVENT_TRACE_FLAG_REGISTRY) != 0;

            if explicitly_suspicious || is_nt_kernel_reg {
                report.flags |= MONITOR_FLAG_ETW_REGISTRY;
                let tag = format!("etw:{session_name}");
                if !report.detected_tools.contains(&tag) {
                    report.detected_tools.push(tag);
                }
            }
        }
    }
}

/// Passive soft-telemetry check for Windows Internet Settings localhost MITM proxies
/// (Fiddler `:8888`, Charles `:8888`, mitmproxy/Burp `:8080`, Proxyman `:9090`).
#[cfg(windows)]
fn scan_local_mitm_proxy_soft(report: &mut MonitorGuardReport) {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ,
        REG_DWORD, REG_SZ, REG_VALUE_TYPE,
    };

    let subkey_w = crate::obf_wstr!(
        "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings"
    );
    let enable_w = crate::obf_wstr!("ProxyEnable");
    let server_w = crate::obf_wstr!("ProxyServer");

    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey_w.as_ptr()),
            0,
            KEY_READ,
            &mut hkey,
        )
        .is_err()
        {
            return;
        }
        let mut enabled: u32 = 0;
        let mut sz = core::mem::size_of::<u32>() as u32;
        let mut ty = REG_VALUE_TYPE::default();
        let ok = RegQueryValueExW(
            hkey,
            PCWSTR(enable_w.as_ptr()),
            None,
            Some(&mut ty),
            Some((&mut enabled as *mut u32).cast()),
            Some(&mut sz),
        )
        .is_ok()
            && ty == REG_DWORD
            && enabled != 0;

        if ok {
            let mut srv_buf = [0u16; 256];
            let mut srv_sz = (srv_buf.len() * 2) as u32;
            let mut srv_ty = REG_VALUE_TYPE::default();
            if RegQueryValueExW(
                hkey,
                PCWSTR(server_w.as_ptr()),
                None,
                Some(&mut srv_ty),
                Some(srv_buf.as_mut_ptr().cast()),
                Some(&mut srv_sz),
            )
            .is_ok()
                && srv_ty == REG_SZ
            {
                let u16_len = (srv_sz as usize / 2).min(srv_buf.len());
                let srv = String::from_utf16_lossy(&srv_buf[..u16_len])
                    .trim_end_matches('\0')
                    .to_ascii_lowercase();
                let p_local = crate::obf_str!("127.0.0.1");
                let p_lh = crate::obf_str!("localhost");
                if srv.contains(p_local.as_str()) || srv.contains(p_lh.as_str()) {
                    report.soft_flags |= MONITOR_FLAG_MITM_PROXY;
                }
            }
        }
        let _ = RegCloseKey(hkey);
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn monitor_guard_runs_cleanly() {
        let rep = check_active_monitors(false);
        assert!(!rep.blocked);
        assert_eq!(rep.flags, 0, "unexpected capture tool flags on dev machine: {:?}", rep.detected_tools);
    }
}
