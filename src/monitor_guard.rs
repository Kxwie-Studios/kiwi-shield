use serde::Serialize;

pub const MONITOR_FLAG_PROCESS: u64 = 1 << 0;
pub const MONITOR_FLAG_WINDOW: u64 = 1 << 1;
pub const MONITOR_FLAG_DRIVER: u64 = 1 << 2;
pub const MONITOR_FLAG_ETW_REGISTRY: u64 = 1 << 3;

#[derive(Debug, Clone, Default, Serialize)]
pub struct MonitorGuardReport {
    pub blocked: bool,
    pub flags: u64,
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
        scan_registry_etw_sessions(&mut report);
    }

    let should_block = if cfg!(debug_assertions) {
        enforce_in_debug && report.flags != 0
    } else {
        report.flags != 0
    };

    if should_block {
        report.blocked = true;
        report.user_message = Some(
            "Active system monitoring or capture software was detected. Close capture utilities and retry."
                .to_string(),
        );
    }

    report
}

#[cfg(windows)]
fn scan_capture_processes(report: &mut MonitorGuardReport) {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    const MONITOR_EXES: &[&str] = &[
        "procmon.exe",
        "procmon64.exe",
        "procmon64a.exe",
        "regshot.exe",
        "regshot-x64-unicode.exe",
        "regshot-x64-ansi.exe",
        "regshot-x86-unicode.exe",
        "regshot-x86-ansi.exe",
        "registrychangesview.exe",
        "regfromapp.exe",
        "apimonitor-x64.exe",
        "apimonitor-x86.exe",
        "processhacker.exe",
        "systeminformer.exe",
        "procdump.exe",
        "procdump64.exe",
        "pe-sieve64.exe",
        "hollows_hunter64.exe",
        "silketw.exe",
        "ksdumperclient.exe",
        "frida.exe",
        "frida-server.exe",
        "x64dbg.exe",
        "x32dbg.exe",
    ];

    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return;
        };
        let mut entry = PROCESSENTRY32W {
            dwSize: core::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if Process32FirstW(snap, &mut entry).is_ok() {
            loop {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..len]).to_ascii_lowercase();
                if MONITOR_EXES.iter().any(|&m| name == m) {
                    report.flags |= MONITOR_FLAG_PROCESS;
                    if !report.detected_tools.contains(&name) {
                        report.detected_tools.push(name);
                    }
                }
                if Process32NextW(snap, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
    }
}

#[cfg(windows)]
fn scan_capture_windows(report: &mut MonitorGuardReport) {
    use windows::core::PCWSTR;
    use windows::Win32::UI::WindowsAndMessaging::FindWindowW;

    const CLASSES: &[&str] = &["PROCMON_WINDOW_CLASS", "ProcessHacker", "Regshot"];
    for cls in CLASSES {
        let wide: Vec<u16> = cls.encode_utf16().chain(core::iter::once(0)).collect();
        let hwnd = unsafe { FindWindowW(PCWSTR(wide.as_ptr()), PCWSTR::null()) };
        if let Ok(h) = hwnd {
            if !h.0.is_null() {
                report.flags |= MONITOR_FLAG_WINDOW;
                let tag = format!("window:{cls}");
                if !report.detected_tools.contains(&tag) {
                    report.detected_tools.push(tag);
                }
            }
        }
    }
}

#[cfg(windows)]
fn scan_capture_drivers(report: &mut MonitorGuardReport) {
    use core::ffi::c_void;
    use windows::Win32::System::ProcessStatus::{EnumDeviceDrivers, GetDeviceDriverBaseNameW};

    const CAPTURE_DRIVERS: &[&str] = &[
        "procmon26.sys",
        "procmon25.sys",
        "procmon24.sys",
        "procmon23.sys",
        "sysmondrv.sys",
        "kprocesshacker.sys",
        "ksysteminformer.sys",
        "dbk64.sys",
    ];

    unsafe {
        let mut drivers: Vec<*mut c_void> = vec![core::ptr::null_mut(); 1024];
        let mut needed: u32 = 0;
        let bytes = (drivers.len() * core::mem::size_of::<*mut c_void>()) as u32;
        if EnumDeviceDrivers(drivers.as_mut_ptr(), bytes, &mut needed).is_err() {
            return;
        }
        let count = ((needed as usize) / core::mem::size_of::<*mut c_void>()).min(drivers.len());
        let mut name_buf = [0u16; 260];
        for &drv in &drivers[..count] {
            if drv.is_null() {
                continue;
            }
            let len = GetDeviceDriverBaseNameW(drv, &mut name_buf) as usize;
            if len == 0 {
                continue;
            }
            let base = String::from_utf16_lossy(&name_buf[..len.min(name_buf.len())])
                .to_ascii_lowercase();
            if CAPTURE_DRIVERS.iter().any(|&d| base == d) {
                report.flags |= MONITOR_FLAG_DRIVER;
                let tag = format!("driver:{base}");
                if !report.detected_tools.contains(&tag) {
                    report.detected_tools.push(tag);
                }
            }
        }
    }
}

#[cfg(windows)]
fn scan_registry_etw_sessions(report: &mut MonitorGuardReport) {
    use core::ffi::c_void;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{FreeLibrary, HMODULE};
    use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    struct LibraryGuard(HMODULE);
    impl Drop for LibraryGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = FreeLibrary(self.0);
            }
        }
    }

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

    const SAFE_OS_EXACT: &[&str] = &[
        "eventlog-system",
        "eventlog-application",
        "eventlog-security",
        "defenderapilogger",
        "defenderauditlogger",
        "senseir",
        "senseauditlogger",
        "diagtrack-listener",
        "circular kernel context logger",
        "readyboot",
        "sqmlogger",
        "ubpm",
        "wifisession",
        "lwtnetlog",
        "netcore",
        "ncsi",
        "screenonpowerstudytracesession",
        "sleepstudy",
        "radevent",
        "cloudfilesdiagnostic",
        "wdicontextlog",
        "appmodel",
        "cloudexperiencehostoobe",
    ];

    const SUSPICIOUS_SESSION_SUBSTRS: &[&str] = &[
        "procmon",
        "sysmon",
        "silketw",
        "regmon",
        "regshot",
        "etw_reg",
        "frida",
    ];

    unsafe {
        let lib_w: Vec<u16> = "advapi32.dll\0".encode_utf16().collect();
        let Ok(hmod) = LoadLibraryW(PCWSTR(lib_w.as_ptr())) else {
            return;
        };
        let _lib_guard = LibraryGuard(hmod);
        let Some(raw) = GetProcAddress(hmod, windows::core::s!("QueryAllTracesW")) else {
            return;
        };
        let query_all: QueryAllTracesWFn = core::mem::transmute(raw);

        let prop_size = core::mem::size_of::<EventTraceProperties>() + STR_BUF_BYTES * 2;
        let mut cap = INITIAL_SESSIONS;
        let mut backing: Vec<Vec<u8>>;
        let mut ptrs: Vec<*mut EventTraceProperties>;
        let mut count: u32 = 0;

        loop {
            backing = (0..cap).map(|_| vec![0u8; prop_size]).collect();
            ptrs = Vec::with_capacity(cap);
            for buf in &mut backing {
                let p = buf.as_mut_ptr() as *mut EventTraceProperties;
                (*p).wnode.buffer_size = prop_size as u32;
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
            if name_off == 0 || name_off >= prop_size {
                continue;
            }
            let raw_u16 = core::slice::from_raw_parts(
                buf.as_ptr().add(name_off) as *const u16,
                (prop_size - name_off) / 2,
            );
            let len = raw_u16.iter().position(|&c| c == 0).unwrap_or(0);
            let session_name = String::from_utf16_lossy(&raw_u16[..len]);
            let lower = session_name.to_ascii_lowercase();

            let explicitly_suspicious = SUSPICIOUS_SESSION_SUBSTRS
                .iter()
                .any(|s| lower.contains(s));
            let is_nt_kernel_reg =
                lower == "nt kernel logger" && (enable_flags & EVENT_TRACE_FLAG_REGISTRY) != 0;
            let is_safe_os = SAFE_OS_EXACT.iter().any(|&exact| lower == exact)
                || lower.starts_with("autologger-diagtrack");
            let is_custom_reg_etw = (enable_flags & EVENT_TRACE_FLAG_REGISTRY) != 0 && !is_safe_os;

            if explicitly_suspicious || is_nt_kernel_reg || is_custom_reg_etw {
                report.flags |= MONITOR_FLAG_ETW_REGISTRY;
                let tag = format!("etw:{session_name}");
                if !report.detected_tools.contains(&tag) {
                    report.detected_tools.push(tag);
                }
            }
        }
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn monitor_guard_runs_cleanly() {
        let rep = check_active_monitors(false);
        assert!(!rep.blocked);
    }
}
