pub const FLAG_KERNEL_DEBUGGER: u64 = 1 << 25;
pub const FLAG_INSTRUMENTATION_CB: u64 = 1 << 26;
pub const FLAG_UNBACKED_EXEC_THREAD: u64 = 1 << 27;
pub const FLAG_PAGE_GUARD_TRAP: u64 = 1 << 28;
pub const FLAG_CRITICAL_FN_HOOKED: u64 = 1 << 29;
pub const FLAG_UNBACKED_CALL_STACK: u64 = 1 << 36;

pub fn compute_multi_window_body_digest(body: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    let dom = crate::obf_stack_str!("kiwi-shield-fn-body-v2");
    h.update(dom.as_bytes());
    h.update(&(body.len() as u64).to_le_bytes());

    if body.len() <= 96 {
        h.update(&[0u8]);
        h.update(body);
    } else {
        let w0_end = 64.min(body.len());
        let mid_start = body.len() / 2;
        let w1_start = mid_start.saturating_sub(32);
        let w1_end = (w1_start + 64).min(body.len());
        let w2_start = body.len().saturating_sub(64);
        h.update(&[1u8]);
        h.update(&body[0..w0_end]);
        h.update(&[2u8]);
        h.update(&body[w1_start..w1_end]);
        h.update(&[3u8]);
        h.update(&body[w2_start..]);
        h.update(&[4u8]);
        h.update(body);
    }
    *h.finalize().as_bytes()
}

#[cfg(all(windows, target_arch = "x86_64"))]
pub fn probe_re_soft_telemetry() -> u64 {
    use core::ffi::c_void;
    use windows::Win32::Foundation::{
        CloseHandle, LocalFree, HANDLE, HLOCAL, INVALID_HANDLE_VALUE,
    };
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
                                    let ph = crate::api_resolver::hash_module_name(
                                        pname.as_bytes(),
                                        salt,
                                    );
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

        let frida_gum = crate::obf_stack_str!("gum-js-loop");
        let frida_pool = crate::obf_stack_str!("pool-frida");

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
fn x64_modrm_len(b: &[u8]) -> Option<usize> {
    let m = *b.first()?;
    let mod_bits = m >> 6;
    let rm = m & 7;
    if mod_bits == 3 {
        return Some(1);
    }
    let has_sib = rm == 4;
    let sib_base = if has_sib { *b.get(1)? & 7 } else { 0 };
    let base_len = 1 + usize::from(has_sib);
    let disp_len = match mod_bits {
        0 => {
            if rm == 5 || (has_sib && sib_base == 5) {
                4
            } else {
                0
            }
        }
        1 => 1,
        2 => 4,
        _ => 0,
    };
    let total = base_len + disp_len;
    (b.len() >= total).then_some(total)
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn x64_insn_len(b: &[u8]) -> Option<usize> {
    let mut i = 0usize;
    let mut has_66 = false;
    let mut has_rex_w = false;

    while i < b.len() {
        match b[i] {
            0x66 => {
                has_66 = true;
                i += 1;
            }
            0x26 | 0x2E | 0x36 | 0x3E | 0x64 | 0x65 | 0x67 | 0xF0 | 0xF2 | 0xF3 => {
                i += 1;
            }
            _ => break,
        }
    }

    if i < b.len() {
        match b[i] {
            0xC5 => {
                let op_idx = i + 2;
                let op = *b.get(op_idx)?;
                let mlen = x64_modrm_len(&b[op_idx + 1..])?;
                let imm = usize::from(matches!(op, 0x70..=0x73 | 0xC2 | 0xC4 | 0xC5 | 0xC6));
                let total = op_idx + 1 + mlen + imm;
                return (total <= b.len()).then_some(total);
            }
            0xC4 => {
                let map = *b.get(i + 1)? & 0x1F;
                let op_idx = i + 3;
                let _op = *b.get(op_idx)?;
                let mlen = x64_modrm_len(&b[op_idx + 1..])?;
                let total = op_idx + 1 + mlen + usize::from(map == 3);
                return (total <= b.len()).then_some(total);
            }
            0x62 => {
                let map = *b.get(i + 1)? & 0x03;
                let op_idx = i + 4;
                let _op = *b.get(op_idx)?;
                let mlen = x64_modrm_len(&b[op_idx + 1..])?;
                let total = op_idx + 1 + mlen + usize::from(map == 3);
                return (total <= b.len()).then_some(total);
            }
            _ => {}
        }
    }

    if i < b.len() && (0x40..=0x4F).contains(&b[i]) {
        has_rex_w = (b[i] & 0x08) != 0;
        i += 1;
    }

    let op = *b.get(i)?;
    i += 1;

    let body = match op {
        0x50..=0x5F
        | 0x90
        | 0x98
        | 0x99
        | 0x9C
        | 0x9D
        | 0xA4..=0xA7
        | 0xAA..=0xAF
        | 0xC3
        | 0xC9
        | 0xCC
        | 0xF8..=0xFD => 0,
        0x04
        | 0x0C
        | 0x14
        | 0x1C
        | 0x24
        | 0x2C
        | 0x34
        | 0x3C
        | 0x6A
        | 0x70..=0x7F
        | 0xA8
        | 0xB0..=0xB7
        | 0xCD
        | 0xEB => 1,
        0xC2 => 2,
        0xC8 => 3,
        0x05 | 0x0D | 0x15 | 0x1D | 0x25 | 0x2D | 0x35 | 0x3D | 0x68 | 0xA9 | 0xE8 | 0xE9 => {
            if has_66 {
                2
            } else {
                4
            }
        }
        0xB8..=0xBF => {
            if has_rex_w {
                8
            } else if has_66 {
                2
            } else {
                4
            }
        }
        0x00..=0x03
        | 0x08..=0x0B
        | 0x10..=0x13
        | 0x18..=0x1B
        | 0x20..=0x23
        | 0x28..=0x2B
        | 0x30..=0x33
        | 0x38..=0x3B
        | 0x63
        | 0x84..=0x8E
        | 0x8F
        | 0xD0..=0xD3
        | 0xFE
        | 0xFF => x64_modrm_len(&b[i..])?,
        0x6B | 0x80 | 0x82 | 0x83 | 0xC0 | 0xC1 | 0xC6 => x64_modrm_len(&b[i..])? + 1,
        0x69 | 0x81 | 0xC7 => x64_modrm_len(&b[i..])? + if has_66 { 2 } else { 4 },
        0xF6 => {
            let reg = (*b.get(i)? >> 3) & 7;
            x64_modrm_len(&b[i..])? + usize::from(reg <= 1)
        }
        0xF7 => {
            let reg = (*b.get(i)? >> 3) & 7;
            let imm = if reg <= 1 {
                if has_66 {
                    2
                } else {
                    4
                }
            } else {
                0
            };
            x64_modrm_len(&b[i..])? + imm
        }
        0x0F => {
            let op2 = *b.get(i)?;
            i += 1;
            match op2 {
                0x05 | 0x0B | 0x31 | 0x77 | 0xA2 | 0xC8..=0xCF => 0,
                0x80..=0x8F => 4,
                0x38 => {
                    let _op3 = *b.get(i)?;
                    i += 1;
                    x64_modrm_len(&b[i..])?
                }
                0x3A => {
                    let _op3 = *b.get(i)?;
                    i += 1;
                    x64_modrm_len(&b[i..])? + 1
                }
                0x10..=0x17
                | 0x1E
                | 0x1F
                | 0x28..=0x2F
                | 0x40..=0x4F
                | 0x50..=0x6F
                | 0x74..=0x76
                | 0x7E
                | 0x7F
                | 0x90..=0x9F
                | 0xA3
                | 0xA5
                | 0xAB
                | 0xAD
                | 0xAE
                | 0xAF
                | 0xB0..=0xB1
                | 0xB6
                | 0xB7
                | 0xBC
                | 0xBD
                | 0xBE
                | 0xBF
                | 0xC1
                | 0xD0..=0xFE => x64_modrm_len(&b[i..])?,
                0x70..=0x73 | 0xA4 | 0xAC | 0xBA | 0xC2 | 0xC4..=0xC6 => {
                    x64_modrm_len(&b[i..])? + 1
                }
                _ => return None,
            }
        }
        _ => return None,
    };

    let total = i + body;
    (total <= b.len()).then_some(total)
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn is_x64_trampoline_at(w: &[u8], pos: usize) -> bool {
    if pos + 11 < w.len() && w[pos] == 0x48 {
        if w[pos + 1] == 0xB8 && w[pos + 10] == 0xFF && (w[pos + 11] == 0xE0 || w[pos + 11] == 0xD0)
        {
            return true;
        }
        if w[pos + 1] == 0xB9 && w[pos + 10] == 0xFF && (w[pos + 11] == 0xE1 || w[pos + 11] == 0xD1)
        {
            return true;
        }
    }
    if pos + 12 < w.len() && w[pos] == 0x49 && w[pos + 10] == 0x41 && w[pos + 11] == 0xFF {
        if w[pos + 1] == 0xBA && (w[pos + 12] == 0xE2 || w[pos + 12] == 0xD2) {
            return true;
        }
        if w[pos + 1] == 0xBB && (w[pos + 12] == 0xE3 || w[pos + 12] == 0xD3) {
            return true;
        }
    }
    pos + 12 < w.len()
        && w[pos] == 0x50
        && w[pos + 1] == 0x48
        && w[pos + 2] == 0xB8
        && w[pos + 11] == 0xFF
        && (w[pos + 12] == 0xE0 || w[pos + 12] == 0xD0)
}

#[cfg(all(windows, target_arch = "x86_64"))]
const CRITICAL_FN_COUNT: usize = 13;

#[cfg(all(windows, target_arch = "x86_64"))]
fn critical_fn_addresses() -> [usize; CRITICAL_FN_COUNT] {
    [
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
        crate::syscall::indirect_syscall_stub_addr(),
    ]
}

#[cfg(all(windows, target_arch = "x86_64"))]
static CRITICAL_FN_BASELINES: std::sync::OnceLock<[[u8; 32]; CRITICAL_FN_COUNT]> =
    std::sync::OnceLock::new();

#[cfg(all(windows, target_arch = "x86_64"))]
unsafe fn resolve_pdata_fn_len(
    base: *const u8,
    size_of_image: usize,
    fn_rva: u32,
) -> Option<usize> {
    if *base != b'M' || *base.add(1) != b'Z' {
        return None;
    }
    let e_lfanew =
        u32::from_le_bytes(core::ptr::read_unaligned(base.add(0x3C) as *const [u8; 4])) as usize;
    if !(0x40..=0x10_0000).contains(&e_lfanew) || e_lfanew + 24 + 144 > size_of_image {
        return None;
    }
    let nt = base.add(e_lfanew);
    let opt = nt.add(24);
    if u16::from_le_bytes(core::ptr::read_unaligned(opt as *const [u8; 2])) != 0x20B {
        return None;
    }
    let dd_base = opt.add(112);
    let num_dd =
        u32::from_le_bytes(core::ptr::read_unaligned(dd_base.sub(4) as *const [u8; 4])) as usize;
    if num_dd <= 3 {
        return None;
    }
    let pdata_rva = u32::from_le_bytes(core::ptr::read_unaligned(
        dd_base.add(3 * 8) as *const [u8; 4]
    )) as usize;
    let pdata_sz = u32::from_le_bytes(core::ptr::read_unaligned(
        dd_base.add(3 * 8 + 4) as *const [u8; 4]
    )) as usize;
    if pdata_rva == 0 || pdata_sz < 12 || pdata_rva.saturating_add(pdata_sz) > size_of_image {
        return None;
    }
    let count = pdata_sz / 12;
    let table = base.add(pdata_rva);
    let mut lo = 0usize;
    let mut hi = count;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let ent = table.add(mid * 12);
        let begin = u32::from_le_bytes(core::ptr::read_unaligned(ent as *const [u8; 4]));
        let end = u32::from_le_bytes(core::ptr::read_unaligned(ent.add(4) as *const [u8; 4]));
        if fn_rva < begin {
            hi = mid;
        } else if fn_rva >= end {
            lo = mid + 1;
        } else {
            return Some((end - fn_rva) as usize);
        }
    }
    None
}

#[cfg(all(windows, target_arch = "x86_64"))]
unsafe fn safe_fn_body_slice<'a>(
    addr: usize,
    own_start: usize,
    own_end: usize,
) -> Option<(usize, &'a [u8])> {
    use core::ffi::c_void;
    use windows::Win32::System::Memory::{
        VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_IMAGE, PAGE_EXECUTE,
        PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY,
    };

    if own_end <= own_start || addr < own_start || addr.saturating_add(5) > own_end {
        return None;
    }
    let mut target = addr;
    let head = core::slice::from_raw_parts(addr as *const u8, 5);
    if head[0] == 0xE9 {
        let rel = i32::from_le_bytes([head[1], head[2], head[3], head[4]]) as isize;
        let resolved = addr.wrapping_add(5).wrapping_add_signed(rel);
        if resolved < own_start || resolved >= own_end {
            return None;
        }
        target = resolved;
    }

    let mut mbi = MEMORY_BASIC_INFORMATION::default();
    let sz = VirtualQuery(
        Some(target as *const c_void),
        &mut mbi,
        core::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
    );
    let bp = mbi.Protect.0 & 0xFF;
    let is_exec = bp == PAGE_EXECUTE.0
        || bp == PAGE_EXECUTE_READ.0
        || bp == PAGE_EXECUTE_READWRITE.0
        || bp == PAGE_EXECUTE_WRITECOPY.0;
    if sz == 0 || mbi.State != MEM_COMMIT || mbi.Type != MEM_IMAGE || !is_exec {
        return None;
    }

    let region_end = (mbi.BaseAddress as usize)
        .saturating_add(mbi.RegionSize)
        .min(own_end);
    if region_end <= target {
        return None;
    }
    let max_safe = region_end - target;
    let rva = u32::try_from(target - own_start).ok()?;
    let size_of_image = own_end - own_start;

    let body_len = match resolve_pdata_fn_len(own_start as *const u8, size_of_image, rva) {
        Some(plen) if plen >= 2 => plen.min(max_safe).min(4096),
        _ => {
            let probe = core::slice::from_raw_parts(target as *const u8, max_safe.min(96));
            let mut pos = 0usize;
            while pos < probe.len() {
                if probe[pos] == 0xC3 {
                    pos += 1;
                    break;
                }
                match x64_insn_len(&probe[pos..]) {
                    Some(n) if n > 0 && pos + n <= probe.len() => pos += n,
                    _ => break,
                }
            }
            pos.max(probe.len().min(32)).min(max_safe)
        }
    };
    if body_len < 2 {
        return None;
    }
    Some((
        target,
        core::slice::from_raw_parts(target as *const u8, body_len),
    ))
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn capture_all_critical_fn_baselines(
    own_start: usize,
    own_end: usize,
) -> [[u8; 32]; CRITICAL_FN_COUNT] {
    let addrs = critical_fn_addresses();
    let mut out = [[0u8; 32]; CRITICAL_FN_COUNT];
    unsafe {
        for (i, &addr) in addrs.iter().enumerate() {
            if let Some((_, body)) = safe_fn_body_slice(addr, own_start, own_end) {
                out[i] = compute_multi_window_body_digest(body);
            }
        }
    }
    out
}

#[cfg(all(windows, target_arch = "x86_64"))]
pub fn register_critical_fn_baselines() {
    if let Some((own_start, own_end)) = unsafe { crate::api_resolver::own_code_bounds() } {
        let _ = CRITICAL_FN_BASELINES
            .get_or_init(|| capture_all_critical_fn_baselines(own_start, own_end));
    }
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
pub fn register_critical_fn_baselines() {}

#[cfg(all(windows, target_arch = "x86_64"))]
unsafe fn is_critical_fn_hooked(
    addr: usize,
    own_start: usize,
    own_end: usize,
    expected_digest: Option<&[u8; 32]>,
) -> bool {
    let Some((target, body)) = safe_fn_body_slice(addr, own_start, own_end) else {
        return true;
    };

    if let Some(exp) = expected_digest {
        if exp != &[0u8; 32] {
            let live = compute_multi_window_body_digest(body);
            if live != *exp {
                return true;
            }
        }
    }

    let win_len = body.len().min(64);
    let w = &body[..win_len];

    if w[0] == 0xCC || w[0] == 0xC3 || (w[0] == 0xFF && w[1] == 0x25) {
        return true;
    }
    if w[0] == 0xE9 && win_len >= 5 {
        let rel = i32::from_le_bytes([w[1], w[2], w[3], w[4]]) as isize;
        let dst = target.wrapping_add(5).wrapping_add_signed(rel);
        if dst < own_start || dst >= own_end {
            return true;
        }
    }

    let has_endbr64 = win_len >= 4
        && w[0] == 0xF3
        && w[1] == 0x0F
        && w[2] == 0x1E
        && (w[3] == 0xFA || w[3] == 0xFB);

    let mut pos = 0usize;
    while pos < win_len {
        let b0 = w[pos];
        if b0 == 0xCC
            || (pos + 1 < win_len && b0 == 0xCD && w[pos + 1] == 0x03)
            || (pos == 0 && pos + 1 < win_len && b0 == 0x0F && w[pos + 1] == 0x0B)
            || is_x64_trampoline_at(w, pos)
            || (pos + 5 < win_len && b0 == 0x68 && w[pos + 5] == 0xC3)
        {
            return true;
        }
        if pos + 1 < win_len && b0 == 0xFF && w[pos + 1] == 0x25 {
            return pos == 0 || (has_endbr64 && pos == 4);
        }
        if b0 == 0xC3 || b0 == 0xC2 || b0 == 0xEB {
            break;
        }
        if b0 == 0xE9 {
            if pos + 4 < win_len {
                let rel =
                    i32::from_le_bytes([w[pos + 1], w[pos + 2], w[pos + 3], w[pos + 4]]) as isize;
                let dst = target
                    .wrapping_add(pos)
                    .wrapping_add(5)
                    .wrapping_add_signed(rel);
                if dst < own_start || dst >= own_end {
                    return true;
                }
            }
            break;
        }
        match x64_insn_len(&w[pos..]) {
            Some(n) if n > 0 && pos + n <= win_len => pos += n,
            _ => {
                pos += 1;
                while pos < win_len {
                    if is_x64_trampoline_at(w, pos)
                        || (pos + 1 < win_len && w[pos] == 0xCD && w[pos + 1] == 0x03)
                        || (pos + 5 < win_len && w[pos] == 0x68 && w[pos + 5] == 0xC3)
                    {
                        return true;
                    }
                    pos += 1;
                }
                break;
            }
        }
    }

    if body.len() > 64 {
        let mut scan_pos = 0usize;
        while scan_pos < body.len() {
            if is_x64_trampoline_at(body, scan_pos) {
                return true;
            }
            match x64_insn_len(&body[scan_pos..]) {
                Some(n) if n > 0 && scan_pos + n <= body.len() => scan_pos += n,
                _ => scan_pos += 1,
            }
        }
    }
    false
}

#[cfg(all(windows, target_arch = "x86_64"))]
unsafe fn probe_instrumentation_callback() -> bool {
    use core::ffi::c_void;
    use windows::Win32::System::Threading::GetCurrentProcess;

    #[repr(C)]
    struct ProcessInstrumentationCallbackInfo {
        version: u32,
        reserved: u32,
        callback: usize,
    }

    let cls = kiwi_obf_macro::obf_u32!(0x28);
    let mut info = ProcessInstrumentationCallbackInfo {
        version: 0,
        reserved: 0,
        callback: 0,
    };
    let mut ret_len = 0u32;
    let proc_h = GetCurrentProcess().0;
    let info_len = core::mem::size_of::<ProcessInstrumentationCallbackInfo>() as u32;

    if let Some(st) = crate::syscall::indirect_nt_query_information_process(
        proc_h,
        cls,
        (&mut info as *mut ProcessInstrumentationCallbackInfo).cast(),
        info_len,
        &mut ret_len,
    ) {
        return st == 0 && info.callback != 0;
    }

    type NtQueryInfoProcFn =
        unsafe extern "system" fn(*mut c_void, u32, *mut c_void, u32, *mut u32) -> i32;
    if let Some(raw) = crate::api_resolver::resolve_export_by_hash(
        crate::mod_hash!("ntdll.dll"),
        crate::api_hash!("NtQueryInformationProcess"),
    ) {
        let nt_qip: NtQueryInfoProcFn = core::mem::transmute(raw);
        if nt_qip(
            proc_h,
            cls,
            (&mut info as *mut ProcessInstrumentationCallbackInfo).cast(),
            info_len,
            &mut ret_len,
        ) == 0
            && info.callback != 0
        {
            return true;
        }
    }
    false
}

#[cfg(all(windows, target_arch = "x86_64"))]
unsafe fn probe_unbacked_call_stack() -> bool {
    use core::ffi::c_void;
    use windows::Win32::System::Memory::{
        VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_IMAGE,
    };

    type RtlCaptureStackBackTraceFn =
        unsafe extern "system" fn(u32, u32, *mut *mut c_void, *mut u32) -> u16;
    let raw = crate::api_resolver::resolve_export_by_hash(
        crate::mod_hash!("ntdll.dll"),
        crate::api_hash!("RtlCaptureStackBackTrace"),
    )
    .or_else(|| {
        crate::api_resolver::resolve_export_by_hash(
            crate::mod_hash!("kernel32.dll"),
            crate::api_hash!("RtlCaptureStackBackTrace"),
        )
    });
    let Some(raw_fn) = raw else {
        return false;
    };
    let capture: RtlCaptureStackBackTraceFn = core::mem::transmute(raw_fn);
    let mut frames: [*mut c_void; 16] = [core::ptr::null_mut(); 16];
    let count = capture(
        0,
        frames.len() as u32,
        frames.as_mut_ptr(),
        core::ptr::null_mut(),
    ) as usize;
    for &addr in frames.iter().take(count) {
        if addr.is_null() {
            continue;
        }
        let mut mbi = MEMORY_BASIC_INFORMATION::default();
        let sz = VirtualQuery(
            Some(addr as *const c_void),
            &mut mbi,
            core::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
        );
        if sz == 0 || mbi.State != MEM_COMMIT || mbi.Type != MEM_IMAGE {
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
        let kd_ptr = kiwi_obf_macro::obf_u64!(0x7FFE_02D4) as *const u8;
        let kd_byte = core::ptr::read_volatile(kd_ptr);
        if (kd_byte & 0x03) == 0x03 {
            mask |= FLAG_KERNEL_DEBUGGER;
        }

        if probe_instrumentation_callback() {
            mask |= FLAG_INSTRUMENTATION_CB;
        }

        if probe_unbacked_call_stack() {
            mask |= FLAG_UNBACKED_CALL_STACK;
        }

        type NtQuerySystemInfoFn =
            unsafe extern "system" fn(u32, *mut c_void, u32, *mut u32) -> i32;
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

        let mut own_image_start = 0usize;
        let mut own_image_end = 0usize;
        if let Some(base) = crate::api_resolver::own_image_base() {
            if *base == b'M' && *base.add(1) == b'Z' {
                let e_lfanew =
                    u32::from_le_bytes(core::ptr::read_unaligned(base.add(0x3C) as *const [u8; 4]))
                        as usize;
                if (0x40..=0x10_0000).contains(&e_lfanew) {
                    let nt = base.add(e_lfanew);
                    if *nt == b'P'
                        && *nt.add(1) == b'E'
                        && *nt.add(2) == 0
                        && *nt.add(3) == 0
                        && u16::from_le_bytes(core::ptr::read_unaligned(
                            nt.add(24) as *const [u8; 2]
                        )) == 0x20B
                    {
                        let size_of_image = u32::from_le_bytes(core::ptr::read_unaligned(
                            nt.add(24 + 56) as *const [u8; 4],
                        )) as usize;
                        own_image_start = base as usize;
                        own_image_end = own_image_start.saturating_add(size_of_image);

                        let num_sec = (u16::from_le_bytes(core::ptr::read_unaligned(
                            nt.add(6) as *const [u8; 2]
                        )) as usize)
                            .min(96);
                        let opt_size = u16::from_le_bytes(core::ptr::read_unaligned(
                            nt.add(20) as *const [u8; 2]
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
                                    sec.add(12) as *const [u8; 4]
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

        let baselines = CRITICAL_FN_BASELINES
            .get_or_init(|| capture_all_critical_fn_baselines(own_image_start, own_image_end));
        let critical_fns = critical_fn_addresses();
        for (i, &addr) in critical_fns.iter().enumerate() {
            if is_critical_fn_hooked(addr, own_image_start, own_image_end, Some(&baselines[i])) {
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
    fn anti_re_probe_and_multi_window_body_checksums_work_cleanly() {
        register_critical_fn_baselines();
        assert_eq!(probe_re_environment(), 0);
        assert!(unsafe { !probe_instrumentation_callback() });
        assert!(unsafe { !probe_unbacked_call_stack() });

        let (own_start, own_end) = unsafe { crate::api_resolver::own_code_bounds().unwrap() };
        let baselines = CRITICAL_FN_BASELINES.get().expect("baselines registered");
        let addrs = critical_fn_addresses();
        for (i, &addr) in addrs.iter().enumerate() {
            assert_ne!(baselines[i], [0u8; 32], "critical fn {i} baseline missing");
            assert!(
                !unsafe { is_critical_fn_hooked(addr, own_start, own_end, Some(&baselines[i])) },
                "false positive on critical fn {i}"
            );
            let mut wrong_baseline = baselines[i];
            wrong_baseline[0] ^= 0xFF;
            assert!(
                unsafe { is_critical_fn_hooked(addr, own_start, own_end, Some(&wrong_baseline)) },
                "failed to detect body checksum mismatch on critical fn {i}"
            );
        }

        let clean = vec![0x90u8; 320];
        let d_clean = compute_multi_window_body_digest(&clean);
        for offset in [0usize, 160, 319] {
            let mut patched = clean.clone();
            patched[offset] ^= 0x01;
            assert_ne!(compute_multi_window_body_digest(&patched), d_clean);
        }
    }
}
