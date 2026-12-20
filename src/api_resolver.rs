use crate::shield_gen::{
    API_EXP_INIT, API_EXP_PRIME, API_EXP_ROT, API_FINAL_MIX, API_HASH_VARIANT, API_MOD_INIT,
    API_MOD_PRIME, API_MOD_ROT,
};
use core::ffi::c_void;

#[inline(always)]
const fn hash_step(h: u64, byte: u8, prime: u64, rot: u32) -> u64 {
    match API_HASH_VARIANT {
        0 => (h ^ (byte as u64)).wrapping_mul(prime).rotate_left(rot),
        1 => h.wrapping_add(byte as u64).wrapping_mul(prime) ^ (h >> 29),
        _ => (h.rotate_left(rot) ^ (byte as u64)).wrapping_mul(prime),
    }
}

#[inline(always)]
pub const fn hash_module_name(bytes: &[u8], build_salt: u64) -> u64 {
    let mut h: u64 = API_MOD_INIT ^ build_salt;
    let mut i = 0;
    while i < bytes.len() {
        let mut b = bytes[i];
        if b >= b'A' && b <= b'Z' {
            b += 32;
        }
        h = hash_step(h, b, API_MOD_PRIME, API_MOD_ROT);
        i += 1;
    }
    (h ^ build_salt.rotate_left(API_MOD_ROT)).wrapping_mul(API_FINAL_MIX)
}

#[inline(always)]
pub const fn hash_export_name(bytes: &[u8], build_salt: u64) -> u64 {
    let salt = build_salt ^ API_FINAL_MIX;
    let mut h: u64 = API_EXP_INIT ^ salt;
    let mut i = 0;
    while i < bytes.len() {
        h = hash_step(h, bytes[i], API_EXP_PRIME, API_EXP_ROT);
        i += 1;
    }
    (h ^ salt.rotate_right(API_EXP_ROT)).wrapping_mul(API_FINAL_MIX)
}

#[macro_export]
macro_rules! mod_hash {
    ($name:literal) => {{
        const H: u64 = $crate::api_resolver::hash_module_name(
            $name.as_bytes(),
            $crate::shield_gen::SHIELD_BUILD_SALT,
        );
        H
    }};
}

#[macro_export]
macro_rules! api_hash {
    ($name:literal) => {{
        const H: u64 = $crate::api_resolver::hash_export_name(
            $name.as_bytes(),
            $crate::shield_gen::SHIELD_BUILD_SALT,
        );
        H
    }};
}

/// # Safety
/// Must be called on x86_64 Windows where `gs:[0x60]` points to the current process PEB.
#[cfg(all(windows, target_arch = "x86_64"))]
#[inline(always)]
pub unsafe fn current_peb() -> *const u8 {
    let peb: *const u8;
    core::arch::asm!(
        "mov {}, gs:[0x60]",
        out(reg) peb,
        options(nostack, pure, readonly)
    );
    peb
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn hash_utf16_ascii_lower(slice: &[u16], build_salt: u64) -> u64 {
    let mut h: u64 = API_MOD_INIT ^ build_salt;
    for &ch in slice {
        let mut b = (ch & 0xFF) as u8;
        if b.is_ascii_uppercase() {
            b += 32;
        }
        h = hash_step(h, b, API_MOD_PRIME, API_MOD_ROT);
    }
    (h ^ build_salt.rotate_left(API_MOD_ROT)).wrapping_mul(API_FINAL_MIX)
}

/// # Safety
/// Walks the process PEB loader list; caller must ensure no concurrent loader table corruption.
#[cfg(all(windows, target_arch = "x86_64"))]
pub unsafe fn find_module_base_by_hash(target_mod_hash: u64) -> Option<*const u8> {
    let peb = current_peb();
    if peb.is_null() {
        return None;
    }
    let ldr = *(peb.add(0x18) as *const *const u8);
    if ldr.is_null() {
        return None;
    }
    let list_head = ldr.add(0x20);
    let mut curr = *(list_head as *const *const u8);
    let salt = crate::shield_gen::SHIELD_BUILD_SALT;

    let mut guard = 0usize;
    while !curr.is_null() && curr != list_head && guard < 512 {
        guard += 1;
        let dll_base = *(curr.add(0x20) as *const *const u8);
        let name_len_bytes = *(curr.add(0x48) as *const u16) as usize;
        let name_buf = *(curr.add(0x50) as *const *const u16);

        if !dll_base.is_null()
            && !name_buf.is_null()
            && (2..=512).contains(&name_len_bytes)
        {
            let u16_slice = core::slice::from_raw_parts(name_buf, name_len_bytes / 2);
            if hash_utf16_ascii_lower(u16_slice, salt) == target_mod_hash {
                return Some(dll_base);
            }
        }
        curr = *(curr as *const *const u8);
    }
    None
}

/// # Safety
/// Parses in-memory PE32+ export directories of loaded modules; caller must ensure valid memory layout.
#[cfg(all(windows, target_arch = "x86_64"))]
#[kiwi_obf_macro::kiwi_obf]
pub unsafe fn resolve_export_by_hash(
    target_mod_hash: u64,
    target_fn_hash: u64,
) -> Option<*const c_void> {
    resolve_export_recursive(target_mod_hash, target_fn_hash, 0)
}

#[cfg(all(windows, target_arch = "x86_64"))]
unsafe fn resolve_export_recursive(
    target_mod_hash: u64,
    target_fn_hash: u64,
    depth: usize,
) -> Option<*const c_void> {
    if depth > 4 {
        return None;
    }
    let base = find_module_base_by_hash(target_mod_hash)?;
    if *base != b'M' || *base.add(1) != b'Z' {
        return None;
    }
    let e_lfanew = u32::from_le_bytes(*(base.add(0x3C) as *const [u8; 4])) as usize;
    if e_lfanew > 0x10_0000 {
        return None;
    }
    let nt = base.add(e_lfanew);
    if *nt != b'P' || *nt.add(1) != b'E' {
        return None;
    }
    let opt_magic = u16::from_le_bytes(*(nt.add(24) as *const [u8; 2]));
    if opt_magic != 0x20B {
        return None;
    }
    let exp_rva = u32::from_le_bytes(*(nt.add(24 + 112) as *const [u8; 4])) as usize;
    let exp_size = u32::from_le_bytes(*(nt.add(24 + 116) as *const [u8; 4])) as usize;
    if exp_rva == 0 || exp_size < 40 {
        return None;
    }

    let exp = base.add(exp_rva);
    let num_names = u32::from_le_bytes(*(exp.add(24) as *const [u8; 4])) as usize;
    let funcs_rva = u32::from_le_bytes(*(exp.add(28) as *const [u8; 4])) as usize;
    let names_rva = u32::from_le_bytes(*(exp.add(32) as *const [u8; 4])) as usize;
    let ords_rva = u32::from_le_bytes(*(exp.add(36) as *const [u8; 4])) as usize;

    let names = base.add(names_rva) as *const u32;
    let ords = base.add(ords_rva) as *const u16;
    let funcs = base.add(funcs_rva) as *const u32;
    let salt = crate::shield_gen::SHIELD_BUILD_SALT;

    for i in 0..num_names {
        let name_ptr = base.add(*names.add(i) as usize);
        let mut len = 0usize;
        while len < 256 && *name_ptr.add(len) != 0 {
            len += 1;
        }
        let name_bytes = core::slice::from_raw_parts(name_ptr, len);
        if hash_export_name(name_bytes, salt) == target_fn_hash {
            let ord = *ords.add(i) as usize;
            let fn_rva = *funcs.add(ord) as usize;

            if fn_rva >= exp_rva && fn_rva < exp_rva + exp_size {
                let fwd_ptr = base.add(fn_rva);
                let mut flen = 0usize;
                while flen < 256 && *fwd_ptr.add(flen) != 0 {
                    flen += 1;
                }
                let fwd = core::slice::from_raw_parts(fwd_ptr, flen);
                if let Some(dot) = fwd.iter().position(|&b| b == b'.') {
                    let mut dll_buf = [0u8; 128];
                    let dll_part = &fwd[..dot];
                    let fn_part = &fwd[dot + 1..];
                    if dll_part.len() + 4 <= dll_buf.len() {
                        dll_buf[..dll_part.len()].copy_from_slice(dll_part);
                        dll_buf[dll_part.len()..dll_part.len() + 4].copy_from_slice(b".dll");
                        let next_mod_h = hash_module_name(&dll_buf[..dll_part.len() + 4], salt);
                        let next_fn_h = hash_export_name(fn_part, salt);
                        if let Some(resolved) =
                            resolve_export_recursive(next_mod_h, next_fn_h, depth + 1)
                        {
                            return Some(resolved);
                        }
                        let kb_h = hash_module_name(b"kernelbase.dll", salt);
                        return resolve_export_recursive(kb_h, next_fn_h, depth + 1);
                    }
                }
                return None;
            }

            return Some(base.add(fn_rva) as *const c_void);
        }
    }
    None
}

/// # Safety
/// Stub returning `None` on non-Windows x86_64 targets.
#[cfg(not(all(windows, target_arch = "x86_64")))]
pub unsafe fn resolve_export_by_hash(
    _target_mod_hash: u64,
    _target_fn_hash: u64,
) -> Option<*const c_void> {
    None
}

#[cfg(all(test, windows, target_arch = "x86_64"))]
mod tests {
    use super::*;

    #[test]
    fn peb_hash_resolver_resolves_ntdll_and_kernel32_exports_without_iat() {
        unsafe {
            assert!(!current_peb().is_null());
            let ntdll = find_module_base_by_hash(crate::mod_hash!("ntdll.dll")).expect("ntdll");
            let k32 = find_module_base_by_hash(crate::mod_hash!("kernel32.dll")).expect("kernel32");
            assert_eq!(*ntdll, b'M');
            assert_eq!(*k32, b'M');

            assert!(resolve_export_by_hash(
                crate::mod_hash!("ntdll.dll"),
                crate::api_hash!("NtQueryInformationProcess")
            )
            .is_some());
            assert!(resolve_export_by_hash(
                crate::mod_hash!("ntdll.dll"),
                crate::api_hash!("NtSetInformationThread")
            )
            .is_some());
            assert!(resolve_export_by_hash(
                crate::mod_hash!("ntdll.dll"),
                crate::api_hash!("NtQuerySystemInformation")
            )
            .is_some());
            assert!(resolve_export_by_hash(
                crate::mod_hash!("ntdll.dll"),
                crate::api_hash!("NtGetContextThread")
            )
            .is_some());
            assert!(resolve_export_by_hash(
                crate::mod_hash!("kernel32.dll"),
                crate::api_hash!("CheckRemoteDebuggerPresent")
            )
            .is_some());
            assert!(resolve_export_by_hash(
                crate::mod_hash!("kernel32.dll"),
                crate::api_hash!("SetProcessMitigationPolicy")
            )
            .is_some());
            assert!(resolve_export_by_hash(
                crate::mod_hash!("kernel32.dll"),
                crate::api_hash!("CreateToolhelp32Snapshot")
            )
            .is_some());
            assert!(resolve_export_by_hash(
                crate::mod_hash!("kernel32.dll"),
                crate::api_hash!("VirtualQuery")
            )
            .is_some());
            assert!(resolve_export_by_hash(
                crate::mod_hash!("ntdll.dll"),
                crate::api_hash!("NoSuchFakeApi2026")
            )
            .is_none());
        }
    }
}
