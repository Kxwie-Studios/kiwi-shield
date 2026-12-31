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
        const LOC: u64 = $crate::obf::site_and_content_hash(
            concat!(file!(), ":", line!(), ":", column!()).as_bytes(),
            $name.as_bytes(),
        );
        const ROT: u32 = (((LOC >> 5) as u32) % 59) + 3;
        const MUL: u64 = (LOC.rotate_left(17) ^ $crate::shield_gen::OBF_MUL_A) | 1;
        const A: u64 = LOC.rotate_right(13) ^ $crate::shield_gen::OBF_WEYL;
        const C: u64 = LOC.rotate_left(29) ^ $crate::shield_gen::OBF_MUL_B;
        const M: u64 = LOC.rotate_right(7) ^ $crate::shield_gen::SHIELD_BUILD_SALT;
        const B: u64 = (H.rotate_left(ROT) ^ C).wrapping_sub(A.wrapping_mul(MUL));
        const VARIANT: u8 = ((LOC >> 41) as u8) % 6;
        $crate::obf::synthesize_u64::<VARIANT>(A, B, C, MUL, M, ROT)
    }};
}

#[macro_export]
macro_rules! api_hash {
    ($name:literal) => {{
        const H: u64 = $crate::api_resolver::hash_export_name(
            $name.as_bytes(),
            $crate::shield_gen::SHIELD_BUILD_SALT,
        );
        const LOC: u64 = $crate::obf::site_and_content_hash(
            concat!(file!(), ":", line!(), ":", column!()).as_bytes(),
            $name.as_bytes(),
        );
        const ROT: u32 = (((LOC >> 7) as u32) % 59) + 3;
        const MUL: u64 = (LOC.rotate_left(23) ^ $crate::shield_gen::OBF_MUL_B) | 1;
        const A: u64 = LOC.rotate_right(19) ^ $crate::shield_gen::OBF_WEYL;
        const C: u64 = LOC.rotate_left(31) ^ $crate::shield_gen::OBF_MUL_A;
        const M: u64 = LOC.rotate_right(11) ^ $crate::shield_gen::SHIELD_BUILD_SALT;
        const B: u64 = (H.rotate_left(ROT) ^ C).wrapping_sub(A.wrapping_mul(MUL));
        const VARIANT: u8 = ((LOC >> 43) as u8) % 6;
        $crate::obf::synthesize_u64::<VARIANT>(A, B, C, MUL, M, ROT)
    }};
}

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
pub unsafe fn own_module_base() -> Option<*const u8> {
    use windows::Win32::System::Memory::{VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_IMAGE};

    let mut self_mbi = MEMORY_BASIC_INFORMATION::default();
    let self_sz = VirtualQuery(
        Some(own_module_base as *const () as *const c_void),
        &mut self_mbi,
        core::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
    );
    if self_sz == 0
        || self_mbi.Type != MEM_IMAGE
        || self_mbi.AllocationBase.is_null()
        || self_mbi.RegionSize < 0x100
    {
        return None;
    }
    let base = self_mbi.AllocationBase as *const u8;
    if *base != b'M' || *base.add(1) != b'Z' {
        return None;
    }
    let e_lfanew =
        u32::from_le_bytes(core::ptr::read_unaligned(base.add(0x3C) as *const [u8; 4])) as usize;
    if !(0x40..=0x10_0000).contains(&e_lfanew) {
        return None;
    }
    let nt = base.add(e_lfanew);
    if *nt != b'P' || *nt.add(1) != b'E' || *nt.add(2) != 0 || *nt.add(3) != 0 {
        return None;
    }
    Some(base)
}

#[cfg(all(windows, target_arch = "x86_64"))]
pub unsafe fn own_image_base() -> Option<*const u8> {
    own_module_base()
}

#[cfg(windows)]
pub fn own_module_path() -> Option<std::path::PathBuf> {
    use windows::Win32::Foundation::HMODULE;
    use windows::Win32::System::LibraryLoader::GetModuleFileNameW;

    let base = unsafe { own_module_base()? };
    let hmod = HMODULE(base as *mut c_void);
    let mut cap = 512usize;
    while cap <= 32768 {
        let mut buf = vec![0u16; cap];
        let len = unsafe { GetModuleFileNameW(hmod, &mut buf) } as usize;
        if len == 0 {
            return std::env::current_exe().ok();
        }
        if len < cap {
            return Some(std::path::PathBuf::from(String::from_utf16_lossy(
                &buf[..len],
            )));
        }
        cap *= 2;
    }
    std::env::current_exe().ok()
}

#[cfg(not(windows))]
pub fn own_module_path() -> Option<std::path::PathBuf> {
    std::env::current_exe().ok()
}

#[cfg(all(windows, target_arch = "x86_64"))]
pub unsafe fn own_code_bounds() -> Option<(usize, usize)> {
    use windows::Win32::System::Memory::{VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_IMAGE};

    let mut mbi = MEMORY_BASIC_INFORMATION::default();
    let sz = VirtualQuery(
        Some(own_code_bounds as *const () as *const c_void),
        &mut mbi,
        core::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
    );
    if sz == 0 || mbi.Type != MEM_IMAGE || mbi.AllocationBase.is_null() {
        return None;
    }
    let base = mbi.AllocationBase as *const u8;
    if *base != b'M' || *base.add(1) != b'Z' {
        return None;
    }
    let e_lfanew =
        u32::from_le_bytes(core::ptr::read_unaligned(base.add(0x3C) as *const [u8; 4])) as usize;
    if !(0x40..=0x10_0000).contains(&e_lfanew) {
        return None;
    }
    let nt = base.add(e_lfanew);
    if *nt != b'P'
        || *nt.add(1) != b'E'
        || *nt.add(2) != 0
        || *nt.add(3) != 0
        || u16::from_le_bytes(core::ptr::read_unaligned(nt.add(24) as *const [u8; 2])) != 0x20B
    {
        return None;
    }
    let size_of_image =
        u32::from_le_bytes(core::ptr::read_unaligned(nt.add(24 + 56) as *const [u8; 4])) as usize;
    if size_of_image < 0x200 {
        return None;
    }
    let start = base as usize;
    Some((start, start.saturating_add(size_of_image)))
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
pub unsafe fn own_code_bounds() -> Option<(usize, usize)> {
    None
}

#[cfg(all(windows, not(target_arch = "x86_64")))]
pub unsafe fn own_module_base() -> Option<*const u8> {
    use windows::Win32::System::Memory::{VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_IMAGE};

    let mut mbi = MEMORY_BASIC_INFORMATION::default();
    let sz = VirtualQuery(
        Some(own_module_base as *const () as *const c_void),
        &mut mbi,
        core::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
    );
    if sz == 0 || mbi.Type != MEM_IMAGE || mbi.AllocationBase.is_null() {
        return None;
    }
    Some(mbi.AllocationBase as *const u8)
}

#[cfg(all(windows, not(target_arch = "x86_64")))]
pub unsafe fn own_image_base() -> Option<*const u8> {
    own_module_base()
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn hash_utf16_ascii_lower(slice: &[u16], build_salt: u64) -> u64 {
    let mut h: u64 = API_MOD_INIT ^ build_salt;
    for &ch in slice {
        if ch > 0x007F {
            h = hash_step(h, (ch >> 8) as u8, API_MOD_PRIME, API_MOD_ROT);
            h = hash_step(h, (ch & 0xFF) as u8, API_MOD_PRIME, API_MOD_ROT);
        } else {
            let mut b = ch as u8;
            if b.is_ascii_uppercase() {
                b += 32;
            }
            h = hash_step(h, b, API_MOD_PRIME, API_MOD_ROT);
        }
    }
    (h ^ build_salt.rotate_left(API_MOD_ROT)).wrapping_mul(API_FINAL_MIX)
}

#[cfg(all(windows, target_arch = "x86_64"))]
type LdrLockLoaderLockFn = unsafe extern "system" fn(u32, *mut u32, *mut *mut c_void) -> i32;
#[cfg(all(windows, target_arch = "x86_64"))]
type LdrUnlockLoaderLockFn = unsafe extern "system" fn(u32, *mut c_void) -> i32;
#[cfg(all(windows, target_arch = "x86_64"))]
type LdrAddRefDllFn = unsafe extern "system" fn(u32, *mut c_void) -> i32;
#[cfg(all(windows, target_arch = "x86_64"))]
type LdrUnloadDllFn = unsafe extern "system" fn(*mut c_void) -> i32;

#[cfg(all(windows, target_arch = "x86_64"))]
struct LoaderApi {
    lock: Option<LdrLockLoaderLockFn>,
    unlock: Option<LdrUnlockLoaderLockFn>,
    add_ref: Option<LdrAddRefDllFn>,
    unload: Option<LdrUnloadDllFn>,
}

#[cfg(all(windows, target_arch = "x86_64"))]
static LOADER_API: std::sync::OnceLock<LoaderApi> = std::sync::OnceLock::new();

#[cfg(all(windows, target_arch = "x86_64"))]
unsafe fn loader_api() -> &'static LoaderApi {
    LOADER_API.get_or_init(|| {
        let lock = resolve_export_recursive_with_base(
            crate::mod_hash!("ntdll.dll"),
            crate::api_hash!("LdrLockLoaderLock"),
            None,
            0,
        )
        .map(|(p, _)| core::mem::transmute::<*const c_void, LdrLockLoaderLockFn>(p));
        let unlock = resolve_export_recursive_with_base(
            crate::mod_hash!("ntdll.dll"),
            crate::api_hash!("LdrUnlockLoaderLock"),
            None,
            0,
        )
        .map(|(p, _)| core::mem::transmute::<*const c_void, LdrUnlockLoaderLockFn>(p));
        let add_ref = resolve_export_recursive_with_base(
            crate::mod_hash!("ntdll.dll"),
            crate::api_hash!("LdrAddRefDll"),
            None,
            0,
        )
        .map(|(p, _)| core::mem::transmute::<*const c_void, LdrAddRefDllFn>(p));
        let unload = resolve_export_recursive_with_base(
            crate::mod_hash!("ntdll.dll"),
            crate::api_hash!("LdrUnloadDll"),
            None,
            0,
        )
        .map(|(p, _)| core::mem::transmute::<*const c_void, LdrUnloadDllFn>(p));
        LoaderApi {
            lock,
            unlock,
            add_ref,
            unload,
        }
    })
}

#[cfg(all(windows, target_arch = "x86_64"))]
struct LoaderLockGuard {
    unlock: Option<LdrUnlockLoaderLockFn>,
    cookie: *mut c_void,
}

#[cfg(all(windows, target_arch = "x86_64"))]
impl LoaderLockGuard {
    unsafe fn acquire() -> Self {
        let api = loader_api();
        if let (Some(lock_fn), Some(unlock_fn)) = (api.lock, api.unlock) {
            let mut disposition: u32 = 0;
            let mut cookie: *mut c_void = core::ptr::null_mut();
            if lock_fn(0, &mut disposition, &mut cookie) == 0 && disposition == 1 {
                return Self {
                    unlock: Some(unlock_fn),
                    cookie,
                };
            }
        }
        Self {
            unlock: None,
            cookie: core::ptr::null_mut(),
        }
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
impl Drop for LoaderLockGuard {
    fn drop(&mut self) {
        if let Some(unlock_fn) = self.unlock {
            unsafe {
                let _ = unlock_fn(0, self.cookie);
            }
        }
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
pub struct PinnedExport {
    ptr: *const c_void,
    module_base: *mut c_void,
    unload: LdrUnloadDllFn,
}

#[cfg(all(windows, target_arch = "x86_64"))]
impl PinnedExport {
    #[inline(always)]
    pub fn as_ptr(&self) -> *const c_void {
        self.ptr
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
impl Drop for PinnedExport {
    fn drop(&mut self) {
        if !self.module_base.is_null() {
            unsafe {
                let _ = (self.unload)(self.module_base);
            }
        }
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
unsafe fn find_module_base_by_hash_unlocked(target_mod_hash: u64) -> Option<*const u8> {
    let peb = current_peb();
    if peb.is_null() {
        return None;
    }
    let ldr = core::ptr::read_unaligned(peb.add(0x18) as *const *const u8);
    if ldr.is_null() {
        return None;
    }
    let list_head = ldr.add(0x20);
    let mut curr = core::ptr::read_unaligned(list_head as *const *const u8);
    let salt = crate::shield_gen::SHIELD_BUILD_SALT;

    let mut guard = 0usize;
    while !curr.is_null() && curr != list_head && guard < 1024 {
        guard += 1;
        let dll_base = core::ptr::read_unaligned(curr.add(0x20) as *const *const u8);
        let entry_point = core::ptr::read_unaligned(curr.add(0x28) as *const usize);
        let name_len_bytes = core::ptr::read_unaligned(curr.add(0x48) as *const u16) as usize;
        let name_buf = core::ptr::read_unaligned(curr.add(0x50) as *const *const u16);
        let flags = core::ptr::read_unaligned(curr.add(0x58) as *const u32);
        const LDRP_PROCESS_ATTACH_CALLED: u32 = 0x0008_0000;
        let initialized = entry_point == 0 || (flags & LDRP_PROCESS_ATTACH_CALLED) != 0;

        if initialized
            && !dll_base.is_null()
            && !name_buf.is_null()
            && (name_len_bytes & 1) == 0
            && (2..=512).contains(&name_len_bytes)
        {
            let u16_slice = core::slice::from_raw_parts(name_buf, name_len_bytes / 2);
            if hash_utf16_ascii_lower(u16_slice, salt) == target_mod_hash {
                return Some(dll_base);
            }
        }
        curr = core::ptr::read_unaligned(curr as *const *const u8);
    }
    None
}

#[cfg(all(windows, target_arch = "x86_64"))]
pub unsafe fn find_module_base_by_hash(target_mod_hash: u64) -> Option<*const u8> {
    let _ldr_guard = LoaderLockGuard::acquire();
    find_module_base_by_hash_unlocked(target_mod_hash)
}

#[cfg(all(windows, target_arch = "x86_64"))]
pub unsafe fn collect_system32_module_bases() -> Vec<*const u8> {
    use windows::Win32::System::SystemInformation::GetSystemDirectoryW;

    let mut sys_buf = [0u16; 260];
    let sys_len = GetSystemDirectoryW(Some(&mut sys_buf)) as usize;
    if sys_len == 0 || sys_len >= sys_buf.len() - 1 {
        return Vec::new();
    }
    let to_lower_u16 = |c: u16| -> u16 {
        if (b'A' as u16..=b'Z' as u16).contains(&c) {
            c + 32
        } else {
            c
        }
    };
    let mut prefix: Vec<u16> = sys_buf[..sys_len]
        .iter()
        .map(|&c| to_lower_u16(c))
        .collect();
    if prefix.last().copied() != Some(b'\\' as u16) {
        prefix.push(b'\\' as u16);
    }

    let win_root: Vec<u16> = {
        let trimmed = &prefix[..prefix.len().saturating_sub(1)];
        if let Some(pos) = trimmed.iter().rposition(|&c| c == b'\\' as u16) {
            prefix[..=pos].to_vec()
        } else {
            prefix.clone()
        }
    };
    let make_sub = |base: &[u16], sub: &[u8]| -> Vec<u16> {
        let mut v = base.to_vec();
        v.extend(sub.iter().map(|&b| b as u16));
        v
    };
    let allowed_prefixes: [Vec<u16>; 4] = [
        prefix,
        make_sub(&win_root, b"winsxs\\"),
        make_sub(&win_root, b"apppatch\\"),
        make_sub(&win_root, b"apppatch64\\"),
    ];
    let sysroot_nt: Vec<u16> = b"\\systemroot\\".iter().map(|&b| b as u16).collect();

    let _ldr_guard = LoaderLockGuard::acquire();
    let peb = current_peb();
    if peb.is_null() {
        return Vec::new();
    }
    let ldr = core::ptr::read_unaligned(peb.add(0x18) as *const *const u8);
    if ldr.is_null() {
        return Vec::new();
    }
    let list_head = ldr.add(0x20);
    let mut curr = core::ptr::read_unaligned(list_head as *const *const u8);
    let mut out = Vec::with_capacity(48);

    let mut guard = 0usize;
    while !curr.is_null() && curr != list_head && guard < 1024 {
        guard += 1;
        let dll_base = core::ptr::read_unaligned(curr.add(0x20) as *const *const u8);
        let full_len_bytes = core::ptr::read_unaligned(curr.add(0x38) as *const u16) as usize;
        let full_buf = core::ptr::read_unaligned(curr.add(0x40) as *const *const u16);

        if !dll_base.is_null()
            && !full_buf.is_null()
            && (full_len_bytes & 1) == 0
            && (4..=1024).contains(&full_len_bytes)
        {
            let mut slice = core::slice::from_raw_parts(full_buf, full_len_bytes / 2);

            if slice.len() > 4
                && slice[0] == b'\\' as u16
                && (slice[1] == b'\\' as u16 || slice[1] == b'?' as u16)
                && slice[2] == b'?' as u16
                && slice[3] == b'\\' as u16
            {
                slice = &slice[4..];
            }
            let has_dotdot = slice
                .windows(2)
                .any(|w| w[0] == b'.' as u16 && w[1] == b'.' as u16);
            if !has_dotdot {
                let is_sysroot = slice.len() > sysroot_nt.len()
                    && slice[..sysroot_nt.len()]
                        .iter()
                        .zip(sysroot_nt.iter())
                        .all(|(&a, &b)| to_lower_u16(a) == b);
                let normalized_owned;
                let check_slice: &[u16] = if is_sysroot {
                    let mut v = win_root.clone();
                    v.extend_from_slice(&slice[sysroot_nt.len()..]);
                    normalized_owned = v;
                    &normalized_owned
                } else {
                    slice
                };
                let starts_ok = allowed_prefixes.iter().any(|pfx| {
                    check_slice.len() > pfx.len()
                        && check_slice[..pfx.len()]
                            .iter()
                            .zip(pfx.iter())
                            .all(|(&a, &b)| to_lower_u16(a) == b)
                });
                if starts_ok {
                    out.push(dll_base);
                }
            }
        }
        curr = core::ptr::read_unaligned(curr as *const *const u8);
    }
    out
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[kiwi_obf_macro::kiwi_obf]
pub unsafe fn resolve_export_by_hash(
    target_mod_hash: u64,
    target_fn_hash: u64,
) -> Option<*const c_void> {
    let _ldr_guard = LoaderLockGuard::acquire();
    resolve_export_recursive_with_base(target_mod_hash, target_fn_hash, None, 0).map(|(p, _)| p)
}

#[cfg(all(windows, target_arch = "x86_64"))]
pub unsafe fn resolve_pinned_export_by_hash(
    target_mod_hash: u64,
    target_fn_hash: u64,
) -> Option<PinnedExport> {
    let _ldr_guard = LoaderLockGuard::acquire();
    let api = loader_api();
    let (add_ref, unload) = (api.add_ref?, api.unload?);
    let (ptr, base) = resolve_export_recursive_with_base(target_mod_hash, target_fn_hash, None, 0)?;
    if add_ref(0, base as *mut c_void) != 0 {
        return None;
    }
    Some(PinnedExport {
        ptr,
        module_base: base as *mut c_void,
        unload,
    })
}

#[cfg(all(windows, target_arch = "x86_64"))]
unsafe fn resolve_export_recursive_with_base(
    target_mod_hash: u64,
    target_fn_hash: u64,
    target_ordinal: Option<u16>,
    depth: usize,
) -> Option<(*const c_void, *const u8)> {
    if depth > 6 {
        return None;
    }
    let base = find_module_base_by_hash_unlocked(target_mod_hash)?;
    if *base != b'M' || *base.add(1) != b'Z' {
        return None;
    }
    let e_lfanew =
        u32::from_le_bytes(core::ptr::read_unaligned(base.add(0x3C) as *const [u8; 4])) as usize;
    if !(0x40..=0x10_0000).contains(&e_lfanew) {
        return None;
    }
    let nt = base.add(e_lfanew);
    if *nt != b'P' || *nt.add(1) != b'E' || *nt.add(2) != 0 || *nt.add(3) != 0 {
        return None;
    }
    let opt = nt.add(24);
    let opt_magic = u16::from_le_bytes(core::ptr::read_unaligned(opt as *const [u8; 2]));
    if opt_magic != 0x20B {
        return None;
    }
    let size_of_image =
        u32::from_le_bytes(core::ptr::read_unaligned(opt.add(56) as *const [u8; 4])) as usize;
    if size_of_image < 0x200 {
        return None;
    }
    let exp_rva =
        u32::from_le_bytes(core::ptr::read_unaligned(opt.add(112) as *const [u8; 4])) as usize;
    let exp_size =
        u32::from_le_bytes(core::ptr::read_unaligned(opt.add(116) as *const [u8; 4])) as usize;
    if exp_rva == 0 || exp_size < 40 || exp_rva.saturating_add(40) > size_of_image {
        return None;
    }

    let exp = base.add(exp_rva);
    let ord_base =
        u32::from_le_bytes(core::ptr::read_unaligned(exp.add(16) as *const [u8; 4])) as usize;
    let num_funcs =
        u32::from_le_bytes(core::ptr::read_unaligned(exp.add(20) as *const [u8; 4])) as usize;
    let num_names =
        u32::from_le_bytes(core::ptr::read_unaligned(exp.add(24) as *const [u8; 4])) as usize;
    let funcs_rva =
        u32::from_le_bytes(core::ptr::read_unaligned(exp.add(28) as *const [u8; 4])) as usize;
    let names_rva =
        u32::from_le_bytes(core::ptr::read_unaligned(exp.add(32) as *const [u8; 4])) as usize;
    let ords_rva =
        u32::from_le_bytes(core::ptr::read_unaligned(exp.add(36) as *const [u8; 4])) as usize;

    if num_funcs == 0 || funcs_rva.saturating_add(num_funcs.saturating_mul(4)) > size_of_image {
        return None;
    }
    let funcs = base.add(funcs_rva) as *const u32;

    if let Some(wanted_ord) = target_ordinal {
        let idx = (wanted_ord as usize).checked_sub(ord_base)?;
        if idx >= num_funcs {
            return None;
        }
        let fn_rva = core::ptr::read_unaligned(funcs.add(idx)) as usize;
        return resolve_fn_rva_or_forwarder(base, size_of_image, exp_rva, exp_size, fn_rva, depth);
    }

    if names_rva.saturating_add(num_names.saturating_mul(4)) > size_of_image
        || ords_rva.saturating_add(num_names.saturating_mul(2)) > size_of_image
    {
        return None;
    }

    let names = base.add(names_rva) as *const u32;
    let ords = base.add(ords_rva) as *const u16;
    let salt = crate::shield_gen::SHIELD_BUILD_SALT;

    for i in 0..num_names {
        let name_rva = core::ptr::read_unaligned(names.add(i)) as usize;
        if name_rva == 0 || name_rva >= size_of_image {
            continue;
        }
        let name_ptr = base.add(name_rva);
        let max_len = (size_of_image - name_rva).min(256);
        let mut len = 0usize;
        while len < max_len && *name_ptr.add(len) != 0 {
            len += 1;
        }
        let name_bytes = core::slice::from_raw_parts(name_ptr, len);
        if hash_export_name(name_bytes, salt) == target_fn_hash {
            let ord = core::ptr::read_unaligned(ords.add(i)) as usize;
            if ord >= num_funcs {
                return None;
            }
            let fn_rva = core::ptr::read_unaligned(funcs.add(ord)) as usize;
            return resolve_fn_rva_or_forwarder(
                base,
                size_of_image,
                exp_rva,
                exp_size,
                fn_rva,
                depth,
            );
        }
    }
    None
}

#[cfg(all(windows, target_arch = "x86_64"))]
unsafe fn resolve_fn_rva_or_forwarder(
    base: *const u8,
    size_of_image: usize,
    exp_rva: usize,
    exp_size: usize,
    fn_rva: usize,
    depth: usize,
) -> Option<(*const c_void, *const u8)> {
    if fn_rva == 0 || fn_rva >= size_of_image {
        return None;
    }
    if fn_rva >= exp_rva && fn_rva < exp_rva.saturating_add(exp_size) {
        let fwd_ptr = base.add(fn_rva);
        let max_flen = (size_of_image - fn_rva).min(256);
        let mut flen = 0usize;
        while flen < max_flen && *fwd_ptr.add(flen) != 0 {
            flen += 1;
        }
        let fwd = core::slice::from_raw_parts(fwd_ptr, flen);
        let dot = fwd.iter().position(|&b| b == b'.')?;
        let dll_part = &fwd[..dot];
        let fn_part = &fwd[dot + 1..];
        if dll_part.is_empty() || fn_part.is_empty() || dll_part.len() + 4 > 128 {
            return None;
        }

        let mut dll_buf = [0u8; 128];
        dll_buf[..dll_part.len()].copy_from_slice(dll_part);
        let dot_dll = crate::obf_bytes!([b'.', b'd', b'l', b'l']);
        dll_buf[dll_part.len()..dll_part.len() + 4].copy_from_slice(&*dot_dll);

        let salt = crate::shield_gen::SHIELD_BUILD_SALT;
        let next_mod_h = hash_module_name(&dll_buf[..dll_part.len() + 4], salt);

        let (next_fn_h, next_ord) = if fn_part.starts_with(b"#") {
            let mut ord_val: u32 = 0;
            let mut ok = fn_part.len() > 1;
            for &ch in &fn_part[1..] {
                if !ch.is_ascii_digit() {
                    ok = false;
                    break;
                }
                ord_val = ord_val
                    .saturating_mul(10)
                    .saturating_add((ch - b'0') as u32);
            }
            if !ok || ord_val > u16::MAX as u32 {
                return None;
            }
            (0u64, Some(ord_val as u16))
        } else {
            (hash_export_name(fn_part, salt), None)
        };

        if let Some(resolved) =
            resolve_export_recursive_with_base(next_mod_h, next_fn_h, next_ord, depth + 1)
        {
            return Some(resolved);
        }

        if next_ord.is_none() {
            if let Some(host_h) = resolve_api_set_v6_host_hash(dll_part, salt) {
                if host_h != next_mod_h {
                    if let Some(resolved) =
                        resolve_export_recursive_with_base(host_h, next_fn_h, None, depth + 1)
                    {
                        return Some(resolved);
                    }
                }
            }
            let api_set_hosts: [u64; 6] = [
                crate::mod_hash!("kernelbase.dll"),
                crate::mod_hash!("sechost.dll"),
                crate::mod_hash!("ntdll.dll"),
                crate::mod_hash!("ucrtbase.dll"),
                crate::mod_hash!("combase.dll"),
                crate::mod_hash!("rpcrt4.dll"),
            ];
            for host_h in api_set_hosts {
                if host_h == next_mod_h {
                    continue;
                }
                if let Some(resolved) =
                    resolve_export_recursive_with_base(host_h, next_fn_h, None, depth + 1)
                {
                    return Some(resolved);
                }
            }
        }
        return None;
    }

    Some((base.add(fn_rva) as *const c_void, base))
}

#[cfg(all(windows, target_arch = "x86_64"))]
unsafe fn resolve_api_set_v6_host_hash(api_set_name: &[u8], salt: u64) -> Option<u64> {
    if api_set_name.len() < 4 {
        return None;
    }
    let pfx: [u8; 4] = [
        api_set_name[0].to_ascii_lowercase(),
        api_set_name[1].to_ascii_lowercase(),
        api_set_name[2].to_ascii_lowercase(),
        api_set_name[3].to_ascii_lowercase(),
    ];
    if &pfx != b"api-" && &pfx != b"ext-" {
        return None;
    }

    let needle = match api_set_name.iter().rposition(|&b| b == b'-') {
        Some(pos) if pos > 4 => &api_set_name[..pos],
        _ => api_set_name,
    };

    let peb = current_peb();
    if peb.is_null() {
        return None;
    }
    let ns = core::ptr::read_unaligned(peb.add(0x68) as *const *const u8);
    if ns.is_null() {
        return None;
    }
    let version = u32::from_le_bytes(core::ptr::read_unaligned(ns as *const [u8; 4]));
    let size = u32::from_le_bytes(core::ptr::read_unaligned(ns.add(4) as *const [u8; 4])) as usize;
    let count =
        u32::from_le_bytes(core::ptr::read_unaligned(ns.add(12) as *const [u8; 4])) as usize;
    let entry_off =
        u32::from_le_bytes(core::ptr::read_unaligned(ns.add(16) as *const [u8; 4])) as usize;
    if version != 6 || !(24..=16 * 1024 * 1024).contains(&size) || count > 4096 {
        return None;
    }
    if entry_off.saturating_add(count.saturating_mul(24)) > size {
        return None;
    }

    for i in 0..count {
        let ent = ns.add(entry_off + i * 24);
        let name_off =
            u32::from_le_bytes(core::ptr::read_unaligned(ent.add(4) as *const [u8; 4])) as usize;
        let hashed_len =
            u32::from_le_bytes(core::ptr::read_unaligned(ent.add(12) as *const [u8; 4])) as usize;
        let val_off =
            u32::from_le_bytes(core::ptr::read_unaligned(ent.add(16) as *const [u8; 4])) as usize;
        let val_count =
            u32::from_le_bytes(core::ptr::read_unaligned(ent.add(20) as *const [u8; 4])) as usize;

        if hashed_len != needle.len() * 2
            || val_count == 0
            || name_off.saturating_add(hashed_len) > size
            || val_off.saturating_add(20) > size
        {
            continue;
        }
        let u16_name = core::slice::from_raw_parts(ns.add(name_off) as *const u16, needle.len());
        let matches = u16_name
            .iter()
            .zip(needle.iter())
            .all(|(&w, &b)| w <= 0x7F && (w as u8).eq_ignore_ascii_case(&b));
        if matches {
            let ve = ns.add(val_off);
            let host_off =
                u32::from_le_bytes(core::ptr::read_unaligned(ve.add(12) as *const [u8; 4]))
                    as usize;
            let host_len =
                u32::from_le_bytes(core::ptr::read_unaligned(ve.add(16) as *const [u8; 4]))
                    as usize;
            if host_len >= 2 && (host_len & 1) == 0 && host_off.saturating_add(host_len) <= size {
                let host_u16 =
                    core::slice::from_raw_parts(ns.add(host_off) as *const u16, host_len / 2);
                return Some(hash_utf16_ascii_lower(host_u16, salt));
            }
        }
    }
    None
}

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
            assert!(own_image_base().is_some());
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

    #[test]
    fn forwarder_chain_resolves_sechost_api_set_exports() {
        use windows::Win32::System::LibraryLoader::LoadLibraryW;
        unsafe {
            let adv_w = crate::obf_wstr!("advapi32.dll");
            let _ = LoadLibraryW(windows::core::PCWSTR(adv_w.as_ptr()));

            assert!(resolve_export_by_hash(
                crate::mod_hash!("advapi32.dll"),
                crate::api_hash!("ChangeServiceConfigW")
            )
            .is_some());
        }
    }
}
