#[cfg(windows)]
#[kiwi_obf_macro::kiwi_obf]
pub fn apply_process_mitigations() -> Vec<&'static str> {
    use core::ffi::c_void;

    #[repr(C)]
    struct PolicyU32 {
        flags: u32,
    }

    type SetDllDirectoryWFn = unsafe extern "system" fn(*const u16) -> i32;
    type SetDefaultDllDirectoriesFn = unsafe extern "system" fn(u32) -> i32;
    type SetProcessMitigationPolicyFn = unsafe extern "system" fn(i32, *const c_void, usize) -> i32;

    let mut applied = Vec::new();

    unsafe {
        if let Some(raw) = crate::api_resolver::resolve_export_by_hash(
            crate::mod_hash!("kernel32.dll"),
            crate::api_hash!("SetDllDirectoryW"),
        ) {
            let set_dll_dir: SetDllDirectoryWFn = core::mem::transmute(raw);
            let empty_w: [u16; 1] = [0];
            if set_dll_dir(empty_w.as_ptr()) != 0 {
                applied.push("DllSearchOrderHardened");
            }
        }

        // LOAD_LIBRARY_SEARCH_DEFAULT_DIRS (0x1000): excludes CWD and PATH from implicit DLL loads
        if let Some(raw) = crate::api_resolver::resolve_export_by_hash(
            crate::mod_hash!("kernel32.dll"),
            crate::api_hash!("SetDefaultDllDirectories"),
        ) {
            let set_default_dirs: SetDefaultDllDirectoriesFn = core::mem::transmute(raw);
            if set_default_dirs(kiwi_obf_macro::obf_u32!(0x1000)) != 0 {
                applied.push("DefaultDllDirsSys32Only");
            }
        }

        if let Some(raw) = crate::api_resolver::resolve_export_by_hash(
            crate::mod_hash!("kernel32.dll"),
            crate::api_hash!("SetProcessMitigationPolicy"),
        ) {
            let set_policy: SetProcessMitigationPolicyFn = core::mem::transmute(raw);

            // ProcessExtensionPointDisablePolicy (6)
            let ext = PolicyU32 { flags: 1 };
            if set_policy(
                6,
                (&ext as *const PolicyU32).cast::<c_void>(),
                core::mem::size_of::<PolicyU32>(),
            ) != 0
            {
                applied.push("ExtensionPointDisable");
            }

            // ProcessImageLoadPolicy (10): NoRemoteImages | NoLowMandatoryLabelImages | PreferSystem32Images
            let img = PolicyU32 { flags: 0b111 };
            if set_policy(
                10,
                (&img as *const PolicyU32).cast::<c_void>(),
                core::mem::size_of::<PolicyU32>(),
            ) != 0
            {
                applied.push("ImageLoadNoRemoteNoLowILPreferSys32");
            }

            // ProcessRedirectionTrustPolicy (16, Windows 11+): EnforceRedirectionTrust = 1
            // Blocks NTFS junction/symlink redirection hijacks on elevated processes (graceful no-op on Win10)
            let redir = PolicyU32 { flags: 1 };
            if set_policy(
                16,
                (&redir as *const PolicyU32).cast::<c_void>(),
                core::mem::size_of::<PolicyU32>(),
            ) != 0
            {
                applied.push("RedirectionTrustEnforced");
            }
        }
    }

    applied
}

#[cfg(not(windows))]
pub fn apply_process_mitigations() -> Vec<&'static str> {
    Vec::new()
}
