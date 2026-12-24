use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardwareFingerprint {
    pub composite_hash: String,
    pub components: HwidComponents,
    pub device_label: String,
}

impl HardwareFingerprint {
    pub fn stable_session_entropy(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            self.components.machine_guid.len() + self.components.cpuid.len() + 1,
        );
        out.extend_from_slice(self.components.machine_guid.as_bytes());
        out.push(b':');
        out.extend_from_slice(self.components.cpuid.as_bytes());
        out
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HwidComponents {
    pub smbios: String,
    pub machine_guid: String,
    pub volume_serial: String,
    pub cpuid: String,
}

#[kiwi_obf_macro::kiwi_obf]
fn hash_component(domain: &str, raw: &[u8]) -> String {
    let prefix = crate::obf_str!("kiwi-shield-hwid-v1:");
    let mut h = blake3::Hasher::new();
    h.update(prefix.as_bytes());
    h.update(domain.as_bytes());
    h.update(b":");
    h.update(raw);
    h.finalize().to_hex().to_string()
}

#[cfg(windows)]
#[kiwi_obf_macro::kiwi_obf]
pub fn collect_hwid() -> HardwareFingerprint {
    let smbios_raw = read_smbios_raw();
    let machine_guid_raw = read_machine_guid();
    let vol_serial_raw = read_system_volume_serial();
    let (cpuid_raw, cpu_brand) = read_cpuid_signature();

    let d_smbios = crate::obf_str!("smbios");
    let d_mguid = crate::obf_str!("mguid");
    let d_vol = crate::obf_str!("vol");
    let d_cpuid = crate::obf_str!("cpuid");

    let components = HwidComponents {
        smbios: hash_component(d_smbios.as_str(), &smbios_raw),
        machine_guid: hash_component(d_mguid.as_str(), machine_guid_raw.as_bytes()),
        volume_serial: hash_component(d_vol.as_str(), &vol_serial_raw.to_le_bytes()),
        cpuid: hash_component(d_cpuid.as_str(), cpuid_raw.as_bytes()),
    };

    let comp_domain = crate::obf_str!("kiwi-shield-hwid-composite-v1");
    let mut composite = blake3::Hasher::new();
    composite.update(comp_domain.as_bytes());
    composite.update(components.smbios.as_bytes());
    composite.update(components.machine_guid.as_bytes());
    composite.update(components.volume_serial.as_bytes());
    composite.update(components.cpuid.as_bytes());

    let host = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "WINDOWS-PC".into());
    let device_label = format!("{} ({})", host, cpu_brand.trim());

    HardwareFingerprint {
        composite_hash: composite.finalize().to_hex().to_string(),
        components,
        device_label,
    }
}

#[cfg(windows)]
fn read_smbios_raw() -> Vec<u8> {
    use windows::Win32::System::SystemInformation::{
        GetSystemFirmwareTable, FIRMWARE_TABLE_PROVIDER,
    };

    const RSMB: FIRMWARE_TABLE_PROVIDER = FIRMWARE_TABLE_PROVIDER(u32::from_be_bytes(*b"RSMB"));
    let raw = unsafe {
        let len = GetSystemFirmwareTable(RSMB, 0, None);
        if len == 0 || len > 1024 * 1024 {
            return b"smbios-unavailable".to_vec();
        }
        let mut buf = vec![0u8; len as usize];
        let written = GetSystemFirmwareTable(RSMB, 0, Some(&mut buf));
        buf.truncate(written as usize);
        buf
    };
    extract_stable_smbios_identity(&raw)
}

pub fn extract_stable_smbios_identity(rsmb_raw: &[u8]) -> Vec<u8> {
    if rsmb_raw.len() <= 8 {
        return b"smbios-unavailable".to_vec();
    }
    let table_len = u32::from_le_bytes(rsmb_raw[4..8].try_into().unwrap_or([0; 4])) as usize;
    let table = &rsmb_raw[8..rsmb_raw.len().min(8 + table_len)];

    let mut out = Vec::with_capacity(128);
    let mut pos = 0usize;

    fn get_smbios_str(strings_slice: &[u8], idx: u8) -> &[u8] {
        if idx == 0 {
            return b"";
        }
        let mut cur = 1u8;
        let mut start = 0usize;
        while start < strings_slice.len() {
            let end = strings_slice[start..]
                .iter()
                .position(|&b| b == 0)
                .map(|p| start + p)
                .unwrap_or(strings_slice.len());
            if cur == idx {
                return &strings_slice[start..end];
            }
            if end + 1 >= strings_slice.len() || strings_slice[end + 1] == 0 {
                break;
            }
            start = end + 1;
            cur = cur.saturating_add(1);
        }
        b""
    }

    while pos + 4 <= table.len() {
        let stype = table[pos];
        let slen = table[pos + 1] as usize;
        if slen < 4 || pos + slen > table.len() {
            break;
        }
        let formatted = &table[pos..pos + slen];
        let str_start = pos + slen;

        let mut next_pos = str_start;
        while next_pos + 1 < table.len() {
            if table[next_pos] == 0 && table[next_pos + 1] == 0 {
                next_pos += 2;
                break;
            }
            next_pos += 1;
        }
        if next_pos == str_start {
            next_pos = table.len();
        }
        let strings_slice = &table[str_start..next_pos.min(table.len())];

        if stype == 1 {
            out.extend_from_slice(b"T1:");
            if slen > 4 {
                out.extend_from_slice(get_smbios_str(strings_slice, formatted[4]));
                out.push(b'|');
            }
            if slen > 5 {
                out.extend_from_slice(get_smbios_str(strings_slice, formatted[5]));
                out.push(b'|');
            }
            if slen > 7 {
                out.extend_from_slice(get_smbios_str(strings_slice, formatted[7]));
                out.push(b'|');
            }
            if slen >= 24 {
                out.extend_from_slice(&formatted[8..24]);
                out.push(b'|');
            }
        } else if stype == 2 {
            out.extend_from_slice(b"T2:");
            if slen > 4 {
                out.extend_from_slice(get_smbios_str(strings_slice, formatted[4]));
                out.push(b'|');
            }
            if slen > 5 {
                out.extend_from_slice(get_smbios_str(strings_slice, formatted[5]));
                out.push(b'|');
            }
            if slen > 7 {
                out.extend_from_slice(get_smbios_str(strings_slice, formatted[7]));
                out.push(b'|');
            }
        } else if stype == 127 {
            break;
        }

        if next_pos <= pos {
            break;
        }
        pos = next_pos;
    }

    if out.is_empty() {
        b"smbios-generic".to_vec()
    } else {
        out
    }
}

#[cfg(windows)]
fn read_machine_guid() -> String {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
        KEY_WOW64_64KEY, REG_SZ, REG_VALUE_TYPE,
    };

    let subkey = crate::obf_wstr!("SOFTWARE\\Microsoft\\Cryptography");
    let valname = crate::obf_wstr!("MachineGuid");

    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(subkey.as_ptr()),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &mut hkey,
        )
        .is_err()
        {
            return "unknown-mguid".into();
        }
        let mut buf = [0u16; 128];
        let mut size = (buf.len() * 2) as u32;
        let mut ty = REG_VALUE_TYPE::default();
        let res = RegQueryValueExW(
            hkey,
            PCWSTR(valname.as_ptr()),
            None,
            Some(&mut ty),
            Some(buf.as_mut_ptr().cast()),
            Some(&mut size),
        );
        let _ = RegCloseKey(hkey);
        let out = if res.is_ok() && ty == REG_SZ {
            let u16_len = (size as usize / 2).min(buf.len());
            String::from_utf16_lossy(&buf[..u16_len])
                .trim_end_matches('\0')
                .to_string()
        } else {
            "unknown-mguid".into()
        };
        buf.zeroize();
        out
    }
}

/// Derives the OS system volume serial directly via `GetSystemWindowsDirectoryW`
/// instead of reading the spoofable `SystemDrive` environment variable.
#[cfg(windows)]
fn read_system_volume_serial() -> u32 {
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::GetVolumeInformationW;
    use windows::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;

    let mut win_dir = [0u16; 260];
    let len = unsafe { GetSystemWindowsDirectoryW(Some(&mut win_dir)) } as usize;
    let root: [u16; 4] = if len >= 2 && win_dir[1] == (b':' as u16) {
        [win_dir[0], b':' as u16, b'\\' as u16, 0]
    } else {
        [b'C' as u16, b':' as u16, b'\\' as u16, 0]
    };

    let mut serial = 0u32;
    unsafe {
        let _ = GetVolumeInformationW(
            PCWSTR(root.as_ptr()),
            None,
            Some(&mut serial),
            None,
            None,
            None,
        );
    }
    serial
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn read_cpuid_signature() -> (String, String) {
    use core::arch::x86_64::__cpuid;

    let leaf0 = __cpuid(0);
    let leaf1 = __cpuid(1);
    let max_ext = __cpuid(0x8000_0000).eax;

    let mut brand_bytes = Vec::with_capacity(48);
    if max_ext >= 0x8000_0004 {
        for leaf in 0x8000_0002u32..=0x8000_0004u32 {
            let r = __cpuid(leaf);
            brand_bytes.extend_from_slice(&r.eax.to_le_bytes());
            brand_bytes.extend_from_slice(&r.ebx.to_le_bytes());
            brand_bytes.extend_from_slice(&r.ecx.to_le_bytes());
            brand_bytes.extend_from_slice(&r.edx.to_le_bytes());
        }
    }
    let brand = String::from_utf8_lossy(&brand_bytes)
        .trim_end_matches('\0')
        .trim()
        .to_string();

    let sig = format!(
        "{:08x}-{:08x}-{:08x}-{:08x}-{brand}",
        leaf0.ebx, leaf0.edx, leaf0.ecx, leaf1.eax
    );
    (
        sig,
        if brand.is_empty() {
            "x86_64 CPU".into()
        } else {
            brand
        },
    )
}

#[cfg(all(windows, not(target_arch = "x86_64")))]
fn read_cpuid_signature() -> (String, String) {
    let id = std::env::var("PROCESSOR_IDENTIFIER")
        .unwrap_or_else(|_| "Windows-NonX64".into());
    let rev = std::env::var("PROCESSOR_REVISION").unwrap_or_default();
    let sig = format!("{id}-{rev}");
    (sig, id)
}

#[cfg(not(windows))]
pub fn collect_hwid() -> HardwareFingerprint {
    let components = HwidComponents {
        smbios: hash_component("smbios", b"dev"),
        machine_guid: hash_component("mguid", b"dev"),
        volume_serial: hash_component("vol", &0u32.to_le_bytes()),
        cpuid: hash_component("cpuid", b"dev"),
    };
    HardwareFingerprint {
        composite_hash: hash_component("composite", b"dev"),
        components,
        device_label: "DEV-HOST".into(),
    }
}
