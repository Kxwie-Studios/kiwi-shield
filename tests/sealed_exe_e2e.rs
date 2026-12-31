#![cfg(all(windows, target_arch = "x86_64"))]

use ed25519_dalek::SigningKey;
use kiwi_shield::pe_sealer::{
    seal_pe_bytes, seal_pe_bytes_v2, verify_sealed_pe_bytes, verify_sealed_pe_bytes_v2,
};
use serde_json::Value;
use std::path::PathBuf;
use std::process::Command;

fn temp_dir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "kiwi_shield_e2e_{}_{}_{}",
        tag,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn run_probe(exe: &PathBuf, pk_hex: &str) -> Value {
    run_probe_with_secret(exe, pk_hex, None)
}

fn run_probe_with_secret(exe: &PathBuf, pk_hex: &str, vault_secret_hex: Option<&str>) -> Value {
    let mut cmd = Command::new(exe);
    cmd.args(["self-probe", "--pubkey", pk_hex]);
    if let Some(sec) = vault_secret_hex {
        cmd.args(["--vault-secret", sec]);
    }
    let out = cmd.output().expect("spawn sealed exe");
    assert!(
        out.status.success(),
        "probe exited non-zero: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("probe json")
}

#[test]
fn sealed_executable_verifies_live_and_catches_rdata_vault_and_trailer_tampering() {
    let bin_path = PathBuf::from(env!("CARGO_BIN_EXE_kiwi-shield-seal"));
    let orig_bytes = std::fs::read(&bin_path).expect("read kiwi-shield-seal.exe");
    let sk = SigningKey::generate(&mut rand::rngs::OsRng);
    let pk = sk.verifying_key().to_bytes();
    let pk_hex = hex::encode(pk);

    let (sealed, rep) = seal_pe_bytes(&orig_bytes, &sk, None, 0).expect("seal_pe_bytes");
    verify_sealed_pe_bytes(&sealed, &pk).expect("static verify");

    let dir = temp_dir("sealed");
    let clean_exe = dir.join("clean_sealed.exe");
    std::fs::write(&clean_exe, &sealed).unwrap();

    let clean_json = run_probe(&clean_exe, &pk_hex);
    assert_eq!(clean_json["trailer_verified"], Value::Bool(true));
    assert_eq!(clean_json["vault_verified"], Value::Bool(true));
    assert_eq!(
        clean_json["pe_text_blake3_hex"].as_str(),
        Some(hex::encode(rep.text_blake3).as_str())
    );
    assert_eq!(
        clean_json["pe_rdata_blake3_hex"].as_str(),
        Some(hex::encode(rep.rdata_blake3).as_str())
    );
    if !cfg!(debug_assertions) {
        assert_eq!(clean_json["tamper_mask"], Value::from(0u64));
    }

    let mut bad_trailer = sealed.clone();
    let tpos = rep.trailer_offset + 20;
    bad_trailer[tpos] ^= 0x01;
    assert!(verify_sealed_pe_bytes(&bad_trailer, &pk).is_err());
    let bad_trailer_exe = dir.join("tampered_trailer.exe");
    std::fs::write(&bad_trailer_exe, &bad_trailer).unwrap();
    let tr_json = run_probe(&bad_trailer_exe, &pk_hex);
    assert_eq!(tr_json["trailer_verified"], Value::Bool(false));
    if !cfg!(debug_assertions) {
        assert_ne!(tr_json["tamper_mask"], Value::from(0u64));
    }

    let mut bad_vault = sealed.clone();
    let vault_byte_pos = rep.vault_raw_offset + 140;
    bad_vault[vault_byte_pos] ^= 0x80;
    assert!(verify_sealed_pe_bytes(&bad_vault, &pk).is_err());
    let bad_vault_exe = dir.join("tampered_vault.exe");
    std::fs::write(&bad_vault_exe, &bad_vault).unwrap();
    let vl_json = run_probe(&bad_vault_exe, &pk_hex);
    assert_eq!(vl_json["vault_verified"], Value::Bool(false));
    if !cfg!(debug_assertions) {
        assert_ne!(vl_json["tamper_mask"], Value::from(0u64));
    }

    let needle = b"KIWI_SEAL_RDATA_PROBE_SENTINEL_V15!";
    let rdata_off = sealed
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("locate rdata probe sentinel");
    let mut bad_rdata = sealed.clone();
    bad_rdata[rdata_off] ^= 0x01;
    assert!(verify_sealed_pe_bytes(&bad_rdata, &pk).is_err());
    let bad_rdata_exe = dir.join("tampered_rdata.exe");
    std::fs::write(&bad_rdata_exe, &bad_rdata).unwrap();
    let rd_json = run_probe(&bad_rdata_exe, &pk_hex);
    assert_eq!(rd_json["vault_verified"], Value::Bool(false));
    assert_ne!(
        rd_json["pe_rdata_blake3_hex"].as_str(),
        Some(hex::encode(rep.rdata_blake3).as_str())
    );
    if !cfg!(debug_assertions) {
        assert_ne!(rd_json["tamper_mask"], Value::from(0u64));
    }

    let e_lfanew = u32::from_le_bytes(sealed[0x3C..0x40].try_into().unwrap()) as usize;
    let opt_sz =
        u16::from_le_bytes(sealed[e_lfanew + 20..e_lfanew + 22].try_into().unwrap()) as usize;
    let sec_off = e_lfanew + 24 + opt_sz;
    let num_sec =
        u16::from_le_bytes(sealed[e_lfanew + 6..e_lfanew + 8].try_into().unwrap()) as usize;
    let mut text_raw_ptr = None;
    for i in 0..num_sec {
        let off = sec_off + i * 40;
        if sealed[off..off + 8].starts_with(b".text\0") {
            text_raw_ptr =
                Some(u32::from_le_bytes(sealed[off + 20..off + 24].try_into().unwrap()) as usize);
            break;
        }
    }
    let mut bad_text = sealed.clone();
    bad_text[text_raw_ptr.expect(".text raw ptr") + 64] ^= 0x01;
    assert!(verify_sealed_pe_bytes(&bad_text, &pk).is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sealed_v2_executable_verifies_live_with_keyed_commitment_and_blocks_offline_tamper() {
    let bin_path = PathBuf::from(env!("CARGO_BIN_EXE_kiwi-shield-seal"));
    let orig_bytes = std::fs::read(&bin_path).expect("read kiwi-shield-seal.exe");
    let sk = SigningKey::generate(&mut rand::rngs::OsRng);
    let pk = sk.verifying_key().to_bytes();
    let pk_hex = hex::encode(pk);
    let secret_share = *blake3::hash(b"e2e-v2-vault-secret-share").as_bytes();
    let secret_hex = hex::encode(secret_share);
    let mut wrong_secret = secret_share;
    wrong_secret[0] ^= 0xFF;
    let wrong_secret_hex = hex::encode(wrong_secret);

    let entries: [(&str, &[u8]); 2] = [
        ("license_root", b"KW-V2-E2E-SECRET"),
        ("endpoint", b"https://internal.v2.local"),
    ];
    let (sealed, rep) =
        seal_pe_bytes_v2(&orig_bytes, &sk, &entries, &secret_share, 0).expect("seal_pe_bytes_v2");
    verify_sealed_pe_bytes_v2(&sealed, &pk, &secret_share).expect("static v2 verify");
    assert!(verify_sealed_pe_bytes_v2(&sealed, &pk, &wrong_secret).is_err());

    let trailer_slice = &sealed[rep.trailer_offset..];
    assert!(!trailer_slice
        .windows(32)
        .any(|w| w == rep.text_blake3 || w == rep.rdata_blake3));
    assert!(!sealed
        .windows(b"KW-V2-E2E-SECRET".len())
        .any(|w| w == b"KW-V2-E2E-SECRET"));

    let dir = temp_dir("sealed_v2");
    let clean_exe = dir.join("clean_sealed_v2.exe");
    std::fs::write(&clean_exe, &sealed).unwrap();

    let clean_json = run_probe_with_secret(&clean_exe, &pk_hex, Some(&secret_hex));
    assert_eq!(clean_json["trailer_verified"], Value::Bool(true));
    assert_eq!(clean_json["vault_verified"], Value::Bool(true));
    if !cfg!(debug_assertions) {
        assert_eq!(clean_json["tamper_mask"], Value::from(0u64));
    }

    let wrong_sec_json = run_probe_with_secret(&clean_exe, &pk_hex, Some(&wrong_secret_hex));
    assert_eq!(wrong_sec_json["trailer_verified"], Value::Bool(false));
    assert_eq!(wrong_sec_json["vault_verified"], Value::Bool(false));

    let mut bad_vault = sealed.clone();
    bad_vault[rep.vault_raw_offset + 140] ^= 0x01;
    assert!(verify_sealed_pe_bytes_v2(&bad_vault, &pk, &secret_share).is_err());

    let needle = b"KIWI_SEAL_RDATA_PROBE_SENTINEL_V15!";
    let rdata_off = sealed
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("locate rdata probe sentinel");
    let mut bad_rdata = sealed.clone();
    bad_rdata[rdata_off] ^= 0x01;
    assert!(verify_sealed_pe_bytes_v2(&bad_rdata, &pk, &secret_share).is_err());

    let _ = std::fs::remove_dir_all(&dir);
}
