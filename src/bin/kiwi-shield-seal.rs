use ed25519_dalek::SigningKey;
use kiwi_shield::pe_sealer::{
    seal_pe_bytes, seal_pe_bytes_v2, verify_sealed_pe_bytes, verify_sealed_pe_bytes_v2,
};
use kiwi_shield::{ShieldConfig, ShieldRuntime};
use serde_json::{Map, Value};
use std::path::PathBuf;
use std::process::ExitCode;

#[no_mangle]
#[used]
pub static RDATA_PROBE_SENTINEL: [u8; 36] = *b"KIWI_SEAL_RDATA_PROBE_SENTINEL_V15!\0";

fn usage() {
    eprintln!("kiwi-shield-seal v{}", env!("CARGO_PKG_VERSION"));
    eprintln!("Usage:");
    eprintln!("  kiwi-shield-seal seal <input.exe> --out <sealed.exe> [--key <64-hex> | --key-file <path>] [--vault-json <path>] [--vault-v2] [--vault-secret <64-hex>] [--flags <u32>]");
    eprintln!("  kiwi-shield-seal verify <sealed.exe> --pubkey <64-hex> [--vault-secret <64-hex>]");
    eprintln!("  kiwi-shield-seal keygen --out <dir>");
    eprintln!("  kiwi-shield-seal self-probe --pubkey <64-hex> [--vault-secret <64-hex>]");
}

fn parse_hex32(s: &str) -> Result<[u8; 32], String> {
    let raw = hex::decode(s.trim()).map_err(|e| format!("invalid hex: {e}"))?;
    raw.try_into()
        .map_err(|_| "expected exactly 32 bytes (64 hex chars)".to_string())
}

fn default_vault_v2_secret() -> [u8; 32] {
    *kiwi_shield::shield_gen::derive_vm_attest_key(
        0x5641_554C_5432_5632,
        b"kiwi-shield-vault-v2-default",
    )
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" {
        usage();
        return Ok(());
    }
    if args[0] == "--version" || args[0] == "-V" {
        println!("kiwi-shield-seal {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    match args[0].as_str() {
        "keygen" => {
            let mut out_dir = PathBuf::from(".");
            let mut i = 1;
            while i < args.len() {
                if args[i] == "--out" && i + 1 < args.len() {
                    out_dir = PathBuf::from(&args[i + 1]);
                    i += 2;
                } else {
                    return Err(format!("unknown argument: {}", args[i]));
                }
            }
            std::fs::create_dir_all(&out_dir).map_err(|e| e.to_string())?;
            let sk = SigningKey::generate(&mut rand::rngs::OsRng);
            let sk_hex = hex::encode(sk.to_bytes());
            let pk_hex = hex::encode(sk.verifying_key().to_bytes());
            std::fs::write(out_dir.join("release.sk.hex"), format!("{sk_hex}\n"))
                .map_err(|e| e.to_string())?;
            std::fs::write(out_dir.join("release.pk.hex"), format!("{pk_hex}\n"))
                .map_err(|e| e.to_string())?;
            println!("public_key={pk_hex}");
            Ok(())
        }
        "seal" => {
            if args.len() < 2 {
                return Err("missing <input.exe>".to_string());
            }
            let input_path = PathBuf::from(&args[1]);
            let mut out_path: Option<PathBuf> = None;
            let mut key_hex: Option<String> = None;
            let mut key_file: Option<PathBuf> = None;
            let mut vault_json_path: Option<PathBuf> = None;
            let mut vault_v2 = false;
            let mut vault_secret_hex: Option<String> = None;
            let mut extra_flags: u32 = 0;

            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--out" if i + 1 < args.len() => {
                        out_path = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    "--key" if i + 1 < args.len() => {
                        key_hex = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "--key-file" if i + 1 < args.len() => {
                        key_file = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    "--vault-json" if i + 1 < args.len() => {
                        vault_json_path = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    "--vault-v2" => {
                        vault_v2 = true;
                        i += 1;
                    }
                    "--vault-secret" if i + 1 < args.len() => {
                        vault_secret_hex = Some(args[i + 1].clone());
                        vault_v2 = true;
                        i += 2;
                    }
                    "--flags" if i + 1 < args.len() => {
                        extra_flags = args[i + 1]
                            .parse::<u32>()
                            .map_err(|_| "invalid --flags u32".to_string())?;
                        i += 2;
                    }
                    other => return Err(format!("unknown argument: {other}")),
                }
            }

            let out_path = out_path.ok_or_else(|| "missing --out <sealed.exe>".to_string())?;
            let sk = if let Some(h) = key_hex {
                SigningKey::from_bytes(&parse_hex32(&h)?)
            } else if let Some(kf) = key_file {
                let raw = std::fs::read_to_string(&kf).map_err(|e| e.to_string())?;
                SigningKey::from_bytes(&parse_hex32(&raw)?)
            } else {
                SigningKey::generate(&mut rand::rngs::OsRng)
            };

            let extra_map: Option<Map<String, Value>> = if let Some(vp) = vault_json_path {
                let raw = std::fs::read_to_string(&vp).map_err(|e| e.to_string())?;
                let v: Value = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
                Some(
                    v.as_object()
                        .ok_or_else(|| "--vault-json must contain a JSON object".to_string())?
                        .clone(),
                )
            } else {
                None
            };

            let input_bytes = std::fs::read(&input_path).map_err(|e| e.to_string())?;
            let pk = sk.verifying_key().to_bytes();

            let (sealed, rep, vault_version) = if vault_v2 {
                let secret = match vault_secret_hex {
                    Some(ref h) => parse_hex32(h)?,
                    None => default_vault_v2_secret(),
                };
                let mut owned_entries: Vec<(String, Vec<u8>)> = Vec::new();
                if let Some(map) = extra_map {
                    for (k, v) in map {
                        let bytes = match v {
                            Value::String(s) => s.into_bytes(),
                            other => serde_json::to_vec(&other).map_err(|e| e.to_string())?,
                        };
                        owned_entries.push((k, bytes));
                    }
                }
                let refs: Vec<(&str, &[u8])> = owned_entries
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_slice()))
                    .collect();
                let (s, r) = seal_pe_bytes_v2(&input_bytes, &sk, &refs, &secret, extra_flags)
                    .map_err(|e| e.to_string())?;
                verify_sealed_pe_bytes_v2(&s, &pk, &secret).map_err(|e| e.to_string())?;
                (s, r, 2u32)
            } else {
                let (s, r) = seal_pe_bytes(&input_bytes, &sk, extra_map, extra_flags)
                    .map_err(|e| e.to_string())?;
                verify_sealed_pe_bytes(&s, &pk).map_err(|e| e.to_string())?;
                (s, r, 1u32)
            };

            std::fs::write(&out_path, &sealed).map_err(|e| e.to_string())?;

            println!(
                "{}",
                serde_json::json!({
                    "output": out_path.display().to_string(),
                    "bytes": rep.output_len,
                    "vault_version": vault_version,
                    "public_key": hex::encode(pk),
                    "text_blake3": hex::encode(rep.text_blake3),
                    "rdata_blake3": hex::encode(rep.rdata_blake3),
                    "structural_blake3": hex::encode(rep.structural_blake3),
                    "vault_rva": format!("0x{:X}", rep.vault_rva),
                    "vault_size": rep.vault_size,
                    "trailer_offset": rep.trailer_offset
                })
            );
            Ok(())
        }
        "verify" => {
            if args.len() < 2 {
                return Err("missing <sealed.exe>".to_string());
            }
            let path = PathBuf::from(&args[1]);
            let mut pk_hex: Option<String> = None;
            let mut vault_secret_hex: Option<String> = None;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--pubkey" if i + 1 < args.len() => {
                        pk_hex = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "--vault-secret" if i + 1 < args.len() => {
                        vault_secret_hex = Some(args[i + 1].clone());
                        i += 2;
                    }
                    other => return Err(format!("unknown argument: {other}")),
                }
            }
            let pk = parse_hex32(&pk_hex.ok_or_else(|| "missing --pubkey <64-hex>".to_string())?)?;
            let bytes = std::fs::read(&path).map_err(|e| e.to_string())?;
            let (rep, vault_version) = if let Some(ref h) = vault_secret_hex {
                let secret = parse_hex32(h)?;
                (
                    verify_sealed_pe_bytes_v2(&bytes, &pk, &secret).map_err(|e| e.to_string())?,
                    2u32,
                )
            } else if kiwi_shield::pe_integrity::parse_embedded_trailer_v3(&bytes).is_some() {
                let secret = default_vault_v2_secret();
                (
                    verify_sealed_pe_bytes_v2(&bytes, &pk, &secret).map_err(|e| e.to_string())?,
                    2u32,
                )
            } else {
                (
                    verify_sealed_pe_bytes(&bytes, &pk).map_err(|e| e.to_string())?,
                    1u32,
                )
            };
            println!(
                "{}",
                serde_json::json!({
                    "verified": true,
                    "vault_version": vault_version,
                    "text_blake3": hex::encode(rep.text_blake3),
                    "rdata_blake3": hex::encode(rep.rdata_blake3),
                    "structural_blake3": hex::encode(rep.structural_blake3),
                    "vault_size": rep.vault_size,
                    "trailer_offset": rep.trailer_offset
                })
            );
            Ok(())
        }
        "self-probe" => {
            let mut pk_hex: Option<String> = None;
            let mut vault_secret_hex: Option<String> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--pubkey" if i + 1 < args.len() => {
                        pk_hex = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "--vault-secret" if i + 1 < args.len() => {
                        vault_secret_hex = Some(args[i + 1].clone());
                        i += 2;
                    }
                    other => return Err(format!("unknown argument: {other}")),
                }
            }
            let pk = parse_hex32(&pk_hex.ok_or_else(|| "missing --pubkey <64-hex>".to_string())?)?;
            let vault_secret = match vault_secret_hex {
                Some(ref h) => Some(parse_hex32(h)?),
                None => None,
            };
            let sentinel_byte = core::hint::black_box(&RDATA_PROBE_SENTINEL[..])
                .iter()
                .fold(0u8, |acc, &b| acc ^ b);
            let rt = ShieldRuntime::initialize_with_vault_secret(
                ShieldConfig {
                    release_signing_pubkey: Some(pk),
                    ..ShieldConfig::default()
                },
                vault_secret,
            );
            let st = rt.status();
            println!(
                "{}",
                serde_json::json!({
                    "sentinel": sentinel_byte,
                    "trailer_verified": st.trailer_verified,
                    "vault_verified": st.vault_verified,
                    "tamper_mask": st.tamper_mask,
                    "pe_text_blake3_hex": st.pe_text_blake3_hex,
                    "pe_rdata_blake3_hex": st.pe_rdata_blake3_hex,
                    "ntdll_clean": st.ntdll_clean,
                    "iat_clean": st.iat_clean
                })
            );
            Ok(())
        }
        other => Err(format!("unknown subcommand: {other}")),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::from(2)
        }
    }
}
