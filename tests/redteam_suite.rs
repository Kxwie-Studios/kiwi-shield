use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD};
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use ed25519_dalek::{Signer, SigningKey};
use hkdf::Hkdf;
use kiwi_shield::envelope::{
    canonical_transcript, EnvelopeError, EphemeralSessionKey, SignedJitEnvelope,
    ENVELOPE_HKDF_INFO, ENVELOPE_HKDF_INFO_V2,
};
use kiwi_shield::pe_integrity::{
    parse_embedded_trailer_v2, SignedIntegrityTrailerV2, TRAILER_V2_MAGIC,
};
use kiwi_shield::pe_vault::{
    open_vault_blob, seal_vault_blob, shannon_entropy, VaultError, VAULT_HEADER_LEN,
};
#[cfg(windows)]
use kiwi_shield::tpm_dpop::{verify_dpop_proof, verify_dpop_proof_with_freshness};
use kiwi_shield::{verify_action_lease, verify_ed25519_jwt, ShieldRuntime, SignedActionLease};
use kiwi_vm::policy::{build_entitlement_policy, precompiled_entitlement_policy_pair};
use kiwi_vm::{KiwiVm, VmError};
use rand::rngs::OsRng;
use sha2::Sha256;
use std::time::Instant;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};

#[test]
fn attack_1_vm_bytecode_tamper_and_build_replay_blocked() {
    let (mut pa, pb) = precompiled_entitlement_policy_pair();
    let clean_14: [u64; 14] = [
        1,
        1,
        0,
        0xAAAA,
        0xBBBB,
        0xAAAA,
        0xBBBB,
        1_760_000_000,
        1_760_000_900,
        0x1337,
        0xCCCC,
        0xDDDD,
        0xCCCC,
        0xDDDD,
    ];
    let mut vm = KiwiVm::new();
    assert!(vm.execute_dual(&pa, &pb, &clean_14).unwrap().is_clean());

    let mid = pa.ciphertext.len() / 2;
    pa.ciphertext[mid] ^= 0x80;
    assert!(matches!(
        vm.execute_dual(&pa, &pb, &clean_14),
        Err(VmError::InvalidMac)
    ));

    let mut replay = build_entitlement_policy(0x5555);
    replay.build_id ^= 1;
    assert!(matches!(
        vm.execute(&replay, &clean_14),
        Err(VmError::BuildMismatch)
    ));

    let mut trunc = build_entitlement_policy(0x7777);
    trunc.ciphertext.truncate(12);
    assert!(matches!(
        vm.execute(&trunc, &clean_14),
        Err(VmError::InvalidMac)
    ));
}

#[test]
fn attack_2_every_tamper_signal_poisons_vm_and_server_mac() {
    let rt = ShieldRuntime::initialize(None);
    let now = 1_760_000_000u64;
    let clean = rt
        .attest_execution(1, 1, now, now + 900, 0xCAFE_BABE)
        .unwrap();
    assert!(clean.is_clean());
    let clean_mac = rt.compute_vm_attest_mac(&clean, "ch_abc", "0102030405060708", "usr_1");

    let low_tier = rt
        .attest_execution(0, 1, now, now + 900, 0xCAFE_BABE)
        .unwrap();
    assert!(!low_tier.is_clean());
    assert_ne!(
        rt.compute_vm_attest_mac(&low_tier, "ch_abc", "0102030405060708", "usr_1"),
        clean_mac
    );

    let expired = rt
        .attest_execution(1, 1, now + 901, now + 900, 0xCAFE_BABE)
        .unwrap();
    assert!(!expired.is_clean());
    assert_ne!(
        rt.compute_vm_attest_mac(&expired, "ch_abc", "0102030405060708", "usr_1"),
        clean_mac
    );

    let (pa, pb) = precompiled_entitlement_policy_pair();
    let mut vm = KiwiVm::new();
    for bit in [0u32, 1, 2, 5, 8, 9, 10, 13, 15, 19, 22, 23, 24] {
        let poisoned_inputs: [u64; 14] = [
            1,
            1,
            1u64 << bit,
            0x1111,
            0x2222,
            0x1111,
            0x2222,
            now,
            now + 900,
            0xCAFE,
            0x3333,
            0x4444,
            0x3333,
            0x4444,
        ];
        let proof = vm.execute_dual(&pa, &pb, &poisoned_inputs).unwrap();
        assert!(!proof.is_clean());
        assert_ne!(proof.poison_diffusion_key(), [0u8; 32]);
    }
}

#[test]
fn attack_3_forged_jwt_alg_none_and_zero_pubkey_fail_closed() {
    let sk = SigningKey::generate(&mut OsRng);
    let pk = sk.verifying_key().to_bytes();
    let now = 1_760_000_000u64;
    let iss = "api.service.local";
    let aud = "client-apps";

    let hdr = URL_SAFE_NO_PAD.encode(br#"{"alg":"EdDSA","typ":"JWT"}"#);
    let pay = URL_SAFE_NO_PAD.encode(
        format!(
            r#"{{"iss":"{iss}","aud":"{aud}","sub":"u1","email":"u@x.gg","role":"user","tier":"free","exp":{}}}"#,
            now + 900
        )
        .as_bytes(),
    );
    let sig = sk.sign(format!("{hdr}.{pay}").as_bytes());
    let valid_free = format!("{hdr}.{pay}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()));

    assert!(verify_ed25519_jwt(&valid_free, &[0u8; 32], iss, aud, now).is_none());

    let forged_pay = URL_SAFE_NO_PAD.encode(
        format!(
            r#"{{"iss":"{iss}","aud":"{aud}","sub":"u1","email":"u@x.gg","role":"admin","tier":"enterprise","exp":{}}}"#,
            now + 900
        )
        .as_bytes(),
    );
    let forged = format!(
        "{hdr}.{forged_pay}.{}",
        URL_SAFE_NO_PAD.encode(sig.to_bytes())
    );
    assert!(verify_ed25519_jwt(&forged, &pk, iss, aud, now).is_none());

    let none_hdr = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#);
    let alg_none = format!("{none_hdr}.{forged_pay}.");
    assert!(verify_ed25519_jwt(&alg_none, &pk, iss, aud, now).is_none());
}

#[test]
fn attack_4_jit_envelope_ttl_overflow_replay_and_wrong_challenge_blocked() {
    let server_ed = SigningKey::generate(&mut OsRng);
    let server_x = X25519Secret::random_from_rng(OsRng);
    let server_x_pub = X25519Public::from(&server_x);
    let client_sess = EphemeralSessionKey::generate();
    let client_x_pub: [u8; 32] = B64
        .decode(&client_sess.public_b64)
        .unwrap()
        .try_into()
        .unwrap();
    let shared = server_x.diffie_hellman(&X25519Public::from(client_x_pub));

    let nonce = [9u8; 12];
    let challenge_nonce = "deadbeefcafebabe";
    let hk = Hkdf::<Sha256>::new(Some(&nonce), shared.as_bytes());
    let mut key = [0u8; 32];
    hk.expand(
        format!("{ENVELOPE_HKDF_INFO}:{challenge_nonce}").as_bytes(),
        &mut key,
    )
    .unwrap();

    let cipher = ChaCha20Poly1305::new(&key.into());
    let wm = "wm_usr1_jti1".to_string();
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: br#"{"plans":[]}"#,
                aad: wm.as_bytes(),
            },
        )
        .unwrap();

    let now = 1_760_000_000i64;
    let mut env = SignedJitEnvelope {
        version: 2,
        issued_at: now,
        ttl_secs: 120,
        watermark_id: wm,
        server_ephemeral_pub_b64: B64.encode(server_x_pub.as_bytes()),
        nonce_b64: B64.encode(nonce),
        ciphertext_b64: B64.encode(ct),
        ed25519_sig_b64: String::new(),
        challenge_id: Some("ch_valid_1".into()),
    };
    env.ed25519_sig_b64 = B64.encode(server_ed.sign(&canonical_transcript(&env)).to_bytes());

    let prog = build_entitlement_policy(123);
    let clean_proof = KiwiVm::new()
        .execute(
            &prog,
            &[
                1,
                1,
                0,
                10,
                20,
                10,
                20,
                now as u64,
                (now + 900) as u64,
                999,
                30,
                40,
                30,
                40,
            ],
        )
        .unwrap();

    assert!(client_sess
        .unwrap_envelope_with_challenge(
            &env,
            server_ed.verifying_key().as_bytes(),
            &clean_proof,
            now + 5,
            Some(challenge_nonce)
        )
        .is_ok());

    assert!(matches!(
        client_sess.unwrap_envelope_with_challenge(
            &env,
            server_ed.verifying_key().as_bytes(),
            &clean_proof,
            now + 5,
            Some("0000000000000000")
        ),
        Err(EnvelopeError::DecryptionFailed)
    ));

    assert!(matches!(
        client_sess.unwrap_envelope_with_challenge(
            &env,
            server_ed.verifying_key().as_bytes(),
            &clean_proof,
            now + 200,
            Some(challenge_nonce)
        ),
        Err(EnvelopeError::Expired { .. })
    ));

    let mut overflow_env = env.clone();
    overflow_env.issued_at = i64::MAX;
    assert!(matches!(
        client_sess.unwrap_envelope_with_challenge(
            &overflow_env,
            server_ed.verifying_key().as_bytes(),
            &clean_proof,
            now + 5,
            Some(challenge_nonce)
        ),
        Err(EnvelopeError::Expired { .. })
    ));

    let mut inflated = env.clone();
    inflated.ttl_secs = 86_400;
    inflated.ed25519_sig_b64 =
        B64.encode(server_ed.sign(&canonical_transcript(&inflated)).to_bytes());
    assert!(matches!(
        client_sess.unwrap_envelope_with_challenge(
            &inflated,
            server_ed.verifying_key().as_bytes(),
            &clean_proof,
            now + 5,
            Some(challenge_nonce)
        ),
        Err(EnvelopeError::Expired { .. })
    ));

    assert!(matches!(
        client_sess.unwrap_envelope_strict(
            &env,
            server_ed.verifying_key().as_bytes(),
            &clean_proof,
            now + 5,
            Some("ch_forged_999"),
            Some(challenge_nonce)
        ),
        Err(EnvelopeError::InvalidSignature)
    ));
    let mut empty_wm = env.clone();
    empty_wm.watermark_id = String::new();
    assert!(matches!(
        client_sess.unwrap_envelope_strict(
            &empty_wm,
            server_ed.verifying_key().as_bytes(),
            &clean_proof,
            now + 5,
            Some("ch_valid_1"),
            Some(challenge_nonce)
        ),
        Err(EnvelopeError::InvalidSignature)
    ));
}

#[test]
fn attack_5_pe_vault_and_action_lease_cryptographic_binding() {
    let sk = SigningKey::generate(&mut OsRng);
    let pk = sk.verifying_key().to_bytes();
    let text_h = *blake3::hash(b"clean-text").as_bytes();
    let rdata_h = *blake3::hash(b"clean-rdata").as_bytes();

    let payload = vec![0x55u8; 4096];
    let sealed = seal_vault_blob(&payload, &text_h, &rdata_h, 1, &sk).unwrap();
    assert!(shannon_entropy(&sealed[VAULT_HEADER_LEN..]) > 7.7);

    let mut bad_rdata = rdata_h;
    bad_rdata[31] ^= 1;
    assert!(matches!(
        open_vault_blob(&sealed, &text_h, &bad_rdata, &pk),
        Err(VaultError::IntegrityKeyMismatch)
    ));
    let rogue_pk = SigningKey::generate(&mut OsRng).verifying_key().to_bytes();
    assert!(matches!(
        open_vault_blob(&sealed, &text_h, &rdata_h, &rogue_pk),
        Err(VaultError::InvalidSignature)
    ));

    let now = 1_760_000_000i64;
    let prefix = "action-lease-v1";
    let transcript = format!("{prefix}|lease_99|usr_1|hwid_real|{now}|90|sha_real");
    let lease = SignedActionLease {
        lease_id: "lease_99".into(),
        subject_id: "usr_1".into(),
        hwid_hash: "hwid_real".into(),
        issued_at: now,
        ttl_secs: 90,
        payload_sha256: "sha_real".into(),
        ed25519_sig_b64: B64.encode(sk.sign(transcript.as_bytes()).to_bytes()),
    };
    assert!(verify_action_lease(
        &lease,
        &pk,
        prefix,
        "hwid_real",
        "sha_real",
        now + 10
    ));
    assert!(!verify_action_lease(
        &lease,
        &pk,
        prefix,
        "hwid_other_pc",
        "sha_real",
        now + 10
    ));
    assert!(!verify_action_lease(
        &lease,
        &pk,
        prefix,
        "hwid_real",
        "sha_tampered",
        now + 10
    ));
}

#[test]
fn watchdog_shuts_down_promptly_on_runtime_drop() {
    let rt = ShieldRuntime::initialize(None);
    let started = Instant::now();
    drop(rt);
    assert!(
        started.elapsed().as_millis() < 1500,
        "watchdog drop blocked for {:?}",
        started.elapsed()
    );
}

#[test]
fn api_hashes_diverge_from_standard_fnv1a() {
    fn std_fnv1a(bytes: &[u8]) -> u64 {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for &b in bytes {
            h ^= b as u64;
            h = h.wrapping_mul(0x0000_0100_0000_01B3);
        }
        h
    }
    assert_ne!(kiwi_shield::mod_hash!("ntdll.dll"), std_fnv1a(b"ntdll.dll"));
    assert_ne!(
        kiwi_shield::api_hash!("NtQueryInformationProcess"),
        std_fnv1a(b"NtQueryInformationProcess")
    );
}

#[test]
fn attack_6_bound_vm_mac_and_envelope_reject_cross_session_replay() {
    let rt = ShieldRuntime::initialize(None);
    let now = 1_760_000_000u64;
    let proof_a = rt
        .attest_execution(1, 1, now, now + 900, 0x1111_2222)
        .unwrap();
    assert!(proof_a.is_clean());
    assert!(proof_a.verify_seal());

    let mac_matching =
        rt.compute_vm_attest_mac_bound(&proof_a, "ch_1", "aabbccdd", "usr_1", 0x1111_2222);
    let mac_replayed =
        rt.compute_vm_attest_mac_bound(&proof_a, "ch_1", "aabbccdd", "usr_1", 0x9999_8888);
    assert_ne!(
        mac_matching, mac_replayed,
        "replaying a clean VM proof with a different session nonce must diverge MAC"
    );

    let mut forged = proof_a.clone();
    let mut fk = *forged.key();
    fk[0] ^= 0xFF;
    forged.tamper_for_test(Some(fk), None);
    assert!(!forged.verify_seal());
    assert!(!forged.is_clean());
    let mac_forged = rt.compute_vm_attest_mac(&forged, "ch_1", "aabbccdd", "usr_1");
    assert_ne!(mac_matching, mac_forged);
}

#[test]
fn attack_7_storage_key_stable_across_builds_and_no_plaintext_re_strings() {
    let rt = ShieldRuntime::initialize(None);
    let k_a = rt.derive_local_storage_key("kiwi-state-db-v1");
    let k_b = rt.derive_local_storage_key("kiwi-state-db-v1");
    assert_eq!(*k_a, *k_b);

    assert!(verify_ed25519_jwt("a.b.c", &[0u8; 32], "iss", "aud", 100).is_none());
    let lease = SignedActionLease {
        lease_id: "l1".into(),
        subject_id: "u1".into(),
        hwid_hash: "hw".into(),
        issued_at: 100,
        ttl_secs: 60,
        payload_sha256: "deadbeef".into(),
        ed25519_sig_b64: B64.encode([0u8; 64]),
    };
    assert!(!verify_action_lease(
        &lease, &[0u8; 32], "p", "hw", "deadbeef", 110
    ));

    let sk = SigningKey::generate(&mut OsRng);
    let pk = sk.verifying_key().to_bytes();
    assert!(!verify_action_lease(&lease, &pk, "p", "", "deadbeef", 110));
}

#[test]
fn attack_8_jwt_rejects_crit_duplicate_keys_and_future_nbf() {
    let sk = SigningKey::generate(&mut OsRng);
    let pk = sk.verifying_key().to_bytes();
    let now = 1_760_000_000u64;
    let iss = "api.service.local";
    let aud = "client-apps";

    let sign_tok = |hdr_json: &str, pay_json: &str| -> String {
        let h = URL_SAFE_NO_PAD.encode(hdr_json.as_bytes());
        let p = URL_SAFE_NO_PAD.encode(pay_json.as_bytes());
        let sig = sk.sign(format!("{h}.{p}").as_bytes());
        format!("{h}.{p}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
    };

    let ok_hdr = r#"{"alg":"EdDSA","typ":"JWT"}"#;
    let ok_pay = format!(
        r#"{{"iss":"{iss}","aud":"{aud}","sub":"u1","email":"u@x.gg","role":"user","tier":"pro","exp":{},"nbf":{}}}"#,
        now + 900,
        now
    );
    assert!(verify_ed25519_jwt(&sign_tok(ok_hdr, &ok_pay), &pk, iss, aud, now).is_some());

    let crit_hdr = r#"{"alg":"EdDSA","typ":"JWT","crit":["b64"]}"#;
    assert!(verify_ed25519_jwt(&sign_tok(crit_hdr, &ok_pay), &pk, iss, aud, now).is_none());

    let dup_pay = format!(
        r#"{{"iss":"{iss}","aud":"{aud}","sub":"u1","email":"u@x.gg","role":"user","role":"admin","tier":"pro","exp":{}}}"#,
        now + 900
    );
    assert!(verify_ed25519_jwt(&sign_tok(ok_hdr, &dup_pay), &pk, iss, aud, now).is_none());

    let future_nbf_pay = format!(
        r#"{{"iss":"{iss}","aud":"{aud}","sub":"u1","email":"u@x.gg","role":"user","tier":"pro","exp":{},"nbf":{}}}"#,
        now + 900,
        now + 300
    );
    assert!(verify_ed25519_jwt(&sign_tok(ok_hdr, &future_nbf_pay), &pk, iss, aud, now).is_none());
}

#[test]
fn attack_9_v2_envelope_silent_aead_failure_and_v2_attest_mac() {
    let rt = ShieldRuntime::initialize(None);
    let now = 1_760_000_000i64;
    let session_nonce = 0x55AA_9911u64;

    let clean_proof = rt
        .attest_execution(1, 1, now as u64, (now + 900) as u64, session_nonce)
        .unwrap();
    let bad_proof = rt
        .attest_execution(0, 1, now as u64, (now + 900) as u64, session_nonce)
        .unwrap();
    assert!(clean_proof.is_clean());
    assert!(!bad_proof.is_clean());

    let server_ed = SigningKey::generate(&mut OsRng);
    let server_x = X25519Secret::random_from_rng(OsRng);
    let server_x_pub = X25519Public::from(&server_x);
    let client_sess = EphemeralSessionKey::generate();
    let client_x_pub: [u8; 32] = B64
        .decode(&client_sess.public_b64)
        .unwrap()
        .try_into()
        .unwrap();
    let shared = server_x.diffie_hellman(&X25519Public::from(client_x_pub));

    let nonce = [11u8; 12];
    let wm = "wm_v2_session_42".to_string();
    let cid = "ch_v2_99";
    let cnonce = "01020304aabbccdd";
    let server_pub_b64 = B64.encode(server_x_pub.as_bytes());

    let hk = Hkdf::<Sha256>::new(Some(&nonce), shared.as_bytes());
    let mut key = [0u8; 32];
    let info = format!(
        "{ENVELOPE_HKDF_INFO_V2}|{}|{}|{}|{}|{}",
        client_sess.public_b64, server_pub_b64, wm, cid, cnonce
    );
    hk.expand(info.as_bytes(), &mut key).unwrap();

    let cipher = ChaCha20Poly1305::new(&key.into());
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: br#"{"v":2,"ok":true}"#,
                aad: wm.as_bytes(),
            },
        )
        .unwrap();

    let mut env = SignedJitEnvelope {
        version: 2,
        issued_at: now,
        ttl_secs: 120,
        watermark_id: wm,
        server_ephemeral_pub_b64: server_pub_b64,
        nonce_b64: B64.encode(nonce),
        ciphertext_b64: B64.encode(ct),
        ed25519_sig_b64: String::new(),
        challenge_id: Some(cid.into()),
    };
    env.ed25519_sig_b64 = B64.encode(server_ed.sign(&canonical_transcript(&env)).to_bytes());

    let prog_digest = rt.policy_program_digest();
    let ctx = rt.build_execution_context(session_nonce);
    let plain = client_sess
        .unwrap_envelope_v2_bound(
            &env,
            server_ed.verifying_key().as_bytes(),
            &clean_proof,
            &prog_digest,
            &ctx,
            now + 5,
            Some(cid),
            Some(cnonce),
        )
        .unwrap();
    assert_eq!(&plain[..], br#"{"v":2,"ok":true}"#);

    assert!(matches!(
        client_sess.unwrap_envelope_v2_bound(
            &env,
            server_ed.verifying_key().as_bytes(),
            &bad_proof,
            &prog_digest,
            &ctx,
            now + 5,
            Some(cid),
            Some(cnonce),
        ),
        Err(EnvelopeError::DecryptionFailed)
    ));

    let mac_v2_ok =
        rt.compute_vm_attest_mac_v2_bound(&clean_proof, cid, cnonce, "usr_1", session_nonce);
    let mac_v2_bad =
        rt.compute_vm_attest_mac_v2_bound(&bad_proof, cid, cnonce, "usr_1", session_nonce);
    let mac_v2_nonce =
        rt.compute_vm_attest_mac_v2_bound(&clean_proof, cid, cnonce, "usr_1", session_nonce ^ 1);
    assert_eq!(mac_v2_ok.len(), 64);
    assert_ne!(mac_v2_ok, mac_v2_bad);
    assert_ne!(mac_v2_ok, mac_v2_nonce);
}

#[test]
fn attack_10_dpop_p256_signature_verifies_and_trailer_v2_roundtrips() {
    #[cfg(windows)]
    {
        let rt = ShieldRuntime::initialize(None);
        let hdr = rt.client_integrity_header();
        let proof = rt
            .sign_dpop_with_integrity("POST", "/api/v1/attest", b"{\"x\":1}", Some(&hdr))
            .expect("dpop signature");
        assert!(verify_dpop_proof(
            &proof,
            "POST",
            "/api/v1/attest",
            b"{\"x\":1}",
            Some(&hdr)
        ));
        assert!(verify_dpop_proof_with_freshness(
            &proof,
            "POST",
            "/api/v1/attest",
            b"{\"x\":1}",
            Some(&hdr),
            proof.timestamp,
            60
        ));
        assert!(!verify_dpop_proof_with_freshness(
            &proof,
            "POST",
            "/api/v1/attest",
            b"{\"x\":1}",
            Some(&hdr),
            proof.timestamp.saturating_add(120),
            60
        ));

        assert!(!verify_dpop_proof(
            &proof,
            "POST|evil",
            "/api/v1/attest",
            b"{\"x\":1}",
            Some(&hdr)
        ));
        assert!(!verify_dpop_proof(
            &proof,
            "POST",
            "/api/v1/attest",
            b"{\"x\":2}",
            Some(&hdr)
        ));
    }

    let mut pe = vec![0u8; 512];
    let tr2 = SignedIntegrityTrailerV2 {
        magic: *TRAILER_V2_MAGIC,
        expected_text_blake3: [0x11; 32],
        text_size: 4096,
        expected_rdata_blake3: [0x22; 32],
        rdata_size: 2048,
        expected_structural_blake3: [0x44; 32],
        build_flags: 0x09,
        ed25519_sig: [0x55; 64],
    };
    let pos = pe.len();
    pe.extend_from_slice(&tr2.canonical_payload());
    pe.extend_from_slice(&tr2.ed25519_sig);
    let (parsed, found_pos) = parse_embedded_trailer_v2(&pe).expect("v2 trailer");
    assert_eq!(found_pos, pos);
    assert_eq!(parsed.expected_structural_blake3, [0x44; 32]);
}

#[kiwi_obf_macro::kiwi_obf]
fn explicit_unit_return_with_shadowing(mut x: u32, s: &str) -> () {
    let mut acc = x.wrapping_add(1);
    for x in 0..3u32 {
        acc = acc.wrapping_add(x);
    }
    let min_str = s.min("zzzz");
    let _len = min_str.len() as u32 + acc;
    x = x.wrapping_add(1);
    let _ = x;
}

#[test]
fn v14_explicit_unit_return_shadowing_and_multibyte_nop_slack() {
    explicit_unit_return_with_shadowing(5, "alpha");
    assert!(kiwi_shield::pe_integrity::is_clean_text_slack(&[
        0x00, 0xCC, 0x90, 0x66, 0x90, 0x0F, 0x1F, 0x44, 0x00, 0x00, 0x66, 0x0F, 0x1F, 0x84, 0x00,
        0x00, 0x00, 0x00, 0x00
    ]));
    assert!(!kiwi_shield::pe_integrity::is_clean_text_slack(&[
        0x00, 0xE9, 0x00, 0x00, 0x00, 0x00
    ]));
    assert!(!kiwi_shield::tpm_dpop::is_p256_low_s(&[0xFF; 64]));
    let mut valid_low_s = [0u8; 64];
    valid_low_s[31] = 1;
    valid_low_s[63] = 1;
    assert!(kiwi_shield::tpm_dpop::is_p256_low_s(&valid_low_s));
}

#[kiwi_shield::kiwi_obf(strict)]
fn strict_v2_crypto_and_unsafe_pipeline(
    msg: &[u8],
    sig_bytes: &[u8; 64],
    pubkey: &[u8; 32],
    rounds: usize,
) -> Option<[u8; 32]> {
    let tag_heap = kiwi_shield::obf_str!("kiwi-v2-strict-tag");
    let tag_stack = kiwi_shield::obf_stack_str!("kiwi-v2-stack-tag");
    let vk = ed25519_dalek::VerifyingKey::from_bytes(pubkey).ok()?;
    let sig = ed25519_dalek::Signature::from_bytes(sig_bytes);
    if vk.verify_strict(msg, &sig).is_err() {
        return None;
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(tag_heap.as_bytes());
    hasher.update(tag_stack.as_bytes());
    let mut i = 0usize;
    let mut salt = kiwi_shield::obf_u64!(0x517C_C1B7_2722_0A95);
    let mix = |x: u64, r: u32| x.rotate_left(r) ^ 0x9E37_79B9_7F4A_7C15;
    while i < rounds {
        salt = mix(salt.wrapping_add(i as u64), 7);
        let first_byte = unsafe {
            if msg.is_empty() {
                0u8
            } else {
                *msg.as_ptr()
            }
        };
        hasher.update(&salt.to_le_bytes());
        hasher.update(&[first_byte]);
        i += 1;
    }
    hasher.update(msg);
    Some(*hasher.finalize().as_bytes())
}

#[test]
fn v2_strict_kiwi_obf_with_obf_str_blake3_verifying_key_closures_and_unsafe() {
    let sk = SigningKey::generate(&mut OsRng);
    let pk = sk.verifying_key().to_bytes();
    let msg = b"kiwi-shield-v2-strict-cfg-payload";
    let sig = sk.sign(msg).to_bytes();

    let digest = strict_v2_crypto_and_unsafe_pipeline(msg, &sig, &pk, 3)
        .expect("valid signature must pass strict pipeline");
    let mut bad_sig = sig;
    bad_sig[0] ^= 1;
    assert!(strict_v2_crypto_and_unsafe_pipeline(msg, &bad_sig, &pk, 3).is_none());

    let mut exp = blake3::Hasher::new();
    exp.update(b"kiwi-v2-strict-tag");
    exp.update(b"kiwi-v2-stack-tag");
    let mut salt = 0x517C_C1B7_2722_0A95u64;
    for i in 0..3usize {
        salt = salt.wrapping_add(i as u64).rotate_left(7) ^ 0x9E37_79B9_7F4A_7C15;
        exp.update(&salt.to_le_bytes());
        exp.update(&[msg[0]]);
    }
    exp.update(msg);
    assert_eq!(digest, *exp.finalize().as_bytes());
}

#[test]
fn v2_poison_accumulator_snapshot_and_kiwi_vm_v2_secret_release() {
    let snap = kiwi_shield::register_shield_integrity_snapshot().expect("register snapshot");
    let cached = kiwi_shield::registered_shield_integrity_snapshot().expect("cached snapshot");
    assert_eq!(snap.text_blake3, cached.text_blake3);

    let rt = ShieldRuntime::initialize(None);
    let now = 1_760_000_000u64;
    let nonce = 0xABCD_EF01_2345_6789u64;
    let clean_proof = rt.attest_execution(1, 1, now, now + 900, nonce).unwrap();
    let bad_proof = rt.attest_execution(0, 1, now, now + 900, nonce).unwrap();
    assert!(clean_proof.is_clean());
    assert!(!bad_proof.is_clean());

    let mut acc = 0u64;
    rt.probe_integrity_poison(&mut acc);
    assert_eq!(acc, 0);

    let domain = b"kiwi-shield-v2-vault-share";
    let expected_prog = rt.policy_program_digest();
    let expected_ctx = rt.build_execution_context(nonce);
    let plain_secret = *blake3::hash(b"top-secret-v2-material").as_bytes();
    let sealed_secret =
        clean_proof.seal_secret_to_proof(&plain_secret, domain, &expected_prog, &expected_ctx);

    let k_clean = rt.derive_attested_release_key(&clean_proof, domain, nonce, acc);
    let unsealed_clean =
        rt.unseal_attested_secret(&clean_proof, &sealed_secret, domain, nonce, acc);
    assert_eq!(*unsealed_clean, plain_secret);

    let poisoned_acc = 1u64;
    let k_poisoned_acc = rt.derive_attested_release_key(&clean_proof, domain, nonce, poisoned_acc);
    let unsealed_poisoned_acc =
        rt.unseal_attested_secret(&clean_proof, &sealed_secret, domain, nonce, poisoned_acc);
    assert_ne!(*k_poisoned_acc, *k_clean);
    assert_ne!(*unsealed_poisoned_acc, plain_secret);

    let unsealed_bad_proof =
        rt.unseal_attested_secret(&bad_proof, &sealed_secret, domain, nonce, 0);
    assert_ne!(*unsealed_bad_proof, plain_secret);

    let wb_a = kiwi_shield::shield_gen::derive_vm_attest_key(0x1111, b"ctx-a");
    let wb_b = kiwi_shield::shield_gen::derive_vm_attest_key(0x2222, b"ctx-a");
    let wb_c = kiwi_shield::shield_gen::derive_vm_attest_key(0x1111, b"ctx-b");
    assert_ne!(*wb_a, *wb_b);
    assert_ne!(*wb_a, *wb_c);
    assert_eq!(
        *wb_a,
        *kiwi_shield::shield_gen::derive_vm_attest_key(0x1111, b"ctx-a")
    );
}
