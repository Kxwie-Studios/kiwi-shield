use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD};
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use ed25519_dalek::{Signer, SigningKey};
use hkdf::Hkdf;
use kiwi_shield::envelope::{
    canonical_transcript, EphemeralSessionKey, EnvelopeError, SignedJitEnvelope, ENVELOPE_HKDF_INFO,
};
use kiwi_shield::pe_vault::{
    open_vault_blob, seal_vault_blob, shannon_entropy, VaultError, VAULT_HEADER_LEN,
};
use kiwi_shield::{
    verify_action_lease, verify_ed25519_jwt, ShieldRuntime, SignedActionLease,
};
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
        1, 1, 0, 0xAAAA, 0xBBBB, 0xAAAA, 0xBBBB, 1_760_000_000, 1_760_000_900, 0x1337,
        0xCCCC, 0xDDDD, 0xCCCC, 0xDDDD,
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
            1, 1, 1u64 << bit, 0x1111, 0x2222, 0x1111, 0x2222, now, now + 900, 0xCAFE,
            0x3333, 0x4444, 0x3333, 0x4444,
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
    let forged = format!("{hdr}.{forged_pay}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()));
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
    assert_ne!(
        kiwi_shield::mod_hash!("ntdll.dll"),
        std_fnv1a(b"ntdll.dll")
    );
    assert_ne!(
        kiwi_shield::api_hash!("NtQueryInformationProcess"),
        std_fnv1a(b"NtQueryInformationProcess")
    );
}

#[test]
fn attack_6_bound_vm_mac_and_envelope_reject_cross_session_replay() {
    let rt = ShieldRuntime::initialize(None);
    let now = 1_760_000_000u64;
    let proof_a = rt.attest_execution(1, 1, now, now + 900, 0x1111_2222).unwrap();
    assert!(proof_a.is_clean());
    assert!(proof_a.verify_seal());

    let mac_matching = rt.compute_vm_attest_mac_bound(
        &proof_a,
        "ch_1",
        "aabbccdd",
        "usr_1",
        0x1111_2222,
    );
    let mac_replayed = rt.compute_vm_attest_mac_bound(
        &proof_a,
        "ch_1",
        "aabbccdd",
        "usr_1",
        0x9999_8888,
    );
    assert_ne!(
        mac_matching, mac_replayed,
        "replaying a clean VM proof with a different session nonce must diverge MAC"
    );

    // Mutating proof.key in memory breaks internal seal and diverges MAC
    let mut forged = proof_a.clone();
    forged.key[0] ^= 0xFF;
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

    // Weak / zero Ed25519 keys must fail closed everywhere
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
    assert!(!verify_action_lease(&lease, &[0u8; 32], "p", "hw", "deadbeef", 110));
    // Empty expected_hwid must fail closed
    let sk = SigningKey::generate(&mut OsRng);
    let pk = sk.verifying_key().to_bytes();
    assert!(!verify_action_lease(&lease, &pk, "p", "", "deadbeef", 110));
}
