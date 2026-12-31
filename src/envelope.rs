use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
#[cfg(test)]
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, Tag};
use ed25519_dalek::{Signature, VerifyingKey};
use hkdf::Hkdf;
use kiwi_vm::{ExecutionContext, ExecutionProof};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::ops::Deref;
use thiserror::Error;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::{Zeroize, Zeroizing};

pub const ENVELOPE_HKDF_INFO: &str = "kiwi-shield-envelope-v1";
pub const ENVELOPE_HKDF_INFO_V2: &str = "kiwi-shield-envelope-v2";
const MAX_ENVELOPE_CIPHERTEXT_LEN: usize = 16 * 1024 * 1024;

#[cfg(windows)]
pub struct LockedPlaintext {
    ptr: *mut u8,
    len: usize,
    alloc_len: usize,
    locked: bool,
    readonly: bool,
}

#[cfg(windows)]
unsafe impl Send for LockedPlaintext {}
#[cfg(windows)]
unsafe impl Sync for LockedPlaintext {}

#[cfg(windows)]
impl LockedPlaintext {
    pub(crate) fn decrypt_in_place_locked_raw(
        cipher: &ChaCha20Poly1305,
        nonce: &Nonce,
        aad: &[u8],
        ciphertext_with_tag: &[u8],
    ) -> Result<Self, ()> {
        Self::decrypt_in_place_locked(cipher, nonce, aad, ciphertext_with_tag).map_err(|_| ())
    }

    fn decrypt_in_place_locked(
        cipher: &ChaCha20Poly1305,
        nonce: &Nonce,
        aad: &[u8],
        ciphertext_with_tag: &[u8],
    ) -> Result<Self, EnvelopeError> {
        use windows::Win32::System::Memory::{
            VirtualAlloc, VirtualLock, VirtualProtect, MEM_COMMIT, MEM_RESERVE,
            PAGE_PROTECTION_FLAGS, PAGE_READONLY, PAGE_READWRITE,
        };
        if ciphertext_with_tag.len() < 16 || ciphertext_with_tag.len() > MAX_ENVELOPE_CIPHERTEXT_LEN
        {
            return Err(EnvelopeError::DecryptionFailed);
        }
        let plain_len = ciphertext_with_tag.len() - 16;
        let tag = Tag::from_slice(&ciphertext_with_tag[plain_len..]);
        if plain_len == 0 {
            let mut empty = [];
            cipher
                .decrypt_in_place_detached(nonce, aad, &mut empty, tag)
                .map_err(|_| EnvelopeError::DecryptionFailed)?;
            return Ok(Self {
                ptr: core::ptr::null_mut(),
                len: 0,
                alloc_len: 0,
                locked: false,
                readonly: false,
            });
        }

        let alloc_len = plain_len
            .checked_add(4095)
            .map(|n| n & !4095)
            .ok_or(EnvelopeError::DecryptionFailed)?;
        unsafe {
            let mem = VirtualAlloc(None, alloc_len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if mem.is_null() {
                return Err(EnvelopeError::DecryptionFailed);
            }
            let ptr = mem as *mut u8;
            let locked = VirtualLock(mem, alloc_len).is_ok();
            core::ptr::copy_nonoverlapping(ciphertext_with_tag.as_ptr(), ptr, plain_len);
            let mut buf = Self {
                ptr,
                len: plain_len,
                alloc_len,
                locked,
                readonly: false,
            };
            let slice = core::slice::from_raw_parts_mut(buf.ptr, buf.len);
            if cipher
                .decrypt_in_place_detached(nonce, aad, slice, tag)
                .is_err()
            {
                drop(buf);
                return Err(EnvelopeError::DecryptionFailed);
            }

            let mut old_prot = PAGE_PROTECTION_FLAGS::default();
            if VirtualProtect(mem, alloc_len, PAGE_READONLY, &mut old_prot).is_ok() {
                buf.readonly = true;
            }
            Ok(buf)
        }
    }
}

#[cfg(windows)]
impl Deref for LockedPlaintext {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        if self.ptr.is_null() || self.len == 0 {
            &[]
        } else {
            unsafe { core::slice::from_raw_parts(self.ptr, self.len) }
        }
    }
}

#[cfg(windows)]
impl Drop for LockedPlaintext {
    fn drop(&mut self) {
        use windows::Win32::System::Memory::{
            VirtualFree, VirtualProtect, VirtualUnlock, MEM_RELEASE, PAGE_PROTECTION_FLAGS,
            PAGE_READWRITE,
        };
        if !self.ptr.is_null() && self.alloc_len > 0 {
            unsafe {
                let writable = if self.readonly {
                    let mut old_prot = PAGE_PROTECTION_FLAGS::default();
                    VirtualProtect(
                        self.ptr.cast(),
                        self.alloc_len,
                        PAGE_READWRITE,
                        &mut old_prot,
                    )
                    .is_ok()
                } else {
                    true
                };
                if writable {
                    for i in 0..self.alloc_len {
                        core::ptr::write_volatile(self.ptr.add(i), 0u8);
                    }
                    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
                }
                if self.locked {
                    let _ = VirtualUnlock(self.ptr.cast(), self.alloc_len);
                }
                let _ = VirtualFree(self.ptr.cast(), 0, MEM_RELEASE);
            }
            self.ptr = core::ptr::null_mut();
            self.len = 0;
            self.alloc_len = 0;
            self.readonly = false;
        }
    }
}

#[cfg(not(windows))]
pub struct LockedPlaintext {
    buf: Vec<u8>,
}

#[cfg(not(windows))]
impl LockedPlaintext {
    pub(crate) fn decrypt_in_place_locked_raw(
        cipher: &ChaCha20Poly1305,
        nonce: &Nonce,
        aad: &[u8],
        ciphertext_with_tag: &[u8],
    ) -> Result<Self, ()> {
        Self::decrypt_in_place_locked(cipher, nonce, aad, ciphertext_with_tag).map_err(|_| ())
    }

    fn decrypt_in_place_locked(
        cipher: &ChaCha20Poly1305,
        nonce: &Nonce,
        aad: &[u8],
        ciphertext_with_tag: &[u8],
    ) -> Result<Self, EnvelopeError> {
        if ciphertext_with_tag.len() < 16 || ciphertext_with_tag.len() > MAX_ENVELOPE_CIPHERTEXT_LEN
        {
            return Err(EnvelopeError::DecryptionFailed);
        }
        let plain_len = ciphertext_with_tag.len() - 16;
        let tag = Tag::from_slice(&ciphertext_with_tag[plain_len..]);
        let mut buf = ciphertext_with_tag[..plain_len].to_vec();
        if cipher
            .decrypt_in_place_detached(nonce, aad, &mut buf, tag)
            .is_err()
        {
            buf.zeroize();
            return Err(EnvelopeError::DecryptionFailed);
        }
        Ok(Self { buf })
    }
}

#[cfg(not(windows))]
impl Deref for LockedPlaintext {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.buf
    }
}

#[cfg(not(windows))]
impl Drop for LockedPlaintext {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

#[derive(Debug, Error)]
pub enum EnvelopeError {
    #[error("invalid server verifying key")]
    InvalidServerKey,
    #[error("invalid base64 field in envelope")]
    InvalidEncoding,
    #[error("Ed25519 envelope signature verification failed")]
    InvalidSignature,
    #[error("envelope expired (issued_at={issued_at}, ttl={ttl_secs})")]
    Expired { issued_at: i64, ttl_secs: i64 },
    #[error("VM execution proof integrity check failed")]
    UntrustedExecutionContext,
    #[error("AEAD decryption failed (key mismatch or tampered ciphertext)")]
    DecryptionFailed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedJitEnvelope {
    pub version: u32,
    pub issued_at: i64,
    pub ttl_secs: i64,
    pub watermark_id: String,
    pub server_ephemeral_pub_b64: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub ed25519_sig_b64: String,
    #[serde(default)]
    pub challenge_id: Option<String>,
}

pub struct EphemeralSessionKey {
    secret: X25519Secret,
    pub public_b64: String,
}

impl EphemeralSessionKey {
    pub fn generate() -> Self {
        let secret = X25519Secret::random_from_rng(OsRng);
        let public = X25519Public::from(&secret);
        Self {
            secret,
            public_b64: B64.encode(public.as_bytes()),
        }
    }

    pub fn unwrap_envelope(
        &self,
        env: &SignedJitEnvelope,
        server_pubkey_bytes: &[u8; 32],
        vm_proof: &ExecutionProof,
        now_epoch: i64,
    ) -> Result<LockedPlaintext, EnvelopeError> {
        self.unwrap_envelope_with_challenge(env, server_pubkey_bytes, vm_proof, now_epoch, None)
    }

    pub fn unwrap_envelope_strict(
        &self,
        env: &SignedJitEnvelope,
        server_pubkey_bytes: &[u8; 32],
        vm_proof: &ExecutionProof,
        now_epoch: i64,
        expected_challenge_id: Option<&str>,
        challenge_nonce_hex: Option<&str>,
    ) -> Result<LockedPlaintext, EnvelopeError> {
        if env.watermark_id.len() < 4 || env.watermark_id.contains('|') {
            return Err(EnvelopeError::InvalidSignature);
        }
        if let Some(exp_cid) = expected_challenge_id {
            if env.challenge_id.as_deref() != Some(exp_cid) || exp_cid.contains('|') {
                return Err(EnvelopeError::InvalidSignature);
            }
        }
        self.unwrap_envelope_with_challenge(
            env,
            server_pubkey_bytes,
            vm_proof,
            now_epoch,
            challenge_nonce_hex,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn unwrap_envelope_bound(
        &self,
        env: &SignedJitEnvelope,
        server_pubkey_bytes: &[u8; 32],
        vm_proof: &ExecutionProof,
        expected_program_digest: &[u8; 32],
        expected_ctx: &ExecutionContext<'_>,
        now_epoch: i64,
        expected_challenge_id: Option<&str>,
        challenge_nonce_hex: Option<&str>,
    ) -> Result<LockedPlaintext, EnvelopeError> {
        if env.watermark_id.len() < 4 || env.watermark_id.contains('|') {
            return Err(EnvelopeError::InvalidSignature);
        }
        if let Some(exp_cid) = expected_challenge_id {
            if env.challenge_id.as_deref() != Some(exp_cid) || exp_cid.contains('|') {
                return Err(EnvelopeError::InvalidSignature);
            }
        }
        let diffusion = Zeroizing::new(
            vm_proof.poison_diffusion_key_bound(expected_program_digest, expected_ctx),
        );
        self.unwrap_inner(
            env,
            server_pubkey_bytes,
            vm_proof,
            &diffusion,
            now_epoch,
            challenge_nonce_hex,
            true,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn unwrap_envelope_v2_bound(
        &self,
        env: &SignedJitEnvelope,
        server_pubkey_bytes: &[u8; 32],
        vm_proof: &ExecutionProof,
        expected_program_digest: &[u8; 32],
        expected_ctx: &ExecutionContext<'_>,
        now_epoch: i64,
        expected_challenge_id: Option<&str>,
        challenge_nonce_hex: Option<&str>,
    ) -> Result<LockedPlaintext, EnvelopeError> {
        if env.watermark_id.len() < 4 || env.watermark_id.contains('|') {
            return Err(EnvelopeError::InvalidSignature);
        }
        if let Some(exp_cid) = expected_challenge_id {
            if env.challenge_id.as_deref() != Some(exp_cid) || exp_cid.contains('|') {
                return Err(EnvelopeError::InvalidSignature);
            }
        }
        let diffusion = Zeroizing::new(
            vm_proof.poison_diffusion_key_bound(expected_program_digest, expected_ctx),
        );
        self.unwrap_inner(
            env,
            server_pubkey_bytes,
            vm_proof,
            &diffusion,
            now_epoch,
            challenge_nonce_hex,
            true,
            true,
        )
    }

    pub fn unwrap_envelope_with_challenge(
        &self,
        env: &SignedJitEnvelope,
        server_pubkey_bytes: &[u8; 32],
        vm_proof: &ExecutionProof,
        now_epoch: i64,
        challenge_nonce_hex: Option<&str>,
    ) -> Result<LockedPlaintext, EnvelopeError> {
        let diffusion = Zeroizing::new(vm_proof.poison_diffusion_key());
        self.unwrap_inner(
            env,
            server_pubkey_bytes,
            vm_proof,
            &diffusion,
            now_epoch,
            challenge_nonce_hex,
            false,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn unwrap_inner(
        &self,
        env: &SignedJitEnvelope,
        server_pubkey_bytes: &[u8; 32],
        vm_proof: &ExecutionProof,
        diffusion: &Zeroizing<[u8; 32]>,
        now_epoch: i64,
        challenge_nonce_hex: Option<&str>,
        silent_poison: bool,
        bind_transcript_hkdf: bool,
    ) -> Result<LockedPlaintext, EnvelopeError> {
        if server_pubkey_bytes == &[0u8; 32] {
            return Err(EnvelopeError::InvalidServerKey);
        }
        if env.watermark_id.len() < 4
            || env.watermark_id.contains('|')
            || env.challenge_id.as_deref().is_some_and(|c| c.contains('|'))
        {
            return Err(EnvelopeError::InvalidSignature);
        }
        if env.version != 2 || env.ttl_secs <= 0 || env.ttl_secs > 300 {
            return Err(EnvelopeError::Expired {
                issued_at: env.issued_at,
                ttl_secs: env.ttl_secs,
            });
        }
        let expiry_deadline = env
            .issued_at
            .saturating_add(env.ttl_secs)
            .saturating_add(30);
        let max_future = now_epoch.saturating_add(60);
        if now_epoch > expiry_deadline || env.issued_at > max_future {
            return Err(EnvelopeError::Expired {
                issued_at: env.issued_at,
                ttl_secs: env.ttl_secs,
            });
        }

        let mut aead_key = Zeroizing::new([0u8; 32]);
        let mut nonce_arr = [0u8; 12];
        let mut ciphertext = Vec::new();
        let mut stage_err: Option<EnvelopeError> = None;

        crate::cff_flatten!(
            seed: 0xD4E5_F601_0203_0404,
            0 => {
                match VerifyingKey::from_bytes(server_pubkey_bytes) {
                    Ok(vk) if !vk.is_weak() => match B64.decode(&env.ed25519_sig_b64) {
                        Ok(sig_bytes) => match Signature::from_slice(&sig_bytes) {
                            Ok(sig) => {
                                let transcript = canonical_transcript(env);
                                if vk.verify_strict(&transcript, &sig).is_err() {
                                    stage_err = Some(EnvelopeError::InvalidSignature);
                                }
                            }
                            Err(_) => stage_err = Some(EnvelopeError::InvalidSignature),
                        },
                        Err(_) => stage_err = Some(EnvelopeError::InvalidEncoding),
                    },
                    _ => stage_err = Some(EnvelopeError::InvalidServerKey),
                }
            },
            1 => {
                if stage_err.is_none() {
                    let decode_res: Result<(), EnvelopeError> = (|| {
                        let server_pub_raw = B64
                            .decode(&env.server_ephemeral_pub_b64)
                            .map_err(|_| EnvelopeError::InvalidEncoding)?;
                        let server_pub_arr: [u8; 32] = server_pub_raw
                            .try_into()
                            .map_err(|_| EnvelopeError::InvalidEncoding)?;
                        let nonce_raw = B64
                            .decode(&env.nonce_b64)
                            .map_err(|_| EnvelopeError::InvalidEncoding)?;
                        nonce_arr = nonce_raw
                            .try_into()
                            .map_err(|_| EnvelopeError::InvalidEncoding)?;
                        ciphertext = B64
                            .decode(&env.ciphertext_b64)
                            .map_err(|_| EnvelopeError::InvalidEncoding)?;
                        if ciphertext.len() < 16 || ciphertext.len() > MAX_ENVELOPE_CIPHERTEXT_LEN {
                            return Err(EnvelopeError::DecryptionFailed);
                        }

                        let shared = self.secret.diffie_hellman(&X25519Public::from(server_pub_arr));

                        if !shared.was_contributory() {
                            return Err(EnvelopeError::DecryptionFailed);
                        }
                        let hk = Hkdf::<Sha256>::new(Some(&nonce_arr), shared.as_bytes());
                        let hkdf_info = if bind_transcript_hkdf {
                            let base_v2 = crate::obf_str!("kiwi-shield-envelope-v2");
                            let cid = env.challenge_id.as_deref().unwrap_or("");
                            let cnonce = challenge_nonce_hex.unwrap_or("");
                            Zeroizing::new(format!(
                                "{}|{}|{}|{}|{}|{}",
                                base_v2.as_str(),
                                self.public_b64,
                                env.server_ephemeral_pub_b64,
                                env.watermark_id,
                                cid,
                                cnonce
                            ))
                        } else {
                            let base_info = crate::obf_str!("kiwi-shield-envelope-v1");
                            match challenge_nonce_hex {
                                Some(nonce_hex) if !nonce_hex.is_empty() => {
                                    Zeroizing::new(format!("{}:{nonce_hex}", base_info.as_str()))
                                }
                                _ => Zeroizing::new(base_info.to_string()),
                            }
                        };
                        hk.expand(hkdf_info.as_bytes(), aead_key.as_mut())
                            .map_err(|_| EnvelopeError::DecryptionFailed)?;
                        Ok(())
                    })();
                    if let Err(e) = decode_res {
                        stage_err = Some(e);
                    }
                }
            },
            2 => {
                if stage_err.is_none() {
                    for (k, &d) in aead_key.iter_mut().zip(diffusion.iter()) {
                        *k ^= d;
                    }
                    if !silent_poison && !vm_proof.is_clean() {
                        stage_err = Some(EnvelopeError::UntrustedExecutionContext);
                    }
                }
            },
        );

        if let Some(err) = stage_err {
            ciphertext.zeroize();
            return Err(err);
        }

        let cipher = ChaCha20Poly1305::new(aead_key.as_ref().into());
        let aad = env.watermark_id.as_bytes();
        let res = LockedPlaintext::decrypt_in_place_locked(
            &cipher,
            Nonce::from_slice(&nonce_arr),
            aad,
            &ciphertext,
        );
        ciphertext.zeroize();
        res
    }
}

#[kiwi_obf_macro::kiwi_obf]
pub fn canonical_transcript(env: &SignedJitEnvelope) -> Vec<u8> {
    if let Some(ref cid) = env.challenge_id {
        format!(
            "v{}|{}|{}|{}|{}|{}|{}|{}",
            env.version,
            env.issued_at,
            env.ttl_secs,
            env.watermark_id,
            env.server_ephemeral_pub_b64,
            env.nonce_b64,
            env.ciphertext_b64,
            cid
        )
        .into_bytes()
    } else {
        format!(
            "v{}|{}|{}|{}|{}|{}|{}",
            env.version,
            env.issued_at,
            env.ttl_secs,
            env.watermark_id,
            env.server_ephemeral_pub_b64,
            env.nonce_b64,
            env.ciphertext_b64
        )
        .into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use kiwi_vm::policy::build_entitlement_policy;
    use kiwi_vm::KiwiVm;

    #[test]
    fn jit_envelope_encrypt_sign_and_unwrap_with_clean_vm_proof() {
        let server_ed = SigningKey::generate(&mut OsRng);
        let server_x = X25519Secret::random_from_rng(OsRng);
        let server_x_pub = X25519Public::from(&server_x);

        let client_sess = EphemeralSessionKey::generate();
        let client_x_pub_bytes: [u8; 32] = B64
            .decode(&client_sess.public_b64)
            .unwrap()
            .try_into()
            .unwrap();
        let shared = server_x.diffie_hellman(&X25519Public::from(client_x_pub_bytes));

        let nonce = [7u8; 12];
        let hk = Hkdf::<Sha256>::new(Some(&nonce), shared.as_bytes());
        let mut key = [0u8; 32];
        hk.expand(ENVELOPE_HKDF_INFO.as_bytes(), &mut key).unwrap();

        let cipher = ChaCha20Poly1305::new(&key.into());
        let watermark = "wm_usr_12345_sess_abc".to_string();
        let plaintext = br#"{"action":"apply_profile","enabled":true}"#;
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: watermark.as_bytes(),
                },
            )
            .unwrap();

        let now = 1_750_000_000i64;
        let mut env = SignedJitEnvelope {
            version: 2,
            issued_at: now,
            ttl_secs: 120,
            watermark_id: watermark,
            server_ephemeral_pub_b64: B64.encode(server_x_pub.as_bytes()),
            nonce_b64: B64.encode(nonce),
            ciphertext_b64: B64.encode(ct),
            ed25519_sig_b64: String::new(),
            challenge_id: None,
        };
        let sig = server_ed.sign(&canonical_transcript(&env));
        env.ed25519_sig_b64 = B64.encode(sig.to_bytes());

        let prog = build_entitlement_policy(42);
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
        let unwrapped = client_sess
            .unwrap_envelope(
                &env,
                server_ed.verifying_key().as_bytes(),
                &clean_proof,
                now + 5,
            )
            .unwrap();
        assert_eq!(&unwrapped[..], plaintext);

        let mut low_order_env = env.clone();
        low_order_env.server_ephemeral_pub_b64 = B64.encode([0u8; 32]);
        low_order_env.ed25519_sig_b64 = B64.encode(
            server_ed
                .sign(&canonical_transcript(&low_order_env))
                .to_bytes(),
        );
        assert!(matches!(
            client_sess.unwrap_envelope(
                &low_order_env,
                server_ed.verifying_key().as_bytes(),
                &clean_proof,
                now + 5
            ),
            Err(EnvelopeError::DecryptionFailed)
        ));

        let poisoned_proof = KiwiVm::new()
            .execute(
                &prog,
                &[
                    1,
                    1,
                    4,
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
        assert!(matches!(
            client_sess.unwrap_envelope(
                &env,
                server_ed.verifying_key().as_bytes(),
                &poisoned_proof,
                now + 5
            ),
            Err(EnvelopeError::UntrustedExecutionContext)
        ));
    }
}
