//! Encrypted snapshots. The wrapped key is replaceable independently of the
//! payload. A key rotation, unlike a passphrase change, advances the chain.
use super::{SyncError, SyncPayload, SyncResult, RANDOM_FAILED, SCHEMA_VERSION};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chacha20poly1305::{
    aead::{Aead, AeadInPlace, KeyInit, Payload},
    Key, XChaCha20Poly1305, XNonce,
};
use rand::{rngs::SysRng, TryRng};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub const FORMAT: &str = "ofvpn-sync-encrypted";
pub const VERSION: u32 = 1;
pub const MAX_PLAINTEXT_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_ENVELOPE_BYTES: usize = 12 * 1024 * 1024;
const TAG_LEN: usize = 16;
pub type VaultKey = Zeroizing<[u8; 32]>;

pub const PASSPHRASE_TOO_SHORT: SyncError = SyncError {
    code: "SYNC_PASSPHRASE_TOO_SHORT",
    en: "Enter at least eight non-whitespace characters",
    zh: "同步口令至少需要 8 个非空白字符",
};
pub const WRONG_PASSPHRASE: SyncError = SyncError {
    code: "SYNC_WRONG_PASSPHRASE",
    en: "Incorrect passphrase or damaged key",
    zh: "同步口令错误或密钥损坏",
};
pub const CORRUPT_ENVELOPE: SyncError =
    SyncError {
        code: "SYNC_CORRUPT_ENVELOPE", en: "Invalid or damaged sync file", zh: "同步文件无效或已损坏"
    };
pub const UNSUPPORTED_VERSION: SyncError =
    SyncError { code: "SYNC_UNSUPPORTED_VERSION", en: "Unsupported sync version", zh: "不支持此同步版本" };
pub const ROLLBACK_DETECTED: SyncError = SyncError {
    code: "SYNC_ROLLBACK_DETECTED",
    en: "Sync history changed or rolled back",
    zh: "同步历史发生变化或被回退",
};
pub const PAYLOAD_TOO_LARGE: SyncError =
    SyncError { code: "SYNC_PAYLOAD_TOO_LARGE", en: "Sync data exceeds the size limit", zh: "同步数据过大" };

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KdfParams {
    pub name: String,
    pub version: u32,
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub salt: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WrappedVaultKey {
    pub kdf: KdfParams,
    pub nonce: String,
    pub ciphertext: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncEnvelope {
    pub format: String,
    pub version: u32,
    pub vault_id: String,
    pub key_generation: u64,
    pub revision: u64,
    pub parent_hash: Option<String>,
    pub device_id: String,
    pub schema_version: u32,
    pub wrapped_key: WrappedVaultKey,
    pub nonce: String,
    pub ciphertext: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncLocalState {
    pub vault_id: String,
    pub key_generation: u64,
    pub last_revision: u64,
    pub last_payload_hash: String,
    /// The local writer, which need not be the author of the last snapshot.
    pub device_id: String,
}

pub fn validate_passphrase(passphrase: &str) -> SyncResult<()> {
    if passphrase.chars().filter(|c| !c.is_whitespace()).take(8).count() != 8 {
        return Err(PASSPHRASE_TOO_SHORT);
    }
    Ok(())
}

fn random<const N: usize>() -> SyncResult<[u8; N]> {
    let mut bytes = [0; N];
    SysRng.try_fill_bytes(&mut bytes).map_err(|_| RANDOM_FAILED)?;
    Ok(bytes)
}

pub fn create_vault_key() -> SyncResult<VaultKey> {
    let mut key = Zeroizing::new([0; 32]);
    SysRng.try_fill_bytes(key.as_mut()).map_err(|_| RANDOM_FAILED)?;
    Ok(key)
}

fn decode<const N: usize>(text: &str) -> SyncResult<[u8; N]> {
    let mut bytes = [0; N];
    if B64.decode_slice(text, &mut bytes).map_err(|_| CORRUPT_ENVELOPE)? != N {
        return Err(CORRUPT_ENVELOPE);
    }
    Ok(bytes)
}

impl KdfParams {
    fn checked(&self) -> SyncResult<Params> {
        if self.name != "argon2id"
            || self.version != 0x13
            || !(8..=262_144).contains(&self.m_cost)
            || !(1..=16).contains(&self.t_cost)
            || !(1..=8).contains(&self.p_cost)
        {
            return Err(CORRUPT_ENVELOPE);
        }
        Params::new(self.m_cost, self.t_cost, self.p_cost, Some(32)).map_err(|_| CORRUPT_ENVELOPE)
    }

    fn derive(&self, passphrase: &str) -> SyncResult<VaultKey> {
        validate_passphrase(passphrase)?;
        let salt = decode::<16>(&self.salt)?;
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, self.checked()?);
        let mut key = Zeroizing::new([0; 32]);
        argon.hash_password_into(passphrase.as_bytes(), &salt, key.as_mut()).map_err(|_| CORRUPT_ENVELOPE)?;
        Ok(key)
    }
}

// Each component has a u32 big-endian byte length. Integers use fixed-width
// big-endian encoding, binary fields use raw bytes, text uses UTF-8.
fn aad(parts: &[&[u8]]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for part in parts {
        bytes.extend_from_slice(&(part.len() as u32).to_be_bytes());
        bytes.extend_from_slice(part);
    }
    bytes
}

fn wrap_aad(vault_id: &str, generation: u64, kdf: &KdfParams, nonce: &[u8; 24]) -> SyncResult<Vec<u8>> {
    if vault_id.is_empty() || vault_id.len() > 128 || generation == 0 {
        return Err(CORRUPT_ENVELOPE);
    }
    Ok(aad(&[
        FORMAT.as_bytes(),
        &VERSION.to_be_bytes(),
        b"key-wrap",
        vault_id.as_bytes(),
        &generation.to_be_bytes(),
        kdf.name.as_bytes(),
        &kdf.version.to_be_bytes(),
        &kdf.m_cost.to_be_bytes(),
        &kdf.t_cost.to_be_bytes(),
        &kdf.p_cost.to_be_bytes(),
        &decode::<16>(&kdf.salt)?,
        nonce,
    ]))
}

pub fn wrap_vault_key(
    key: &VaultKey,
    passphrase: &str,
    vault_id: &str,
    generation: u64,
) -> SyncResult<WrappedVaultKey> {
    wrap(
        key,
        passphrase,
        vault_id,
        generation,
        KdfParams {
            name: "argon2id".into(),
            version: 0x13,
            m_cost: 65_536,
            t_cost: 3,
            p_cost: 1,
            salt: B64.encode(random::<16>()?),
        },
    )
}

fn wrap(
    key: &VaultKey,
    passphrase: &str,
    vault_id: &str,
    generation: u64,
    kdf: KdfParams,
) -> SyncResult<WrappedVaultKey> {
    let nonce = random::<24>()?;
    let binding = wrap_aad(vault_id, generation, &kdf, &nonce)?;
    let kek = kdf.derive(passphrase)?;
    let cipher = XChaCha20Poly1305::new(Key::from_slice(kek.as_ref()));
    let encrypted = cipher
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: key.as_ref(), aad: &binding })
        .map_err(|_| CORRUPT_ENVELOPE)?;
    Ok(WrappedVaultKey { kdf, nonce: B64.encode(nonce), ciphertext: B64.encode(encrypted) })
}

pub fn unwrap_vault_key(
    wrapped: &WrappedVaultKey,
    passphrase: &str,
    vault_id: &str,
    generation: u64,
) -> SyncResult<VaultKey> {
    let nonce = decode(&wrapped.nonce)?;
    let mut bytes = Zeroizing::new(decode::<48>(&wrapped.ciphertext)?);
    let binding = wrap_aad(vault_id, generation, &wrapped.kdf, &nonce)?;
    let kek = wrapped.kdf.derive(passphrase)?;
    let cipher = XChaCha20Poly1305::new(Key::from_slice(kek.as_ref()));
    let (key, tag) = bytes.split_at_mut(32);
    cipher
        .decrypt_in_place_detached(XNonce::from_slice(&nonce), &binding, key, (&*tag).into())
        .map_err(|_| WRONG_PASSPHRASE)?;
    let mut result = Zeroizing::new([0; 32]);
    result.copy_from_slice(key);
    Ok(result)
}

impl SyncEnvelope {
    fn payload_aad(&self, nonce: &[u8; 24]) -> Vec<u8> {
        aad(&[
            self.format.as_bytes(),
            &self.version.to_be_bytes(),
            b"payload",
            self.vault_id.as_bytes(),
            &self.key_generation.to_be_bytes(),
            &self.revision.to_be_bytes(),
            self.parent_hash.as_deref().unwrap_or_default().as_bytes(),
            self.device_id.as_bytes(),
            &self.schema_version.to_be_bytes(),
            nonce,
        ])
    }

    fn validate(&self) -> SyncResult<()> {
        if self.format != FORMAT {
            return Err(CORRUPT_ENVELOPE);
        }
        if self.version != VERSION || self.schema_version != SCHEMA_VERSION {
            return Err(UNSUPPORTED_VERSION);
        }
        if self.vault_id.is_empty()
            || self.vault_id.len() > 128
            || self.device_id.is_empty()
            || self.device_id.len() > 128
            || self.key_generation == 0
            || self.revision == 0
            || (self.revision == 1) != self.parent_hash.is_none()
            || self.parent_hash.as_ref().is_some_and(|p| p.len() != 64 || !p.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(CORRUPT_ENVELOPE);
        }
        if self.ciphertext.len() > (MAX_PLAINTEXT_BYTES + TAG_LEN).div_ceil(3) * 4 {
            return Err(PAYLOAD_TOO_LARGE);
        }
        if self.ciphertext.len() < 24 || !self.ciphertext.len().is_multiple_of(4) {
            return Err(CORRUPT_ENVELOPE);
        }
        self.wrapped_key.kdf.checked()?;
        decode::<16>(&self.wrapped_key.kdf.salt)?;
        decode::<24>(&self.wrapped_key.nonce)?;
        decode::<48>(&self.wrapped_key.ciphertext)?;
        decode::<24>(&self.nonce)?;
        Ok(())
    }

    pub fn parse(bytes: &[u8]) -> SyncResult<Self> {
        if bytes.len() > MAX_ENVELOPE_BYTES {
            return Err(PAYLOAD_TOO_LARGE);
        }
        let env: Self = serde_json::from_slice(bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes))
            .map_err(|_| CORRUPT_ENVELOPE)?;
        env.validate()?;
        Ok(env)
    }

    pub fn to_bytes(&self) -> SyncResult<Vec<u8>> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).map_err(|_| CORRUPT_ENVELOPE)?;
        if bytes.len() > MAX_ENVELOPE_BYTES {
            return Err(PAYLOAD_TOO_LARGE);
        }
        Ok(bytes)
    }

    /// Hash the immutable authenticated snapshot, excluding the independently
    /// replaceable wrap. JSON whitespace and member order never affect the chain.
    pub fn payload_hash(&self) -> SyncResult<String> {
        self.validate()?;
        let mut hash = Sha256::new();
        hash.update(self.payload_aad(&decode(&self.nonce)?));
        hash.update(self.ciphertext.as_bytes());
        Ok(hex::encode(hash.finalize()))
    }
}

impl SyncLocalState {
    pub fn new() -> SyncResult<Self> {
        Ok(Self {
            vault_id: super::new_sync_id()?,
            key_generation: 1,
            last_revision: 0,
            last_payload_hash: String::new(),
            device_id: super::new_sync_id()?,
        })
    }

    /// Call only after payload authentication and a successful local commit.
    pub fn advance(&mut self, env: &SyncEnvelope) -> SyncResult<()> {
        validate_envelope_progression(self, env)?;
        self.last_payload_hash = env.payload_hash()?;
        self.last_revision = env.revision;
        self.key_generation = env.key_generation;
        Ok(())
    }
}

/// Validate an authenticated snapshot before merge. A newly paired device
/// can enroll at the current head. An enrolled device needs each missing link.
pub fn validate_envelope_progression(state: &SyncLocalState, env: &SyncEnvelope) -> SyncResult<()> {
    if env.vault_id != state.vault_id
        || env.key_generation < state.key_generation
        || env.revision < state.last_revision
        || (env.revision == state.last_revision && env.payload_hash()? != state.last_payload_hash)
        || (state.last_revision > 0
            && env.revision > state.last_revision
            && (state.last_revision.checked_add(1) != Some(env.revision)
                || env.parent_hash.as_ref() != Some(&state.last_payload_hash)))
    {
        return Err(ROLLBACK_DETECTED);
    }
    env.validate()
}

/// Fixed allocation prevents plaintext copies left behind by Vec growth.
struct Plaintext(Zeroizing<Vec<u8>>);
impl std::io::Write for Plaintext {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.len() > MAX_PLAINTEXT_BYTES - self.0.len() {
            return Err(std::io::ErrorKind::FileTooLarge.into());
        }
        self.0.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn serialize_payload(payload: &SyncPayload) -> SyncResult<Plaintext> {
    let mut plain = Plaintext(Zeroizing::new(Vec::with_capacity(MAX_PLAINTEXT_BYTES + TAG_LEN)));
    serde_json::to_writer(&mut plain, payload).map_err(|e| {
        if e.io_error_kind() == Some(std::io::ErrorKind::FileTooLarge) {
            PAYLOAD_TOO_LARGE
        } else {
            super::INVALID_PAYLOAD
        }
    })?;
    payload.validate()?;
    Ok(plain)
}

/// Use the exact same serializer, byte budget and validation as encryption.
pub(crate) fn check_exportable(payload: &SyncPayload) -> SyncResult<()> {
    serialize_payload(payload).map(drop)
}

pub fn encrypt_envelope(
    payload: &SyncPayload,
    key: &VaultKey,
    wrapped_key: WrappedVaultKey,
    state: &SyncLocalState,
) -> SyncResult<SyncEnvelope> {
    if payload.schema_version != SCHEMA_VERSION {
        return Err(UNSUPPORTED_VERSION);
    }
    let nonce = random::<24>()?;
    let mut env = SyncEnvelope {
        format: FORMAT.into(),
        version: VERSION,
        vault_id: state.vault_id.clone(),
        key_generation: state.key_generation,
        revision: state.last_revision.checked_add(1).ok_or(ROLLBACK_DETECTED)?,
        parent_hash: (state.last_revision != 0).then(|| state.last_payload_hash.clone()),
        device_id: state.device_id.clone(),
        schema_version: payload.schema_version,
        wrapped_key,
        nonce: B64.encode(nonce),
        ciphertext: String::new(),
    };
    let mut plain = serialize_payload(payload)?;
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key.as_ref()));
    cipher
        .encrypt_in_place(XNonce::from_slice(&nonce), &env.payload_aad(&nonce), &mut *plain.0)
        .map_err(|_| CORRUPT_ENVELOPE)?;
    env.ciphertext = B64.encode(&*plain.0);
    env.validate()?;
    Ok(env)
}

pub fn decrypt_envelope_with_key(env: &SyncEnvelope, key: &VaultKey) -> SyncResult<SyncPayload> {
    env.validate()?;
    let nonce = decode(&env.nonce)?;
    let mut bytes = Zeroizing::new(B64.decode(&env.ciphertext).map_err(|_| CORRUPT_ENVELOPE)?);
    if bytes.len() > MAX_PLAINTEXT_BYTES + TAG_LEN {
        return Err(PAYLOAD_TOO_LARGE);
    }
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key.as_ref()));
    cipher
        .decrypt_in_place(XNonce::from_slice(&nonce), &env.payload_aad(&nonce), &mut *bytes)
        .map_err(|_| CORRUPT_ENVELOPE)?;
    let payload: SyncPayload = serde_json::from_slice(&bytes).map_err(|_| CORRUPT_ENVELOPE)?;
    payload.validate()?;
    Ok(payload)
}

fn unlock(env: &SyncEnvelope, passphrase: &str) -> SyncResult<VaultKey> {
    env.validate()?;
    unwrap_vault_key(&env.wrapped_key, passphrase, &env.vault_id, env.key_generation)
}

pub fn decrypt_envelope_with_passphrase(env: &SyncEnvelope, passphrase: &str) -> SyncResult<SyncPayload> {
    decrypt_envelope_with_key(env, &unlock(env, passphrase)?)
}

pub fn rewrap_passphrase(env: &SyncEnvelope, key: &VaultKey, new_passphrase: &str) -> SyncResult<SyncEnvelope> {
    decrypt_envelope_with_key(env, key)?;
    let mut next = env.clone();
    next.wrapped_key = wrap_vault_key(key, new_passphrase, &env.vault_id, env.key_generation)?;
    Ok(next)
}

pub fn rotate_vault_key(
    env: &SyncEnvelope,
    key: &VaultKey,
    new_passphrase: &str,
    device_id: &str,
) -> SyncResult<(SyncEnvelope, VaultKey)> {
    let payload = decrypt_envelope_with_key(env, key)?;
    let state = SyncLocalState {
        vault_id: env.vault_id.clone(),
        key_generation: env.key_generation.checked_add(1).ok_or(ROLLBACK_DETECTED)?,
        last_revision: env.revision,
        last_payload_hash: env.payload_hash()?,
        device_id: device_id.into(),
    };
    let next = create_vault_key()?;
    let wrapped = wrap_vault_key(&next, new_passphrase, &state.vault_id, state.key_generation)?;
    Ok((encrypt_envelope(&payload, &next, wrapped, &state)?, next))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASS: &str = "test-sync-passphrase-1234";
    const NEXT: &str = "test-next-passphrase";

    fn fixture() -> (SyncLocalState, VaultKey, SyncEnvelope) {
        let state = SyncLocalState::new().unwrap();
        let key = create_vault_key().unwrap();
        let kdf = KdfParams {
            name: "argon2id".into(),
            version: 0x13,
            m_cost: 8,
            t_cost: 1,
            p_cost: 1,
            salt: B64.encode(random::<16>().unwrap()),
        };
        let wrapped = wrap(&key, PASS, &state.vault_id, 1, kdf).unwrap();
        let env = encrypt_envelope(&SyncPayload::default(), &key, wrapped, &state).unwrap();
        (state, key, env)
    }

    #[test]
    fn real_wrap_rewrap_and_rotation() {
        let (mut state, key, mut env) = fixture();
        env.wrapped_key = wrap_vault_key(&key, PASS, &state.vault_id, 1).unwrap();
        let k = &env.wrapped_key.kdf;
        assert_eq!((k.name.as_str(), k.version, k.m_cost, k.t_cost, k.p_cost), ("argon2id", 0x13, 65536, 3, 1));
        assert_ne!(env.nonce, env.wrapped_key.nonce);
        assert!(decrypt_envelope_with_passphrase(&env, PASS).unwrap() == SyncPayload::default());
        state.advance(&env).unwrap();
        let next = rewrap_passphrase(&env, &key, NEXT).unwrap();
        assert_eq!(env.payload_hash(), next.payload_hash());
        assert_ne!(env.wrapped_key.kdf.salt, next.wrapped_key.kdf.salt);
        assert_ne!(env.wrapped_key.nonce, next.wrapped_key.nonce);
        state.advance(&next).unwrap();
        assert_eq!(decrypt_envelope_with_passphrase(&next, PASS).err(), Some(WRONG_PASSPHRASE));
        assert!(decrypt_envelope_with_passphrase(&next, NEXT).is_ok());
        let (rotated, next_key) = rotate_vault_key(&next, &key, NEXT, "test-device").unwrap();
        assert_ne!(env.nonce, rotated.nonce);
        assert_eq!((rotated.key_generation, rotated.revision), (2, 2));
        assert_eq!(rotated.parent_hash.as_ref(), Some(&state.last_payload_hash));
        assert_eq!(decrypt_envelope_with_key(&rotated, &key).err(), Some(CORRUPT_ENVELOPE));
        assert!(decrypt_envelope_with_key(&rotated, &next_key).is_ok());
        assert!(decrypt_envelope_with_passphrase(&rotated, NEXT).is_ok());
        state.advance(&rotated).unwrap();
        assert_eq!(state.advance(&env), Err(ROLLBACK_DETECTED));
    }

    #[test]
    fn authenticates_both_headers_and_rejects_wrong_key() {
        let (mut state, key, first) = fixture();
        state.advance(&first).unwrap();
        let env = encrypt_envelope(&SyncPayload::default(), &key, first.wrapped_key, &state).unwrap();
        assert_eq!(decrypt_envelope_with_key(&env, &create_vault_key().unwrap()).err(), Some(CORRUPT_ENVELOPE));
        assert_eq!(decrypt_envelope_with_passphrase(&env, NEXT).err(), Some(WRONG_PASSPHRASE));
        assert_ne!(aad(&[b"ab", b"c"]), aad(&[b"a", b"bc"]));
        for edit in [
            |e: &mut SyncEnvelope| e.format.push('x'),
            |e: &mut SyncEnvelope| e.version += 1,
            |e: &mut SyncEnvelope| e.schema_version += 1,
            |e: &mut SyncEnvelope| e.vault_id.push('x'),
            |e: &mut SyncEnvelope| e.device_id.push('x'),
            |e: &mut SyncEnvelope| e.revision += 1,
            |e: &mut SyncEnvelope| e.key_generation += 1,
            |e: &mut SyncEnvelope| e.parent_hash = Some("a".repeat(64)),
            |e: &mut SyncEnvelope| e.nonce = B64.encode([0; 24]),
            |e: &mut SyncEnvelope| e.ciphertext = B64.encode([0; 64]),
        ] {
            let mut bad = env.clone();
            edit(&mut bad);
            assert!(decrypt_envelope_with_key(&bad, &key).is_err());
        }
        for edit in [
            |e: &mut SyncEnvelope| e.vault_id.push('x'),
            |e: &mut SyncEnvelope| e.key_generation += 1,
            |e: &mut SyncEnvelope| e.wrapped_key.kdf.salt = B64.encode([0; 16]),
            |e: &mut SyncEnvelope| e.wrapped_key.kdf.t_cost += 1,
            |e: &mut SyncEnvelope| e.wrapped_key.nonce = B64.encode([0; 24]),
            |e: &mut SyncEnvelope| e.wrapped_key.ciphertext = B64.encode([0; 48]),
        ] {
            let mut bad = env.clone();
            edit(&mut bad);
            assert_eq!(decrypt_envelope_with_passphrase(&bad, PASS).err(), Some(WRONG_PASSPHRASE));
        }
    }

    #[test]
    fn progression_rejects_forks_gaps_rollback_and_wrong_vault() {
        let (mut state, key, first) = fixture();
        state.advance(&first).unwrap();
        let second = encrypt_envelope(&SyncPayload::default(), &key, first.wrapped_key.clone(), &state).unwrap();
        let fork = encrypt_envelope(&SyncPayload::default(), &key, first.wrapped_key.clone(), &state).unwrap();
        let mut broken = second.clone();
        broken.parent_hash = Some("a".repeat(64));
        assert_eq!(state.advance(&broken), Err(ROLLBACK_DETECTED));
        broken = second.clone();
        broken.revision += 1;
        assert_eq!(state.advance(&broken), Err(ROLLBACK_DETECTED));
        broken = second.clone();
        broken.vault_id.push('x');
        assert_eq!(state.advance(&broken), Err(ROLLBACK_DETECTED));
        let mut newer = state.clone();
        newer.key_generation = 2;
        assert_eq!(newer.advance(&second), Err(ROLLBACK_DETECTED));
        state.advance(&second).unwrap();
        let saved = state.clone();
        assert_eq!(state.advance(&first), Err(ROLLBACK_DETECTED));
        assert_eq!(state.advance(&fork), Err(ROLLBACK_DETECTED));
        assert_eq!(state, saved);
    }

    #[test]
    fn bounds_bom_and_unicode_passphrases() {
        assert_eq!(validate_passphrase(" 1234567\t\u{3000}"), Err(PASSPHRASE_TOO_SHORT));
        validate_passphrase("测试 同步口令 八字").unwrap();
        let (state, key, mut env) = fixture();
        let mut bytes = b"\xef\xbb\xbf".to_vec();
        bytes.extend(env.to_bytes().unwrap());
        assert_eq!(SyncEnvelope::parse(&bytes).unwrap(), env);
        assert_eq!(SyncEnvelope::parse(&vec![b' '; MAX_ENVELOPE_BYTES + 1]), Err(PAYLOAD_TOO_LARGE));
        assert_eq!(SyncEnvelope::parse(b"{}"), Err(CORRUPT_ENVELOPE));
        env.version += 1;
        assert_eq!(SyncEnvelope::parse(&serde_json::to_vec(&env).unwrap()), Err(UNSUPPORTED_VERSION));
        env.version = VERSION;
        for (m, t, p) in [(7, 1, 1), (262145, 1, 1), (8, 0, 1), (8, 17, 1), (64, 1, 0), (80, 1, 9), (8, 1, 8)] {
            let k = &mut env.wrapped_key.kdf;
            (k.m_cost, k.t_cost, k.p_cost) = (m, t, p);
            assert_eq!(decrypt_envelope_with_passphrase(&env, PASS).err(), Some(CORRUPT_ENVELOPE));
        }
        let k = &mut env.wrapped_key.kdf;
        (k.m_cost, k.t_cost, k.p_cost) = (262144, 16, 8);
        assert!(k.checked().is_ok());
        env.ciphertext = "a".repeat((MAX_PLAINTEXT_BYTES + TAG_LEN).div_ceil(3) * 4 + 4);
        assert_eq!(decrypt_envelope_with_key(&env, &key).err(), Some(PAYLOAD_TOO_LARGE));
        let mut large = SyncPayload::default();
        large.tombstones.push(super::super::SyncTombstone {
            kind: super::super::SyncKind::Rule,
            sync_id: "r".into(),
            deleted_at: 1,
            deleted_revision: 1,
            deleted_by_device: "\n".repeat(MAX_PLAINTEXT_BYTES / 2),
        });
        assert_eq!(encrypt_envelope(&large, &key, env.wrapped_key, &state).err(), Some(PAYLOAD_TOO_LARGE));
    }
}
