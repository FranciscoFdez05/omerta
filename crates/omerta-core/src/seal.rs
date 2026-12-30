//! Key management for one file: the random file key and the slots that
//! wrap it (password or recipients).
//!
//! Every file gets a fresh 32-byte file key from the OS CSPRNG. The file
//! key is wrapped with XChaCha20-Poly1305 under a key-encryption key (KEK)
//! derived per slot:
//!
//! - password: KEK = HKDF(salt, KDF(password, salt) || keyfilesDigest)
//! - X25519: KEK = HKDF(eph || recipient, X25519(eph, recipient))
//! - hybrid: KEK = HKDF(H(eph || recipient || mlkemCt), mlkemSecret || x25519Secret)

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use ml_kem::{Decapsulate, Encapsulate};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret};
use zeroize::Zeroizing;

use crate::algorithm::{Algorithm, NONCE_PREFIX_LEN};
use crate::compat::{CompatCipher, FileFormat};
use crate::error::{Error, Result};
use crate::format::{
    Compression, DEFAULT_CHUNK_LOG2, Header, MAX_CHUNK_LOG2, MAX_SLOTS, MIN_CHUNK_LOG2,
    PayloadKind, SALT_LEN, Slot, WRAP_NONCE_LEN, WRAPPED_KEY_LEN,
};
use crate::kdf::{KdfParams, keyfiles_digest};
use crate::keys::{PublicKeyBundle, SecretKeyBundle, mlkem_encapsulation_key};
use crate::util::{hkdf32, random_array};

/// How a file will be locked.
#[derive(Clone)]
pub enum EncryptKey {
    /// Password (may be empty only if keyfiles are given) plus optional keyfiles.
    Password {
        password: Zeroizing<String>,
        kdf: KdfParams,
        keyfiles: Vec<PathBuf>,
    },
    /// One slot per recipient. Recipients whose public key carries an
    /// ML-KEM-768 key get a hybrid X25519 + ML-KEM-768 slot.
    Recipients(Vec<PublicKeyBundle>),
}

#[derive(Clone)]
pub struct EncryptOptions {
    /// File format to write. The formats of other programs only support a
    /// password, choose among their own ciphers with `compatCipher` and
    /// ignore `algorithm`, the KDF and the chunk size.
    pub format: FileFormat,
    /// Cipher for the formats of other programs; `None` is their default.
    pub compatCipher: Option<CompatCipher>,
    pub algorithm: Algorithm,
    pub key: EncryptKey,
    pub chunkSizeLog2: u8,
    /// Compress files and folder containers with zstd before encrypting.
    pub compress: bool,
    pub compressionLevel: i32,
    /// Sign the output with this key pair's Ed25519 key.
    pub signer: Option<Arc<SecretKeyBundle>>,
    /// Re-read and authenticate the output before publishing it.
    pub verifyAfterEncrypt: bool,
}

impl EncryptOptions {
    pub fn new(key: EncryptKey) -> Self {
        Self {
            format: FileFormat::default(),
            compatCipher: None,
            algorithm: Algorithm::default(),
            key,
            chunkSizeLog2: DEFAULT_CHUNK_LOG2,
            compress: false,
            compressionLevel: 3,
            signer: None,
            verifyAfterEncrypt: true,
        }
    }
}

/// What can be used to open files.
#[derive(Clone, Default)]
pub struct DecryptKey {
    pub password: Option<Zeroizing<String>>,
    pub keyfiles: Vec<PathBuf>,
    pub identity: Option<Arc<SecretKeyBundle>>,
    /// If set, the file must be signed by this key.
    pub expectedSigner: Option<PublicKeyBundle>,
    /// If true, unsigned files are rejected.
    pub requireSignature: bool,
}

/// Everything needed to write one encrypted file.
pub(crate) struct Prepared {
    pub header: Header,
    pub rawHeader: Vec<u8>,
    pub fileKey: Zeroizing<[u8; 32]>,
    pub signer: Option<Arc<SecretKeyBundle>>,
}

enum SealerKind {
    Password {
        kdf: KdfParams,
        salt: [u8; SALT_LEN],
        usesKeyfiles: bool,
        kek: Zeroizing<[u8; 32]>,
    },
    Recipients(Vec<PublicKeyBundle>),
}

/// Pre-computed locking state, shared by every file of a batch. The
/// password KDF runs once per batch; each file still gets its own random
/// file key and nonce prefix.
pub(crate) struct Sealer {
    pub algorithm: Algorithm,
    pub chunkSizeLog2: u8,
    pub compressionLevel: i32,
    pub compress: bool,
    pub verifyAfterEncrypt: bool,
    kind: SealerKind,
    signer: Option<Arc<SecretKeyBundle>>,
}

impl Sealer {
    pub fn new(options: &EncryptOptions) -> Result<Self> {
        if !(MIN_CHUNK_LOG2..=MAX_CHUNK_LOG2).contains(&options.chunkSizeLog2) {
            return Err(Error::InvalidParameter(format!(
                "chunk size must be 2^{MIN_CHUNK_LOG2}..2^{MAX_CHUNK_LOG2} bytes"
            )));
        }
        if !(1..=22).contains(&options.compressionLevel) {
            return Err(Error::InvalidParameter(
                "compression level must be 1..22".into(),
            ));
        }
        let kind = match &options.key {
            EncryptKey::Password {
                password,
                kdf,
                keyfiles,
            } => {
                if password.is_empty() && keyfiles.is_empty() {
                    return Err(Error::InvalidParameter(
                        "a password or at least one keyfile is required".into(),
                    ));
                }
                kdf.validate()?;
                let salt = random_array::<SALT_LEN>()?;
                let digest = keyfiles_digest(keyfiles)?;
                let kek = password_kek(kdf, &salt, password.as_bytes(), digest.as_deref())?;
                SealerKind::Password {
                    kdf: *kdf,
                    salt,
                    usesKeyfiles: digest.is_some(),
                    kek,
                }
            }
            EncryptKey::Recipients(recipients) => {
                if recipients.is_empty() {
                    return Err(Error::InvalidParameter(
                        "at least one recipient is required".into(),
                    ));
                }
                if recipients.len() > MAX_SLOTS {
                    return Err(Error::InvalidParameter(format!(
                        "at most {MAX_SLOTS} recipients are supported"
                    )));
                }
                SealerKind::Recipients(recipients.clone())
            }
        };
        Ok(Self {
            algorithm: options.algorithm,
            chunkSizeLog2: options.chunkSizeLog2,
            compressionLevel: options.compressionLevel,
            compress: options.compress,
            verifyAfterEncrypt: options.verifyAfterEncrypt,
            kind,
            signer: options.signer.clone(),
        })
    }

    pub fn compression(&self) -> Compression {
        if self.compress {
            Compression::Zstd
        } else {
            Compression::None
        }
    }

    pub fn prepare(&self, payloadKind: PayloadKind, compression: Compression) -> Result<Prepared> {
        let fileKey = Zeroizing::new(random_array::<32>()?);
        let noncePrefix = random_array::<NONCE_PREFIX_LEN>()?;
        let slots = match &self.kind {
            SealerKind::Password {
                kdf,
                salt,
                usesKeyfiles,
                kek,
            } => {
                let mut slot = Slot::Password {
                    kdf: *kdf,
                    salt: *salt,
                    usesKeyfiles: *usesKeyfiles,
                    wrapNonce: [0u8; WRAP_NONCE_LEN],
                    wrappedKey: [0u8; WRAPPED_KEY_LEN],
                };
                fill_wrap(&mut slot, kek, &fileKey)?;
                vec![slot]
            }
            SealerKind::Recipients(recipients) => recipients
                .iter()
                .map(|recipient| recipient_slot(recipient, &fileKey))
                .collect::<Result<Vec<_>>>()?,
        };
        let header = Header {
            algorithm: self.algorithm,
            payloadKind,
            compression,
            chunkSizeLog2: self.chunkSizeLog2,
            noncePrefix,
            slots,
            signerPublicKey: self.signer.as_ref().map(|s| s.public().ed25519),
        };
        let rawHeader = header.encode()?;
        Ok(Prepared {
            header,
            rawHeader,
            fileKey,
            signer: self.signer.clone(),
        })
    }
}

fn password_kek(
    kdf: &KdfParams,
    salt: &[u8; SALT_LEN],
    password: &[u8],
    keyfilesDigest: Option<&[u8; 32]>,
) -> Result<Zeroizing<[u8; 32]>> {
    let stretched = kdf.derive(password, salt)?;
    let mut ikm = Zeroizing::new(Vec::with_capacity(64));
    ikm.extend_from_slice(&*stretched);
    if let Some(digest) = keyfilesDigest {
        ikm.extend_from_slice(digest);
    }
    Ok(hkdf32(salt, &ikm, b"omerta/v1/kek/password"))
}

fn x25519_kek(
    shared: &x25519_dalek::SharedSecret,
    ephemeralPublic: &[u8; 32],
    recipientPublic: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>> {
    if !shared.was_contributory() {
        return Err(Error::NoMatchingKey);
    }
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(ephemeralPublic);
    salt[32..].copy_from_slice(recipientPublic);
    Ok(hkdf32(&salt, shared.as_bytes(), b"omerta/v1/kek/x25519"))
}

fn hybrid_kek(
    shared: &x25519_dalek::SharedSecret,
    mlkemSecret: &[u8],
    ephemeralPublic: &[u8; 32],
    recipientPublic: &[u8; 32],
    mlkemCiphertext: &[u8],
) -> Result<Zeroizing<[u8; 32]>> {
    if !shared.was_contributory() {
        return Err(Error::NoMatchingKey);
    }
    let mut hasher = Sha256::new();
    hasher.update(b"omerta/v1/hybrid");
    hasher.update(ephemeralPublic);
    hasher.update(recipientPublic);
    hasher.update(mlkemCiphertext);
    let salt = hasher.finalize();
    let mut ikm = Zeroizing::new(Vec::with_capacity(64));
    ikm.extend_from_slice(mlkemSecret);
    ikm.extend_from_slice(shared.as_bytes());
    Ok(hkdf32(&salt, &ikm, b"omerta/v1/kek/x25519-mlkem768"))
}

fn recipient_slot(recipient: &PublicKeyBundle, fileKey: &[u8; 32]) -> Result<Slot> {
    let ephemeral = StaticSecret::from(*Zeroizing::new(random_array::<32>()?));
    let ephemeralPublic = X25519Public::from(&ephemeral).to_bytes();
    let shared = ephemeral.diffie_hellman(&recipient.x25519_public());
    let (mut slot, kek) = match &recipient.mlkem {
        None => {
            let kek = x25519_kek(&shared, &ephemeralPublic, &recipient.x25519)?;
            let slot = Slot::X25519 {
                ephemeralPublic,
                wrapNonce: [0u8; WRAP_NONCE_LEN],
                wrappedKey: [0u8; WRAPPED_KEY_LEN],
            };
            (slot, kek)
        }
        Some(mlkemPublic) => {
            let encapsulationKey = mlkem_encapsulation_key(&mlkemPublic[..])?;
            let (ciphertext, mlkemSecret) = encapsulationKey.encapsulate();
            let mlkemSecret = Zeroizing::new(<[u8; 32]>::from(mlkemSecret));
            let mut mlkemCiphertext = Box::new([0u8; crate::format::MLKEM768_CIPHERTEXT_LEN]);
            mlkemCiphertext.copy_from_slice(&ciphertext);
            let kek = hybrid_kek(
                &shared,
                &*mlkemSecret,
                &ephemeralPublic,
                &recipient.x25519,
                &mlkemCiphertext[..],
            )?;
            let slot = Slot::X25519MlKem768 {
                ephemeralPublic,
                mlkemCiphertext,
                wrapNonce: [0u8; WRAP_NONCE_LEN],
                wrappedKey: [0u8; WRAPPED_KEY_LEN],
            };
            (slot, kek)
        }
    };
    fill_wrap(&mut slot, &kek, fileKey)?;
    Ok(slot)
}

fn fill_wrap(slot: &mut Slot, kek: &[u8; 32], fileKey: &[u8; 32]) -> Result<()> {
    let aad = slot.wrap_aad();
    let nonce = random_array::<WRAP_NONCE_LEN>()?;
    let cipher = XChaCha20Poly1305::new(&(*kek).into());
    let mut buffer = Zeroizing::new(Vec::with_capacity(WRAPPED_KEY_LEN));
    buffer.extend_from_slice(fileKey);
    cipher
        .encrypt_in_place(&nonce.into(), &aad, &mut *buffer)
        .map_err(|_| Error::InvalidParameter("key wrapping failed".into()))?;
    match slot {
        Slot::Password {
            wrapNonce,
            wrappedKey,
            ..
        }
        | Slot::X25519 {
            wrapNonce,
            wrappedKey,
            ..
        }
        | Slot::X25519MlKem768 {
            wrapNonce,
            wrappedKey,
            ..
        } => {
            *wrapNonce = nonce;
            wrappedKey.copy_from_slice(&buffer);
        }
    }
    Ok(())
}

fn try_unwrap(slot: &Slot, kek: &[u8; 32]) -> Option<Zeroizing<[u8; 32]>> {
    let (nonce, wrapped) = match slot {
        Slot::Password {
            wrapNonce,
            wrappedKey,
            ..
        }
        | Slot::X25519 {
            wrapNonce,
            wrappedKey,
            ..
        }
        | Slot::X25519MlKem768 {
            wrapNonce,
            wrappedKey,
            ..
        } => (wrapNonce, wrappedKey),
    };
    let cipher = XChaCha20Poly1305::new(&(*kek).into());
    let mut buffer = Zeroizing::new(wrapped.to_vec());
    cipher
        .decrypt_in_place(&(*nonce).into(), &slot.wrap_aad(), &mut *buffer)
        .ok()?;
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&buffer);
    Some(out)
}

type KekCacheKey = (KdfParams, [u8; SALT_LEN], bool);

/// Opens file keys, caching password-derived KEKs so that a folder of
/// files encrypted in one batch only runs the KDF once.
pub(crate) struct Unlocker {
    pub key: DecryptKey,
    keyfilesDigest: Option<Zeroizing<[u8; 32]>>,
    cache: Mutex<HashMap<KekCacheKey, Zeroizing<[u8; 32]>>>,
}

impl Unlocker {
    pub fn new(key: DecryptKey) -> Result<Self> {
        if key.password.is_none() && key.keyfiles.is_empty() && key.identity.is_none() {
            return Err(Error::InvalidParameter(
                "no password, keyfile or private key given".into(),
            ));
        }
        let keyfilesDigest = keyfiles_digest(&key.keyfiles)?;
        Ok(Self {
            key,
            keyfilesDigest,
            cache: Mutex::new(HashMap::new()),
        })
    }

    pub fn open_file_key(&self, header: &Header) -> Result<Zeroizing<[u8; 32]>> {
        for slot in &header.slots {
            if let Some(fileKey) = self.try_slot(slot)? {
                return Ok(fileKey);
            }
        }
        Err(Error::NoMatchingKey)
    }

    fn try_slot(&self, slot: &Slot) -> Result<Option<Zeroizing<[u8; 32]>>> {
        match slot {
            Slot::Password {
                kdf,
                salt,
                usesKeyfiles,
                ..
            } => {
                let hasPassword = self.key.password.is_some();
                if !hasPassword && self.keyfilesDigest.is_none() {
                    return Ok(None);
                }
                if *usesKeyfiles != self.keyfilesDigest.is_some() {
                    return Ok(None);
                }
                let cacheKey = (*kdf, *salt, *usesKeyfiles);
                let cached = self
                    .cache
                    .lock()
                    .expect("cache lock poisoned")
                    .get(&cacheKey)
                    .cloned();
                let kek = match cached {
                    Some(kek) => kek,
                    None => {
                        let password = self
                            .key
                            .password
                            .as_ref()
                            .map(|p| p.as_bytes())
                            .unwrap_or_default();
                        let kek =
                            password_kek(kdf, salt, password, self.keyfilesDigest.as_deref())?;
                        let opened = try_unwrap(slot, &kek);
                        if opened.is_some() {
                            self.cache
                                .lock()
                                .expect("cache lock poisoned")
                                .insert(cacheKey, kek);
                        }
                        return Ok(opened);
                    }
                };
                Ok(try_unwrap(slot, &kek))
            }
            Slot::X25519 {
                ephemeralPublic, ..
            } => {
                let Some(identity) = &self.key.identity else {
                    return Ok(None);
                };
                let secret = identity.x25519_secret();
                let shared = secret.diffie_hellman(&X25519Public::from(*ephemeralPublic));
                let Ok(kek) = x25519_kek(&shared, ephemeralPublic, &identity.public().x25519)
                else {
                    return Ok(None);
                };
                Ok(try_unwrap(slot, &kek))
            }
            Slot::X25519MlKem768 {
                ephemeralPublic,
                mlkemCiphertext,
                ..
            } => {
                let Some(identity) = &self.key.identity else {
                    return Ok(None);
                };
                let Some(decapsulationKey) = identity.mlkem_decapsulation_key() else {
                    return Ok(None);
                };
                let Ok(mlkemSecret) = decapsulationKey.decapsulate_slice(&mlkemCiphertext[..])
                else {
                    return Ok(None);
                };
                let mlkemSecret = Zeroizing::new(<[u8; 32]>::from(mlkemSecret));
                let secret = identity.x25519_secret();
                let shared = secret.diffie_hellman(&X25519Public::from(*ephemeralPublic));
                let Ok(kek) = hybrid_kek(
                    &shared,
                    &*mlkemSecret,
                    ephemeralPublic,
                    &identity.public().x25519,
                    &mlkemCiphertext[..],
                ) else {
                    return Ok(None);
                };
                Ok(try_unwrap(slot, &kek))
            }
        }
    }

    /// Check the signature policy against a header.
    pub fn check_signer_policy(&self, header: &Header) -> Result<()> {
        match (&header.signerPublicKey, &self.key.expectedSigner) {
            (None, Some(_)) => Err(Error::NotSigned),
            (None, None) if self.key.requireSignature => Err(Error::NotSigned),
            (Some(actual), Some(expected)) if actual != &expected.ed25519 => {
                Err(Error::UnexpectedSigner)
            }
            _ => Ok(()),
        }
    }
}
