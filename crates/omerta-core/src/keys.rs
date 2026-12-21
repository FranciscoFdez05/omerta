//! Key pairs for the asymmetric mode.
//!
//! A key pair bundles an X25519 key (key agreement), an Ed25519 key
//! (signatures) and, optionally, an ML-KEM-768 key (post-quantum hybrid).
//! Public keys are shared as ASCII-armored text; private keys are stored
//! encrypted with a password (Argon2id + XChaCha20-Poly1305).

use std::fmt;
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use ed25519_dalek::{SigningKey, VerifyingKey};
use ml_kem::{DecapsulationKey, EncapsulationKey, KeyExport, MlKem768};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Error, Result};
use crate::kdf::KdfParams;
use crate::util::{Cursor, hkdf32, random_array, to_hex};

pub const MLKEM768_PUBLIC_LEN: usize = 1184;
const PUBLIC_MAGIC: &[u8; 4] = b"OMPK";
const SECRET_MAGIC: &[u8; 4] = b"OMSK";
const KEY_VERSION: u8 = 1;
const FLAG_MLKEM: u8 = 0x01;

const PUBLIC_BEGIN: &str = "-----BEGIN OMERTA PUBLIC KEY-----";
const PUBLIC_END: &str = "-----END OMERTA PUBLIC KEY-----";
const SECRET_BEGIN: &str = "-----BEGIN OMERTA PRIVATE KEY-----";
const SECRET_END: &str = "-----END OMERTA PRIVATE KEY-----";

pub type MlKemEncapsulationKey = EncapsulationKey<MlKem768>;
pub type MlKemDecapsulationKey = DecapsulationKey<MlKem768>;

/// Public half of a key pair.
#[derive(Clone)]
pub struct PublicKeyBundle {
    pub x25519: [u8; 32],
    pub ed25519: [u8; 32],
    pub mlkem: Option<Box<[u8; MLKEM768_PUBLIC_LEN]>>,
}

impl fmt::Debug for PublicKeyBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicKeyBundle")
            .field("fingerprint", &self.fingerprint())
            .field("postQuantum", &self.mlkem.is_some())
            .finish()
    }
}

impl PartialEq for PublicKeyBundle {
    fn eq(&self, other: &Self) -> bool {
        self.to_bytes() == other.to_bytes()
    }
}

impl PublicKeyBundle {
    pub fn has_post_quantum(&self) -> bool {
        self.mlkem.is_some()
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(70 + MLKEM768_PUBLIC_LEN);
        out.extend_from_slice(PUBLIC_MAGIC);
        out.push(KEY_VERSION);
        out.push(if self.mlkem.is_some() { FLAG_MLKEM } else { 0 });
        out.extend_from_slice(&self.x25519);
        out.extend_from_slice(&self.ed25519);
        if let Some(mlkem) = &self.mlkem {
            out.extend_from_slice(&mlkem[..]);
        }
        out
    }

    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        let mut cursor = Cursor::new(data);
        let bad = |_| Error::InvalidKeyFile("truncated public key");
        if cursor.take(4).map_err(bad)? != PUBLIC_MAGIC {
            return Err(Error::InvalidKeyFile("not an Omerta public key"));
        }
        if cursor.u8().map_err(bad)? != KEY_VERSION {
            return Err(Error::InvalidKeyFile("unsupported public key version"));
        }
        let flags = cursor.u8().map_err(bad)?;
        if flags & !FLAG_MLKEM != 0 {
            return Err(Error::InvalidKeyFile("unknown public key flags"));
        }
        let x25519 = cursor.array().map_err(bad)?;
        let ed25519: [u8; 32] = cursor.array().map_err(bad)?;
        VerifyingKey::from_bytes(&ed25519)
            .map_err(|_| Error::InvalidKeyFile("invalid Ed25519 public key"))?;
        let mlkem = if flags & FLAG_MLKEM != 0 {
            let bytes: [u8; MLKEM768_PUBLIC_LEN] = cursor.array().map_err(bad)?;
            mlkem_encapsulation_key(&bytes)?;
            Some(Box::new(bytes))
        } else {
            None
        };
        if !cursor.is_empty() {
            return Err(Error::InvalidKeyFile("trailing bytes in public key"));
        }
        Ok(Self {
            x25519,
            ed25519,
            mlkem,
        })
    }

    /// SHA-256 of the encoded key, first 16 bytes, hex in groups of four.
    pub fn fingerprint(&self) -> String {
        let digest = Sha256::digest(self.to_bytes());
        let hex = to_hex(&digest[..16]);
        hex.as_bytes()
            .chunks(4)
            .map(|c| std::str::from_utf8(c).expect("hex is ASCII"))
            .collect::<Vec<_>>()
            .join(":")
    }

    pub fn to_armored(&self) -> String {
        armor(PUBLIC_BEGIN, PUBLIC_END, &self.to_bytes())
    }

    pub fn from_armored(text: &str) -> Result<Self> {
        Self::from_bytes(&dearmor(text, PUBLIC_BEGIN, PUBLIC_END)?)
    }

    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).map_err(|e| Error::io_path(path, e))?;
        Self::from_armored(&text)
    }

    pub(crate) fn x25519_public(&self) -> X25519Public {
        X25519Public::from(self.x25519)
    }

    pub fn verifying_key(&self) -> Result<VerifyingKey> {
        VerifyingKey::from_bytes(&self.ed25519)
            .map_err(|_| Error::InvalidKeyFile("invalid Ed25519 public key"))
    }
}

pub(crate) fn mlkem_encapsulation_key(bytes: &[u8]) -> Result<MlKemEncapsulationKey> {
    let array = bytes
        .try_into()
        .map_err(|_| Error::InvalidKeyFile("bad ML-KEM key length"))?;
    MlKemEncapsulationKey::new(&array).map_err(|_| Error::InvalidKeyFile("invalid ML-KEM key"))
}

/// Private half of a key pair. Secrets are wiped on drop.
pub struct SecretKeyBundle {
    x25519: Zeroizing<[u8; 32]>,
    ed25519: Zeroizing<[u8; 32]>,
    mlkemSeed: Option<Zeroizing<[u8; 64]>>,
    public: PublicKeyBundle,
}

impl fmt::Debug for SecretKeyBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretKeyBundle")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

impl SecretKeyBundle {
    /// Generate a fresh key pair from the OS CSPRNG.
    pub fn generate(withPostQuantum: bool) -> Result<Self> {
        let x25519 = Zeroizing::new(random_array::<32>()?);
        let ed25519 = Zeroizing::new(random_array::<32>()?);
        let mlkemSeed = if withPostQuantum {
            Some(Zeroizing::new(random_array::<64>()?))
        } else {
            None
        };
        Self::from_parts(x25519, ed25519, mlkemSeed)
    }

    fn from_parts(
        x25519: Zeroizing<[u8; 32]>,
        ed25519: Zeroizing<[u8; 32]>,
        mlkemSeed: Option<Zeroizing<[u8; 64]>>,
    ) -> Result<Self> {
        let xPublic = X25519Public::from(&StaticSecret::from(*x25519)).to_bytes();
        let edPublic = SigningKey::from_bytes(&ed25519).verifying_key().to_bytes();
        let mlkem = mlkemSeed.as_ref().map(|seed| {
            let decapsulationKey = MlKemDecapsulationKey::from_seed((**seed).into());
            let encoded = decapsulationKey.encapsulation_key().to_bytes();
            let mut out = Box::new([0u8; MLKEM768_PUBLIC_LEN]);
            out.copy_from_slice(&encoded);
            out
        });
        Ok(Self {
            x25519,
            ed25519,
            mlkemSeed,
            public: PublicKeyBundle {
                x25519: xPublic,
                ed25519: edPublic,
                mlkem,
            },
        })
    }

    pub fn public(&self) -> &PublicKeyBundle {
        &self.public
    }

    pub(crate) fn x25519_secret(&self) -> StaticSecret {
        StaticSecret::from(*self.x25519)
    }

    pub(crate) fn signing_key(&self) -> SigningKey {
        SigningKey::from_bytes(&self.ed25519)
    }

    pub(crate) fn mlkem_decapsulation_key(&self) -> Option<MlKemDecapsulationKey> {
        self.mlkemSeed
            .as_ref()
            .map(|seed| MlKemDecapsulationKey::from_seed((**seed).into()))
    }

    fn secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        // Room for the AEAD tag too, so encrypting in place never reallocates
        // and leaves a plaintext copy behind.
        let mut out = Zeroizing::new(Vec::with_capacity(129 + 16));
        out.push(if self.mlkemSeed.is_some() {
            FLAG_MLKEM
        } else {
            0
        });
        out.extend_from_slice(&*self.x25519);
        out.extend_from_slice(&*self.ed25519);
        if let Some(seed) = &self.mlkemSeed {
            out.extend_from_slice(&**seed);
        }
        out
    }

    fn from_secret_bytes(data: &[u8]) -> Result<Self> {
        let mut cursor = Cursor::new(data);
        let bad = |_| Error::InvalidKeyFile("corrupted private key");
        let flags = cursor.u8().map_err(bad)?;
        if flags & !FLAG_MLKEM != 0 {
            return Err(Error::InvalidKeyFile("unknown private key flags"));
        }
        let x25519 = Zeroizing::new(cursor.array().map_err(bad)?);
        let ed25519 = Zeroizing::new(cursor.array().map_err(bad)?);
        let mlkemSeed = if flags & FLAG_MLKEM != 0 {
            Some(Zeroizing::new(cursor.array().map_err(bad)?))
        } else {
            None
        };
        if !cursor.is_empty() {
            return Err(Error::InvalidKeyFile("trailing bytes in private key"));
        }
        Self::from_parts(x25519, ed25519, mlkemSeed)
    }

    /// Encrypt the private key with a password and return armored text.
    pub fn to_encrypted_armored(&self, password: &[u8], kdf: &KdfParams) -> Result<String> {
        let salt = random_array::<32>()?;
        let nonce = random_array::<24>()?;
        let mut blob = Vec::with_capacity(256);
        blob.extend_from_slice(SECRET_MAGIC);
        blob.push(KEY_VERSION);
        kdf.encode(&mut blob);
        blob.extend_from_slice(&salt);
        blob.extend_from_slice(&nonce);
        let wrapKey = derive_private_key_wrap(password, kdf, &salt)?;
        let cipher = XChaCha20Poly1305::new(&(*wrapKey).into());
        let mut payload = self.secret_bytes();
        let aad = blob.clone();
        let mut buffer = std::mem::take(&mut *payload);
        cipher
            .encrypt_in_place(&nonce.into(), &aad, &mut buffer)
            .map_err(|_| Error::InvalidParameter("private key encryption failed".into()))?;
        blob.extend_from_slice(&buffer);
        Ok(armor(SECRET_BEGIN, SECRET_END, &blob))
    }

    pub fn from_encrypted_armored(text: &str, password: &[u8]) -> Result<Self> {
        let blob = dearmor(text, SECRET_BEGIN, SECRET_END)?;
        let mut cursor = Cursor::new(&blob);
        let bad = |_| Error::InvalidKeyFile("truncated private key");
        if cursor.take(4).map_err(bad)? != SECRET_MAGIC {
            return Err(Error::InvalidKeyFile("not an Omerta private key"));
        }
        if cursor.u8().map_err(bad)? != KEY_VERSION {
            return Err(Error::InvalidKeyFile("unsupported private key version"));
        }
        let kdf = KdfParams::decode(&mut cursor)
            .map_err(|_| Error::InvalidKeyFile("bad KDF parameters in private key"))?;
        let salt: [u8; 32] = cursor.array().map_err(bad)?;
        let nonce: [u8; 24] = cursor.array().map_err(bad)?;
        let aadLen = blob.len() - cursor.remaining();
        let mut buffer = Zeroizing::new(cursor.take(cursor.remaining()).map_err(bad)?.to_vec());
        let wrapKey = derive_private_key_wrap(password, &kdf, &salt)?;
        let cipher = XChaCha20Poly1305::new(&(*wrapKey).into());
        cipher
            .decrypt_in_place(&nonce.into(), &blob[..aadLen], &mut *buffer)
            .map_err(|_| Error::NoMatchingKey)?;
        Self::from_secret_bytes(&buffer)
    }

    pub fn load(path: &Path, password: &[u8]) -> Result<Self> {
        let mut text = std::fs::read_to_string(path).map_err(|e| Error::io_path(path, e))?;
        let result = Self::from_encrypted_armored(&text, password);
        text.zeroize();
        result
    }
}

fn derive_private_key_wrap(
    password: &[u8],
    kdf: &KdfParams,
    salt: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>> {
    let stretched = kdf.derive(password, salt)?;
    Ok(hkdf32(salt, &*stretched, b"omerta/v1/private-key"))
}

fn armor(begin: &str, end: &str, data: &[u8]) -> String {
    let encoded = BASE64.encode(data);
    let mut out = String::with_capacity(encoded.len() + 128);
    out.push_str(begin);
    out.push('\n');
    for line in encoded.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
        out.push('\n');
    }
    out.push_str(end);
    out.push('\n');
    out
}

fn dearmor(text: &str, begin: &str, end: &str) -> Result<Vec<u8>> {
    let start = text
        .find(begin)
        .ok_or(Error::InvalidKeyFile("missing armor header"))?
        + begin.len();
    let stop = text[start..]
        .find(end)
        .ok_or(Error::InvalidKeyFile("missing armor footer"))?
        + start;
    let compact: String = text[start..stop]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    BASE64
        .decode(compact.as_bytes())
        .map_err(|_| Error::InvalidKeyFile("invalid base64"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keypair_roundtrip() {
        for withPostQuantum in [false, true] {
            let secret = SecretKeyBundle::generate(withPostQuantum).unwrap();
            let armoredPublic = secret.public().to_armored();
            let public = PublicKeyBundle::from_armored(&armoredPublic).unwrap();
            assert_eq!(&public, secret.public());
            assert_eq!(public.has_post_quantum(), withPostQuantum);

            let kdf = KdfParams::insecure_for_tests();
            let armoredSecret = secret.to_encrypted_armored(b"hunter2", &kdf).unwrap();
            let restored =
                SecretKeyBundle::from_encrypted_armored(&armoredSecret, b"hunter2").unwrap();
            assert_eq!(restored.public(), secret.public());
            assert!(matches!(
                SecretKeyBundle::from_encrypted_armored(&armoredSecret, b"wrong"),
                Err(Error::NoMatchingKey)
            ));
        }
    }

    #[test]
    fn fingerprint_format() {
        let secret = SecretKeyBundle::generate(false).unwrap();
        let fingerprint = secret.public().fingerprint();
        assert_eq!(fingerprint.len(), 39);
        assert_eq!(fingerprint.matches(':').count(), 7);
    }

    #[test]
    fn rejects_garbage() {
        assert!(PublicKeyBundle::from_armored("nope").is_err());
        let armored = armor(PUBLIC_BEGIN, PUBLIC_END, b"OMPK\x01\x00short");
        assert!(PublicKeyBundle::from_armored(&armored).is_err());
    }
}
