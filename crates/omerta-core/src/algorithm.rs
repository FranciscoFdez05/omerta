//! Payload AEAD algorithms and the STREAM nonce construction.
//!
//! STREAM (Hoang, Reyhanitabar, Rogaway, Vizar 2015): every chunk is
//! encrypted with nonce = prefix || counter (u32 big-endian) || lastFlag.
//! The flag is 1 only for the final chunk, which makes truncation and
//! reordering detectable. This matches `aead-stream`'s StreamBE32.

use std::fmt;
use std::str::FromStr;

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{AeadInOut, KeyInit};
use aes_gcm_siv::Aes256GcmSiv;
use chacha20poly1305::XChaCha20Poly1305;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::util::hkdf32;

/// Length of the random nonce prefix stored in the header. XChaCha20 uses
/// all 19 bytes; the 96-bit-nonce algorithms use the first 7.
pub const NONCE_PREFIX_LEN: usize = 19;
pub const TAG_LEN: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum Algorithm {
    Aes256Gcm,
    #[default]
    XChaCha20Poly1305,
    Aes256GcmSiv,
    /// AES-256-GCM, then XChaCha20-Poly1305 over the result, with
    /// independent HKDF-derived keys.
    Cascade,
}

impl Algorithm {
    pub const ALL: [Algorithm; 4] = [
        Algorithm::Aes256Gcm,
        Algorithm::XChaCha20Poly1305,
        Algorithm::Aes256GcmSiv,
        Algorithm::Cascade,
    ];

    pub fn id(self) -> u8 {
        match self {
            Algorithm::Aes256Gcm => 1,
            Algorithm::XChaCha20Poly1305 => 2,
            Algorithm::Aes256GcmSiv => 3,
            Algorithm::Cascade => 4,
        }
    }

    pub fn from_id(id: u8) -> Result<Self> {
        match id {
            1 => Ok(Algorithm::Aes256Gcm),
            2 => Ok(Algorithm::XChaCha20Poly1305),
            3 => Ok(Algorithm::Aes256GcmSiv),
            4 => Ok(Algorithm::Cascade),
            _ => Err(Error::MalformedHeader("unknown algorithm id")),
        }
    }

    /// Short machine name, used by the CLI and the GUI.
    pub fn name(self) -> &'static str {
        match self {
            Algorithm::Aes256Gcm => "aes-256-gcm",
            Algorithm::XChaCha20Poly1305 => "xchacha20-poly1305",
            Algorithm::Aes256GcmSiv => "aes-256-gcm-siv",
            Algorithm::Cascade => "cascade",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Algorithm::Aes256Gcm => "AES-256-GCM",
            Algorithm::XChaCha20Poly1305 => "XChaCha20-Poly1305",
            Algorithm::Aes256GcmSiv => "AES-256-GCM-SIV",
            Algorithm::Cascade => "AES-256-GCM + XChaCha20-Poly1305 (cascade)",
        }
    }

    /// Authentication overhead added to every chunk.
    pub fn tag_overhead(self) -> usize {
        match self {
            Algorithm::Cascade => 2 * TAG_LEN,
            _ => TAG_LEN,
        }
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for Algorithm {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        let normalized = value.trim().to_ascii_lowercase().replace('_', "-");
        match normalized.as_str() {
            "aes-256-gcm" | "aes256gcm" | "aes-gcm" | "aes" => Ok(Algorithm::Aes256Gcm),
            "xchacha20-poly1305" | "xchacha20poly1305" | "xchacha" | "chacha" => {
                Ok(Algorithm::XChaCha20Poly1305)
            }
            "aes-256-gcm-siv" | "aes256gcmsiv" | "aes-gcm-siv" | "siv" => {
                Ok(Algorithm::Aes256GcmSiv)
            }
            "cascade" => Ok(Algorithm::Cascade),
            _ => Err(Error::InvalidParameter(format!(
                "unknown algorithm '{value}' (expected aes-256-gcm, xchacha20-poly1305, aes-256-gcm-siv or cascade)"
            ))),
        }
    }
}

/// Keyed payload cipher for one file.
pub(crate) enum ChunkCipher {
    Aes256Gcm(Box<Aes256Gcm>),
    XChaCha(Box<XChaCha20Poly1305>),
    Aes256GcmSiv(Box<Aes256GcmSiv>),
    Cascade(Box<Aes256Gcm>, Box<XChaCha20Poly1305>),
}

fn nonce96(prefix: &[u8; NONCE_PREFIX_LEN], counter: u32, isLast: bool) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[..7].copy_from_slice(&prefix[..7]);
    nonce[7..11].copy_from_slice(&counter.to_be_bytes());
    nonce[11] = u8::from(isLast);
    nonce
}

fn nonce192(prefix: &[u8; NONCE_PREFIX_LEN], counter: u32, isLast: bool) -> [u8; 24] {
    let mut nonce = [0u8; 24];
    nonce[..19].copy_from_slice(prefix);
    nonce[19..23].copy_from_slice(&counter.to_be_bytes());
    nonce[23] = u8::from(isLast);
    nonce
}

impl ChunkCipher {
    /// Derive the payload key(s) from the per-file key. The nonce prefix is
    /// used as HKDF salt, so even a (theoretical) repeated file key would
    /// give different payload keys.
    pub(crate) fn new(
        algorithm: Algorithm,
        fileKey: &[u8; 32],
        noncePrefix: &[u8; NONCE_PREFIX_LEN],
    ) -> Self {
        let derive =
            |label: &str| -> Zeroizing<[u8; 32]> { hkdf32(noncePrefix, fileKey, label.as_bytes()) };
        match algorithm {
            Algorithm::Aes256Gcm => {
                let key = derive("omerta/v1/payload/aes-256-gcm");
                ChunkCipher::Aes256Gcm(Box::new(Aes256Gcm::new(&(*key).into())))
            }
            Algorithm::XChaCha20Poly1305 => {
                let key = derive("omerta/v1/payload/xchacha20-poly1305");
                ChunkCipher::XChaCha(Box::new(XChaCha20Poly1305::new(&(*key).into())))
            }
            Algorithm::Aes256GcmSiv => {
                let key = derive("omerta/v1/payload/aes-256-gcm-siv");
                ChunkCipher::Aes256GcmSiv(Box::new(Aes256GcmSiv::new(&(*key).into())))
            }
            Algorithm::Cascade => {
                let aesKey = derive("omerta/v1/payload/cascade/aes-256-gcm");
                let chachaKey = derive("omerta/v1/payload/cascade/xchacha20-poly1305");
                ChunkCipher::Cascade(
                    Box::new(Aes256Gcm::new(&(*aesKey).into())),
                    Box::new(XChaCha20Poly1305::new(&(*chachaKey).into())),
                )
            }
        }
    }

    /// Encrypt `buffer` in place, appending the tag(s).
    pub(crate) fn seal(
        &self,
        prefix: &[u8; NONCE_PREFIX_LEN],
        counter: u32,
        isLast: bool,
        aad: &[u8],
        buffer: &mut Vec<u8>,
    ) -> Result<()> {
        let failed = |_| Error::InvalidParameter("AEAD encryption failed".into());
        match self {
            ChunkCipher::Aes256Gcm(cipher) => cipher
                .encrypt_in_place(&nonce96(prefix, counter, isLast).into(), aad, buffer)
                .map_err(failed),
            ChunkCipher::Aes256GcmSiv(cipher) => cipher
                .encrypt_in_place(&nonce96(prefix, counter, isLast).into(), aad, buffer)
                .map_err(failed),
            ChunkCipher::XChaCha(cipher) => cipher
                .encrypt_in_place(&nonce192(prefix, counter, isLast).into(), aad, buffer)
                .map_err(failed),
            ChunkCipher::Cascade(inner, outer) => {
                inner
                    .encrypt_in_place(&nonce96(prefix, counter, isLast).into(), aad, buffer)
                    .map_err(failed)?;
                outer
                    .encrypt_in_place(&nonce192(prefix, counter, isLast).into(), aad, buffer)
                    .map_err(failed)
            }
        }
    }

    /// Decrypt `buffer` in place, verifying and removing the tag(s).
    pub(crate) fn open(
        &self,
        prefix: &[u8; NONCE_PREFIX_LEN],
        counter: u32,
        isLast: bool,
        aad: &[u8],
        buffer: &mut Vec<u8>,
    ) -> Result<()> {
        let failed = |_| Error::AuthenticationFailed;
        match self {
            ChunkCipher::Aes256Gcm(cipher) => cipher
                .decrypt_in_place(&nonce96(prefix, counter, isLast).into(), aad, buffer)
                .map_err(failed),
            ChunkCipher::Aes256GcmSiv(cipher) => cipher
                .decrypt_in_place(&nonce96(prefix, counter, isLast).into(), aad, buffer)
                .map_err(failed),
            ChunkCipher::XChaCha(cipher) => cipher
                .decrypt_in_place(&nonce192(prefix, counter, isLast).into(), aad, buffer)
                .map_err(failed),
            ChunkCipher::Cascade(inner, outer) => {
                outer
                    .decrypt_in_place(&nonce192(prefix, counter, isLast).into(), aad, buffer)
                    .map_err(failed)?;
                inner
                    .decrypt_in_place(&nonce96(prefix, counter, isLast).into(), aad, buffer)
                    .map_err(failed)
            }
        }
    }
}
