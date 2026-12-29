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
use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305};
use eax::Eax;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::serpent256::Serpent256;
use crate::util::hkdf32;

/// Length of the random nonce prefix stored in the header. XChaCha20 uses
/// all 19 bytes; EAX (128-bit nonce) uses the first 11 and the 96-bit-nonce
/// algorithms the first 7.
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
    /// The RFC 8439 cipher.
    ChaCha20Poly1305,
    /// Serpent with a 256-bit key in EAX mode.
    Serpent256Eax,
    /// AES-256-GCM, then Serpent-256-EAX, then XChaCha20-Poly1305, with
    /// independent HKDF-derived keys.
    TripleCascade,
}

impl Algorithm {
    pub const ALL: [Algorithm; 7] = [
        Algorithm::Aes256Gcm,
        Algorithm::XChaCha20Poly1305,
        Algorithm::Aes256GcmSiv,
        Algorithm::Cascade,
        Algorithm::ChaCha20Poly1305,
        Algorithm::Serpent256Eax,
        Algorithm::TripleCascade,
    ];

    pub fn id(self) -> u8 {
        match self {
            Algorithm::Aes256Gcm => 1,
            Algorithm::XChaCha20Poly1305 => 2,
            Algorithm::Aes256GcmSiv => 3,
            Algorithm::Cascade => 4,
            Algorithm::ChaCha20Poly1305 => 5,
            Algorithm::Serpent256Eax => 6,
            Algorithm::TripleCascade => 7,
        }
    }

    pub fn from_id(id: u8) -> Result<Self> {
        match id {
            1 => Ok(Algorithm::Aes256Gcm),
            2 => Ok(Algorithm::XChaCha20Poly1305),
            3 => Ok(Algorithm::Aes256GcmSiv),
            4 => Ok(Algorithm::Cascade),
            5 => Ok(Algorithm::ChaCha20Poly1305),
            6 => Ok(Algorithm::Serpent256Eax),
            7 => Ok(Algorithm::TripleCascade),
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
            Algorithm::ChaCha20Poly1305 => "chacha20-poly1305",
            Algorithm::Serpent256Eax => "serpent-256-eax",
            Algorithm::TripleCascade => "triple-cascade",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Algorithm::Aes256Gcm => "AES-256-GCM",
            Algorithm::XChaCha20Poly1305 => "XChaCha20-Poly1305",
            Algorithm::Aes256GcmSiv => "AES-256-GCM-SIV",
            Algorithm::Cascade => "AES-256-GCM + XChaCha20-Poly1305 (cascade)",
            Algorithm::ChaCha20Poly1305 => "ChaCha20-Poly1305",
            Algorithm::Serpent256Eax => "Serpent-256-EAX",
            Algorithm::TripleCascade => {
                "AES-256-GCM + Serpent-256-EAX + XChaCha20-Poly1305 (triple cascade)"
            }
        }
    }

    /// Authentication overhead added to every chunk.
    pub fn tag_overhead(self) -> usize {
        match self {
            Algorithm::Cascade => 2 * TAG_LEN,
            Algorithm::TripleCascade => 3 * TAG_LEN,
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
            "chacha20-poly1305" | "chacha20poly1305" => Ok(Algorithm::ChaCha20Poly1305),
            "serpent-256-eax" | "serpent256eax" | "serpent-eax" | "serpent" => {
                Ok(Algorithm::Serpent256Eax)
            }
            "triple-cascade" | "cascade3" => Ok(Algorithm::TripleCascade),
            _ => {
                let names: Vec<_> = Algorithm::ALL.iter().map(|a| a.name()).collect();
                Err(Error::InvalidParameter(format!(
                    "unknown algorithm '{value}' (expected one of: {})",
                    names.join(", ")
                )))
            }
        }
    }
}

/// STREAM nonce: the first bytes of the prefix, the counter and the flag.
fn stream_nonce<const N: usize>(
    prefix: &[u8; NONCE_PREFIX_LEN],
    counter: u32,
    isLast: bool,
) -> [u8; N] {
    let prefixLen = N - 5;
    let mut nonce = [0u8; N];
    nonce[..prefixLen].copy_from_slice(&prefix[..prefixLen]);
    nonce[prefixLen..N - 1].copy_from_slice(&counter.to_be_bytes());
    nonce[N - 1] = u8::from(isLast);
    nonce
}

/// One keyed AEAD.
enum Layer {
    Aes256Gcm(Box<Aes256Gcm>),
    Aes256GcmSiv(Box<Aes256GcmSiv>),
    ChaCha(Box<ChaCha20Poly1305>),
    XChaCha(Box<XChaCha20Poly1305>),
    /// `Eax` keeps a copy of the raw key that it does not wipe, so it is
    /// built for each chunk from a key that is.
    Serpent256Eax(Zeroizing<[u8; 32]>),
}

/// Run one AEAD operation of a layer with the nonce size it needs.
macro_rules! with_layer {
    ($layer:expr, $method:ident, $prefix:expr, $counter:expr, $isLast:expr, $aad:expr, $buffer:expr) => {
        match $layer {
            Layer::Aes256Gcm(cipher) => {
                let nonce = stream_nonce::<12>($prefix, $counter, $isLast);
                cipher.$method(&nonce.into(), $aad, $buffer)
            }
            Layer::Aes256GcmSiv(cipher) => {
                let nonce = stream_nonce::<12>($prefix, $counter, $isLast);
                cipher.$method(&nonce.into(), $aad, $buffer)
            }
            Layer::ChaCha(cipher) => {
                let nonce = stream_nonce::<12>($prefix, $counter, $isLast);
                cipher.$method(&nonce.into(), $aad, $buffer)
            }
            Layer::XChaCha(cipher) => {
                let nonce = stream_nonce::<24>($prefix, $counter, $isLast);
                cipher.$method(&nonce.into(), $aad, $buffer)
            }
            Layer::Serpent256Eax(key) => {
                let nonce = stream_nonce::<16>($prefix, $counter, $isLast);
                let cipher = Eax::<Serpent256>::new((&**key).into());
                cipher.$method(&nonce.into(), $aad, $buffer)
            }
        }
    };
}

/// Keyed payload cipher for one file: one or more AEAD layers, in the order
/// they are applied when encrypting.
pub(crate) struct ChunkCipher {
    layers: Vec<Layer>,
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
        let derive = |name: &str| -> Zeroizing<[u8; 32]> {
            let label = format!("omerta/v1/payload/{name}");
            hkdf32(noncePrefix, fileKey, label.as_bytes())
        };
        let aesGcm =
            |name: &str| Layer::Aes256Gcm(Box::new(Aes256Gcm::new(&(*derive(name)).into())));
        let xchacha =
            |name: &str| Layer::XChaCha(Box::new(XChaCha20Poly1305::new(&(*derive(name)).into())));
        let layers = match algorithm {
            Algorithm::Aes256Gcm => vec![aesGcm("aes-256-gcm")],
            Algorithm::XChaCha20Poly1305 => vec![xchacha("xchacha20-poly1305")],
            Algorithm::Aes256GcmSiv => vec![Layer::Aes256GcmSiv(Box::new(Aes256GcmSiv::new(
                &(*derive("aes-256-gcm-siv")).into(),
            )))],
            Algorithm::ChaCha20Poly1305 => vec![Layer::ChaCha(Box::new(ChaCha20Poly1305::new(
                &(*derive("chacha20-poly1305")).into(),
            )))],
            Algorithm::Serpent256Eax => vec![Layer::Serpent256Eax(derive("serpent-256-eax"))],
            Algorithm::Cascade => vec![
                aesGcm("cascade/aes-256-gcm"),
                xchacha("cascade/xchacha20-poly1305"),
            ],
            Algorithm::TripleCascade => vec![
                aesGcm("triple-cascade/aes-256-gcm"),
                Layer::Serpent256Eax(derive("triple-cascade/serpent-256-eax")),
                xchacha("triple-cascade/xchacha20-poly1305"),
            ],
        };
        Self { layers }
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
        for layer in &self.layers {
            with_layer!(
                layer,
                encrypt_in_place,
                prefix,
                counter,
                isLast,
                aad,
                buffer
            )
            .map_err(|_| Error::InvalidParameter("AEAD encryption failed".into()))?;
        }
        Ok(())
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
        for layer in self.layers.iter().rev() {
            with_layer!(
                layer,
                decrypt_in_place,
                prefix,
                counter,
                isLast,
                aad,
                buffer
            )
            .map_err(|_| Error::AuthenticationFailed)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_and_names_roundtrip() {
        for algorithm in Algorithm::ALL {
            assert_eq!(Algorithm::from_id(algorithm.id()).unwrap(), algorithm);
            assert_eq!(algorithm.name().parse::<Algorithm>().unwrap(), algorithm);
        }
        assert!(Algorithm::from_id(0).is_err());
        assert!(Algorithm::from_id(8).is_err());
    }

    #[test]
    fn overhead_matches_the_layers() {
        for algorithm in Algorithm::ALL {
            let cipher = ChunkCipher::new(algorithm, &[1; 32], &[2; NONCE_PREFIX_LEN]);
            let mut buffer = b"chunk".to_vec();
            cipher
                .seal(&[2; NONCE_PREFIX_LEN], 0, true, b"aad", &mut buffer)
                .unwrap();
            assert_eq!(buffer.len(), 5 + algorithm.tag_overhead());
        }
    }
}
