//! Binary header of an `.omerta` file. See `docs/FORMAT.md`.
//!
//! All integers are little-endian. The parser is strict: every length is
//! bounds-checked, unknown ids and flags are rejected and the declared body
//! length must be consumed exactly.

use std::io::Read;

use sha2::{Digest, Sha256};

use crate::algorithm::{Algorithm, NONCE_PREFIX_LEN};
use crate::error::{Error, Result};
use crate::kdf::KdfParams;
use crate::util::Cursor;

pub const MAGIC: &[u8; 6] = b"OMERTA";
pub const FORMAT_VERSION: u16 = 1;
/// magic (6) + version (2) + body length (4)
pub const PREAMBLE_LEN: usize = 12;
pub const MAX_BODY_LEN: u32 = 1024 * 1024;
pub const MAX_SLOTS: usize = 64;
pub const MIN_CHUNK_LOG2: u8 = 12;
pub const MAX_CHUNK_LOG2: u8 = 24;
pub const DEFAULT_CHUNK_LOG2: u8 = 20;

pub const SALT_LEN: usize = 32;
pub const WRAP_NONCE_LEN: usize = 24;
/// 32-byte file key + 16-byte Poly1305 tag.
pub const WRAPPED_KEY_LEN: usize = 48;
pub const X25519_LEN: usize = 32;
pub const ED25519_PUBLIC_LEN: usize = 32;
pub const SIGNATURE_LEN: usize = 64;
pub const MLKEM768_CIPHERTEXT_LEN: usize = 1088;

pub const SLOT_PASSWORD: u8 = 1;
pub const SLOT_X25519: u8 = 2;
pub const SLOT_X25519_MLKEM768: u8 = 3;

pub const FLAG_SIGNED: u8 = 0x01;
const KNOWN_FLAGS: u8 = FLAG_SIGNED;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PayloadKind {
    /// A single file.
    File,
    /// A folder packed as a tar archive (optionally zstd-compressed).
    TarContainer,
}

impl PayloadKind {
    fn id(self) -> u8 {
        match self {
            PayloadKind::File => 1,
            PayloadKind::TarContainer => 2,
        }
    }

    fn from_id(id: u8) -> Result<Self> {
        match id {
            1 => Ok(PayloadKind::File),
            2 => Ok(PayloadKind::TarContainer),
            _ => Err(Error::MalformedHeader("unknown payload kind")),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            PayloadKind::File => "file",
            PayloadKind::TarContainer => "folder container (tar)",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Compression {
    None,
    Zstd,
}

impl Compression {
    fn id(self) -> u8 {
        match self {
            Compression::None => 0,
            Compression::Zstd => 1,
        }
    }

    fn from_id(id: u8) -> Result<Self> {
        match id {
            0 => Ok(Compression::None),
            1 => Ok(Compression::Zstd),
            _ => Err(Error::MalformedHeader("unknown compression id")),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Compression::None => "none",
            Compression::Zstd => "zstd",
        }
    }
}

/// One way of recovering the file key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Slot {
    Password {
        kdf: KdfParams,
        salt: [u8; SALT_LEN],
        usesKeyfiles: bool,
        wrapNonce: [u8; WRAP_NONCE_LEN],
        wrappedKey: [u8; WRAPPED_KEY_LEN],
    },
    X25519 {
        ephemeralPublic: [u8; X25519_LEN],
        wrapNonce: [u8; WRAP_NONCE_LEN],
        wrappedKey: [u8; WRAPPED_KEY_LEN],
    },
    X25519MlKem768 {
        ephemeralPublic: [u8; X25519_LEN],
        mlkemCiphertext: Box<[u8; MLKEM768_CIPHERTEXT_LEN]>,
        wrapNonce: [u8; WRAP_NONCE_LEN],
        wrappedKey: [u8; WRAPPED_KEY_LEN],
    },
}

impl Slot {
    pub fn type_id(&self) -> u8 {
        match self {
            Slot::Password { .. } => SLOT_PASSWORD,
            Slot::X25519 { .. } => SLOT_X25519,
            Slot::X25519MlKem768 { .. } => SLOT_X25519_MLKEM768,
        }
    }

    pub fn describe(&self) -> String {
        match self {
            Slot::Password {
                kdf, usesKeyfiles, ..
            } => {
                if *usesKeyfiles {
                    format!("password + keyfiles, {}", kdf.describe())
                } else {
                    format!("password, {}", kdf.describe())
                }
            }
            Slot::X25519 { .. } => "recipient (X25519)".to_string(),
            Slot::X25519MlKem768 { .. } => "recipient (X25519 + ML-KEM-768 hybrid)".to_string(),
        }
    }

    /// Slot body bytes that precede the wrap nonce. They are bound to the
    /// wrapped key as associated data.
    pub(crate) fn wrap_aad(&self) -> Vec<u8> {
        let mut aad = Vec::with_capacity(1200);
        aad.extend_from_slice(b"omerta/v1/wrap");
        aad.push(self.type_id());
        self.encode_params(&mut aad);
        aad
    }

    fn encode_params(&self, out: &mut Vec<u8>) {
        match self {
            Slot::Password {
                kdf,
                salt,
                usesKeyfiles,
                ..
            } => {
                kdf.encode(out);
                out.extend_from_slice(salt);
                out.push(u8::from(*usesKeyfiles));
            }
            Slot::X25519 {
                ephemeralPublic, ..
            } => out.extend_from_slice(ephemeralPublic),
            Slot::X25519MlKem768 {
                ephemeralPublic,
                mlkemCiphertext,
                ..
            } => {
                out.extend_from_slice(ephemeralPublic);
                out.extend_from_slice(&mlkemCiphertext[..]);
            }
        }
    }

    fn wrap_parts(&self) -> (&[u8; WRAP_NONCE_LEN], &[u8; WRAPPED_KEY_LEN]) {
        match self {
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
        }
    }

    fn encode(&self, out: &mut Vec<u8>) {
        let mut body = Vec::with_capacity(1200);
        self.encode_params(&mut body);
        let (wrapNonce, wrappedKey) = self.wrap_parts();
        body.extend_from_slice(wrapNonce);
        body.extend_from_slice(wrappedKey);
        out.push(self.type_id());
        let bodyLen = u16::try_from(body.len()).expect("slot bodies are small");
        out.extend_from_slice(&bodyLen.to_le_bytes());
        out.extend_from_slice(&body);
    }

    fn decode(cursor: &mut Cursor<'_>) -> Result<Self> {
        let slotType = cursor.u8()?;
        let bodyLen = usize::from(cursor.u16()?);
        let mut body = Cursor::new(cursor.take(bodyLen)?);
        let slot = match slotType {
            SLOT_PASSWORD => {
                let kdf = KdfParams::decode(&mut body)?;
                let salt = body.array()?;
                let usesKeyfiles = match body.u8()? {
                    0 => false,
                    1 => true,
                    _ => return Err(Error::MalformedHeader("bad keyfile flag")),
                };
                Slot::Password {
                    kdf,
                    salt,
                    usesKeyfiles,
                    wrapNonce: body.array()?,
                    wrappedKey: body.array()?,
                }
            }
            SLOT_X25519 => Slot::X25519 {
                ephemeralPublic: body.array()?,
                wrapNonce: body.array()?,
                wrappedKey: body.array()?,
            },
            SLOT_X25519_MLKEM768 => Slot::X25519MlKem768 {
                ephemeralPublic: body.array()?,
                mlkemCiphertext: Box::new(body.array()?),
                wrapNonce: body.array()?,
                wrappedKey: body.array()?,
            },
            _ => return Err(Error::MalformedHeader("unknown slot type")),
        };
        if !body.is_empty() {
            return Err(Error::MalformedHeader("trailing bytes in slot"));
        }
        Ok(slot)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub algorithm: Algorithm,
    pub payloadKind: PayloadKind,
    pub compression: Compression,
    pub chunkSizeLog2: u8,
    pub noncePrefix: [u8; NONCE_PREFIX_LEN],
    pub slots: Vec<Slot>,
    /// Ed25519 public key of the signer, if the file is signed.
    pub signerPublicKey: Option<[u8; ED25519_PUBLIC_LEN]>,
}

impl Header {
    pub fn chunk_size(&self) -> usize {
        1usize << self.chunkSizeLog2
    }

    pub fn is_signed(&self) -> bool {
        self.signerPublicKey.is_some()
    }

    fn validate(&self) -> Result<()> {
        if !(MIN_CHUNK_LOG2..=MAX_CHUNK_LOG2).contains(&self.chunkSizeLog2) {
            return Err(Error::MalformedHeader("chunk size out of range"));
        }
        if self.slots.is_empty() || self.slots.len() > MAX_SLOTS {
            return Err(Error::MalformedHeader("bad number of key slots"));
        }
        if self.payloadKind == PayloadKind::File && self.compression != Compression::None {
            return Err(Error::MalformedHeader(
                "compression is only valid for containers",
            ));
        }
        Ok(())
    }

    /// Serialize the full header (preamble included).
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()
            .map_err(|_| Error::InvalidParameter("invalid header".into()))?;
        let mut body = Vec::with_capacity(256);
        body.push(self.algorithm.id());
        body.push(self.payloadKind.id());
        body.push(self.compression.id());
        body.push(if self.is_signed() { FLAG_SIGNED } else { 0 });
        body.push(self.chunkSizeLog2);
        body.extend_from_slice(&self.noncePrefix);
        body.push(u8::try_from(self.slots.len()).expect("validated slot count"));
        for slot in &self.slots {
            slot.encode(&mut body);
        }
        if let Some(signer) = &self.signerPublicKey {
            body.extend_from_slice(signer);
        }
        let bodyLen = u32::try_from(body.len())
            .ok()
            .filter(|len| *len <= MAX_BODY_LEN)
            .ok_or_else(|| Error::InvalidParameter("header too large".into()))?;
        let mut out = Vec::with_capacity(PREAMBLE_LEN + body.len());
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
        out.extend_from_slice(&bodyLen.to_le_bytes());
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Parse the preamble and return the body length still to be read.
    pub fn parse_preamble(preamble: &[u8; PREAMBLE_LEN]) -> Result<usize> {
        if &preamble[..6] != MAGIC {
            return Err(Error::BadMagic);
        }
        let version = u16::from_le_bytes([preamble[6], preamble[7]]);
        if version != FORMAT_VERSION {
            return Err(Error::UnsupportedVersion(version));
        }
        let bodyLen = u32::from_le_bytes([preamble[8], preamble[9], preamble[10], preamble[11]]);
        if bodyLen == 0 || bodyLen > MAX_BODY_LEN {
            return Err(Error::MalformedHeader("header length out of range"));
        }
        Ok(bodyLen as usize)
    }

    /// Parse a complete header from the start of `data`. Returns the header
    /// and the number of bytes it occupies. This is the fuzzing entry point.
    pub fn parse(data: &[u8]) -> Result<(Header, usize)> {
        let preamble: &[u8; PREAMBLE_LEN] = data
            .get(..PREAMBLE_LEN)
            .and_then(|p| p.try_into().ok())
            .ok_or(Error::Truncated)?;
        let bodyLen = Self::parse_preamble(preamble)?;
        let body = data
            .get(PREAMBLE_LEN..PREAMBLE_LEN + bodyLen)
            .ok_or(Error::Truncated)?;
        let header = Self::parse_body(body)?;
        Ok((header, PREAMBLE_LEN + bodyLen))
    }

    fn parse_body(body: &[u8]) -> Result<Header> {
        let mut cursor = Cursor::new(body);
        let algorithm = Algorithm::from_id(cursor.u8()?)?;
        let payloadKind = PayloadKind::from_id(cursor.u8()?)?;
        let compression = Compression::from_id(cursor.u8()?)?;
        let flags = cursor.u8()?;
        if flags & !KNOWN_FLAGS != 0 {
            return Err(Error::MalformedHeader("unknown flags"));
        }
        let chunkSizeLog2 = cursor.u8()?;
        let noncePrefix = cursor.array()?;
        let slotCount = usize::from(cursor.u8()?);
        if slotCount == 0 || slotCount > MAX_SLOTS {
            return Err(Error::MalformedHeader("bad number of key slots"));
        }
        let mut slots = Vec::with_capacity(slotCount);
        for _ in 0..slotCount {
            slots.push(Slot::decode(&mut cursor)?);
        }
        let signerPublicKey = if flags & FLAG_SIGNED != 0 {
            Some(cursor.array()?)
        } else {
            None
        };
        if !cursor.is_empty() {
            return Err(Error::MalformedHeader("trailing bytes in header"));
        }
        let header = Header {
            algorithm,
            payloadKind,
            compression,
            chunkSizeLog2,
            noncePrefix,
            slots,
            signerPublicKey,
        };
        header.validate()?;
        Ok(header)
    }

    /// Read and parse a header from a stream. Returns the header and its raw
    /// bytes (needed as associated data and for signatures).
    pub fn read_from<R: Read>(reader: &mut R) -> Result<(Header, Vec<u8>)> {
        let mut preamble = [0u8; PREAMBLE_LEN];
        read_exact_or_truncated(reader, &mut preamble).map_err(|e| match e {
            Error::Truncated => Error::BadMagic,
            other => other,
        })?;
        let bodyLen = Self::parse_preamble(&preamble)?;
        let mut raw = vec![0u8; PREAMBLE_LEN + bodyLen];
        raw[..PREAMBLE_LEN].copy_from_slice(&preamble);
        read_exact_or_truncated(reader, &mut raw[PREAMBLE_LEN..])?;
        let header = Self::parse_body(&raw[PREAMBLE_LEN..])?;
        Ok((header, raw))
    }
}

/// SHA-256 of the raw header: the associated data of every payload chunk.
pub(crate) fn header_digest(rawHeader: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"omerta/v1/header");
    hasher.update(rawHeader);
    let mut out = [0u8; 32];
    out.copy_from_slice(&hasher.finalize());
    out
}

pub(crate) fn read_exact_or_truncated<R: Read>(reader: &mut R, buffer: &mut [u8]) -> Result<()> {
    reader.read_exact(buffer).map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            Error::Truncated
        } else {
            Error::Io(e)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Header {
        Header {
            algorithm: Algorithm::Cascade,
            payloadKind: PayloadKind::TarContainer,
            compression: Compression::Zstd,
            chunkSizeLog2: 16,
            noncePrefix: [7u8; NONCE_PREFIX_LEN],
            slots: vec![
                Slot::Password {
                    kdf: KdfParams::insecure_for_tests(),
                    salt: [1u8; SALT_LEN],
                    usesKeyfiles: true,
                    wrapNonce: [2u8; WRAP_NONCE_LEN],
                    wrappedKey: [3u8; WRAPPED_KEY_LEN],
                },
                Slot::X25519MlKem768 {
                    ephemeralPublic: [4u8; X25519_LEN],
                    mlkemCiphertext: Box::new([5u8; MLKEM768_CIPHERTEXT_LEN]),
                    wrapNonce: [6u8; WRAP_NONCE_LEN],
                    wrappedKey: [8u8; WRAPPED_KEY_LEN],
                },
            ],
            signerPublicKey: Some([9u8; ED25519_PUBLIC_LEN]),
        }
    }

    #[test]
    fn roundtrip() {
        let header = sample();
        let raw = header.encode().unwrap();
        let (parsed, used) = Header::parse(&raw).unwrap();
        assert_eq!(used, raw.len());
        assert_eq!(parsed, header);
        let (streamed, rawAgain) = Header::read_from(&mut &raw[..]).unwrap();
        assert_eq!(streamed, header);
        assert_eq!(rawAgain, raw);
    }

    #[test]
    fn rejects_every_truncation() {
        let raw = sample().encode().unwrap();
        for len in 0..raw.len() {
            assert!(Header::parse(&raw[..len]).is_err(), "accepted {len} bytes");
        }
    }

    #[test]
    fn rejects_bad_magic_version_and_flags() {
        let raw = sample().encode().unwrap();
        let mut bad = raw.clone();
        bad[0] = b'X';
        assert!(matches!(Header::parse(&bad), Err(Error::BadMagic)));
        let mut bad = raw.clone();
        bad[6] = 2;
        assert!(matches!(
            Header::parse(&bad),
            Err(Error::UnsupportedVersion(2))
        ));
        let mut bad = raw.clone();
        bad[PREAMBLE_LEN + 3] |= 0x80;
        assert!(Header::parse(&bad).is_err());
        let mut bad = raw;
        bad[PREAMBLE_LEN] = 99;
        assert!(Header::parse(&bad).is_err());
    }

    #[test]
    fn random_garbage_never_panics() {
        // Cheap deterministic stand-in for the cargo-fuzz target.
        let mut state: u64 = 0x9e3779b97f4a7c15;
        let base = sample().encode().unwrap();
        for round in 0..20_000 {
            let mut data = base.clone();
            for _ in 0..(1 + round % 8) {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                let index = (state as usize) % data.len();
                data[index] = (state >> 32) as u8;
            }
            if round % 5 == 0 {
                data.truncate((state as usize) % data.len());
            }
            let _ = Header::parse(&data);
        }
    }
}
