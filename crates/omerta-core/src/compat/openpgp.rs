//! OpenPGP messages encrypted with a password, as `gpg --symmetric` does.
//!
//! They are written as SEIPD version 1 packets (CFB with a SHA-1
//! modification detection code), the ones every OpenPGP program can open.

use std::fmt;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::Path;

use getrandom::SysRng;
use getrandom::rand_core::UnwrapErr;
use pgp::composed::{DecryptionOptions, Esk, Message, MessageBuilder, TheRing};
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::types::{CompressionAlgorithm, Password, Seipdv1ReadMode, StringToKey};

use super::{CompatCipher, CompatInfo, FileFormat, copy_mapped};
use crate::error::{Error, Result};
use crate::fsops::IO_BUFFER;
use crate::progress::is_cancelled_io;
use crate::stream::from_io;

const ARMOR_MAGIC: &[u8] = b"-----BEGIN PGP MESSAGE-----";
/// Highest S2K cost of the format: 65 MiB of data hashed with SHA-256.
const S2K_COUNT: u8 = 0xFF;
/// Compressed layers accepted; one is normal.
const MAX_LAYERS: usize = 4;

/// True for the first bytes of an encrypted OpenPGP message. Binary messages
/// have no magic number: check the fields of their first packet.
pub(super) fn is_message_start(start: &[u8]) -> bool {
    if start.starts_with(ARMOR_MAGIC) {
        return true;
    }
    match *start {
        // Session key encrypted with a password: length, version, cipher, S2K.
        [0x8C | 0xC3, _, 4, 1..=13, 0 | 1 | 3 | 4, ..] => true,
        // The same with AEAD: version 5 (GnuPG) and version 6 (RFC 9580).
        [0x8C | 0xC3, _, 5, 1..=13, 1..=3, ..] => true,
        [0xC3, _, 6, _, 1..=13, 1..=3, ..] => true,
        // Session key encrypted with a public key.
        [0x84, _, 3, ..] | [0x85, _, _, 3, ..] => true,
        [0xC1, 0..=191, 3 | 6, ..] | [0xC1, 192..=223, _, 3 | 6, ..] => true,
        _ => false,
    }
}

/// Reader with the traits that the `pgp` crate asks for.
struct Source<R>(BufReader<R>);

impl<R> fmt::Debug for Source<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Source")
    }
}

impl<R: Read> Read for Source<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.0.read(buffer)
    }
}

impl<R: Read> BufRead for Source<R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        self.0.fill_buf()
    }

    fn consume(&mut self, amount: usize) {
        self.0.consume(amount);
    }
}

/// Cancellation or an error of the system, at any depth. The rest of the
/// errors come from the contents of the file.
fn outside_error(error: &(dyn std::error::Error + 'static)) -> Option<Error> {
    if let Some(e) = error.downcast_ref::<io::Error>() {
        if is_cancelled_io(e) {
            return Some(Error::Cancelled);
        }
        if let Some(code) = e.raw_os_error() {
            return Some(Error::Io(io::Error::from_raw_os_error(code)));
        }
        return e.get_ref().and_then(|inner| outside_error(inner));
    }
    error.source().and_then(outside_error)
}

fn from_read(error: io::Error) -> Error {
    outside_error(&error).unwrap_or(Error::AuthenticationFailed)
}

fn algorithm(cipher: CompatCipher) -> SymmetricKeyAlgorithm {
    match cipher {
        CompatCipher::Aes128 => SymmetricKeyAlgorithm::AES128,
        CompatCipher::Aes192 => SymmetricKeyAlgorithm::AES192,
        CompatCipher::Camellia256 => SymmetricKeyAlgorithm::Camellia256,
        CompatCipher::Twofish256 => SymmetricKeyAlgorithm::Twofish,
        _ => SymmetricKeyAlgorithm::AES256,
    }
}

/// Encrypt a stream as a binary OpenPGP message.
pub(crate) fn gpg_encrypt<R: Read, W: Write>(
    input: &mut R,
    mut output: W,
    password: &str,
    cipher: CompatCipher,
    compress: bool,
) -> Result<W> {
    let failed = |error: pgp::errors::Error| match error {
        pgp::errors::Error::IO { source, .. } => from_io(source),
        other => outside_error(&other).unwrap_or_else(|| {
            Error::InvalidParameter(format!("OpenPGP encryption failed: {other}"))
        }),
    };
    let mut rng = UnwrapErr(SysRng);
    let s2k = StringToKey::new_iterated(&mut rng, HashAlgorithm::Sha256, S2K_COUNT);
    let mut builder = MessageBuilder::from_reader("", input).seipd_v1(&mut rng, algorithm(cipher));
    if compress {
        builder.compression(CompressionAlgorithm::ZIP);
    }
    builder
        .encrypt_with_password(s2k, &Password::from(password))
        .map_err(failed)?;
    builder.to_writer(&mut rng, &mut output).map_err(failed)?;
    Ok(output)
}

fn open_message<'a, R: Read + Send + 'a>(input: R) -> Result<(Message<'a>, bool)> {
    let source = Source(BufReader::with_capacity(IO_BUFFER, input));
    let (message, _) = Message::from_reader(source).map_err(|error| {
        outside_error(&error).unwrap_or(Error::MalformedHeader("invalid OpenPGP message"))
    })?;
    let Message::Encrypted { esk, .. } = &message else {
        return Err(Error::InvalidParameter(
            "this OpenPGP file is not encrypted".into(),
        ));
    };
    let hasPassword = esk
        .iter()
        .any(|key| matches!(key, Esk::SymKeyEncryptedSessionKey(_)));
    Ok((message, hasPassword))
}

/// Decrypt an OpenPGP message, armored or not. The contents are only
/// authenticated when this returns: until then the output is not trusted.
pub(crate) fn gpg_decrypt<R: Read + Send, W: Write>(
    input: R,
    output: &mut W,
    password: &str,
    warnings: &mut Vec<String>,
) -> Result<u64> {
    let (message, hasPassword) = open_message(input)?;
    if !hasPassword {
        return Err(Error::InvalidParameter(
            "this OpenPGP file is encrypted to public keys; only passwords are supported".into(),
        ));
    }
    let password = Password::from(password);
    let ring = TheRing {
        message_password: vec![&password],
        // GnuPG writes its own AEAD packets; files of any size are read as a
        // stream. Messages without integrity protection stay refused.
        decrypt_options: DecryptionOptions::new()
            .enable_gnupg_aead()
            .set_seipdv1_read_mode(Seipdv1ReadMode::Streaming),
        ..TheRing::default()
    };
    // The first bytes are garbage with a wrong password.
    let wrongKey =
        |error: pgp::errors::Error| outside_error(&error).unwrap_or(Error::NoMatchingKey);
    let (mut message, _) = message.decrypt_the_ring(ring, true).map_err(wrongKey)?;
    for _ in 0..MAX_LAYERS {
        if !message.is_compressed() {
            break;
        }
        message = message.decompress().map_err(wrongKey)?;
    }
    if message.is_signed() {
        warnings.push("the OpenPGP signature inside the file was not checked".into());
    } else if !message.is_literal() {
        return Err(Error::InvalidParameter(
            "unsupported contents in the OpenPGP file".into(),
        ));
    }
    copy_mapped(&mut message, output, from_read, |_| Ok(()))
}

pub(super) fn inspect(path: &Path) -> Result<CompatInfo> {
    let file = File::open(path).map_err(|e| Error::io_path(path, e))?;
    let (message, hasPassword) = open_message(file)?;
    let cipher = match &message {
        Message::Encrypted { esk, .. } => esk.iter().find_map(|key| match key {
            Esk::SymKeyEncryptedSessionKey(key) => key.sym_algorithm(),
            _ => None,
        }),
        _ => None,
    };
    let algorithm = match cipher {
        Some(SymmetricKeyAlgorithm::AES128) => "AES-128".into(),
        Some(SymmetricKeyAlgorithm::AES192) => "AES-192".into(),
        Some(SymmetricKeyAlgorithm::AES256) => "AES-256".into(),
        Some(SymmetricKeyAlgorithm::Camellia256) => "Camellia-256".into(),
        Some(SymmetricKeyAlgorithm::Twofish) => "Twofish-256".into(),
        Some(other) => format!("{other:?}"),
        None => "only visible with the key".into(),
    };
    Ok(CompatInfo {
        format: FileFormat::Gpg,
        algorithm,
        key: if hasPassword {
            "password (OpenPGP S2K)"
        } else {
            "OpenPGP public keys"
        },
        entries: Vec::new(),
    })
}
