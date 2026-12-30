//! Standard file formats that other programs can open.
//!
//! An algorithm alone does not make files interchangeable: both programs
//! must also agree on the container, the key derivation and the nonces.
//! `.omerta` is only understood by Omerta, so four widely supported
//! password-based formats are offered next to it:
//!
//! - **age** (age-encryption.org/v1): ChaCha20-Poly1305 + scrypt, one file
//!   per output. Opened by age, rage and compatible apps.
//! - **ZIP with AES** (WinZip AE-2): files and folders. Opened by 7-Zip,
//!   WinRAR, WinZip, Keka and others.
//! - **7z with AES-256**: files and folders, with hidden names. Opened by
//!   7-Zip, WinRAR, Keka and others. It has checksums, not authentication.
//! - **OpenPGP** (RFC 9580, password only): one file per output. Opened by
//!   GnuPG, Kleopatra and others.
//!
//! They are implemented by existing crates (`age`, `zip`, `sevenz-rust2`,
//! `pgp`).

mod openpgp;
mod sevenz;

use std::ffi::OsStr;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::UNIX_EPOCH;

use age::armor::ArmoredReader;
use age::secrecy::SecretString;
use age::{DecryptError, scrypt};
use zeroize::Zeroizing;
use zip::result::ZipError;
use zip::write::FullFileOptions;
use zip::{AesMode, CompressionMethod, ZipArchive, ZipWriter};

use crate::FILE_EXTENSION;
use crate::error::{Error, Result};
use crate::fsops::{IO_BUFFER, WalkEntry, safe_relative_path, tar_path};
use crate::progress::Tracker;
use crate::stream::from_io;

pub(crate) use openpgp::{gpg_decrypt, gpg_encrypt};
pub(crate) use sevenz::{EncryptedSevenZ, sevenz_encrypt};

/// scrypt cost of the age files we write, N = 2^18: the default of the
/// reference implementation.
const AGE_WORK_FACTOR: u8 = 18;
/// Highest cost accepted when reading (4 GiB of memory), as in `age`.
const AGE_MAX_WORK_FACTOR: u8 = 22;

const AGE_MAGIC: &[u8] = b"age-encryption.org/v1";
const AGE_ARMOR_MAGIC: &[u8] = b"-----BEGIN AGE ENCRYPTED FILE-----";
/// Bytes needed by [`FileFormat::detect`].
pub(crate) const MAGIC_LEN: usize = AGE_ARMOR_MAGIC.len();

/// ZIP needs 64-bit sizes from 4 GiB on; the margin covers the growth of
/// incompressible data.
const ZIP64_THRESHOLD: u64 = 0xF000_0000;
/// Smaller than `IO_BUFFER`: it is refilled for every archive entry.
const ZIP_READ_BUFFER: usize = 32 * 1024;

/// Container format of an encrypted file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum FileFormat {
    /// Omerta's own format, with every feature.
    #[default]
    Omerta,
    /// age v1 with a passphrase.
    Age,
    /// ZIP with WinZip AES encryption.
    Zip,
    /// 7z with AES-256, including the list of files.
    SevenZ,
    /// OpenPGP message with a password.
    Gpg,
}

impl FileFormat {
    pub const ALL: [FileFormat; 5] = [
        FileFormat::Omerta,
        FileFormat::Age,
        FileFormat::Zip,
        FileFormat::SevenZ,
        FileFormat::Gpg,
    ];

    /// Short machine name, used by the CLI and the GUI.
    pub fn name(self) -> &'static str {
        self.extension()
    }

    /// File extension, without the dot.
    pub fn extension(self) -> &'static str {
        match self {
            FileFormat::Omerta => FILE_EXTENSION,
            FileFormat::Age => "age",
            FileFormat::Zip => "zip",
            FileFormat::SevenZ => "7z",
            FileFormat::Gpg => "gpg",
        }
    }

    /// Every extension used for the format, starting with ours.
    pub(crate) fn extensions(self) -> &'static [&'static str] {
        match self {
            FileFormat::Omerta => &[FILE_EXTENSION],
            FileFormat::Age => &["age"],
            FileFormat::Zip => &["zip"],
            FileFormat::SevenZ => &["7z"],
            FileFormat::Gpg => &["gpg", "pgp", "asc"],
        }
    }

    /// The format whose usual extension `path` has.
    pub(crate) fn from_extension(path: &Path) -> Option<Self> {
        let extension = path.extension()?;
        FileFormat::ALL.into_iter().find(|format| {
            format
                .extensions()
                .iter()
                .any(|known| extension.eq_ignore_ascii_case(known))
        })
    }

    /// Ciphers that can be chosen in the formats of other programs, the
    /// default first. Empty for `.omerta`, which uses [`crate::Algorithm`].
    pub fn ciphers(self) -> &'static [CompatCipher] {
        use CompatCipher::*;
        match self {
            FileFormat::Omerta => &[],
            FileFormat::Age => &[ChaCha20Poly1305],
            FileFormat::Zip => &[Aes256, Aes192, Aes128],
            FileFormat::SevenZ => &[Aes256],
            FileFormat::Gpg => &[Aes256, Aes192, Aes128, Camellia256, Twofish256],
        }
    }

    /// True if the format can hold a whole folder in one file.
    pub fn holds_folders(self) -> bool {
        !matches!(self, FileFormat::Age | FileFormat::Gpg)
    }

    /// False if the format only has checksums: they detect accidental
    /// damage, but not someone who alters the file on purpose.
    pub fn is_authenticated(self) -> bool {
        self != FileFormat::SevenZ
    }

    pub fn display_name(self) -> &'static str {
        match self {
            FileFormat::Omerta => "Omerta v1",
            FileFormat::Age => "age v1",
            FileFormat::Zip => "ZIP (WinZip AES)",
            FileFormat::SevenZ => "7z",
            FileFormat::Gpg => "OpenPGP",
        }
    }

    /// Recognize a file by its first bytes.
    pub(crate) fn detect(start: &[u8]) -> Option<Self> {
        if start.starts_with(crate::format::MAGIC) {
            Some(FileFormat::Omerta)
        } else if start.starts_with(AGE_MAGIC) || start.starts_with(AGE_ARMOR_MAGIC) {
            Some(FileFormat::Age)
        } else if start.starts_with(b"PK\x03\x04") || start.starts_with(b"PK\x05\x06") {
            Some(FileFormat::Zip)
        } else if start.starts_with(sevenz::MAGIC) {
            Some(FileFormat::SevenZ)
        } else if openpgp::is_message_start(start) {
            Some(FileFormat::Gpg)
        } else {
            None
        }
    }
}

impl fmt::Display for FileFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for FileFormat {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        FileFormat::ALL
            .into_iter()
            .find(|format| format.name().eq_ignore_ascii_case(value.trim()))
            .ok_or_else(|| {
                Error::InvalidParameter(format!(
                    "unknown format '{value}' (expected one of: omerta, age, zip, 7z, gpg)"
                ))
            })
    }
}

/// Cipher of the formats of other programs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CompatCipher {
    Aes256,
    Aes192,
    Aes128,
    Camellia256,
    Twofish256,
    ChaCha20Poly1305,
}

impl CompatCipher {
    /// Short machine name, used by the CLI and the GUI.
    pub fn name(self) -> &'static str {
        match self {
            CompatCipher::Aes256 => "aes-256",
            CompatCipher::Aes192 => "aes-192",
            CompatCipher::Aes128 => "aes-128",
            CompatCipher::Camellia256 => "camellia-256",
            CompatCipher::Twofish256 => "twofish-256",
            CompatCipher::ChaCha20Poly1305 => "chacha20-poly1305",
        }
    }

    /// Parse a cipher name, which must be available in `format`.
    pub fn parse_for(format: FileFormat, value: &str) -> Result<Self> {
        let ciphers = format.ciphers();
        ciphers
            .iter()
            .copied()
            .find(|cipher| cipher.name().eq_ignore_ascii_case(value.trim()))
            .ok_or_else(|| {
                let names: Vec<_> = ciphers.iter().map(|cipher| cipher.name()).collect();
                Error::InvalidParameter(format!(
                    "the {format} format does not support the algorithm '{value}' \
                     (expected one of: {})",
                    names.join(", ")
                ))
            })
    }
}

/// Recognize the format of a file by its contents, not its name.
pub fn detect_format(path: &Path) -> Result<Option<FileFormat>> {
    let file = File::open(path).map_err(|e| Error::io_path(path, e))?;
    let mut start = Vec::with_capacity(MAGIC_LEN);
    file.take(MAGIC_LEN as u64)
        .read_to_end(&mut start)
        .map_err(|e| Error::io_path(path, e))?;
    Ok(FileFormat::detect(&start))
}

/// What can be told about a file of another program without its password.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompatInfo {
    pub format: FileFormat,
    pub algorithm: String,
    /// How the file is locked.
    pub key: &'static str,
    /// Names inside an archive, if they are not encrypted.
    pub entries: Vec<String>,
}

/// Describe an encrypted age, ZIP, 7z or OpenPGP file; `None` for any other file.
pub fn inspect_compat(path: &Path) -> Result<Option<CompatInfo>> {
    match detect_format(path)? {
        Some(FileFormat::Age) => {
            let file = File::open(path).map_err(|e| Error::io_path(path, e))?;
            let decryptor = age::Decryptor::new(ArmoredReader::new(file)).map_err(from_age)?;
            Ok(Some(CompatInfo {
                format: FileFormat::Age,
                algorithm: "ChaCha20-Poly1305".into(),
                key: if decryptor.is_scrypt() {
                    "password (scrypt)"
                } else {
                    "age public keys"
                },
                entries: Vec::new(),
            }))
        }
        Some(FileFormat::Zip) => {
            let mut archive = open_zip(path)?;
            let Some(mode) = zip_aes_mode(&mut archive)? else {
                return Ok(None);
            };
            let entries = archive
                .file_names_raw()
                .map(|name| String::from_utf8_lossy(name).into_owned())
                .collect();
            Ok(Some(CompatInfo {
                format: FileFormat::Zip,
                algorithm: match mode {
                    AesMode::Aes128 => "AES-128 (CTR + HMAC-SHA1)",
                    AesMode::Aes192 => "AES-192 (CTR + HMAC-SHA1)",
                    AesMode::Aes256 => "AES-256 (CTR + HMAC-SHA1)",
                }
                .into(),
                key: "password (PBKDF2-HMAC-SHA1, 1000 iterations)",
                entries,
            }))
        }
        Some(FileFormat::SevenZ) => sevenz::inspect(path),
        Some(FileFormat::Gpg) => openpgp::inspect(path).map(Some),
        _ => Ok(None),
    }
}

/// True for encrypted files of other programs with their usual extension.
/// Used when walking folders, where ordinary archives must be left alone.
pub(crate) fn is_compat_file(path: &Path) -> bool {
    match FileFormat::from_extension(path) {
        Some(FileFormat::Zip) => open_zip(path)
            .and_then(|mut archive| zip_aes_mode(&mut archive))
            .is_ok_and(|mode| mode.is_some()),
        Some(FileFormat::SevenZ) => sevenz::is_encrypted(path),
        Some(FileFormat::Omerta) | None => false,
        Some(format) => detect_format(path).is_ok_and(|found| found == Some(format)),
    }
}

// ------------------------------------------------------------------ errors

/// Errors raised while reading encrypted data: the crates report failed
/// authentication as `InvalidData`.
fn from_read(error: io::Error) -> Error {
    match error.kind() {
        io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput => Error::AuthenticationFailed,
        io::ErrorKind::UnexpectedEof => Error::Truncated,
        _ => from_io(error),
    }
}

fn from_age(error: DecryptError) -> Error {
    match error {
        DecryptError::Io(e) => from_read(e),
        DecryptError::InvalidHeader | DecryptError::UnknownFormat => {
            Error::MalformedHeader("invalid or unsupported age header")
        }
        DecryptError::InvalidMac => Error::AuthenticationFailed,
        DecryptError::ExcessiveWork { required, .. } => Error::InvalidParameter(format!(
            "the scrypt cost of this age file is too high (2^{required})"
        )),
        _ => Error::NoMatchingKey,
    }
}

fn from_zip(error: ZipError) -> Error {
    match error {
        ZipError::Io(e) => from_read(e),
        ZipError::InvalidPassword => Error::NoMatchingKey,
        ZipError::InvalidArchive(_) => Error::MalformedHeader("invalid ZIP archive"),
        other => Error::InvalidParameter(other.to_string()),
    }
}

/// Errors raised while writing an archive are never authentication errors.
fn from_zip_write(error: ZipError) -> Error {
    match error {
        ZipError::Io(e) => from_io(e),
        other => Error::InvalidParameter(other.to_string()),
    }
}

/// Copy keeping read (possibly authentication) and write errors apart.
/// `onRead` gets the size of every block.
fn copy_plain(
    reader: &mut impl Read,
    writer: &mut impl Write,
    onRead: impl FnMut(usize) -> io::Result<()>,
) -> Result<u64> {
    copy_mapped(reader, writer, from_read, onRead)
}

/// [`copy_plain`] for readers that report failed decryption in another way.
fn copy_mapped(
    reader: &mut (impl Read + ?Sized),
    writer: &mut (impl Write + ?Sized),
    fromRead: impl Fn(io::Error) -> Error,
    mut onRead: impl FnMut(usize) -> io::Result<()>,
) -> Result<u64> {
    let mut buffer = Zeroizing::new(vec![0u8; IO_BUFFER]);
    let mut copied = 0u64;
    loop {
        let count = match reader.read(&mut buffer) {
            Ok(0) => return Ok(copied),
            Ok(count) => count,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(fromRead(e)),
        };
        writer.write_all(&buffer[..count]).map_err(from_io)?;
        copied += count as u64;
        onRead(count).map_err(from_io)?;
    }
}

// --------------------------------------------------------------------- age

/// age runs scrypt once per file, with 256 MiB or more: one at a time, so
/// that a parallel batch does not exhaust the memory.
fn scrypt_turn() -> MutexGuard<'static, ()> {
    static TURN: Mutex<()> = Mutex::new(());
    TURN.lock().unwrap_or_else(PoisonError::into_inner)
}

fn secret(password: &str) -> SecretString {
    SecretString::from(password.to_string())
}

/// Encrypt a stream as an age file.
pub(crate) fn age_encrypt<R: Read, W: Write>(
    input: &mut R,
    output: W,
    password: &str,
) -> Result<W> {
    let mut recipient = scrypt::Recipient::new(secret(password));
    recipient.set_work_factor(AGE_WORK_FACTOR);
    let encryptor = {
        let _turn = scrypt_turn();
        age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))
            .map_err(|e| Error::InvalidParameter(format!("age encryption failed: {e}")))?
    };
    let mut writer = encryptor.wrap_output(output).map_err(from_io)?;
    io::copy(input, &mut writer).map_err(from_io)?;
    writer.finish().map_err(from_io)
}

/// Decrypt an age file, armored or not. Every chunk is authenticated before
/// it is written, but the end of the file only when this returns.
pub(crate) fn age_decrypt<R: Read, W: Write>(
    input: R,
    output: &mut W,
    password: &str,
) -> Result<u64> {
    let decryptor = age::Decryptor::new(ArmoredReader::new(input)).map_err(from_age)?;
    if !decryptor.is_scrypt() {
        return Err(Error::InvalidParameter(
            "this age file is encrypted to age public keys; only passwords are supported".into(),
        ));
    }
    let mut identity = scrypt::Identity::new(secret(password));
    identity.set_max_work_factor(AGE_MAX_WORK_FACTOR);
    let mut reader = {
        let _turn = scrypt_turn();
        decryptor
            .decrypt(std::iter::once(&identity as &dyn age::Identity))
            .map_err(from_age)?
    };
    copy_plain(&mut reader, output, |_| Ok(()))
}

// --------------------------------------------------------------------- zip

type ZipFileArchive = ZipArchive<BufReader<File>>;

fn open_zip(path: &Path) -> Result<ZipFileArchive> {
    let file = File::open(path).map_err(|e| Error::io_path(path, e))?;
    ZipArchive::new(BufReader::with_capacity(ZIP_READ_BUFFER, file)).map_err(from_zip)
}

fn aes_mode(archive: &mut ZipFileArchive, index: usize) -> Result<Option<AesMode>> {
    Ok(archive
        .get_aes_verification_key_and_salt(index)
        .map_err(from_zip)?
        .map(|info| info.aes_mode))
}

/// AES mode of the first encrypted entry.
fn zip_aes_mode(archive: &mut ZipFileArchive) -> Result<Option<AesMode>> {
    for index in 0..archive.len() {
        if let Some(mode) = aes_mode(archive, index)? {
            return Ok(Some(mode));
        }
    }
    Ok(None)
}

/// Write files and folders under `root` as an encrypted ZIP archive.
pub(crate) fn zip_encrypt<W: Write + Seek>(
    output: W,
    root: &Path,
    entries: &[WalkEntry],
    password: &str,
    cipher: CompatCipher,
    deflateLevel: Option<i64>,
    tracker: &mut Tracker<'_>,
) -> Result<W> {
    let aesMode = match cipher {
        CompatCipher::Aes128 => AesMode::Aes128,
        CompatCipher::Aes192 => AesMode::Aes192,
        _ => AesMode::Aes256,
    };
    let mut writer = ZipWriter::new(output);
    for entry in entries {
        let source = root.join(&entry.relative);
        let name = tar_path(&entry.relative)?;
        let metadata = fs::metadata(&source).map_err(|e| Error::io_path(&source, e))?;
        let options = entry_options(&metadata)?;
        if entry.isDir {
            writer
                .add_directory(name, options)
                .map_err(from_zip_write)?;
            continue;
        }
        let file = File::open(&source).map_err(|e| Error::io_path(&source, e))?;
        let options = match deflateLevel {
            Some(level) => options
                .compression_method(CompressionMethod::Deflated)
                .compression_level(Some(level)),
            None => options.compression_method(CompressionMethod::Stored),
        };
        let options = options
            .large_file(metadata.len() >= ZIP64_THRESHOLD)
            .with_aes_encryption(aesMode, password);
        writer.start_file(name, options).map_err(from_zip_write)?;
        let mut reader = crate::progress::ProgressReader {
            inner: BufReader::with_capacity(IO_BUFFER, file).take(metadata.len()),
            tracker: &mut *tracker,
        };
        io::copy(&mut reader, &mut writer).map_err(from_io)?;
    }
    writer.finish().map_err(from_zip_write)
}

fn entry_options(metadata: &fs::Metadata) -> Result<FullFileOptions<'static, 'static>> {
    let modified = metadata
        .modified()
        .ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .and_then(|elapsed| u32::try_from(elapsed.as_secs()).ok());
    #[cfg(unix)]
    let mode = std::os::unix::fs::PermissionsExt::mode(&metadata.permissions()) & 0o777;
    #[cfg(not(unix))]
    let mode = if metadata.is_dir() { 0o755 } else { 0o644 };
    let options = FullFileOptions::default().unix_permissions(mode);
    match modified {
        Some(_) => options
            .with_extended_timestamp(modified, None, None)
            .map_err(from_zip_write),
        None => Ok(options),
    }
}

/// Where the contents of an archive go.
pub(crate) enum ArchiveTarget<'a> {
    /// The archive holds exactly this one file.
    File(&'a Path),
    /// A folder that receives the whole tree.
    Folder(&'a Path),
    /// Only authenticate the contents.
    Nowhere,
}

impl ArchiveTarget<'_> {
    /// Path for an entry, or `None` to discard its contents.
    fn path_for(&self, name: &str) -> Result<Option<PathBuf>> {
        Ok(match self {
            ArchiveTarget::File(path) => Some(path.to_path_buf()),
            ArchiveTarget::Folder(root) => Some(root.join(entry_path(name)?)),
            ArchiveTarget::Nowhere => None,
        })
    }
}

/// Create the file for an entry; without a destination, discard its contents.
fn create_entry(destination: Option<&Path>) -> Result<Box<dyn Write>> {
    let Some(path) = destination else {
        return Ok(Box::new(io::sink()));
    };
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| Error::io_path(parent, e))?;
    }
    let file = File::options()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| Error::io_path(path, e))?;
    Ok(Box::new(BufWriter::with_capacity(IO_BUFFER, file)))
}

/// True if the only entry of an archive is called like the archive itself
/// without its extension, or like the requested output.
fn is_named_after(name: &OsStr, input: &Path, output: &Path) -> bool {
    input.file_stem() == Some(name) || output.file_name() == Some(name)
}

/// An encrypted ZIP archive opened for reading.
pub(crate) struct EncryptedZip {
    archive: ZipFileArchive,
}

impl EncryptedZip {
    pub fn open(path: &Path) -> Result<Self> {
        let mut archive = open_zip(path)?;
        if archive.has_duplicate_names() {
            return Err(Error::MalformedHeader("duplicate names in the ZIP archive"));
        }
        if zip_aes_mode(&mut archive)?.is_none() {
            return Err(Error::InvalidParameter(
                "this ZIP file is not encrypted with AES".into(),
            ));
        }
        Ok(Self { archive })
    }

    /// True if the archive holds just one file, to be decrypted as such.
    pub fn is_single_file(&self, input: &Path, output: &Path) -> bool {
        if self.archive.len() != 1 {
            return false;
        }
        let Some(Ok(name)) = self.archive.name_for_index(0) else {
            return false;
        };
        is_named_after(OsStr::new(&*name), input, output)
    }

    /// Decrypt every entry. ZIP authenticates each file on its own, so
    /// entries that are not encrypted are refused: they could have been
    /// added or replaced by anyone.
    pub fn extract(
        &mut self,
        password: &str,
        target: ArchiveTarget<'_>,
        warnings: &mut Vec<String>,
        tracker: &mut Tracker<'_>,
    ) -> Result<u64> {
        let mut extracted = 0u64;
        for index in 0..self.archive.len() {
            let encrypted = aes_mode(&mut self.archive, index)?.is_some();
            let (name, isDir, isSymlink, size, compressed) = {
                let entry = self.archive.by_index_raw(index).map_err(from_zip)?;
                (
                    entry.name().map_err(from_zip)?.into_owned(),
                    entry.is_dir(),
                    entry.is_symlink(),
                    entry.size(),
                    entry.compressed_size(),
                )
            };
            if isSymlink {
                warnings.push(format!("skipped archive entry '{name}': symbolic link"));
                continue;
            }
            let destination = target.path_for(&name)?;
            if isDir {
                if let Some(path) = &destination {
                    fs::create_dir_all(path).map_err(|e| Error::io_path(path, e))?;
                }
                continue;
            }
            // Other programs store empty files without encryption.
            if !encrypted && size != 0 {
                return Err(Error::InvalidParameter(format!(
                    "'{name}' is not encrypted with AES inside the ZIP file"
                )));
            }
            let mut output = create_entry(destination.as_deref())?;
            if encrypted {
                let mut entry = self
                    .archive
                    .by_index_decrypt(index, password.as_bytes())
                    .map_err(from_zip)?;
                // Progress is measured in archive bytes.
                let (mut plain, mut reported) = (0u128, 0u128);
                extracted += copy_plain(&mut entry, &mut output, |count| {
                    plain += count as u128;
                    let done = (plain * u128::from(compressed) / u128::from(size.max(1)))
                        .min(u128::from(compressed));
                    let step = done.saturating_sub(reported);
                    reported = reported.max(done);
                    tracker.advance(step as usize)
                })?;
            }
            output.flush().map_err(from_io)?;
        }
        Ok(extracted)
    }
}

/// Archive names use `/`, but some programs write `\`.
fn entry_path(name: &str) -> Result<PathBuf> {
    safe_relative_path(Path::new(&name.replace('\\', "/")))
}
