//! Standard file formats that other programs can open.
//!
//! An algorithm alone does not make files interchangeable: both programs
//! must also agree on the container, the key derivation and the nonces.
//! `.omerta` is only understood by Omerta, so two widely supported
//! password-based formats are offered next to it:
//!
//! - **age** (age-encryption.org/v1): ChaCha20-Poly1305 + scrypt, one file
//!   per output. Opened by age, rage and compatible apps.
//! - **ZIP with AES-256** (WinZip AE-2): files and folders. Opened by 7-Zip,
//!   WinRAR, WinZip, Keka and others.
//!
//! Both are implemented by existing crates (`age`, `zip`).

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
    /// ZIP with WinZip AES-256 encryption.
    Zip,
}

impl FileFormat {
    pub const ALL: [FileFormat; 3] = [FileFormat::Omerta, FileFormat::Age, FileFormat::Zip];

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
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            FileFormat::Omerta => "Omerta v1",
            FileFormat::Age => "age v1",
            FileFormat::Zip => "ZIP (WinZip AES)",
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
                    "unknown format '{value}' (expected one of: omerta, age, zip)"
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

/// What can be told about an age or ZIP file without its password.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompatInfo {
    pub format: FileFormat,
    pub algorithm: &'static str,
    /// How the file is locked.
    pub key: &'static str,
    /// Names inside a ZIP archive, which are not encrypted.
    pub entries: Vec<String>,
}

/// Describe an age or AES-encrypted ZIP file; `None` for any other file.
pub fn inspect_compat(path: &Path) -> Result<Option<CompatInfo>> {
    match detect_format(path)? {
        Some(FileFormat::Age) => {
            let file = File::open(path).map_err(|e| Error::io_path(path, e))?;
            let decryptor = age::Decryptor::new(ArmoredReader::new(file)).map_err(from_age)?;
            Ok(Some(CompatInfo {
                format: FileFormat::Age,
                algorithm: "ChaCha20-Poly1305",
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
            if !zip_has_aes(&mut archive)? {
                return Ok(None);
            }
            let entries = archive
                .file_names_raw()
                .map(|name| String::from_utf8_lossy(name).into_owned())
                .collect();
            Ok(Some(CompatInfo {
                format: FileFormat::Zip,
                algorithm: "AES (CTR + HMAC-SHA1)",
                key: "password (PBKDF2-HMAC-SHA1, 1000 iterations)",
                entries,
            }))
        }
        _ => Ok(None),
    }
}

/// True for age and AES-encrypted ZIP files with their usual extension.
/// Used when walking folders, where ordinary ZIP files must be left alone.
pub(crate) fn is_compat_file(path: &Path) -> bool {
    let Some(extension) = path.extension() else {
        return false;
    };
    let expected = [FileFormat::Age, FileFormat::Zip]
        .into_iter()
        .find(|f| extension.eq_ignore_ascii_case(f.extension()));
    match expected {
        Some(FileFormat::Zip) => open_zip(path)
            .and_then(|mut archive| zip_has_aes(&mut archive))
            .unwrap_or(false),
        Some(format) => detect_format(path).is_ok_and(|found| found == Some(format)),
        None => false,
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
    mut onRead: impl FnMut(usize) -> io::Result<()>,
) -> Result<u64> {
    let mut buffer = Zeroizing::new(vec![0u8; IO_BUFFER]);
    let mut copied = 0u64;
    loop {
        let count = match reader.read(&mut buffer) {
            Ok(0) => return Ok(copied),
            Ok(count) => count,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(from_read(e)),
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

fn is_aes(archive: &mut ZipFileArchive, index: usize) -> Result<bool> {
    Ok(archive
        .get_aes_verification_key_and_salt(index)
        .map_err(from_zip)?
        .is_some())
}

fn zip_has_aes(archive: &mut ZipFileArchive) -> Result<bool> {
    for index in 0..archive.len() {
        if is_aes(archive, index)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Write files and folders under `root` as an encrypted ZIP archive.
pub(crate) fn zip_encrypt<W: Write + Seek>(
    output: W,
    root: &Path,
    entries: &[WalkEntry],
    password: &str,
    deflateLevel: Option<i64>,
    tracker: &mut Tracker<'_>,
) -> Result<W> {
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
            .with_aes_encryption(AesMode::Aes256, password);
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

/// Where the contents of a ZIP archive go.
pub(crate) enum ZipTarget<'a> {
    /// The archive holds exactly this one file.
    File(&'a Path),
    /// A folder that receives the whole tree.
    Folder(&'a Path),
    /// Only authenticate the contents.
    Nowhere,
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
        if !zip_has_aes(&mut archive)? {
            return Err(Error::InvalidParameter(
                "this ZIP file is not encrypted with AES".into(),
            ));
        }
        Ok(Self { archive })
    }

    /// True if the archive holds just one file, called like the archive
    /// itself without `.zip` or like the requested output.
    pub fn is_single_file(&self, input: &Path, output: &Path) -> bool {
        if self.archive.len() != 1 {
            return false;
        }
        let Some(Ok(name)) = self.archive.name_for_index(0) else {
            return false;
        };
        let matches = |other: Option<&std::ffi::OsStr>| other.is_some_and(|o| o == &*name);
        matches(input.file_stem()) || matches(output.file_name())
    }

    /// Decrypt every entry. ZIP authenticates each file on its own, so
    /// entries that are not encrypted are refused: they could have been
    /// added or replaced by anyone.
    pub fn extract(
        &mut self,
        password: &str,
        target: ZipTarget<'_>,
        warnings: &mut Vec<String>,
        tracker: &mut Tracker<'_>,
    ) -> Result<u64> {
        let mut extracted = 0u64;
        for index in 0..self.archive.len() {
            let encrypted = is_aes(&mut self.archive, index)?;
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
            let destination = match &target {
                ZipTarget::File(path) => Some(path.to_path_buf()),
                ZipTarget::Folder(root) => Some(root.join(entry_path(&name)?)),
                ZipTarget::Nowhere => None,
            };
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
            let mut output: Box<dyn Write> = match &destination {
                Some(path) => {
                    if let Some(parent) = path.parent() {
                        fs::create_dir_all(parent).map_err(|e| Error::io_path(parent, e))?;
                    }
                    let file = File::options()
                        .write(true)
                        .create_new(true)
                        .open(path)
                        .map_err(|e| Error::io_path(path, e))?;
                    Box::new(BufWriter::with_capacity(IO_BUFFER, file))
                }
                None => Box::new(io::sink()),
            };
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

/// ZIP names use `/`, but some programs write `\`.
fn entry_path(name: &str) -> Result<PathBuf> {
    safe_relative_path(Path::new(&name.replace('\\', "/")))
}
