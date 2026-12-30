//! 7z archives encrypted with AES-256.
//!
//! The list of files is encrypted too. The format has no authentication:
//! CRC-32 checksums detect a wrong password and accidental damage, but not
//! every change made on purpose.

use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, BufReader, Read, Seek, Write};
use std::path::Path;

use sevenz_rust2::encoder_options::{AesEncoderOptions, EncoderOptions, Lzma2Options};
use sevenz_rust2::{
    Archive, ArchiveEntry, ArchiveReader, ArchiveWriter, EncoderConfiguration, EncoderMethod,
    Error as SevenZError, NtTime, Password,
};

use super::{
    ArchiveTarget, CompatInfo, FileFormat, ZIP_READ_BUFFER, copy_mapped, create_entry,
    is_named_after,
};
use crate::error::{Error, Result};
use crate::fsops::{IO_BUFFER, WalkEntry, tar_path};
use crate::progress::{ProgressReader, Tracker, is_cancelled_io};
use crate::stream::from_io;

pub(super) const MAGIC: &[u8] = b"7z\xBC\xAF\x27\x1C";

/// Limit for the headers and for each decoder, so that a malicious file
/// cannot exhaust the memory. The highest preset of 7-Zip needs far less.
const MEMORY_LIMIT_KIB: usize = 2 * 1024 * 1024 - 1;
/// The encoder needs around 11 times the dictionary for every file being
/// compressed in parallel; the highest presets would use 64 MiB.
const MAX_DICTIONARY: u32 = 16 * 1024 * 1024;
const FIRST_LEVEL_OVER_MAX: u32 = 8;

const ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
/// The upper 16 bits of the attributes hold a Unix mode.
const ATTRIBUTE_UNIX: u32 = 0x8000;

/// Errors that say nothing about the key.
fn known_error(error: SevenZError) -> std::result::Result<Error, SevenZError> {
    match error {
        SevenZError::Io(e, _) | SevenZError::FileOpen(e, _) | SevenZError::MaybeBadPassword(e)
            if e.raw_os_error().is_some() || is_cancelled_io(&e) =>
        {
            Ok(from_io(e))
        }
        SevenZError::MaxMemLimited { .. } => Ok(Error::InvalidParameter(
            "this 7z file needs too much memory".into(),
        )),
        SevenZError::UnsupportedCompressionMethod(method) => Ok(Error::InvalidParameter(format!(
            "unsupported 7z compression method: {method}"
        ))),
        SevenZError::Unsupported(what) => Ok(Error::InvalidParameter(format!(
            "unsupported 7z file: {what}"
        ))),
        other => Err(other),
    }
}

/// Everything else that fails while decrypting is a wrong password or damage.
fn from_decrypt(error: SevenZError) -> Error {
    known_error(error).unwrap_or(Error::AuthenticationFailed)
}

fn from_decrypt_io(error: io::Error) -> Error {
    if error.raw_os_error().is_some() || is_cancelled_io(&error) {
        from_io(error)
    } else {
        Error::AuthenticationFailed
    }
}

fn from_write(error: SevenZError) -> Error {
    match error {
        SevenZError::Io(e, _) => from_io(e),
        other => Error::InvalidParameter(other.to_string()),
    }
}

fn open_file(path: &Path) -> Result<BufReader<File>> {
    let file = File::open(path).map_err(|e| Error::io_path(path, e))?;
    Ok(BufReader::with_capacity(ZIP_READ_BUFFER, file))
}

/// Read the list of files without a password; `None` if it is encrypted.
fn read_plain_list(path: &Path) -> Result<Option<Archive>> {
    let mut file = open_file(path)?;
    match Archive::read_with_memory_limit(&mut file, &Password::empty(), MEMORY_LIMIT_KIB) {
        Ok(archive) => Ok(Some(archive)),
        Err(SevenZError::PasswordRequired) => Ok(None),
        Err(error) => {
            Err(known_error(error).unwrap_or(Error::MalformedHeader("invalid 7z archive")))
        }
    }
}

fn has_encrypted_files(archive: &Archive) -> bool {
    (0..archive.files.len()).any(|index| archive.is_file_encrypted(index))
}

pub(super) fn is_encrypted(path: &Path) -> bool {
    read_plain_list(path).is_ok_and(|list| list.is_none_or(|archive| has_encrypted_files(&archive)))
}

pub(super) fn inspect(path: &Path) -> Result<Option<CompatInfo>> {
    let entries = match read_plain_list(path)? {
        Some(archive) if !has_encrypted_files(&archive) => return Ok(None),
        Some(archive) => archive.files.into_iter().map(|file| file.name).collect(),
        None => Vec::new(),
    };
    Ok(Some(CompatInfo {
        format: FileFormat::SevenZ,
        algorithm: "AES-256 (CBC, not authenticated)".into(),
        key: "password (iterated SHA-256)",
        entries,
    }))
}

/// Write files and folders under `root` as an encrypted 7z archive.
pub(crate) fn sevenz_encrypt<W: Write + Seek>(
    output: W,
    root: &Path,
    entries: &[WalkEntry],
    password: &str,
    level: Option<u32>,
    tracker: &mut Tracker<'_>,
) -> Result<W> {
    let aes = AesEncoderOptions::new(Password::new(password));
    let mut methods = vec![
        EncoderConfiguration::new(EncoderMethod::AES256_SHA256)
            .with_options(EncoderOptions::Aes(aes)),
    ];
    if let Some(level) = level {
        let mut lzma = Lzma2Options::from_level(level);
        if level >= FIRST_LEVEL_OVER_MAX {
            lzma.set_dictionary_size(MAX_DICTIONARY);
        }
        methods.push(
            EncoderConfiguration::new(EncoderMethod::LZMA2)
                .with_options(EncoderOptions::Lzma2(lzma)),
        );
    }
    let mut writer = ArchiveWriter::new(output).map_err(from_write)?;
    writer.set_content_methods(methods);
    writer.set_encrypt_header(true);
    for entry in entries {
        let source = root.join(&entry.relative);
        let name = tar_path(&entry.relative)?;
        let metadata = fs::metadata(&source).map_err(|e| Error::io_path(&source, e))?;
        let item = archive_entry(&name, &metadata);
        // Empty files have no data stream in this format.
        if entry.isDir || metadata.len() == 0 {
            writer
                .push_archive_entry::<io::Empty>(item, None)
                .map_err(from_write)?;
            continue;
        }
        // The crate counts the bytes of each file with `usize`.
        if metadata.len() > usize::MAX as u64 / 16 * 15 {
            return Err(Error::InvalidParameter(format!(
                "'{name}' is too large for the 7z format in the 32-bit version"
            )));
        }
        let file = File::open(&source).map_err(|e| Error::io_path(&source, e))?;
        let reader = ProgressReader {
            inner: BufReader::with_capacity(IO_BUFFER, file).take(metadata.len()),
            tracker: &mut *tracker,
        };
        writer
            .push_archive_entry(item, Some(reader))
            .map_err(from_write)?;
    }
    writer.finish().map_err(from_io)
}

fn archive_entry(name: &str, metadata: &fs::Metadata) -> ArchiveEntry {
    let mut entry = if metadata.is_dir() {
        ArchiveEntry::new_directory(name)
    } else {
        ArchiveEntry::new_file(name)
    };
    if let Some(date) = metadata
        .modified()
        .ok()
        .and_then(|time| NtTime::try_from(time).ok())
    {
        entry.last_modified_date = date;
        entry.has_last_modified_date = true;
    }
    #[cfg(unix)]
    {
        let mode = std::os::unix::fs::PermissionsExt::mode(&metadata.permissions());
        let kind = if metadata.is_dir() { 0x10 } else { 0x20 };
        entry.has_windows_attributes = true;
        entry.windows_attributes = kind | ATTRIBUTE_UNIX | ((mode & 0xFFFF) << 16);
    }
    entry
}

fn is_link(entry: &ArchiveEntry) -> bool {
    let attributes = if entry.has_windows_attributes {
        entry.windows_attributes
    } else {
        0
    };
    attributes & ATTRIBUTE_REPARSE_POINT != 0
        || (attributes & ATTRIBUTE_UNIX != 0 && (attributes >> 16) & 0o170_000 == 0o120_000)
}

/// An encrypted 7z archive opened for reading.
pub(crate) struct EncryptedSevenZ {
    reader: ArchiveReader<BufReader<File>>,
    /// Size of the archive.
    fileSize: u64,
    /// The password already opened the list of files.
    passwordProven: bool,
}

impl EncryptedSevenZ {
    pub fn open(path: &Path, password: &str) -> Result<Self> {
        let passwordProven = read_plain_list(path)?.is_none();
        if password.is_empty() {
            return Err(Error::NoMatchingKey);
        }
        let file = open_file(path)?;
        let fileSize = file
            .get_ref()
            .metadata()
            .map_err(|e| Error::io_path(path, e))?
            .len();
        let reader =
            ArchiveReader::new_with_memory_limit(file, Password::new(password), MEMORY_LIMIT_KIB)
                .map_err(|error| known_error(error).unwrap_or(Error::NoMatchingKey))?;
        let archive = reader.archive();
        // An archive of folders and empty files has nothing else to encrypt.
        if !passwordProven && !has_encrypted_files(archive) {
            return Err(Error::InvalidParameter(
                "this 7z file is not encrypted".into(),
            ));
        }
        // Files that are not encrypted could have been added by anyone.
        if let Some(plain) = (0..archive.files.len()).find(|&index| {
            archive.files[index].has_stream
                && archive.files[index].size != 0
                && !archive.is_file_encrypted(index)
        }) {
            return Err(Error::InvalidParameter(format!(
                "'{}' is not encrypted inside the 7z file",
                archive.files[plain].name
            )));
        }
        Ok(Self {
            reader,
            fileSize,
            passwordProven,
        })
    }

    /// True if the archive holds just one file, to be decrypted as such.
    pub fn is_single_file(&self, input: &Path, output: &Path) -> bool {
        match self.reader.archive().files.as_slice() {
            [file] => {
                !file.is_directory
                    && !is_link(file)
                    && is_named_after(OsStr::new(&file.name), input, output)
            }
            _ => false,
        }
    }

    /// Decrypt every entry and check its CRC.
    pub fn extract(
        &mut self,
        target: ArchiveTarget<'_>,
        warnings: &mut Vec<String>,
        tracker: &mut Tracker<'_>,
    ) -> Result<u64> {
        let files = &self.reader.archive().files;
        let plainSize: u128 = files.iter().map(|file| u128::from(file.size)).sum();
        let fileSize = u128::from(self.fileSize);
        let (mut extracted, mut reported) = (0u64, 0u128);
        let mut passwordProven = self.passwordProven;
        // The callback can only return errors of the crate: keep ours here.
        let mut failure = None;
        let result = self.reader.for_each_entries(|entry, data| {
            let mut handle = || -> Result<()> {
                if entry.is_anti_item || is_link(entry) {
                    warnings.push(format!(
                        "skipped archive entry '{}': not a regular file or folder",
                        entry.name
                    ));
                    return Ok(());
                }
                let destination = target.path_for(&entry.name)?;
                if entry.is_directory {
                    if let Some(path) = &destination {
                        fs::create_dir_all(path).map_err(|e| Error::io_path(path, e))?;
                    }
                    return Ok(());
                }
                let mut output = create_entry(destination.as_deref())?;
                copy_mapped(data, &mut *output, from_decrypt_io, |count| {
                    extracted += count as u64;
                    // Progress is measured in archive bytes.
                    let done = (u128::from(extracted) * fileSize / plainSize.max(1)).min(fileSize);
                    let step = done.saturating_sub(reported);
                    reported = reported.max(done);
                    tracker.advance(step as usize)
                })?;
                output.flush().map_err(from_io)?;
                passwordProven |= entry.has_stream;
                Ok(())
            };
            match handle() {
                Ok(()) => Ok(true),
                Err(error) => {
                    failure = Some(error);
                    Err(SevenZError::Other("stopped".into()))
                }
            }
        });
        let error = match (result, failure) {
            (Ok(()), _) => return Ok(extracted),
            (Err(_), Some(error)) => error,
            (Err(error), None) => from_decrypt(error),
        };
        Err(match error {
            Error::AuthenticationFailed if !passwordProven => Error::NoMatchingKey,
            other => other,
        })
    }
}
