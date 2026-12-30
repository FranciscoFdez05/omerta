//! File and folder operations on top of the streaming layer.
//!
//! Outputs are always written to a temporary sibling first and only
//! renamed into place after the whole result has been authenticated, so a
//! failure never leaves partial data under the final name.

use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Component, Path, PathBuf};

use rayon::prelude::*;
use zeroize::Zeroizing;

use crate::FILE_EXTENSION;
use crate::compat::{self, ArchiveTarget, CompatCipher, EncryptedSevenZ, EncryptedZip, FileFormat};
use crate::error::{Error, Result};
use crate::format::{Compression, Header, PayloadKind};
use crate::progress::{CancelToken, NoProgress, ProgressReader, ProgressSink, Tracker};
use crate::seal::{DecryptKey, EncryptKey, EncryptOptions, Prepared, Sealer, Unlocker};
use crate::shred::shred_path;
use crate::stream::{DecryptReader, EncryptWriter, from_io, verify_signature_only};
use crate::util::{random_array, to_hex};

pub(crate) const IO_BUFFER: usize = 256 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum FolderMode {
    /// tar (+ optional zstd) + encryption into a single file.
    #[default]
    Container,
    /// Every file encrypted separately, keeping the folder structure.
    PerFile,
}

/// One unit of work for encryption.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptRequest {
    pub input: PathBuf,
    pub output: PathBuf,
    /// The input is a folder to be packed into a container.
    pub isContainer: bool,
}

/// One unit of work for decryption.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecryptRequest {
    pub input: PathBuf,
    pub output: PathBuf,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct JobFlags {
    pub force: bool,
    /// Securely delete the original after a successful encryption.
    pub shred: bool,
}

/// Result of one finished item.
#[derive(Clone, Debug)]
pub struct OutputInfo {
    pub input: PathBuf,
    pub output: PathBuf,
    pub bytesIn: u64,
    pub bytesOut: u64,
    pub payloadKind: PayloadKind,
    /// Fingerprint-style hex of the Ed25519 key that signed the file.
    pub signer: Option<String>,
    pub warnings: Vec<String>,
}

// ---------------------------------------------------------------- naming

/// `report.pdf` -> `report.pdf.omerta`, `Photos/` -> `Photos.omerta`.
pub fn default_encrypt_output(input: &Path) -> PathBuf {
    encrypt_output_for(input, FileFormat::Omerta)
}

/// Like [`default_encrypt_output`], with the extension of `format`.
pub fn encrypt_output_for(input: &Path, format: FileFormat) -> PathBuf {
    let mut name = input
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_else(|| "output".into());
    name.push(".");
    name.push(format.extension());
    input.with_file_name(name)
}

/// `report.pdf.omerta` -> `report.pdf`, and the same for the extensions
/// of the other formats; other names get `.decrypted`.
pub fn default_decrypt_output(input: &Path) -> PathBuf {
    if FileFormat::from_extension(input).is_some()
        && let Some(stem) = input.file_stem().filter(|s| !s.is_empty())
    {
        return input.with_file_name(stem);
    }
    let mut name = input
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_else(|| "output".into());
    name.push(".decrypted");
    input.with_file_name(name)
}

fn is_omerta_file(path: &Path) -> bool {
    path.extension()
        .is_some_and(|e| e.eq_ignore_ascii_case(FILE_EXTENSION))
}

fn file_name_of(path: &Path) -> Result<&std::ffi::OsStr> {
    path.file_name()
        .ok_or_else(|| Error::InvalidParameter(format!("'{}' has no file name", path.display())))
}

/// Expand user inputs into encryption requests.
///
/// With `output` and a single input, `output` is the target path (or a
/// directory to put it in, if it already is one). With several inputs,
/// `output` is a directory. In per-file mode, folders are walked and every
/// file becomes its own request; files that are already encrypted are skipped.
pub fn plan_encrypt(
    inputs: &[PathBuf],
    output: Option<&Path>,
    folderMode: FolderMode,
    format: FileFormat,
) -> Result<Vec<EncryptRequest>> {
    let mut requests = Vec::new();
    let multiple = inputs.len() > 1;
    for input in inputs {
        let metadata = fs::metadata(input).map_err(|e| Error::io_path(input, e))?;
        if metadata.is_dir() && folderMode == FolderMode::PerFile {
            let root = match output {
                Some(out) => out.join(file_name_of(input)?),
                None => input.clone(),
            };
            let mut entries = Vec::new();
            walk(input, Path::new(""), &mut entries, &mut Vec::new())?;
            for entry in entries.into_iter().filter(|e| !e.isDir) {
                let source = input.join(&entry.relative);
                let alreadyEncrypted = is_omerta_file(&source)
                    || (format != FileFormat::Omerta && compat::is_compat_file(&source));
                if alreadyEncrypted {
                    continue;
                }
                requests.push(EncryptRequest {
                    output: encrypt_output_for(&root.join(&entry.relative), format),
                    input: source,
                    isContainer: false,
                });
            }
            continue;
        }
        let target = match output {
            Some(out) if multiple || out.is_dir() => {
                encrypt_output_for(&out.join(file_name_of(input)?), format)
            }
            Some(out) => out.to_path_buf(),
            None => encrypt_output_for(input, format),
        };
        requests.push(EncryptRequest {
            input: input.clone(),
            output: target,
            isContainer: metadata.is_dir(),
        });
    }
    Ok(requests)
}

/// Expand user inputs into decryption requests. Folders are searched
/// recursively for `.omerta` files and encrypted files of other programs.
pub fn plan_decrypt(inputs: &[PathBuf], output: Option<&Path>) -> Result<Vec<DecryptRequest>> {
    let mut requests = Vec::new();
    let multiple = inputs.len() > 1;
    for input in inputs {
        let metadata = fs::metadata(input).map_err(|e| Error::io_path(input, e))?;
        if metadata.is_dir() {
            let root = match output {
                Some(out) => out.join(file_name_of(input)?),
                None => input.clone(),
            };
            let mut entries = Vec::new();
            walk(input, Path::new(""), &mut entries, &mut Vec::new())?;
            for entry in entries.into_iter().filter(|e| !e.isDir) {
                let source = input.join(&entry.relative);
                if !is_omerta_file(&source) && !compat::is_compat_file(&source) {
                    continue;
                }
                requests.push(DecryptRequest {
                    output: default_decrypt_output(&root.join(&entry.relative)),
                    input: source,
                });
            }
            continue;
        }
        let target = match output {
            Some(out) if multiple || out.is_dir() => {
                default_decrypt_output(&out.join(file_name_of(input)?))
            }
            Some(out) => out.to_path_buf(),
            None => default_decrypt_output(input),
        };
        requests.push(DecryptRequest {
            input: input.clone(),
            output: target,
        });
    }
    Ok(requests)
}

// ---------------------------------------------------------- temp outputs

/// Temporary sibling of the final output, removed on drop unless persisted.
struct TempOutput {
    path: PathBuf,
    isDir: bool,
    persisted: bool,
}

impl TempOutput {
    fn new_for(target: &Path, isDir: bool) -> Result<Self> {
        let parent = match target.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
            _ => PathBuf::from("."),
        };
        fs::create_dir_all(&parent).map_err(|e| Error::io_path(&parent, e))?;
        let path = parent.join(format!(".omerta-tmp-{}", to_hex(&random_array::<8>()?)));
        if isDir {
            fs::create_dir(&path).map_err(|e| Error::io_path(&path, e))?;
        }
        Ok(Self {
            path,
            isDir,
            persisted: false,
        })
    }

    fn create_file(&self) -> Result<File> {
        File::options()
            .write(true)
            .create_new(true)
            .open(&self.path)
            .map_err(|e| Error::io_path(&self.path, e))
    }

    fn persist(mut self, target: &Path, force: bool) -> Result<()> {
        let exists = fs::symlink_metadata(target).is_ok();
        if exists && !force {
            return Err(Error::OutputExists(target.to_path_buf()));
        }
        if exists && (self.isDir || target.is_dir()) {
            // Swap atomically-ish: move the old one aside, then delete it.
            let backup =
                target.with_file_name(format!(".omerta-old-{}", to_hex(&random_array::<8>()?)));
            fs::rename(target, &backup).map_err(|e| Error::io_path(target, e))?;
            if let Err(e) = fs::rename(&self.path, target) {
                let _ = fs::rename(&backup, target);
                return Err(Error::io_path(target, e));
            }
            self.persisted = true;
            remove_any(&backup);
            return Ok(());
        }
        fs::rename(&self.path, target).map_err(|e| Error::io_path(target, e))?;
        self.persisted = true;
        Ok(())
    }
}

impl Drop for TempOutput {
    fn drop(&mut self) {
        if !self.persisted {
            remove_any(&self.path);
        }
    }
}

fn remove_any(path: &Path) {
    if path.is_dir() {
        let _ = fs::remove_dir_all(path);
    } else {
        let _ = fs::remove_file(path);
    }
}

fn ensure_writable_target(target: &Path, force: bool) -> Result<()> {
    if !force && fs::symlink_metadata(target).is_ok() {
        return Err(Error::OutputExists(target.to_path_buf()));
    }
    Ok(())
}

fn same_path(a: &Path, b: &Path) -> bool {
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => false,
    }
}

// ---------------------------------------------------------------- walking

pub(crate) struct WalkEntry {
    pub relative: PathBuf,
    pub isDir: bool,
    pub size: u64,
}

/// Depth-first walk. Symlinks and special files are skipped (with a warning)
/// so that a container never escapes the chosen folder.
fn walk(
    root: &Path,
    relative: &Path,
    entries: &mut Vec<WalkEntry>,
    warnings: &mut Vec<String>,
) -> Result<()> {
    let directory = root.join(relative);
    let mut children: Vec<_> = fs::read_dir(&directory)
        .map_err(|e| Error::io_path(&directory, e))?
        .collect::<io::Result<_>>()
        .map_err(|e| Error::io_path(&directory, e))?;
    children.sort_by_key(|c| c.file_name());
    for child in children {
        let childRelative = relative.join(child.file_name());
        let metadata =
            fs::symlink_metadata(child.path()).map_err(|e| Error::io_path(child.path(), e))?;
        if metadata.is_dir() {
            entries.push(WalkEntry {
                relative: childRelative.clone(),
                isDir: true,
                size: 0,
            });
            walk(root, &childRelative, entries, warnings)?;
        } else if metadata.is_file() {
            entries.push(WalkEntry {
                relative: childRelative,
                isDir: false,
                size: metadata.len(),
            });
        } else {
            warnings.push(format!(
                "skipped '{}': not a regular file or folder",
                child.path().display()
            ));
        }
    }
    Ok(())
}

pub(crate) fn tar_path(relative: &Path) -> Result<String> {
    let mut parts = Vec::new();
    for component in relative.components() {
        match component {
            Component::Normal(part) => parts.push(part.to_str().ok_or_else(|| {
                Error::InvalidParameter(format!(
                    "path is not valid Unicode: '{}'",
                    relative.display()
                ))
            })?),
            _ => {
                return Err(Error::InvalidParameter(format!(
                    "unexpected path component in '{}'",
                    relative.display()
                )));
            }
        }
    }
    Ok(parts.join("/"))
}

/// Validate an archive path and turn it into a relative native path.
pub(crate) fn safe_relative_path(raw: &Path) -> Result<PathBuf> {
    let display = raw.to_string_lossy().into_owned();
    let mut out = PathBuf::new();
    for component in raw.components() {
        match component {
            Component::Normal(part) => {
                #[cfg(windows)]
                {
                    let text = part.to_string_lossy();
                    if text.contains(':') || text.ends_with('.') || text.ends_with(' ') {
                        return Err(Error::UnsafeArchivePath(display));
                    }
                }
                out.push(part);
            }
            Component::CurDir => {}
            _ => return Err(Error::UnsafeArchivePath(display)),
        }
    }
    if out.as_os_str().is_empty() {
        return Err(Error::UnsafeArchivePath(display));
    }
    Ok(out)
}

// -------------------------------------------------------------- encryptor

/// Encrypts files and folders with one set of options. Cheap to share
/// between threads; the password KDF has already run.
pub struct Encryptor {
    kind: EncryptorKind,
}

enum EncryptorKind {
    Omerta(Box<Sealer>),
    Compat(CompatSealer),
}

/// Settings for the formats of other programs.
struct CompatSealer {
    format: FileFormat,
    password: Zeroizing<String>,
    cipher: CompatCipher,
    /// Compression level, 1 to 9; `None` stores the data as it is.
    level: Option<u32>,
    verifyAfterEncrypt: bool,
}

impl CompatSealer {
    fn new(options: &EncryptOptions) -> Result<Self> {
        let format = options.format;
        let unsupported = |what: &str| {
            Err(Error::InvalidParameter(format!(
                "the {format} format does not support {what}"
            )))
        };
        let EncryptKey::Password {
            password, keyfiles, ..
        } = &options.key
        else {
            return unsupported("Omerta public keys; use a password");
        };
        if !keyfiles.is_empty() {
            return unsupported("keyfiles");
        }
        if options.signer.is_some() {
            return unsupported("signatures");
        }
        if options.compress && format == FileFormat::Age {
            return unsupported("compression");
        }
        if password.is_empty() {
            return Err(Error::InvalidParameter("a password is required".into()));
        }
        let ciphers = format.ciphers();
        let cipher = options.compatCipher.unwrap_or(ciphers[0]);
        if !ciphers.contains(&cipher) {
            return unsupported(cipher.name());
        }
        Ok(Self {
            format,
            password: password.clone(),
            cipher,
            level: options
                .compress
                .then(|| options.compressionLevel.clamp(1, 9) as u32),
            verifyAfterEncrypt: options.verifyAfterEncrypt,
        })
    }

    fn encrypt(
        &self,
        request: &EncryptRequest,
        flags: JobFlags,
        sink: &dyn ProgressSink,
        cancel: &CancelToken,
    ) -> Result<OutputInfo> {
        let input = &request.input;
        let mut warnings = Vec::new();
        let mut entries = Vec::new();
        // Archive names are relative to this folder.
        let root = if request.isContainer {
            if !self.format.holds_folders() {
                return Err(Error::InvalidParameter(format!(
                    "the {} format holds a single file: encrypt folders file by file or use zip or 7z",
                    self.format
                )));
            }
            walk(input, Path::new(""), &mut entries, &mut warnings)?;
            ensure_outside(&request.output, input)?;
            input.clone()
        } else {
            let metadata = fs::metadata(input).map_err(|e| Error::io_path(input, e))?;
            entries.push(WalkEntry {
                relative: PathBuf::from(file_name_of(input)?),
                isDir: false,
                size: metadata.len(),
            });
            input.parent().map(Path::to_path_buf).unwrap_or_default()
        };
        let total = entries.iter().map(|e| e.size).sum();
        let temp = TempOutput::new_for(&request.output, false)?;
        let mut tracker = Tracker::new(sink, cancel, label_of(input), total);
        let writer = BufWriter::with_capacity(IO_BUFFER, temp.create_file()?);
        let writer = match self.format {
            FileFormat::Zip => compat::zip_encrypt(
                writer,
                &root,
                &entries,
                &self.password,
                self.cipher,
                self.level.map(i64::from),
                &mut tracker,
            )?,
            FileFormat::SevenZ => compat::sevenz_encrypt(
                writer,
                &root,
                &entries,
                &self.password,
                self.level,
                &mut tracker,
            )?,
            _ => {
                let source = File::open(input).map_err(|e| Error::io_path(input, e))?;
                let mut reader = ProgressReader {
                    inner: BufReader::with_capacity(IO_BUFFER, source),
                    tracker: &mut tracker,
                };
                self.encrypt_single(&mut reader, writer)?
            }
        };
        let file = writer.into_inner().map_err(|e| Error::Io(e.into_error()))?;
        file.sync_all()?;
        let written = file.metadata()?.len();
        drop(file);
        if self.verifyAfterEncrypt {
            let mut quiet = Tracker::new(&NoProgress, cancel, String::new(), 0);
            verify_compat(&temp.path, self.format, &self.password, &mut quiet)?;
        }
        temp.persist(&request.output, flags.force)?;
        Ok(OutputInfo {
            input: input.clone(),
            output: request.output.clone(),
            bytesIn: tracker.processed,
            bytesOut: written,
            payloadKind: if request.isContainer {
                PayloadKind::TarContainer
            } else {
                PayloadKind::File
            },
            signer: None,
            warnings,
        })
    }

    /// Encrypt a stream in one of the formats that hold a single file.
    fn encrypt_single<R: Read, W: Write>(&self, input: &mut R, output: W) -> Result<W> {
        match self.format {
            FileFormat::Age => compat::age_encrypt(input, output, &self.password),
            FileFormat::Gpg => compat::gpg_encrypt(
                input,
                output,
                &self.password,
                self.cipher,
                self.level.is_some(),
            ),
            format => Err(Error::InvalidParameter(format!(
                "the {format} format cannot be written from a stream"
            ))),
        }
    }
}

/// Decrypt a stream in one of the formats that hold a single file.
fn decrypt_single<R: Read + Send, W: Write>(
    format: FileFormat,
    input: R,
    output: &mut W,
    password: &str,
    warnings: &mut Vec<String>,
) -> Result<u64> {
    match format {
        FileFormat::Age => compat::age_decrypt(input, output, password),
        FileFormat::Gpg => compat::gpg_decrypt(input, output, password, warnings),
        format => Err(Error::InvalidParameter(format!(
            "{format} files cannot be decrypted as a stream; decrypt them to a path"
        ))),
    }
}

/// Decrypt and check a file of another program without writing anything.
fn verify_compat(
    path: &Path,
    format: FileFormat,
    password: &str,
    tracker: &mut Tracker<'_>,
) -> Result<()> {
    let warnings = &mut Vec::new();
    match format {
        FileFormat::Zip => {
            EncryptedZip::open(path)?.extract(
                password,
                ArchiveTarget::Nowhere,
                warnings,
                tracker,
            )?;
        }
        FileFormat::SevenZ => {
            EncryptedSevenZ::open(path, password)?.extract(
                ArchiveTarget::Nowhere,
                warnings,
                tracker,
            )?;
        }
        _ => {
            let source = File::open(path).map_err(|e| Error::io_path(path, e))?;
            let reader = ProgressReader {
                inner: source,
                tracker,
            };
            decrypt_single(format, reader, &mut io::sink(), password, warnings)?;
        }
    }
    Ok(())
}

impl Encryptor {
    pub fn new(options: &EncryptOptions) -> Result<Self> {
        let kind = match options.format {
            FileFormat::Omerta => EncryptorKind::Omerta(Box::new(Sealer::new(options)?)),
            _ => EncryptorKind::Compat(CompatSealer::new(options)?),
        };
        Ok(Self { kind })
    }

    pub fn encrypt(
        &self,
        request: &EncryptRequest,
        flags: JobFlags,
        sink: &dyn ProgressSink,
        cancel: &CancelToken,
    ) -> Result<OutputInfo> {
        if cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
        ensure_writable_target(&request.output, flags.force)?;
        if same_path(&request.input, &request.output) {
            return Err(Error::InvalidParameter(
                "input and output are the same file".into(),
            ));
        }
        let info = match &self.kind {
            EncryptorKind::Omerta(sealer) if request.isContainer => {
                sealer.encrypt_folder(request, flags, sink, cancel)?
            }
            EncryptorKind::Omerta(sealer) => sealer.encrypt_file(request, flags, sink, cancel)?,
            EncryptorKind::Compat(sealer) => sealer.encrypt(request, flags, sink, cancel)?,
        };
        if flags.shred {
            shred_path(&request.input, cancel)?;
        }
        Ok(info)
    }

    /// Encrypt any stream; used by the CLI for stdin/stdout.
    pub fn encrypt_stream<R: Read, W: Write>(&self, mut input: R, output: W) -> Result<u64> {
        match &self.kind {
            EncryptorKind::Omerta(sealer) => {
                let prepared = sealer.prepare(PayloadKind::File, sealer.compression())?;
                let writer = EncryptWriter::new(output, &prepared)?;
                let (_, written) = sealer.write_file_payload(&mut input, writer)?;
                Ok(written)
            }
            EncryptorKind::Compat(sealer) => {
                let output = CountingWriter {
                    inner: output,
                    written: 0,
                };
                let mut output = sealer.encrypt_single(&mut input, output)?;
                output.flush()?;
                Ok(output.written)
            }
        }
    }
}

struct CountingWriter<W> {
    inner: W,
    written: u64,
}

impl<W: Write> Write for CountingWriter<W> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let count = self.inner.write(buffer)?;
        self.written += count as u64;
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Fail if `output` would be created inside `folder`.
fn ensure_outside(output: &Path, folder: &Path) -> Result<()> {
    let parent = match output.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if let Ok(outputCanonical) = parent.canonicalize()
        && let Ok(inputCanonical) = folder.canonicalize()
        && outputCanonical.starts_with(&inputCanonical)
    {
        return Err(Error::InvalidParameter(
            "the output container cannot be inside the folder being encrypted".into(),
        ));
    }
    Ok(())
}

/// Writing the `.omerta` format.
impl Sealer {
    /// Copy a single-file payload, compressing it if asked to, and seal it.
    fn write_file_payload<R: Read, W: Write>(
        &self,
        input: &mut R,
        mut writer: EncryptWriter<W>,
    ) -> Result<(W, u64)> {
        match self.compression() {
            Compression::Zstd => {
                let mut encoder = zstd::Encoder::new(writer, self.compressionLevel)?;
                io::copy(input, &mut encoder).map_err(from_io)?;
                writer = encoder.finish().map_err(from_io)?;
            }
            Compression::None => {
                io::copy(input, &mut writer).map_err(from_io)?;
            }
        }
        writer.finish()
    }

    fn encrypt_file(
        &self,
        request: &EncryptRequest,
        flags: JobFlags,
        sink: &dyn ProgressSink,
        cancel: &CancelToken,
    ) -> Result<OutputInfo> {
        let source = File::open(&request.input).map_err(|e| Error::io_path(&request.input, e))?;
        let total = source.metadata().map(|m| m.len()).unwrap_or(0);
        let prepared = self.prepare(PayloadKind::File, self.compression())?;
        let temp = TempOutput::new_for(&request.output, false)?;
        let mut tracker = Tracker::new(sink, cancel, label_of(&request.input), total);
        let written = {
            let file = temp.create_file()?;
            let writer = EncryptWriter::new(BufWriter::with_capacity(IO_BUFFER, file), &prepared)?;
            let mut reader = ProgressReader {
                inner: BufReader::with_capacity(IO_BUFFER, source),
                tracker: &mut tracker,
            };
            let (buffered, written) = self.write_file_payload(&mut reader, writer)?;
            let file = buffered
                .into_inner()
                .map_err(|e| Error::Io(e.into_error()))?;
            file.sync_all()?;
            written
        };
        if self.verifyAfterEncrypt {
            verify_own_output(&temp.path, &prepared, cancel)?;
        }
        temp.persist(&request.output, flags.force)?;
        Ok(OutputInfo {
            input: request.input.clone(),
            output: request.output.clone(),
            bytesIn: tracker.processed,
            bytesOut: written,
            payloadKind: PayloadKind::File,
            signer: prepared.header.signerPublicKey.map(|k| to_hex(&k)),
            warnings: Vec::new(),
        })
    }

    fn encrypt_folder(
        &self,
        request: &EncryptRequest,
        flags: JobFlags,
        sink: &dyn ProgressSink,
        cancel: &CancelToken,
    ) -> Result<OutputInfo> {
        let mut entries = Vec::new();
        let mut warnings = Vec::new();
        walk(&request.input, Path::new(""), &mut entries, &mut warnings)?;
        ensure_outside(&request.output, &request.input)?;
        let total: u64 = entries.iter().map(|e| e.size).sum();
        let compression = self.compression();
        let prepared = self.prepare(PayloadKind::TarContainer, compression)?;
        let temp = TempOutput::new_for(&request.output, false)?;
        let mut tracker = Tracker::new(sink, cancel, label_of(&request.input), total);
        let written = {
            let file = temp.create_file()?;
            let writer = EncryptWriter::new(BufWriter::with_capacity(IO_BUFFER, file), &prepared)?;
            let writer = match compression {
                Compression::Zstd => {
                    let encoder = zstd::Encoder::new(writer, self.compressionLevel)?;
                    let encoder = write_tar(encoder, &request.input, &entries, &mut tracker)?;
                    encoder.finish().map_err(from_io)?
                }
                Compression::None => write_tar(writer, &request.input, &entries, &mut tracker)?,
            };
            let (buffered, written) = writer.finish()?;
            let file = buffered
                .into_inner()
                .map_err(|e| Error::Io(e.into_error()))?;
            file.sync_all()?;
            written
        };
        if self.verifyAfterEncrypt {
            verify_own_output(&temp.path, &prepared, cancel)?;
        }
        temp.persist(&request.output, flags.force)?;
        Ok(OutputInfo {
            input: request.input.clone(),
            output: request.output.clone(),
            bytesIn: tracker.processed,
            bytesOut: written,
            payloadKind: PayloadKind::TarContainer,
            signer: prepared.header.signerPublicKey.map(|k| to_hex(&k)),
            warnings,
        })
    }
}

fn label_of(path: &Path) -> String {
    path.display().to_string()
}

fn write_tar<W: Write>(
    writer: W,
    root: &Path,
    entries: &[WalkEntry],
    tracker: &mut Tracker<'_>,
) -> Result<W> {
    let mut builder = tar::Builder::new(writer);
    builder.follow_symlinks(false);
    for entry in entries {
        let source = root.join(&entry.relative);
        let name = tar_path(&entry.relative)?;
        let metadata = fs::metadata(&source).map_err(|e| Error::io_path(&source, e))?;
        let mut header = tar::Header::new_gnu();
        header.set_metadata_in_mode(&metadata, tar::HeaderMode::Complete);
        if entry.isDir {
            header.set_entry_type(tar::EntryType::Directory);
            header.set_size(0);
            builder
                .append_data(&mut header, &name, io::empty())
                .map_err(from_io)?;
        } else {
            let file = File::open(&source).map_err(|e| Error::io_path(&source, e))?;
            // The size recorded in the header must match what we stream.
            let size = file
                .metadata()
                .map_err(|e| Error::io_path(&source, e))?
                .len();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(size);
            let reader = ProgressReader {
                inner: BufReader::with_capacity(IO_BUFFER, file).take(size),
                tracker: &mut *tracker,
            };
            builder
                .append_data(&mut header, &name, reader)
                .map_err(from_io)?;
        }
    }
    builder.into_inner().map_err(from_io)
}

/// Re-read a freshly written file with the in-memory file key: proves the
/// bytes on disk decrypt and authenticate before anything is published.
fn verify_own_output(path: &Path, prepared: &Prepared, cancel: &CancelToken) -> Result<()> {
    let file = File::open(path).map_err(|e| Error::io_path(path, e))?;
    let mut reader = BufReader::with_capacity(IO_BUFFER, file);
    let (header, rawHeader) = Header::read_from(&mut reader)?;
    if rawHeader != prepared.rawHeader {
        return Err(Error::AuthenticationFailed);
    }
    let mut decryptor = DecryptReader::new(reader, &header, &rawHeader, &prepared.fileKey)?;
    let mut buffer = vec![0u8; IO_BUFFER];
    loop {
        if cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
        match decryptor.read(&mut buffer) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) => return Err(from_io(e)),
        }
    }
    Ok(())
}

// -------------------------------------------------------------- decryptor

/// Decrypts and verifies files with one set of keys.
pub struct Decryptor {
    unlocker: Unlocker,
}

enum OpenArchive {
    Zip(EncryptedZip),
    SevenZ(Box<EncryptedSevenZ>),
}

/// Result of a verification.
#[derive(Clone, Debug)]
pub struct VerifyInfo {
    pub format: FileFormat,
    /// Only for the `.omerta` format.
    pub header: Option<Header>,
    /// True if the payload was decrypted and authenticated with a key. With
    /// a key, it is only false for formats without authentication (7z).
    pub payloadAuthenticated: bool,
    /// True if an Ed25519 signature was checked.
    pub signatureVerified: bool,
    pub signer: Option<String>,
}

impl Decryptor {
    pub fn new(key: DecryptKey) -> Result<Self> {
        Ok(Self {
            unlocker: Unlocker::new(key)?,
        })
    }

    fn open<R: Read>(&self, mut reader: R) -> Result<(Header, DecryptReader<R>)> {
        let (header, rawHeader) = Header::read_from(&mut reader)?;
        self.unlocker.check_signer_policy(&header)?;
        let fileKey = self.unlocker.open_file_key(&header)?;
        let decryptor = DecryptReader::new(reader, &header, &rawHeader, &fileKey)?;
        Ok((header, decryptor))
    }

    /// Password for the formats of other programs, which cannot satisfy a
    /// signature requirement.
    fn compat_password(&self) -> Result<&str> {
        let key = &self.unlocker.key;
        if key.expectedSigner.is_some() || key.requireSignature {
            return Err(Error::NotSigned);
        }
        key.password
            .as_ref()
            .map(|p| p.as_str())
            .ok_or(Error::NoMatchingKey)
    }

    /// Decrypt any stream holding a single-file payload.
    pub fn decrypt_stream<R: Read + Send, W: Write>(
        &self,
        mut input: R,
        mut output: W,
    ) -> Result<u64> {
        let mut start = Vec::with_capacity(compat::MAGIC_LEN);
        (&mut input)
            .take(compat::MAGIC_LEN as u64)
            .read_to_end(&mut start)?;
        let format = FileFormat::detect(&start);
        let input = io::Cursor::new(start).chain(input);
        if let Some(format) = format.filter(|f| *f != FileFormat::Omerta) {
            let password = self.compat_password()?;
            let copied = decrypt_single(format, input, &mut output, password, &mut Vec::new())?;
            output.flush()?;
            return Ok(copied);
        }
        let (header, reader) = self.open(input)?;
        if header.payloadKind != PayloadKind::File {
            return Err(Error::InvalidParameter(
                "this file is a folder container; decrypt it to a path".into(),
            ));
        }
        let copied = read_file_payload(reader, header.compression, &mut output)?;
        output.flush()?;
        Ok(copied)
    }

    pub fn decrypt(
        &self,
        request: &DecryptRequest,
        flags: JobFlags,
        sink: &dyn ProgressSink,
        cancel: &CancelToken,
    ) -> Result<OutputInfo> {
        if cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
        ensure_writable_target(&request.output, flags.force)?;
        if same_path(&request.input, &request.output) {
            return Err(Error::InvalidParameter(
                "input and output are the same file".into(),
            ));
        }
        if let Some(format) =
            compat::detect_format(&request.input)?.filter(|f| *f != FileFormat::Omerta)
        {
            return self.decrypt_compat(request, format, flags, sink, cancel);
        }
        let source = File::open(&request.input).map_err(|e| Error::io_path(&request.input, e))?;
        let total = source.metadata().map(|m| m.len()).unwrap_or(0);
        let mut tracker = Tracker::new(sink, cancel, label_of(&request.input), total);
        let progressReader = ProgressReader {
            inner: source,
            tracker: &mut tracker,
        };
        let (header, decryptor) = self.open(BufReader::with_capacity(IO_BUFFER, progressReader))?;
        let signer = header.signerPublicKey.map(|k| to_hex(&k));
        let mut warnings = Vec::new();
        let bytesOut = match header.payloadKind {
            PayloadKind::File => {
                let temp = TempOutput::new_for(&request.output, false)?;
                let file = temp.create_file()?;
                let mut writer = BufWriter::with_capacity(IO_BUFFER, file);
                let copied = read_file_payload(decryptor, header.compression, &mut writer)?;
                let file = writer.into_inner().map_err(|e| Error::Io(e.into_error()))?;
                file.sync_all()?;
                drop(file);
                temp.persist(&request.output, flags.force)?;
                copied
            }
            PayloadKind::TarContainer => {
                let temp = TempOutput::new_for(&request.output, true)?;
                let extracted = match header.compression {
                    Compression::Zstd => {
                        let decoder = zstd::Decoder::new(decryptor)?;
                        let (decoder, extracted) = extract_tar(decoder, &temp.path, &mut warnings)?;
                        let mut rest = decoder.finish();
                        io::copy(&mut rest, &mut io::sink()).map_err(from_io)?;
                        extracted
                    }
                    Compression::None => {
                        let (decryptor, extracted) =
                            extract_tar(decryptor, &temp.path, &mut warnings)?;
                        decryptor.finish()?;
                        extracted
                    }
                };
                temp.persist(&request.output, flags.force)?;
                extracted
            }
        };
        Ok(OutputInfo {
            input: request.input.clone(),
            output: request.output.clone(),
            bytesIn: total,
            bytesOut,
            payloadKind: header.payloadKind,
            signer,
            warnings,
        })
    }

    fn decrypt_compat(
        &self,
        request: &DecryptRequest,
        format: FileFormat,
        flags: JobFlags,
        sink: &dyn ProgressSink,
        cancel: &CancelToken,
    ) -> Result<OutputInfo> {
        let password = self.compat_password()?;
        let input = &request.input;
        let source = File::open(input).map_err(|e| Error::io_path(input, e))?;
        let total = source.metadata().map(|m| m.len()).unwrap_or(0);
        let mut tracker = Tracker::new(sink, cancel, label_of(input), total);
        let mut warnings = Vec::new();
        let archive = match format {
            FileFormat::Zip => Some(OpenArchive::Zip(EncryptedZip::open(input)?)),
            FileFormat::SevenZ => Some(OpenArchive::SevenZ(Box::new(EncryptedSevenZ::open(
                input, password,
            )?))),
            _ => None,
        };
        let (bytesOut, payloadKind) = if let Some(mut archive) = archive {
            let isFile = match &archive {
                OpenArchive::Zip(zip) => zip.is_single_file(input, &request.output),
                OpenArchive::SevenZ(sevenz) => sevenz.is_single_file(input, &request.output),
            };
            let temp = TempOutput::new_for(&request.output, !isFile)?;
            let (target, kind) = if isFile {
                (ArchiveTarget::File(&temp.path), PayloadKind::File)
            } else {
                (ArchiveTarget::Folder(&temp.path), PayloadKind::TarContainer)
            };
            let extracted = match &mut archive {
                OpenArchive::Zip(zip) => {
                    zip.extract(password, target, &mut warnings, &mut tracker)?
                }
                OpenArchive::SevenZ(sevenz) => {
                    sevenz.extract(target, &mut warnings, &mut tracker)?
                }
            };
            temp.persist(&request.output, flags.force)?;
            (extracted, kind)
        } else {
            let temp = TempOutput::new_for(&request.output, false)?;
            let mut writer = BufWriter::with_capacity(IO_BUFFER, temp.create_file()?);
            let reader = ProgressReader {
                inner: source,
                tracker: &mut tracker,
            };
            let copied = decrypt_single(format, reader, &mut writer, password, &mut warnings)?;
            let file = writer.into_inner().map_err(|e| Error::Io(e.into_error()))?;
            file.sync_all()?;
            drop(file);
            temp.persist(&request.output, flags.force)?;
            (copied, PayloadKind::File)
        };
        Ok(OutputInfo {
            input: input.clone(),
            output: request.output.clone(),
            bytesIn: total,
            bytesOut,
            payloadKind,
            signer: None,
            warnings,
        })
    }

    /// Fully decrypt and authenticate without writing anything.
    pub fn verify(
        &self,
        input: &Path,
        sink: &dyn ProgressSink,
        cancel: &CancelToken,
    ) -> Result<VerifyInfo> {
        let source = File::open(input).map_err(|e| Error::io_path(input, e))?;
        let total = source.metadata().map(|m| m.len()).unwrap_or(0);
        let mut tracker = Tracker::new(sink, cancel, label_of(input), total);
        if let Some(format) = compat::detect_format(input)?.filter(|f| *f != FileFormat::Omerta) {
            verify_compat(input, format, self.compat_password()?, &mut tracker)?;
            return Ok(VerifyInfo {
                format,
                header: None,
                payloadAuthenticated: format.is_authenticated(),
                signatureVerified: false,
                signer: None,
            });
        }
        let progressReader = ProgressReader {
            inner: source,
            tracker: &mut tracker,
        };
        let (header, decryptor) = self.open(BufReader::with_capacity(IO_BUFFER, progressReader))?;
        decryptor.finish()?;
        Ok(VerifyInfo {
            signer: header.signerPublicKey.map(|k| to_hex(&k)),
            signatureVerified: header.is_signed(),
            payloadAuthenticated: true,
            format: FileFormat::Omerta,
            header: Some(header),
        })
    }
}

/// Write out a single-file payload, decompressing it if needed. Returns only
/// once the whole stream has been authenticated.
fn read_file_payload<R: Read, W: Write>(
    mut decryptor: DecryptReader<R>,
    compression: Compression,
    output: &mut W,
) -> Result<u64> {
    match compression {
        Compression::Zstd => {
            let mut decoder = zstd::Decoder::new(decryptor)?;
            let copied = io::copy(&mut decoder, output).map_err(from_io)?;
            let mut rest = decoder.finish();
            io::copy(&mut rest, &mut io::sink()).map_err(from_io)?;
            Ok(copied)
        }
        Compression::None => io::copy(&mut decryptor, output).map_err(from_io),
    }
}

fn extract_tar<R: Read>(
    reader: R,
    destination: &Path,
    warnings: &mut Vec<String>,
) -> Result<(R, u64)> {
    let mut archive = tar::Archive::new(reader);
    let mut extracted = 0u64;
    for entry in archive.entries().map_err(from_io)? {
        let mut entry = entry.map_err(from_io)?;
        let rawPath = entry.path().map_err(from_io)?.into_owned();
        let relative = safe_relative_path(&rawPath)?;
        let target = destination.join(&relative);
        match entry.header().entry_type() {
            tar::EntryType::Directory => {
                fs::create_dir_all(&target).map_err(|e| Error::io_path(&target, e))?;
            }
            tar::EntryType::Regular | tar::EntryType::Continuous => {
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent).map_err(|e| Error::io_path(parent, e))?;
                }
                let file = File::options()
                    .write(true)
                    .create_new(true)
                    .open(&target)
                    .map_err(|e| Error::io_path(&target, e))?;
                let mut writer = BufWriter::with_capacity(IO_BUFFER, file);
                extracted += io::copy(&mut entry, &mut writer).map_err(from_io)?;
                writer.flush().map_err(|e| Error::io_path(&target, e))?;
            }
            other => warnings.push(format!(
                "skipped archive entry '{}' of unsupported type {:?}",
                rawPath.display(),
                other
            )),
        }
    }
    Ok((archive.into_inner(), extracted))
}

// ---------------------------------------------------------------- helpers

/// Read only the header of a file.
pub fn inspect_path(path: &Path) -> Result<(Header, u64)> {
    let file = File::open(path).map_err(|e| Error::io_path(path, e))?;
    let size = file.metadata().map(|m| m.len()).unwrap_or(0);
    let (header, _) = Header::read_from(&mut BufReader::new(file))?;
    Ok((header, size))
}

/// Verify a file. With a decryptor, the payload is fully authenticated.
/// Without one, a signed file has its signature checked; an unsigned file
/// only gets a structural check of its header and size.
pub fn verify_path(
    path: &Path,
    decryptor: Option<&Decryptor>,
    sink: &dyn ProgressSink,
    cancel: &CancelToken,
) -> Result<VerifyInfo> {
    if let Some(decryptor) = decryptor {
        return decryptor.verify(path, sink, cancel);
    }
    if let Some(info) = compat::inspect_compat(path)? {
        return Ok(VerifyInfo {
            format: info.format,
            header: None,
            payloadAuthenticated: false,
            signatureVerified: false,
            signer: None,
        });
    }
    let (header, size) = inspect_path(path)?;
    if header.is_signed() {
        let file = File::open(path).map_err(|e| Error::io_path(path, e))?;
        let (header, signer) = verify_signature_only(BufReader::with_capacity(IO_BUFFER, file))?;
        return Ok(VerifyInfo {
            format: FileFormat::Omerta,
            header: Some(header),
            payloadAuthenticated: false,
            signatureVerified: true,
            signer: Some(to_hex(&signer)),
        });
    }
    let headerLen = header.encode()?.len() as u64;
    if size < headerLen + header.algorithm.tag_overhead() as u64 {
        return Err(Error::Truncated);
    }
    Ok(VerifyInfo {
        format: FileFormat::Omerta,
        header: Some(header),
        payloadAuthenticated: false,
        signatureVerified: false,
        signer: None,
    })
}

/// Convenience wrapper: encrypt one path with fresh options.
pub fn encrypt_path(
    input: &Path,
    output: Option<&Path>,
    folderMode: FolderMode,
    options: &EncryptOptions,
    flags: JobFlags,
) -> Result<Vec<OutputInfo>> {
    let encryptor = Encryptor::new(options)?;
    let cancel = CancelToken::new();
    plan_encrypt(&[input.to_path_buf()], output, folderMode, options.format)?
        .iter()
        .map(|request| encryptor.encrypt(request, flags, &crate::NoProgress, &cancel))
        .collect()
}

/// Convenience wrapper: decrypt one path.
pub fn decrypt_path(
    input: &Path,
    output: Option<&Path>,
    key: DecryptKey,
    flags: JobFlags,
) -> Result<Vec<OutputInfo>> {
    let decryptor = Decryptor::new(key)?;
    let cancel = CancelToken::new();
    plan_decrypt(&[input.to_path_buf()], output)?
        .iter()
        .map(|request| decryptor.decrypt(request, flags, &crate::NoProgress, &cancel))
        .collect()
}

/// Run jobs on a thread pool of `threads` workers (0 = number of CPUs).
/// Results come back in input order. Once `cancel` is set, pending jobs
/// fail with `Error::Cancelled`.
pub fn run_batch<T, F>(
    items: &[T],
    threads: usize,
    cancel: &CancelToken,
    job: F,
) -> Vec<std::result::Result<OutputInfo, Error>>
where
    T: Sync,
    F: Fn(&T) -> Result<OutputInfo> + Sync + Send,
{
    let run = || {
        items
            .par_iter()
            .map(|item| {
                if cancel.is_cancelled() {
                    Err(Error::Cancelled)
                } else {
                    job(item)
                }
            })
            .collect()
    };
    match rayon::ThreadPoolBuilder::new().num_threads(threads).build() {
        Ok(pool) => pool.install(run),
        Err(_) => run(),
    }
}
