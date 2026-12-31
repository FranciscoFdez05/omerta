//! Updates Omerta from its GitHub releases.
//!
//! `SHA256SUMS`, published with every release, names all its files with their
//! version, so one small request tells the newest version and the hash that
//! the download must have. Nothing here runs unless the user asks for it.
#![allow(non_snake_case)]
#![forbid(unsafe_code)]

use std::fmt;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use sha2::{Digest, Sha256};
use tempfile::TempPath;

pub const RELEASES_URL: &str = "https://github.com/FranciscoFdez05/omerta/releases";

const MAX_SUMS_SIZE: u64 = 64 * 1024;
const MAX_DOWNLOAD_SIZE: u64 = 512 * 1024 * 1024;
/// Added to the name of the replaced program, which Windows cannot delete
/// while it runs. [`clean_previous`] deletes it later.
const OLD_SUFFIX: &str = ".omerta-old";

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("cannot reach GitHub: {0}")]
    Network(#[from] Box<ureq::Error>),

    #[error("the download was interrupted: {0}")]
    Interrupted(io::Error),

    #[error("the latest release has no files for this system")]
    NoPackage,

    #[error("the download does not match its SHA-256 and was discarded")]
    Checksum,

    #[error("cannot replace '{path}': {source}")]
    Replace { path: PathBuf, source: io::Error },

    #[error("the new version does not run on this system")]
    DoesNotRun,

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("operation cancelled")]
    Cancelled,
}

pub type Result<T> = std::result::Result<T, Error>;

/// Version of a release: three numbers, compared in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version([u32; 3]);

impl Version {
    /// The version of this program.
    pub fn current() -> Self {
        env!("CARGO_PKG_VERSION")
            .parse()
            .expect("the package version has three numbers")
    }
}

impl FromStr for Version {
    type Err = ();

    fn from_str(text: &str) -> std::result::Result<Self, ()> {
        let mut parts = text.split('.');
        let mut numbers = [0; 3];
        for number in &mut numbers {
            let part = parts.next().ok_or(())?;
            if !part.bytes().all(|b| b.is_ascii_digit()) {
                return Err(());
            }
            *number = part.parse().map_err(|_| ())?;
        }
        match parts.next() {
            None => Ok(Self(numbers)),
            Some(_) => Err(()),
        }
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [major, minor, patch] = self.0;
        write!(f, "{major}.{minor}.{patch}")
    }
}

/// What has to be updated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Package {
    /// The command line tool.
    Cli,
    /// The desktop app as a single file.
    Desktop,
    /// The Windows installer of the desktop app.
    Installer,
}

impl Package {
    /// Text before and after the version in the name of its file, as
    /// scripts/package.py writes them.
    fn file_name(self) -> Option<(&'static str, String)> {
        let arch = match std::env::consts::ARCH {
            "x86_64" => "x64",
            "x86" => "x86",
            "aarch64" => "arm64",
            _ => return None,
        };
        match (std::env::consts::OS, self) {
            ("windows", Self::Cli) => Some(("omerta-cli-", format!("-win-{arch}.exe"))),
            ("windows", Self::Desktop) => Some(("Omerta-", format!("-win-{arch}-portable.exe"))),
            ("windows", Self::Installer) => Some(("Omerta-", format!("-win-{arch}-setup.exe"))),
            ("linux", Self::Cli | Self::Desktop) => {
                Some(("omerta-", format!("-linux-{arch}.tar.gz")))
            }
            _ => None,
        }
    }
}

/// The newest release of a package.
#[derive(Clone, Debug)]
pub struct Release {
    pub version: Version,
    package: Package,
    fileName: String,
    sha256: String,
}

impl Release {
    pub fn is_newer(&self) -> bool {
        self.version > Version::current()
    }

    fn find(sums: &str, package: Package) -> Option<Self> {
        let (prefix, suffix) = package.file_name()?;
        sums.lines().find_map(|line| {
            let (hash, name) = line.split_once(' ')?;
            // Two spaces, or a space and an asterisk (binary mode).
            let name = name.strip_prefix([' ', '*'])?;
            let version = name.strip_prefix(prefix)?.strip_suffix(&suffix)?;
            let isHash = hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit());
            Some(Self {
                version: version.parse().ok()?,
                package,
                fileName: name.to_string(),
                sha256: isHash.then(|| hash.to_ascii_lowercase())?,
            })
        })
    }
}

/// Client for the releases page.
pub struct Updater {
    agent: ureq::Agent,
    releasesUrl: String,
}

impl Default for Updater {
    fn default() -> Self {
        Self::new(RELEASES_URL, true)
    }
}

impl Updater {
    fn new(releasesUrl: &str, httpsOnly: bool) -> Self {
        #[cfg(windows)]
        let provider = ureq::tls::TlsProvider::NativeTls;
        #[cfg(not(windows))]
        let provider = ureq::tls::TlsProvider::Rustls;
        let tls = ureq::tls::TlsConfig::builder()
            .provider(provider)
            .root_certs(ureq::tls::RootCerts::PlatformVerifier)
            .build();
        let timeout = Some(Duration::from_secs(30));
        let agent = ureq::Agent::config_builder()
            .https_only(httpsOnly)
            .tls_config(tls)
            .user_agent("omerta-update")
            .timeout_connect(timeout)
            .timeout_recv_response(timeout)
            .timeout_per_read(timeout)
            .build()
            .new_agent();
        Self {
            agent,
            releasesUrl: releasesUrl.to_string(),
        }
    }

    /// Ask GitHub for the newest release.
    pub fn latest(&self, package: Package) -> Result<Release> {
        let url = format!("{}/latest/download/SHA256SUMS", self.releasesUrl);
        let sums = self
            .agent
            .get(&url)
            .call()
            .and_then(|mut response| {
                response
                    .body_mut()
                    .with_config()
                    .limit(MAX_SUMS_SIZE)
                    .read_to_string()
            })
            .map_err(Box::new)?;
        Release::find(&sums, package).ok_or(Error::NoPackage)
    }

    /// Download the program (or installer) of a release into `folder` and
    /// check its hash. The file is deleted when the result is dropped.
    ///
    /// `progress` receives the bytes read and the total (0 if unknown), and
    /// returns false to cancel.
    pub fn download(
        &self,
        release: &Release,
        folder: &Path,
        progress: &mut dyn FnMut(u64, u64) -> bool,
    ) -> Result<TempPath> {
        let url = format!(
            "{}/download/v{}/{}",
            self.releasesUrl, release.version, release.fileName
        );
        // Before the download, so that a protected folder is known at once.
        let mut output = tempfile::Builder::new()
            .prefix(".omerta-update-")
            .suffix(std::env::consts::EXE_SUFFIX)
            .tempfile_in(folder)
            .map_err(|source| Error::Replace {
                path: folder.to_path_buf(),
                source,
            })?;

        let response = self.agent.get(&url).call().map_err(Box::new)?;
        let total = response.body().content_length().unwrap_or(0);
        let mut body = response
            .into_body()
            .into_with_config()
            .limit(MAX_DOWNLOAD_SIZE)
            .reader();
        let mut hasher = Sha256::new();
        let mut buffer = vec![0; 64 * 1024];
        let mut received = 0;
        loop {
            if !progress(received, total) {
                return Err(Error::Cancelled);
            }
            let count = body.read(&mut buffer).map_err(Error::Interrupted)?;
            if count == 0 {
                break;
            }
            hasher.update(&buffer[..count]);
            output.write_all(&buffer[..count])?;
            received += count as u64;
        }
        let digest: String = hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        if digest != release.sha256 {
            return Err(Error::Checksum);
        }
        unpack(output, release.package, folder)
    }
}

/// The Windows files are ready to use.
#[cfg(windows)]
fn unpack(file: tempfile::NamedTempFile, _package: Package, _folder: &Path) -> Result<TempPath> {
    file.as_file().sync_all()?;
    Ok(file.into_temp_path())
}

/// Take the program out of the .tar.gz.
#[cfg(not(windows))]
fn unpack(mut file: tempfile::NamedTempFile, package: Package, folder: &Path) -> Result<TempPath> {
    use std::io::Seek;
    use std::os::unix::fs::PermissionsExt;

    let program = match package {
        Package::Cli => "omerta",
        Package::Desktop | Package::Installer => "omerta-desktop",
    };
    file.rewind()?;
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(file));
    for entry in archive.entries()? {
        let mut entry = entry?;
        let isProgram = entry.header().entry_type().is_file()
            && entry.path()?.file_name() == Some(program.as_ref());
        if !isProgram {
            continue;
        }
        let mut output = tempfile::Builder::new()
            .prefix(".omerta-update-")
            .tempfile_in(folder)?;
        io::copy(&mut entry, &mut output)?;
        output
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o755))?;
        output.as_file().sync_all()?;
        return Ok(output.into_temp_path());
    }
    Err(Error::NoPackage)
}

/// Path of the running program, without symbolic links: the update has to
/// replace the program and not the link.
pub fn current_program() -> Result<PathBuf> {
    Ok(fs::canonicalize(std::env::current_exe()?)?)
}

/// Check that a downloaded command line tool starts here and is `version`.
/// It protects those who compiled Omerta because the published files do not
/// work on their system.
pub fn check_runs(program: &Path, version: Version) -> Result<()> {
    let output = std::process::Command::new(program)
        .arg("--version")
        .output()
        .map_err(|_| Error::DoesNotRun)?;
    let text = String::from_utf8_lossy(&output.stdout);
    let reported = text.split_whitespace().last().and_then(|v| v.parse().ok());
    if output.status.success() && reported == Some(version) {
        Ok(())
    } else {
        Err(Error::DoesNotRun)
    }
}

/// Put `new`, a file of the same folder, in the place of `program`, which can
/// be running. If it fails, `program` stays as it was.
pub fn replace_program(program: &Path, new: TempPath) -> Result<()> {
    let failed = |source| Error::Replace {
        path: program.to_path_buf(),
        source,
    };
    #[cfg(windows)]
    {
        // A running program can be renamed, but not overwritten.
        let old = old_path(program);
        fs::rename(program, &old).map_err(failed)?;
        if let Err(error) = new.persist(program) {
            let _ = fs::rename(&old, program);
            return Err(failed(error.error));
        }
        let _ = fs::remove_file(&old);
    }
    #[cfg(not(windows))]
    {
        let permissions = fs::metadata(program).map_err(failed)?.permissions();
        fs::File::open(&new)
            .and_then(|file| file.set_permissions(permissions))
            .map_err(failed)?;
        new.persist(program).map_err(|e| failed(e.error))?;
    }
    Ok(())
}

fn old_path(program: &Path) -> PathBuf {
    let mut name = program.as_os_str().to_owned();
    name.push(OLD_SUFFIX);
    name.into()
}

/// Delete the program that an update replaced. Returns false if it is still
/// there because it has not finished yet.
pub fn clean_previous() -> bool {
    let Ok(program) = current_program() else {
        return true;
    };
    match fs::remove_file(old_path(&program)) {
        Ok(()) => true,
        Err(error) => error.kind() == io::ErrorKind::NotFound,
    }
}

#[cfg(test)]
mod tests;
