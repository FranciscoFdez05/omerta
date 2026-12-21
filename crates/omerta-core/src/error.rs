use std::path::PathBuf;

/// Errors returned by omerta-core.
///
/// Authentication failures are deliberately coarse: a wrong password, a
/// wrong key and a tampered file look the same from the outside.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("I/O error on '{path}': {source}")]
    IoPath {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("not an Omerta file (bad magic bytes)")]
    BadMagic,

    #[error("unsupported format version {0}")]
    UnsupportedVersion(u16),

    #[error("malformed header: {0}")]
    MalformedHeader(&'static str),

    #[error("invalid parameter: {0}")]
    InvalidParameter(String),

    #[error("no key slot could be opened: wrong password, keyfile or private key")]
    NoMatchingKey,

    #[error("authentication failed: the data is corrupted or has been tampered with")]
    AuthenticationFailed,

    #[error("file is truncated")]
    Truncated,

    #[error("signature verification failed")]
    BadSignature,

    #[error("the file is signed by a different key than expected")]
    UnexpectedSigner,

    #[error("the file is not signed")]
    NotSigned,

    #[error("invalid key file: {0}")]
    InvalidKeyFile(&'static str),

    #[error("output already exists: '{0}' (use force to overwrite)")]
    OutputExists(PathBuf),

    #[error("unsafe path in archive: '{0}'")]
    UnsafeArchivePath(String),

    #[error("operation cancelled")]
    Cancelled,

    #[error("random number generator failure")]
    Rng,
}

impl Error {
    pub(crate) fn io_path(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Error::IoPath {
            path: path.into(),
            source,
        }
    }

    /// True for errors that mean "the key was wrong or the data was altered".
    pub fn is_auth_failure(&self) -> bool {
        matches!(
            self,
            Error::NoMatchingKey
                | Error::AuthenticationFailed
                | Error::Truncated
                | Error::BadSignature
                | Error::UnexpectedSigner
        )
    }
}

pub type Result<T> = std::result::Result<T, Error>;
