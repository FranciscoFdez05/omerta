//! Omerta core: file and folder encryption.
//!
//! Everything cryptographic lives here. The CLI and the desktop app only
//! call into this crate. Only audited primitives are used (RustCrypto,
//! dalek, ml-kem); see `docs/FORMAT.md` for the on-disk format.
#![allow(non_snake_case)]
#![forbid(unsafe_code)]

pub mod algorithm;
pub mod compat;
pub mod error;
pub mod format;
pub mod fsops;
pub mod kdf;
pub mod keys;
pub mod progress;
pub mod seal;
pub mod shred;
pub mod stream;

mod serpent256;
mod util;

pub use algorithm::Algorithm;
pub use compat::{CompatInfo, FileFormat, detect_format, inspect_compat};
pub use error::{Error, Result};
pub use format::{Compression, Header, PayloadKind, Slot};
pub use fsops::{
    DecryptRequest, Decryptor, EncryptRequest, Encryptor, FolderMode, JobFlags, OutputInfo,
    VerifyInfo, decrypt_path, default_decrypt_output, default_encrypt_output, encrypt_path,
    inspect_path, plan_decrypt, plan_encrypt, run_batch, verify_path,
};
pub use kdf::KdfParams;
pub use keys::{PublicKeyBundle, SecretKeyBundle};
pub use progress::{CancelToken, NoProgress, ProgressSink};
pub use seal::{DecryptKey, EncryptKey, EncryptOptions};

/// Extension used for encrypted files, without the dot.
pub const FILE_EXTENSION: &str = "omerta";
