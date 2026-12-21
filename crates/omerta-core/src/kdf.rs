//! Password-based key derivation (Argon2id or scrypt) and keyfiles.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use argon2::{Argon2, Params as ArgonParams, Version};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::{Error, Result};

pub const KDF_ARGON2ID: u8 = 1;
pub const KDF_SCRYPT: u8 = 2;

/// Hard limits accepted when *reading* a header, so that a hostile file
/// cannot make us allocate absurd amounts of memory or spin forever.
pub const ARGON2_MAX_MEMORY_KIB: u32 = 4 * 1024 * 1024;
pub const ARGON2_MAX_ITERATIONS: u32 = 64;
pub const ARGON2_MAX_PARALLELISM: u32 = 64;
pub const SCRYPT_MAX_LOG_N: u8 = 24;
pub const SCRYPT_MAX_R: u32 = 32;
pub const SCRYPT_MAX_P: u32 = 16;
/// scrypt uses 128 * r * N bytes; cap at 4 GiB.
const SCRYPT_MAX_MEMORY: u64 = 4 * 1024 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KdfParams {
    Argon2id {
        memoryKiB: u32,
        iterations: u32,
        parallelism: u32,
    },
    Scrypt {
        logN: u8,
        r: u32,
        p: u32,
    },
}

impl Default for KdfParams {
    fn default() -> Self {
        Self::argon2id_default()
    }
}

impl KdfParams {
    /// 256 MiB, 3 passes, 4 lanes.
    pub fn argon2id_default() -> Self {
        KdfParams::Argon2id {
            memoryKiB: 256 * 1024,
            iterations: 3,
            parallelism: 4,
        }
    }

    /// N = 2^17, r = 8, p = 1 (128 MiB).
    pub fn scrypt_default() -> Self {
        KdfParams::Scrypt {
            logN: 17,
            r: 8,
            p: 1,
        }
    }

    /// Very weak parameters; only for tests.
    #[doc(hidden)]
    pub fn insecure_for_tests() -> Self {
        KdfParams::Argon2id {
            memoryKiB: 64,
            iterations: 1,
            parallelism: 1,
        }
    }

    pub fn id(&self) -> u8 {
        match self {
            KdfParams::Argon2id { .. } => KDF_ARGON2ID,
            KdfParams::Scrypt { .. } => KDF_SCRYPT,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            KdfParams::Argon2id { .. } => "argon2id",
            KdfParams::Scrypt { .. } => "scrypt",
        }
    }

    pub fn describe(&self) -> String {
        match self {
            KdfParams::Argon2id {
                memoryKiB,
                iterations,
                parallelism,
            } => format!("Argon2id (m={memoryKiB} KiB, t={iterations}, p={parallelism})"),
            KdfParams::Scrypt { logN, r, p } => format!("scrypt (N=2^{logN}, r={r}, p={p})"),
        }
    }

    /// Check the parameters are within the accepted bounds.
    pub fn validate(&self) -> Result<()> {
        match *self {
            KdfParams::Argon2id {
                memoryKiB,
                iterations,
                parallelism,
            } => {
                if !(1..=ARGON2_MAX_PARALLELISM).contains(&parallelism) {
                    return Err(Error::InvalidParameter(
                        "argon2 parallelism out of range".into(),
                    ));
                }
                if !(1..=ARGON2_MAX_ITERATIONS).contains(&iterations) {
                    return Err(Error::InvalidParameter(
                        "argon2 iterations out of range".into(),
                    ));
                }
                if memoryKiB < 8 * parallelism || memoryKiB > ARGON2_MAX_MEMORY_KIB {
                    return Err(Error::InvalidParameter("argon2 memory out of range".into()));
                }
                Ok(())
            }
            KdfParams::Scrypt { logN, r, p } => {
                if !(1..=SCRYPT_MAX_LOG_N).contains(&logN)
                    || !(1..=SCRYPT_MAX_R).contains(&r)
                    || !(1..=SCRYPT_MAX_P).contains(&p)
                {
                    return Err(Error::InvalidParameter(
                        "scrypt parameters out of range".into(),
                    ));
                }
                let memory = 128u64 * u64::from(r) * (1u64 << logN);
                if memory > SCRYPT_MAX_MEMORY {
                    return Err(Error::InvalidParameter(
                        "scrypt memory exceeds 4 GiB".into(),
                    ));
                }
                Ok(())
            }
        }
    }

    /// Run the KDF, producing 32 bytes.
    pub fn derive(&self, password: &[u8], salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        self.validate()?;
        let mut out = Zeroizing::new([0u8; 32]);
        match *self {
            KdfParams::Argon2id {
                memoryKiB,
                iterations,
                parallelism,
            } => {
                let params = ArgonParams::new(memoryKiB, iterations, parallelism, Some(32))
                    .map_err(|e| Error::InvalidParameter(format!("argon2: {e}")))?;
                Argon2::new(argon2::Algorithm::Argon2id, Version::V0x13, params)
                    .hash_password_into(password, salt, out.as_mut())
                    .map_err(|e| Error::InvalidParameter(format!("argon2: {e}")))?;
            }
            KdfParams::Scrypt { logN, r, p } => {
                let params = scrypt::Params::new(logN, r, p)
                    .map_err(|e| Error::InvalidParameter(format!("scrypt: {e}")))?;
                scrypt::scrypt(password, salt, &params, out.as_mut())
                    .map_err(|e| Error::InvalidParameter(format!("scrypt: {e}")))?;
            }
        }
        Ok(out)
    }

    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        out.push(self.id());
        match *self {
            KdfParams::Argon2id {
                memoryKiB,
                iterations,
                parallelism,
            } => {
                out.extend_from_slice(&memoryKiB.to_le_bytes());
                out.extend_from_slice(&iterations.to_le_bytes());
                out.extend_from_slice(&parallelism.to_le_bytes());
            }
            KdfParams::Scrypt { logN, r, p } => {
                out.push(logN);
                out.extend_from_slice(&r.to_le_bytes());
                out.extend_from_slice(&p.to_le_bytes());
            }
        }
    }

    pub(crate) fn decode(cursor: &mut crate::util::Cursor<'_>) -> Result<Self> {
        let params = match cursor.u8()? {
            KDF_ARGON2ID => KdfParams::Argon2id {
                memoryKiB: cursor.u32()?,
                iterations: cursor.u32()?,
                parallelism: cursor.u32()?,
            },
            KDF_SCRYPT => KdfParams::Scrypt {
                logN: cursor.u8()?,
                r: cursor.u32()?,
                p: cursor.u32()?,
            },
            _ => return Err(Error::MalformedHeader("unknown KDF id")),
        };
        params
            .validate()
            .map_err(|_| Error::MalformedHeader("KDF parameters out of range"))?;
        Ok(params)
    }

    /// Parse "argon2id" or "scrypt", optionally with parameters:
    /// `argon2id:m=262144,t=3,p=4` or `scrypt:n=17,r=8,p=1`.
    pub fn parse(spec: &str) -> Result<Self> {
        let (name, rest) = match spec.split_once(':') {
            Some((name, rest)) => (name.trim().to_ascii_lowercase(), Some(rest)),
            None => (spec.trim().to_ascii_lowercase(), None),
        };
        let mut params = match name.as_str() {
            "argon2id" | "argon2" => Self::argon2id_default(),
            "scrypt" => Self::scrypt_default(),
            _ => {
                return Err(Error::InvalidParameter(format!(
                    "unknown KDF '{name}' (expected argon2id or scrypt)"
                )));
            }
        };
        if let Some(rest) = rest {
            for pair in rest.split(',').filter(|p| !p.trim().is_empty()) {
                let (key, value) = pair.split_once('=').ok_or_else(|| {
                    Error::InvalidParameter(format!("bad KDF parameter '{pair}'"))
                })?;
                let number: u32 = value.trim().parse().map_err(|_| {
                    Error::InvalidParameter(format!("bad KDF parameter value '{value}'"))
                })?;
                let key = key.trim().to_ascii_lowercase();
                match (&mut params, key.as_str()) {
                    (KdfParams::Argon2id { memoryKiB, .. }, "m") => *memoryKiB = number,
                    (KdfParams::Argon2id { iterations, .. }, "t") => *iterations = number,
                    (KdfParams::Argon2id { parallelism, .. }, "p") => *parallelism = number,
                    (KdfParams::Scrypt { logN, .. }, "n" | "logn") => {
                        *logN = u8::try_from(number).map_err(|_| {
                            Error::InvalidParameter("scrypt logN out of range".into())
                        })?
                    }
                    (KdfParams::Scrypt { r, .. }, "r") => *r = number,
                    (KdfParams::Scrypt { p, .. }, "p") => *p = number,
                    _ => {
                        return Err(Error::InvalidParameter(format!(
                            "unknown KDF parameter '{key}' for {name}"
                        )));
                    }
                }
            }
        }
        params.validate()?;
        Ok(params)
    }
}

/// Combine keyfiles into one 32-byte digest.
///
/// Each keyfile is hashed with SHA-256 (streamed, any size). The digests are
/// sorted, so the order in which keyfiles are given does not matter, then
/// hashed again with a domain separator.
pub fn keyfiles_digest(paths: &[PathBuf]) -> Result<Option<Zeroizing<[u8; 32]>>> {
    if paths.is_empty() {
        return Ok(None);
    }
    let mut digests: Vec<[u8; 32]> = Vec::with_capacity(paths.len());
    for path in paths {
        digests.push(hash_file(path)?);
    }
    digests.sort_unstable();
    let mut hasher = Sha256::new();
    hasher.update(b"omerta/v1/keyfiles");
    for digest in &digests {
        hasher.update(digest);
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&hasher.finalize());
    for digest in &mut digests {
        zeroize::Zeroize::zeroize(digest);
    }
    Ok(Some(out))
}

fn hash_file(path: &Path) -> Result<[u8; 32]> {
    let mut file = File::open(path).map_err(|e| Error::io_path(path, e))?;
    let mut hasher = Sha256::new();
    let mut buffer = Zeroizing::new(vec![0u8; 64 * 1024]);
    loop {
        let readCount = file
            .read(&mut buffer)
            .map_err(|e| Error::io_path(path, e))?;
        if readCount == 0 {
            break;
        }
        hasher.update(&buffer[..readCount]);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&hasher.finalize());
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_specs() {
        assert_eq!(
            KdfParams::parse("argon2id").unwrap(),
            KdfParams::argon2id_default()
        );
        assert_eq!(
            KdfParams::parse("argon2id:m=65536,t=2,p=1").unwrap(),
            KdfParams::Argon2id {
                memoryKiB: 65536,
                iterations: 2,
                parallelism: 1
            }
        );
        assert_eq!(
            KdfParams::parse("scrypt:n=15,r=8,p=2").unwrap(),
            KdfParams::Scrypt {
                logN: 15,
                r: 8,
                p: 2
            }
        );
        assert!(KdfParams::parse("pbkdf2").is_err());
        assert!(KdfParams::parse("scrypt:n=40").is_err());
        assert!(KdfParams::parse("argon2id:m=1").is_err());
    }

    #[test]
    fn derive_is_deterministic() {
        let params = KdfParams::insecure_for_tests();
        let first = params.derive(b"pw", b"0123456789abcdef").unwrap();
        let second = params.derive(b"pw", b"0123456789abcdef").unwrap();
        let other = params.derive(b"pw2", b"0123456789abcdef").unwrap();
        assert_eq!(*first, *second);
        assert_ne!(*first, *other);
        let scryptParams = KdfParams::Scrypt {
            logN: 4,
            r: 8,
            p: 1,
        };
        assert_eq!(scryptParams.derive(b"pw", b"salt").unwrap().len(), 32);
    }
}
