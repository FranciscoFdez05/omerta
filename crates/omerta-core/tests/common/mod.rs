#![allow(non_snake_case, dead_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use omerta_core::seal::EncryptKey;
use omerta_core::{Algorithm, DecryptKey, EncryptOptions, KdfParams, SecretKeyBundle};
use zeroize::Zeroizing;

pub const PASSWORD: &str = "correct horse battery staple";

pub fn fast_kdf() -> KdfParams {
    KdfParams::insecure_for_tests()
}

pub fn password_options(algorithm: Algorithm) -> EncryptOptions {
    let mut options = EncryptOptions::new(EncryptKey::Password {
        password: Zeroizing::new(PASSWORD.to_string()),
        kdf: fast_kdf(),
        keyfiles: Vec::new(),
    });
    options.algorithm = algorithm;
    options.chunkSizeLog2 = 12;
    options
}

pub fn password_key(password: &str) -> DecryptKey {
    DecryptKey {
        password: Some(Zeroizing::new(password.to_string())),
        ..DecryptKey::default()
    }
}

/// Key pairs are generated once per test binary.
pub fn identity(postQuantum: bool) -> Arc<SecretKeyBundle> {
    static CLASSIC: OnceLock<Arc<SecretKeyBundle>> = OnceLock::new();
    static HYBRID: OnceLock<Arc<SecretKeyBundle>> = OnceLock::new();
    let cell = if postQuantum { &HYBRID } else { &CLASSIC };
    Arc::clone(cell.get_or_init(|| Arc::new(SecretKeyBundle::generate(postQuantum).unwrap())))
}

pub fn recipient_options(algorithm: Algorithm, recipients: &[&SecretKeyBundle]) -> EncryptOptions {
    let mut options = EncryptOptions::new(EncryptKey::Recipients(
        recipients.iter().map(|r| r.public().clone()).collect(),
    ));
    options.algorithm = algorithm;
    options.chunkSizeLog2 = 12;
    options
}

pub fn identity_key(identity: Arc<SecretKeyBundle>) -> DecryptKey {
    DecryptKey {
        identity: Some(identity),
        ..DecryptKey::default()
    }
}

/// Deterministic pseudo-random bytes (xorshift), so failures reproduce.
pub fn pseudo_random(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9e3779b97f4a7c15) | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 24) as u8
        })
        .collect()
}

/// Collect a directory tree as (relative path, contents or None for dirs).
pub fn snapshot(root: &Path) -> Vec<(PathBuf, Option<Vec<u8>>)> {
    let mut out = Vec::new();
    fn visit(root: &Path, current: &Path, out: &mut Vec<(PathBuf, Option<Vec<u8>>)>) {
        let mut children: Vec<_> = fs::read_dir(current).unwrap().map(|e| e.unwrap()).collect();
        children.sort_by_key(|c| c.file_name());
        for child in children {
            let path = child.path();
            let relative = path.strip_prefix(root).unwrap().to_path_buf();
            if path.is_dir() {
                out.push((relative, None));
                visit(root, &path, out);
            } else {
                out.push((relative, Some(fs::read(&path).unwrap())));
            }
        }
    }
    visit(root, root, &mut out);
    out
}

/// True if a directory contains leftover temporary files.
pub fn has_temp_leftovers(dir: &Path) -> bool {
    fs::read_dir(dir).unwrap().any(|e| {
        e.unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".omerta-")
    })
}
