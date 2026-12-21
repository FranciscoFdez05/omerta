//! Best-effort secure deletion.
//!
//! The file is overwritten in place with random data, flushed to disk,
//! truncated, renamed to a random name and removed. This is meaningful on
//! traditional hard disks. On SSDs, flash drives, copy-on-write or
//! journaling file systems (Btrfs, ZFS, APFS, NTFS with shadow copies),
//! cloud-synced folders and VM disks, the old blocks may survive anyway.
//! Full-disk encryption is the only reliable protection there.

use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::error::{Error, Result};
use crate::progress::CancelToken;
use crate::util::{random_array, random_fill, to_hex};

/// Warning to show users before shredding.
pub const SSD_WARNING: &str = "Secure deletion overwrites the file in place. On SSDs, flash media, \
copy-on-write or journaling file systems, cloud-synced folders and snapshots the original data \
may still be recoverable. Use full-disk encryption for real protection.";

/// Overwrite and delete a single file.
pub fn shred_file(path: &Path, cancel: &CancelToken) -> Result<()> {
    let metadata = fs::symlink_metadata(path).map_err(|e| Error::io_path(path, e))?;
    if !metadata.is_file() {
        return Err(Error::InvalidParameter(format!(
            "'{}' is not a regular file",
            path.display()
        )));
    }
    let length = metadata.len();
    {
        let mut file = OpenOptions::new()
            .write(true)
            .open(path)
            .map_err(|e| Error::io_path(path, e))?;
        let mut block = vec![0u8; 1024 * 1024];
        file.seek(SeekFrom::Start(0))?;
        let mut remaining = length;
        while remaining > 0 {
            if cancel.is_cancelled() {
                return Err(Error::Cancelled);
            }
            let size = remaining.min(block.len() as u64) as usize;
            random_fill(&mut block[..size])?;
            file.write_all(&block[..size])
                .map_err(|e| Error::io_path(path, e))?;
            remaining -= size as u64;
        }
        file.sync_all().map_err(|e| Error::io_path(path, e))?;
        file.set_len(0).map_err(|e| Error::io_path(path, e))?;
        file.sync_all().map_err(|e| Error::io_path(path, e))?;
    }
    let renamed = random_sibling(path)?;
    let target = match fs::rename(path, &renamed) {
        Ok(()) => renamed,
        Err(_) => path.to_path_buf(),
    };
    fs::remove_file(&target).map_err(|e| Error::io_path(&target, e))
}

/// Shred a file, or every file under a directory and then the directories.
pub fn shred_path(path: &Path, cancel: &CancelToken) -> Result<()> {
    let metadata = fs::symlink_metadata(path).map_err(|e| Error::io_path(path, e))?;
    if metadata.is_dir() {
        for entry in fs::read_dir(path).map_err(|e| Error::io_path(path, e))? {
            let entry = entry.map_err(|e| Error::io_path(path, e))?;
            shred_path(&entry.path(), cancel)?;
        }
        fs::remove_dir(path).map_err(|e| Error::io_path(path, e))
    } else if metadata.is_file() {
        shred_file(path, cancel)
    } else {
        // Symlinks and special files: remove the link itself only.
        fs::remove_file(path).map_err(|e| Error::io_path(path, e))
    }
}

fn random_sibling(path: &Path) -> Result<PathBuf> {
    let name = to_hex(&random_array::<12>()?);
    Ok(path.with_file_name(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shreds_files_and_folders() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("secret.txt");
        fs::write(&file, b"top secret").unwrap();
        shred_file(&file, &CancelToken::new()).unwrap();
        assert!(!file.exists());

        let nested = dir.path().join("a").join("b");
        fs::create_dir_all(&nested).unwrap();
        fs::write(nested.join("x.bin"), vec![1u8; 5000]).unwrap();
        fs::write(dir.path().join("a").join("y.bin"), b"").unwrap();
        shred_path(&dir.path().join("a"), &CancelToken::new()).unwrap();
        assert!(!dir.path().join("a").exists());
    }
}
