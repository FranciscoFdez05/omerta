//! Multi-gigabyte streaming test. Ignored by default because it writes
//! about 3 GiB to the temp folder; run with
//! `cargo test -p omerta-core --release --test large -- --ignored`.
#![allow(non_snake_case)]

mod common;

use std::fs::File;
use std::io::{self, BufWriter, Read, Write};

use common::*;
use omerta_core::{Algorithm, CancelToken, Decryptor, Encryptor, NoProgress};
use sha2::{Digest, Sha256};

/// Endless deterministic byte source.
struct Generator {
    state: u64,
    remaining: u64,
}

impl Read for Generator {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = (buffer.len() as u64).min(self.remaining) as usize;
        for chunk in buffer[..count].chunks_mut(8) {
            self.state ^= self.state << 13;
            self.state ^= self.state >> 7;
            self.state ^= self.state << 17;
            let bytes = self.state.to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        self.remaining -= count as u64;
        Ok(count)
    }
}

struct HashWriter(Sha256, u64);

impl Write for HashWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0.update(data);
        self.1 += data.len() as u64;
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
#[ignore = "writes ~3 GiB; run explicitly"]
fn three_gigabytes_roundtrip() {
    const SIZE: u64 = 3 * 1024 * 1024 * 1024 + 12345;
    let dir = tempfile::tempdir().unwrap();
    let sealedPath = dir.path().join("huge.omerta");

    let mut expected = HashWriter(Sha256::new(), 0);
    io::copy(
        &mut Generator {
            state: 0x1234_5678_9abc_def1,
            remaining: SIZE,
        },
        &mut expected,
    )
    .unwrap();

    let mut options = password_options(Algorithm::XChaCha20Poly1305);
    options.chunkSizeLog2 = 20;
    let encryptor = Encryptor::new(&options).unwrap();
    let sealed = BufWriter::new(File::create(&sealedPath).unwrap());
    encryptor
        .encrypt_stream(
            Generator {
                state: 0x1234_5678_9abc_def1,
                remaining: SIZE,
            },
            sealed,
        )
        .unwrap();

    let decryptor = Decryptor::new(password_key(PASSWORD)).unwrap();
    let mut actual = HashWriter(Sha256::new(), 0);
    decryptor
        .decrypt_stream(
            io::BufReader::new(File::open(&sealedPath).unwrap()),
            &mut actual,
        )
        .unwrap();
    assert_eq!(actual.1, SIZE);
    assert_eq!(actual.0.finalize(), expected.0.finalize());

    let info = omerta_core::verify_path(
        &sealedPath,
        Some(&decryptor),
        &NoProgress,
        &CancelToken::new(),
    )
    .unwrap();
    assert!(info.payloadAuthenticated);
}
