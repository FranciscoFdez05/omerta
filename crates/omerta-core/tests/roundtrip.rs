#![allow(non_snake_case)]

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use common::*;
use omerta_core::seal::EncryptKey;
use omerta_core::{
    Algorithm, CancelToken, Compression, DecryptKey, DecryptRequest, Decryptor, EncryptOptions,
    EncryptRequest, Encryptor, Error, FileFormat, FolderMode, JobFlags, KdfParams, NoProgress,
    PayloadKind, ProgressSink, Slot, inspect_path, plan_decrypt, plan_encrypt, run_batch,
    verify_path,
};
use zeroize::Zeroizing;

const CHUNK: usize = 4096;
const SIZES: [usize; 7] = [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK, 3 * CHUNK + 17];

fn encrypt_one(options: &EncryptOptions, input: &Path, output: &Path) -> omerta_core::Result<()> {
    Encryptor::new(options)?.encrypt(
        &EncryptRequest {
            input: input.to_path_buf(),
            output: output.to_path_buf(),
            isContainer: input.is_dir(),
        },
        JobFlags::default(),
        &NoProgress,
        &CancelToken::new(),
    )?;
    Ok(())
}

fn decrypt_one(key: DecryptKey, input: &Path, output: &Path) -> omerta_core::Result<()> {
    Decryptor::new(key)?.decrypt(
        &DecryptRequest {
            input: input.to_path_buf(),
            output: output.to_path_buf(),
        },
        JobFlags::default(),
        &NoProgress,
        &CancelToken::new(),
    )?;
    Ok(())
}

fn roundtrip_file(options: &EncryptOptions, key: DecryptKey, size: usize, seed: u64) {
    let dir = tempfile::tempdir().unwrap();
    let plain = dir.path().join("plain.bin");
    let sealed = dir.path().join("plain.bin.omerta");
    let restored = dir.path().join("restored.bin");
    let data = pseudo_random(size, seed);
    fs::write(&plain, &data).unwrap();
    encrypt_one(options, &plain, &sealed).unwrap();
    let ciphertext = fs::read(&sealed).unwrap();
    assert!(size < 64 || !ciphertext.windows(64).any(|w| w == &data[..64]));
    decrypt_one(key, &sealed, &restored).unwrap();
    assert_eq!(fs::read(&restored).unwrap(), data, "size {size}");
    assert!(!has_temp_leftovers(dir.path()));
}

#[test]
fn roundtrip_password_every_algorithm_and_size() {
    for algorithm in Algorithm::ALL {
        for (index, size) in SIZES.iter().enumerate() {
            roundtrip_file(
                &password_options(algorithm),
                password_key(PASSWORD),
                *size,
                index as u64,
            );
        }
    }
}

#[test]
fn compressed_files_roundtrip_every_algorithm_and_size() {
    for algorithm in Algorithm::ALL {
        let mut options = password_options(algorithm);
        options.compress = true;
        for (index, size) in SIZES.iter().enumerate() {
            roundtrip_file(&options, password_key(PASSWORD), *size, index as u64);
        }
    }
}

#[test]
fn compressed_file_shrinks_and_detects_damage() {
    let dir = tempfile::tempdir().unwrap();
    let plain = dir.path().join("log.txt");
    let data = b"the same line again and again\n".repeat(20_000);
    fs::write(&plain, &data).unwrap();
    let mut options = password_options(Algorithm::XChaCha20Poly1305);
    options.compress = true;
    options.chunkSizeLog2 = 12;
    for level in [1, 3, 19] {
        options.compressionLevel = level;
        let sealed = dir.path().join(format!("log-{level}.omerta"));
        encrypt_one(&options, &plain, &sealed).unwrap();
        let (header, size) = inspect_path(&sealed).unwrap();
        assert_eq!(header.payloadKind, PayloadKind::File);
        assert_eq!(header.compression, Compression::Zstd);
        assert!(size < data.len() as u64 / 10);
    }

    let sealed = dir.path().join("log-3.omerta");
    let intact = fs::read(&sealed).unwrap();
    let out = dir.path().join("out");
    let mut flipped = intact.clone();
    *flipped.last_mut().unwrap() ^= 1;
    let truncated = intact[..intact.len() - 1].to_vec();
    let mut extended = intact;
    extended.push(0);
    for bad in [flipped, truncated, extended] {
        fs::write(&sealed, bad).unwrap();
        assert!(matches!(
            decrypt_one(password_key(PASSWORD), &sealed, &out),
            Err(Error::AuthenticationFailed)
        ));
        assert!(!out.exists());
    }
    assert!(!has_temp_leftovers(dir.path()));
}

#[test]
fn compressed_streams_roundtrip() {
    let mut options = password_options(Algorithm::TripleCascade);
    options.compress = true;
    let data = pseudo_random(3 * CHUNK + 17, 5);
    let mut sealed = Vec::new();
    Encryptor::new(&options)
        .unwrap()
        .encrypt_stream(&data[..], &mut sealed)
        .unwrap();
    let mut restored = Vec::new();
    Decryptor::new(password_key(PASSWORD))
        .unwrap()
        .decrypt_stream(&sealed[..], &mut restored)
        .unwrap();
    assert_eq!(restored, data);
}

#[test]
fn roundtrip_scrypt() {
    let mut options = password_options(Algorithm::Aes256GcmSiv);
    options.key = EncryptKey::Password {
        password: Zeroizing::new(PASSWORD.into()),
        kdf: KdfParams::Scrypt {
            logN: 4,
            r: 8,
            p: 1,
        },
        keyfiles: Vec::new(),
    };
    roundtrip_file(&options, password_key(PASSWORD), 10_000, 3);
}

#[test]
fn roundtrip_recipients_classic_and_hybrid() {
    for postQuantum in [false, true] {
        let me = identity(postQuantum);
        for algorithm in Algorithm::ALL {
            for size in [0, CHUNK, 2 * CHUNK + 3] {
                roundtrip_file(
                    &recipient_options(algorithm, &[&me]),
                    identity_key(Arc::clone(&me)),
                    size,
                    7,
                );
            }
        }
    }
}

#[test]
fn every_recipient_can_decrypt_and_strangers_cannot() {
    let alice = identity(false);
    let bob = identity(true);
    let mallory = Arc::new(omerta_core::SecretKeyBundle::generate(true).unwrap());
    let options = recipient_options(Algorithm::XChaCha20Poly1305, &[&alice, &bob]);
    let dir = tempfile::tempdir().unwrap();
    let plain = dir.path().join("note.txt");
    fs::write(&plain, b"for alice and bob").unwrap();
    let sealed = dir.path().join("note.txt.omerta");
    encrypt_one(&options, &plain, &sealed).unwrap();

    let (header, _) = inspect_path(&sealed).unwrap();
    assert!(matches!(header.slots[0], Slot::X25519 { .. }));
    assert!(matches!(header.slots[1], Slot::X25519MlKem768 { .. }));

    for (name, who) in [("a", alice), ("b", bob)] {
        let out = dir.path().join(name);
        decrypt_one(identity_key(who), &sealed, &out).unwrap();
        assert_eq!(fs::read(out).unwrap(), b"for alice and bob");
    }
    let out = dir.path().join("m");
    let result = decrypt_one(identity_key(mallory), &sealed, &out);
    assert!(matches!(result, Err(Error::NoMatchingKey)));
    assert!(!out.exists());
}

#[test]
fn wrong_password_is_rejected_without_output() {
    let dir = tempfile::tempdir().unwrap();
    let plain = dir.path().join("a.txt");
    fs::write(&plain, b"secret").unwrap();
    let sealed = dir.path().join("a.txt.omerta");
    encrypt_one(&password_options(Algorithm::Cascade), &plain, &sealed).unwrap();
    let out = dir.path().join("out.txt");
    let result = decrypt_one(password_key("wrong password"), &sealed, &out);
    assert!(matches!(result, Err(Error::NoMatchingKey)));
    assert!(!out.exists());
    assert!(!has_temp_leftovers(dir.path()));
    // A private key does not open a password slot either.
    let result = decrypt_one(identity_key(identity(false)), &sealed, &out);
    assert!(matches!(result, Err(Error::NoMatchingKey)));
}

#[test]
fn keyfiles_are_required_and_order_independent() {
    let dir = tempfile::tempdir().unwrap();
    let keyA = dir.path().join("key-a.bin");
    let keyB = dir.path().join("key-b.jpg");
    fs::write(&keyA, pseudo_random(1000, 1)).unwrap();
    fs::write(&keyB, pseudo_random(70_000, 2)).unwrap();
    let mut options = password_options(Algorithm::XChaCha20Poly1305);
    options.key = EncryptKey::Password {
        password: Zeroizing::new(PASSWORD.into()),
        kdf: fast_kdf(),
        keyfiles: vec![keyA.clone(), keyB.clone()],
    };
    let plain = dir.path().join("p");
    fs::write(&plain, b"keyfile protected").unwrap();
    let sealed = dir.path().join("p.omerta");
    encrypt_one(&options, &plain, &sealed).unwrap();

    let out = dir.path().join("out");
    assert!(decrypt_one(password_key(PASSWORD), &sealed, &out).is_err());
    let mut key = password_key(PASSWORD);
    key.keyfiles = vec![keyA.clone()];
    assert!(decrypt_one(key, &sealed, &out).is_err());
    let mut key = password_key(PASSWORD);
    key.keyfiles = vec![keyB.clone(), keyA.clone()];
    decrypt_one(key, &sealed, &out).unwrap();
    assert_eq!(fs::read(&out).unwrap(), b"keyfile protected");

    // Keyfiles alone (empty password) are allowed.
    options.key = EncryptKey::Password {
        password: Zeroizing::new(String::new()),
        kdf: fast_kdf(),
        keyfiles: vec![keyA.clone()],
    };
    let sealed2 = dir.path().join("p2.omerta");
    encrypt_one(&options, &plain, &sealed2).unwrap();
    let key = DecryptKey {
        keyfiles: vec![keyA],
        ..DecryptKey::default()
    };
    let out2 = dir.path().join("out2");
    decrypt_one(key, &sealed2, &out2).unwrap();
}

fn sealed_sample(algorithm: Algorithm, size: usize) -> (tempfile::TempDir, PathBuf, Vec<u8>) {
    let dir = tempfile::tempdir().unwrap();
    let plain = dir.path().join("sample.bin");
    fs::write(&plain, pseudo_random(size, 99)).unwrap();
    let sealed = dir.path().join("sample.bin.omerta");
    encrypt_one(&password_options(algorithm), &plain, &sealed).unwrap();
    let bytes = fs::read(&sealed).unwrap();
    (dir, sealed, bytes)
}

fn assert_rejected(dir: &Path, tampered: &[u8]) -> Error {
    let path = dir.join("tampered.omerta");
    fs::write(&path, tampered).unwrap();
    let out = dir.join("tampered.out");
    let error = decrypt_one(password_key(PASSWORD), &path, &out).unwrap_err();
    assert!(!out.exists(), "partial output left behind");
    assert!(!has_temp_leftovers(dir));
    error
}

#[test]
fn header_tampering_is_detected() {
    for algorithm in Algorithm::ALL {
        let (dir, sealed, bytes) = sealed_sample(algorithm, 3 * CHUNK);
        let (_, headerLen) = omerta_core::Header::parse(&bytes).unwrap();
        for position in 0..headerLen {
            let mut tampered = bytes.clone();
            tampered[position] ^= 0x01;
            assert_rejected(dir.path(), &tampered);
        }
        drop(sealed);
    }
}

#[test]
fn chunk_tampering_is_detected() {
    for algorithm in Algorithm::ALL {
        let (dir, _, bytes) = sealed_sample(algorithm, 3 * CHUNK + 100);
        let (_, headerLen) = omerta_core::Header::parse(&bytes).unwrap();
        let chunkLen = CHUNK + algorithm.tag_overhead();
        // Flip a bit in the first, middle and last chunk and in tags.
        for position in [
            headerLen,
            headerLen + chunkLen + 5,
            headerLen + chunkLen - 1,
            bytes.len() - 1,
            bytes.len() - 20,
        ] {
            let mut tampered = bytes.clone();
            tampered[position] ^= 0x80;
            let error = assert_rejected(dir.path(), &tampered);
            assert!(matches!(error, Error::AuthenticationFailed), "{error:?}");
        }
        // Swap two full chunks.
        let mut swapped = bytes.clone();
        let first = headerLen..headerLen + chunkLen;
        let second = headerLen + chunkLen..headerLen + 2 * chunkLen;
        let a = bytes[first.clone()].to_vec();
        swapped[first].copy_from_slice(&bytes[second.clone()]);
        swapped[second].copy_from_slice(&a);
        assert!(matches!(
            assert_rejected(dir.path(), &swapped),
            Error::AuthenticationFailed
        ));
        // Duplicate a chunk.
        let mut duplicated = bytes[..headerLen + chunkLen].to_vec();
        duplicated.extend_from_slice(&bytes[headerLen..]);
        assert_rejected(dir.path(), &duplicated);
        // Append garbage.
        let mut appended = bytes.clone();
        appended.extend_from_slice(b"extra");
        assert_rejected(dir.path(), &appended);
    }
}

#[test]
fn truncation_is_detected() {
    for algorithm in Algorithm::ALL {
        let (dir, _, bytes) = sealed_sample(algorithm, 2 * CHUNK + 10);
        let (_, headerLen) = omerta_core::Header::parse(&bytes).unwrap();
        let chunkLen = CHUNK + algorithm.tag_overhead();
        for cut in [
            0,
            5,
            headerLen - 1,
            headerLen,
            headerLen + 1,
            headerLen + chunkLen,
            headerLen + 2 * chunkLen,
            bytes.len() - 1,
        ] {
            assert_rejected(dir.path(), &bytes[..cut]);
        }
    }
    // Exact multiple of the chunk size: dropping the whole last chunk
    // must still fail because the previous chunk is not marked final.
    let (dir, _, bytes) = sealed_sample(Algorithm::XChaCha20Poly1305, 2 * CHUNK);
    let (_, headerLen) = omerta_core::Header::parse(&bytes).unwrap();
    let error = assert_rejected(dir.path(), &bytes[..headerLen + CHUNK + 16]);
    assert!(matches!(error, Error::AuthenticationFailed), "{error:?}");
}

#[test]
fn empty_file_roundtrip_and_overhead() {
    let (dir, sealed, bytes) = sealed_sample(Algorithm::XChaCha20Poly1305, 0);
    let (header, headerLen) = omerta_core::Header::parse(&bytes).unwrap();
    assert_eq!(header.payloadKind, PayloadKind::File);
    assert_eq!(bytes.len(), headerLen + 16);
    let out = dir.path().join("empty.out");
    decrypt_one(password_key(PASSWORD), &sealed, &out).unwrap();
    assert_eq!(fs::read(out).unwrap().len(), 0);
}

fn build_tree(root: &Path) {
    let deep = root.join("level1").join("level2").join("level3");
    fs::create_dir_all(&deep).unwrap();
    fs::create_dir_all(root.join("empty-folder")).unwrap();
    fs::write(root.join("top.txt"), b"top level").unwrap();
    fs::write(root.join("level1").join("a.bin"), pseudo_random(9000, 1)).unwrap();
    fs::write(root.join("level1").join("level2").join("zero.bin"), b"").unwrap();
    fs::write(deep.join("deep.txt"), pseudo_random(50_000, 2)).unwrap();
}

#[test]
fn folder_container_roundtrip_with_and_without_compression() {
    for compress in [false, true] {
        for algorithm in [Algorithm::XChaCha20Poly1305, Algorithm::Cascade] {
            let dir = tempfile::tempdir().unwrap();
            let source = dir.path().join("Documents");
            build_tree(&source);
            let mut options = password_options(algorithm);
            options.compress = compress;
            let sealed = dir.path().join("Documents.omerta");
            encrypt_one(&options, &source, &sealed).unwrap();
            let (header, _) = inspect_path(&sealed).unwrap();
            assert_eq!(header.payloadKind, PayloadKind::TarContainer);

            let restored = dir.path().join("Restored");
            decrypt_one(password_key(PASSWORD), &sealed, &restored).unwrap();
            assert_eq!(snapshot(&source), snapshot(&restored));
            assert!(!has_temp_leftovers(dir.path()));
        }
    }
}

#[test]
fn tampered_container_leaves_nothing_behind() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("src");
    build_tree(&source);
    let sealed = dir.path().join("src.omerta");
    encrypt_one(&password_options(Algorithm::Aes256Gcm), &source, &sealed).unwrap();
    let mut bytes = fs::read(&sealed).unwrap();
    let last = bytes.len() - 3;
    bytes[last] ^= 1;
    fs::write(&sealed, &bytes).unwrap();
    let restored = dir.path().join("restored");
    assert!(decrypt_one(password_key(PASSWORD), &sealed, &restored).is_err());
    assert!(!restored.exists());
    assert!(!has_temp_leftovers(dir.path()));
}

#[test]
fn per_file_mode_keeps_structure() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("tree");
    build_tree(&source);
    let original = snapshot(&source);
    let encryptedRoot = dir.path().join("encrypted");
    let requests = plan_encrypt(
        std::slice::from_ref(&source),
        Some(&encryptedRoot),
        FolderMode::PerFile,
        FileFormat::Omerta,
    )
    .unwrap();
    assert_eq!(requests.len(), 4);
    let encryptor = Encryptor::new(&password_options(Algorithm::XChaCha20Poly1305)).unwrap();
    let cancel = CancelToken::new();
    let results = run_batch(&requests, 3, &cancel, |request| {
        encryptor.encrypt(request, JobFlags::default(), &NoProgress, &cancel)
    });
    assert!(results.iter().all(|r| r.is_ok()));
    assert!(
        encryptedRoot
            .join("tree/level1/level2/level3/deep.txt.omerta")
            .is_file()
    );

    let decryptedRoot = dir.path().join("decrypted");
    let requests = plan_decrypt(&[encryptedRoot.join("tree")], Some(&decryptedRoot)).unwrap();
    assert_eq!(requests.len(), 4);
    let decryptor = Decryptor::new(password_key(PASSWORD)).unwrap();
    let results = run_batch(&requests, 0, &cancel, |request| {
        decryptor.decrypt(request, JobFlags::default(), &NoProgress, &cancel)
    });
    assert!(results.iter().all(|r| r.is_ok()));
    // Empty folders are not recreated in per-file mode; compare files only.
    let files = |tree: Vec<(PathBuf, Option<Vec<u8>>)>| {
        tree.into_iter()
            .filter(|(_, data)| data.is_some())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        files(original),
        files(snapshot(&decryptedRoot.join("tree")))
    );
}

#[test]
fn unicode_and_long_paths() {
    let dir = tempfile::tempdir().unwrap();
    let mut deep = dir.path().join("Omertà_ñandú_日本語_файл");
    // Push the full path well past the 260-character Windows MAX_PATH.
    for index in 0..6 {
        deep = deep.join(format!(
            "carpeta_muy_larga_con_acentos_áéíóú_{index:02}_ÆØÅ_ελληνικά"
        ));
    }
    fs::create_dir_all(&deep).unwrap();
    assert!(deep.as_os_str().len() > 300);
    let plain = deep.join("documento_ñ_€_🎉.txt");
    fs::write(&plain, "contenido con acentos: áéíóú".as_bytes()).unwrap();

    let options = password_options(Algorithm::Aes256Gcm);
    let sealed = omerta_core::default_encrypt_output(&plain);
    encrypt_one(&options, &plain, &sealed).unwrap();
    let restored = deep.join("restaurado_ü.txt");
    decrypt_one(password_key(PASSWORD), &sealed, &restored).unwrap();
    assert_eq!(fs::read(&restored).unwrap(), fs::read(&plain).unwrap());

    // The whole tree as a container, then back.
    let root = dir.path().join("Omertà_ñandú_日本語_файл");
    let container = dir.path().join("árbol.omerta");
    encrypt_one(&options, &root, &container).unwrap();
    let back = dir.path().join("árbol_restaurado");
    decrypt_one(password_key(PASSWORD), &container, &back).unwrap();
    assert_eq!(snapshot(&root), snapshot(&back));
}

#[test]
fn signatures() {
    let signer = identity(false);
    let recipient = identity(true);
    let dir = tempfile::tempdir().unwrap();
    let plain = dir.path().join("signed.txt");
    fs::write(&plain, pseudo_random(10_000, 5)).unwrap();
    let mut options = recipient_options(Algorithm::XChaCha20Poly1305, &[&recipient]);
    options.signer = Some(Arc::clone(&signer));
    let sealed = dir.path().join("signed.txt.omerta");
    encrypt_one(&options, &plain, &sealed).unwrap();

    // Signature can be checked without any key.
    let info = verify_path(&sealed, None, &NoProgress, &CancelToken::new()).unwrap();
    assert!(info.signatureVerified && !info.payloadAuthenticated);

    // Decrypt with the expected signer.
    let mut key = identity_key(Arc::clone(&recipient));
    key.expectedSigner = Some(signer.public().clone());
    let out = dir.path().join("out.txt");
    decrypt_one(key, &sealed, &out).unwrap();
    assert_eq!(fs::read(&out).unwrap(), fs::read(&plain).unwrap());

    // Wrong expected signer.
    let mut key = identity_key(Arc::clone(&recipient));
    key.expectedSigner = Some(recipient.public().clone());
    let out2 = dir.path().join("out2.txt");
    assert!(matches!(
        decrypt_one(key, &sealed, &out2),
        Err(Error::UnexpectedSigner)
    ));

    // Tamper with the signature itself.
    let mut bytes = fs::read(&sealed).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    let tampered = dir.path().join("tampered.omerta");
    fs::write(&tampered, &bytes).unwrap();
    assert!(matches!(
        verify_path(&tampered, None, &NoProgress, &CancelToken::new()),
        Err(Error::BadSignature)
    ));
    let out3 = dir.path().join("out3.txt");
    assert!(matches!(
        decrypt_one(identity_key(Arc::clone(&recipient)), &tampered, &out3),
        Err(Error::BadSignature)
    ));
    assert!(!out3.exists());

    // Unsigned files are rejected when a signature is required.
    let unsigned = dir.path().join("unsigned.omerta");
    encrypt_one(
        &recipient_options(Algorithm::XChaCha20Poly1305, &[&recipient]),
        &plain,
        &unsigned,
    )
    .unwrap();
    let mut key = identity_key(recipient);
    key.requireSignature = true;
    assert!(matches!(
        decrypt_one(key, &unsigned, &dir.path().join("o4")),
        Err(Error::NotSigned)
    ));
}

#[test]
fn verify_with_key() {
    let (_dir, sealed, _) = sealed_sample(Algorithm::Aes256GcmSiv, 20_000);
    let decryptor = Decryptor::new(password_key(PASSWORD)).unwrap();
    let info = verify_path(&sealed, Some(&decryptor), &NoProgress, &CancelToken::new()).unwrap();
    assert!(info.payloadAuthenticated);
    let wrong = Decryptor::new(password_key("nope")).unwrap();
    assert!(verify_path(&sealed, Some(&wrong), &NoProgress, &CancelToken::new()).is_err());
}

#[test]
fn existing_output_requires_force() {
    let dir = tempfile::tempdir().unwrap();
    let plain = dir.path().join("x");
    fs::write(&plain, b"one").unwrap();
    let sealed = dir.path().join("x.omerta");
    fs::write(&sealed, b"already here").unwrap();
    let options = password_options(Algorithm::XChaCha20Poly1305);
    let encryptor = Encryptor::new(&options).unwrap();
    let request = EncryptRequest {
        input: plain.clone(),
        output: sealed.clone(),
        isContainer: false,
    };
    let result = encryptor.encrypt(
        &request,
        JobFlags::default(),
        &NoProgress,
        &CancelToken::new(),
    );
    assert!(matches!(result, Err(Error::OutputExists(_))));
    assert_eq!(fs::read(&sealed).unwrap(), b"already here");
    let flags = JobFlags {
        force: true,
        shred: false,
    };
    encryptor
        .encrypt(&request, flags, &NoProgress, &CancelToken::new())
        .unwrap();
    assert_ne!(fs::read(&sealed).unwrap(), b"already here");
}

#[test]
fn shred_removes_original_after_success() {
    let dir = tempfile::tempdir().unwrap();
    let plain = dir.path().join("burn.txt");
    fs::write(&plain, b"burn after reading").unwrap();
    let encryptor = Encryptor::new(&password_options(Algorithm::XChaCha20Poly1305)).unwrap();
    let flags = JobFlags {
        force: false,
        shred: true,
    };
    let request = plan_encrypt(
        std::slice::from_ref(&plain),
        None,
        FolderMode::Container,
        FileFormat::Omerta,
    )
    .unwrap();
    encryptor
        .encrypt(&request[0], flags, &NoProgress, &CancelToken::new())
        .unwrap();
    assert!(!plain.exists());
    let out = dir.path().join("back.txt");
    decrypt_one(password_key(PASSWORD), &request[0].output, &out).unwrap();
    assert_eq!(fs::read(out).unwrap(), b"burn after reading");
}

struct CancelAfter {
    limit: u64,
    seen: AtomicU64,
    cancel: CancelToken,
}

impl ProgressSink for CancelAfter {
    fn on_progress(&self, _label: &str, processed: u64, _total: u64) {
        self.seen.store(processed, Ordering::SeqCst);
        if processed >= self.limit {
            self.cancel.cancel();
        }
    }
}

#[test]
fn cancellation_stops_and_cleans_up() {
    let dir = tempfile::tempdir().unwrap();
    let plain = dir.path().join("big.bin");
    fs::write(&plain, pseudo_random(2 * 1024 * 1024, 4)).unwrap();
    let sealed = dir.path().join("big.bin.omerta");
    let cancel = CancelToken::new();
    let sink = CancelAfter {
        limit: 300_000,
        seen: AtomicU64::new(0),
        cancel: cancel.clone(),
    };
    let encryptor = Encryptor::new(&password_options(Algorithm::XChaCha20Poly1305)).unwrap();
    let request = EncryptRequest {
        input: plain.clone(),
        output: sealed.clone(),
        isContainer: false,
    };
    let result = encryptor.encrypt(&request, JobFlags::default(), &sink, &cancel);
    assert!(matches!(result, Err(Error::Cancelled)), "{result:?}");
    assert!(!sealed.exists());
    assert!(!has_temp_leftovers(dir.path()));
    assert!(sink.seen.load(Ordering::SeqCst) < 2 * 1024 * 1024);

    // Pre-cancelled batches do nothing.
    let results = run_batch(&[request], 2, &cancel, |r| {
        encryptor.encrypt(r, JobFlags::default(), &NoProgress, &cancel)
    });
    assert!(matches!(results[0], Err(Error::Cancelled)));
}

#[test]
fn stream_api_roundtrip() {
    let options = recipient_options(Algorithm::Cascade, &[&identity(true)]);
    let encryptor = Encryptor::new(&options).unwrap();
    let data = pseudo_random(100_000, 8);
    let mut sealed = Vec::new();
    encryptor.encrypt_stream(&data[..], &mut sealed).unwrap();
    let decryptor = Decryptor::new(identity_key(identity(true))).unwrap();
    let mut restored = Vec::new();
    decryptor
        .decrypt_stream(&sealed[..], &mut restored)
        .unwrap();
    assert_eq!(restored, data);
}

#[test]
fn not_an_omerta_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("random.omerta");
    fs::write(&path, b"this is just text").unwrap();
    assert!(matches!(inspect_path(&path), Err(Error::BadMagic)));
    let result = decrypt_one(password_key(PASSWORD), &path, &dir.path().join("o"));
    assert!(matches!(result, Err(Error::BadMagic)));
}

#[test]
fn rejects_bad_options() {
    let mut options = password_options(Algorithm::XChaCha20Poly1305);
    options.chunkSizeLog2 = 30;
    assert!(Encryptor::new(&options).is_err());
    let options = EncryptOptions::new(EncryptKey::Password {
        password: Zeroizing::new(String::new()),
        kdf: fast_kdf(),
        keyfiles: Vec::new(),
    });
    assert!(Encryptor::new(&options).is_err());
    let options = EncryptOptions::new(EncryptKey::Recipients(Vec::new()));
    assert!(Encryptor::new(&options).is_err());
    assert!(Decryptor::new(DecryptKey::default()).is_err());
}
