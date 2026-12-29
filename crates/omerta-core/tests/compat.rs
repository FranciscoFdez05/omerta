//! age and ZIP formats: round trips, tampering and unsupported options.
#![allow(non_snake_case)]

mod common;

use std::fs;
use std::io::Write;
use std::path::Path;

use common::*;
use omerta_core::seal::EncryptKey;
use omerta_core::{
    Algorithm, CancelToken, DecryptKey, Decryptor, EncryptOptions, Encryptor, Error, FileFormat,
    FolderMode, JobFlags, NoProgress, decrypt_path, detect_format, encrypt_path, inspect_compat,
    plan_decrypt, plan_encrypt, verify_path,
};

fn options(format: FileFormat) -> EncryptOptions {
    let mut options = password_options(Algorithm::default());
    options.format = format;
    // age derives its key with an expensive scrypt; do it once per file.
    options.verifyAfterEncrypt = format != FileFormat::Age;
    options
}

fn encrypt(options: &EncryptOptions, input: &Path) -> omerta_core::Result<()> {
    encrypt_path(
        input,
        None,
        FolderMode::Container,
        options,
        JobFlags::default(),
    )
    .map(|_| ())
}

fn decrypt(password: &str, input: &Path, output: &Path) -> omerta_core::Result<()> {
    decrypt_path(
        input,
        Some(output),
        password_key(password),
        JobFlags::default(),
    )
    .map(|_| ())
}

#[test]
fn age_roundtrip_wrong_password_and_damage() {
    let dir = tempfile::tempdir().unwrap();
    let plain = dir.path().join("a.bin");
    let data = pseudo_random(200_000, 1);
    fs::write(&plain, &data).unwrap();
    encrypt(&options(FileFormat::Age), &plain).unwrap();

    let sealed = dir.path().join("a.bin.age");
    assert_eq!(detect_format(&sealed).unwrap(), Some(FileFormat::Age));
    assert_eq!(omerta_core::default_decrypt_output(&sealed), plain);
    let out = dir.path().join("out.bin");
    assert!(matches!(
        decrypt("wrong", &sealed, &out),
        Err(Error::NoMatchingKey)
    ));

    let good = fs::read(&sealed).unwrap();
    let mut flipped = good.clone();
    *flipped.last_mut().unwrap() ^= 1;
    // Cut exactly at the end of a 64 KiB chunk.
    let headerLen = good.len() - (data.len() + 4 * 16);
    let truncated = good[..headerLen + 2 * (65536 + 16)].to_vec();
    for bad in [flipped, truncated] {
        fs::write(&sealed, bad).unwrap();
        let error = decrypt(PASSWORD, &sealed, &out).unwrap_err();
        assert!(error.is_auth_failure(), "{error}");
        assert!(!out.exists());
    }
    fs::write(&sealed, good).unwrap();
    decrypt(PASSWORD, &sealed, &out).unwrap();
    assert_eq!(fs::read(&out).unwrap(), data);
    assert!(!has_temp_leftovers(dir.path()));
}

#[test]
fn age_streams() {
    let encryptor = Encryptor::new(&options(FileFormat::Age)).unwrap();
    let mut sealed = Vec::new();
    let written = encryptor
        .encrypt_stream(&b"stream"[..], &mut sealed)
        .unwrap();
    assert_eq!(written, sealed.len() as u64);
    let mut out = Vec::new();
    Decryptor::new(password_key(PASSWORD))
        .unwrap()
        .decrypt_stream(&sealed[..], &mut out)
        .unwrap();
    assert_eq!(out, b"stream");
}

#[test]
fn zip_file_roundtrip_with_and_without_compression() {
    for compress in [false, true] {
        for size in [0, 1, 5000, 300_000] {
            let dir = tempfile::tempdir().unwrap();
            let plain = dir.path().join("año.bin");
            let data = vec![7u8; size];
            fs::write(&plain, &data).unwrap();
            let mut options = options(FileFormat::Zip);
            options.compress = compress;
            options.compressionLevel = 19;
            encrypt(&options, &plain).unwrap();
            let sealed = dir.path().join("año.bin.zip");
            if compress && size > 5000 {
                assert!(fs::metadata(&sealed).unwrap().len() < 5000);
            }
            fs::remove_file(&plain).unwrap();
            // Default output, then another name.
            decrypt_path(&sealed, None, password_key(PASSWORD), JobFlags::default()).unwrap();
            assert_eq!(fs::read(&plain).unwrap(), data);
            let other = dir.path().join("other.bin");
            decrypt(PASSWORD, &sealed, &other).unwrap();
            assert_eq!(fs::read(&other).unwrap(), data);
        }
    }
}

#[test]
fn zip_folder_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("Fotos");
    fs::create_dir_all(root.join("sub/vacía")).unwrap();
    fs::write(root.join("uno.txt"), b"uno").unwrap();
    fs::write(root.join("sub/dos.bin"), pseudo_random(70_000, 2)).unwrap();
    fs::write(root.join("sub/empty"), b"").unwrap();
    encrypt(&options(FileFormat::Zip), &root).unwrap();
    let sealed = dir.path().join("Fotos.zip");
    let out = dir.path().join("out");
    decrypt(PASSWORD, &sealed, &out).unwrap();
    assert_eq!(snapshot(&out), snapshot(&root));

    let info = inspect_compat(&sealed).unwrap().unwrap();
    assert_eq!(info.format, FileFormat::Zip);
    assert!(info.entries.iter().any(|name| name == "sub/dos.bin"));
}

#[test]
fn zip_wrong_password_and_damage_leave_nothing() {
    for compress in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let plain = dir.path().join("a.bin");
        fs::write(&plain, pseudo_random(50_000, 3)).unwrap();
        let mut options = options(FileFormat::Zip);
        options.compress = compress;
        encrypt(&options, &plain).unwrap();
        let sealed = dir.path().join("a.bin.zip");
        let out = dir.path().join("out.bin");
        assert!(
            decrypt("wrong", &sealed, &out)
                .unwrap_err()
                .is_auth_failure()
        );
        let good = fs::read(&sealed).unwrap();
        for position in [200, 25_000, 49_900] {
            let mut bad = good.clone();
            bad[position] ^= 1;
            fs::write(&sealed, bad).unwrap();
            let error = decrypt(PASSWORD, &sealed, &out).unwrap_err();
            assert!(error.is_auth_failure(), "{position}: {error}");
            assert!(!out.exists());
        }
        assert!(!has_temp_leftovers(dir.path()));
    }
}

/// Anyone can add plain entries to a ZIP file: they must not pass as ours.
#[test]
fn zip_with_plain_or_unsafe_entries_is_rejected() {
    use zip::write::SimpleFileOptions;
    let dir = tempfile::tempdir().unwrap();
    let aes = SimpleFileOptions::default().with_aes_encryption(zip::AesMode::Aes256, PASSWORD);
    let cases = [
        (
            "mixed.zip",
            "ok.txt",
            "plain.txt",
            SimpleFileOptions::default(),
        ),
        ("escape.zip", "ok.txt", "../evil.txt", aes),
        ("escape2.zip", "ok.txt", "..\\evil.txt", aes),
    ];
    for (archive, first, second, secondOptions) in cases {
        let path = dir.path().join(archive);
        let mut writer = zip::ZipWriter::new(fs::File::create(&path).unwrap());
        writer.start_file(first, aes).unwrap();
        writer.write_all(b"fine").unwrap();
        writer.start_file(second, secondOptions).unwrap();
        writer.write_all(b"evil").unwrap();
        writer.finish().unwrap();
        let out = dir.path().join("out");
        assert!(decrypt(PASSWORD, &path, &out).is_err(), "{archive}");
        assert!(!out.exists());
    }
    assert!(!dir.path().join("evil.txt").exists());

    // An ordinary ZIP file is not something to decrypt.
    let path = dir.path().join("ordinary.zip");
    let mut writer = zip::ZipWriter::new(fs::File::create(&path).unwrap());
    writer
        .start_file("a.txt", SimpleFileOptions::default())
        .unwrap();
    writer.write_all(b"plain").unwrap();
    writer.finish().unwrap();
    assert!(decrypt(PASSWORD, &path, &dir.path().join("out")).is_err());
}

#[test]
fn per_file_folders_leave_ordinary_zip_files_alone() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("a.txt"), b"a").unwrap();
    encrypt(&options(FileFormat::Zip), &root.join("a.txt")).unwrap();
    let mut writer = zip::ZipWriter::new(fs::File::create(root.join("ordinary.zip")).unwrap());
    writer
        .start_file("x", zip::write::SimpleFileOptions::default())
        .unwrap();
    writer.finish().unwrap();

    let names = |paths: Vec<std::path::PathBuf>| -> Vec<String> {
        paths
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect()
    };
    let toDecrypt = plan_decrypt(std::slice::from_ref(&root), None).unwrap();
    assert_eq!(
        names(toDecrypt.into_iter().map(|r| r.input).collect()),
        ["a.txt.zip"]
    );
    let toEncrypt = plan_encrypt(&[root], None, FolderMode::PerFile, FileFormat::Zip).unwrap();
    assert_eq!(
        names(toEncrypt.into_iter().map(|r| r.output).collect()),
        ["a.txt.zip", "ordinary.zip.zip"]
    );
}

#[test]
fn unsupported_options_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    for format in [FileFormat::Age, FileFormat::Zip] {
        let mut signed = options(format);
        signed.signer = Some(identity(false));
        let mut keyfiles = options(format);
        if let EncryptKey::Password { keyfiles, .. } = &mut keyfiles.key {
            keyfiles.push(dir.path().join("k"));
        }
        let mut recipients = recipient_options(Algorithm::default(), &[&identity(false)]);
        recipients.format = format;
        for bad in [signed, keyfiles, recipients] {
            assert!(matches!(
                Encryptor::new(&bad),
                Err(Error::InvalidParameter(_))
            ));
        }
    }
    let mut compressed = options(FileFormat::Age);
    compressed.compress = true;
    assert!(Encryptor::new(&compressed).is_err());
    // age has no folders.
    assert!(encrypt(&options(FileFormat::Age), dir.path()).is_err());
}

#[test]
fn verify_and_signature_policy() {
    let dir = tempfile::tempdir().unwrap();
    let plain = dir.path().join("a.txt");
    fs::write(&plain, b"verify me").unwrap();
    encrypt(&options(FileFormat::Zip), &plain).unwrap();
    let sealed = dir.path().join("a.txt.zip");
    let cancel = CancelToken::new();
    let decryptor = Decryptor::new(password_key(PASSWORD)).unwrap();
    let info = verify_path(&sealed, Some(&decryptor), &NoProgress, &cancel).unwrap();
    assert!(info.payloadAuthenticated && info.header.is_none());
    let info = verify_path(&sealed, None, &NoProgress, &cancel).unwrap();
    assert!(!info.payloadAuthenticated);

    let strict = DecryptKey {
        requireSignature: true,
        ..password_key(PASSWORD)
    };
    let error = decrypt_path(
        &sealed,
        Some(&plain),
        strict,
        JobFlags {
            force: true,
            shred: false,
        },
    );
    assert!(matches!(error, Err(Error::NotSigned)));
}
