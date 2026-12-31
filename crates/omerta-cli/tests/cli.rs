#![allow(non_snake_case)]

use std::fs;
use std::path::Path;

use assert_cmd::Command;
use predicates::prelude::*;

const FAST_KDF: &str = "argon2id:m=64,t=1,p=1";

fn omerta() -> Command {
    let mut command = Command::cargo_bin("omerta").unwrap();
    command.env("OMERTA_TEST_PW", "s3cret pass");
    command
}

fn encrypt(dir: &Path, args: &[&str]) -> assert_cmd::assert::Assert {
    omerta()
        .current_dir(dir)
        .args([
            "encrypt",
            "--kdf",
            FAST_KDF,
            "--password-env",
            "OMERTA_TEST_PW",
            "-q",
        ])
        .args(args)
        .assert()
}

fn decrypt(dir: &Path, args: &[&str]) -> assert_cmd::assert::Assert {
    omerta()
        .current_dir(dir)
        .args(["decrypt", "--password-env", "OMERTA_TEST_PW", "-q"])
        .args(args)
        .assert()
}

#[test]
fn symmetric_roundtrip_every_algorithm() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("hello.txt"), b"hola mundo").unwrap();
    for algo in [
        "aes-256-gcm",
        "xchacha20-poly1305",
        "aes-256-gcm-siv",
        "cascade",
        "chacha20-poly1305",
        "serpent-256-eax",
        "triple-cascade",
    ] {
        encrypt(dir.path(), &["--algo", algo, "--force", "hello.txt"])
            .success()
            .stdout(predicate::str::contains("encrypted:"));
        decrypt(
            dir.path(),
            &["hello.txt.omerta", "-o", "out.txt", "--force"],
        )
        .success();
        assert_eq!(fs::read(dir.path().join("out.txt")).unwrap(), b"hola mundo");
    }
}

#[test]
fn compresses_single_files() {
    let dir = tempfile::tempdir().unwrap();
    let data = b"repeat me ".repeat(10_000);
    fs::write(dir.path().join("a.txt"), &data).unwrap();
    encrypt(dir.path(), &["-z", "--compress-level", "19", "a.txt"]).success();
    assert!(fs::metadata(dir.path().join("a.txt.omerta")).unwrap().len() < 5_000);
    omerta()
        .current_dir(dir.path())
        .args(["inspect", "a.txt.omerta"])
        .assert()
        .success()
        .stdout(predicate::str::contains("zstd"));
    decrypt(dir.path(), &["a.txt.omerta", "-o", "b.txt"]).success();
    assert_eq!(fs::read(dir.path().join("b.txt")).unwrap(), data);
    encrypt(dir.path(), &["-z", "--compress-level", "23", "a.txt"]).code(2);
}

#[test]
fn password_from_stdin() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("a.txt"), b"stdin password").unwrap();
    omerta()
        .current_dir(dir.path())
        .args(["encrypt", "--kdf", FAST_KDF, "--password-stdin", "a.txt"])
        .write_stdin("pw from stdin\n")
        .assert()
        .success();
    omerta()
        .current_dir(dir.path())
        .args(["decrypt", "--password-stdin", "a.txt.omerta", "-o", "b.txt"])
        .write_stdin("pw from stdin\r\n")
        .assert()
        .success();
    assert_eq!(
        fs::read(dir.path().join("b.txt")).unwrap(),
        b"stdin password"
    );
}

#[test]
fn wrong_password_exit_code() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("a.txt"), b"x").unwrap();
    encrypt(dir.path(), &["a.txt"]).success();
    omerta()
        .current_dir(dir.path())
        .env("WRONG", "nope")
        .args([
            "decrypt",
            "--password-env",
            "WRONG",
            "a.txt.omerta",
            "-o",
            "o.txt",
        ])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("wrong password"));
    assert!(!dir.path().join("o.txt").exists());
}

#[test]
fn existing_output_and_bad_files() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("a.txt"), b"x").unwrap();
    encrypt(dir.path(), &["a.txt"]).success();
    encrypt(dir.path(), &["a.txt"]).code(6);
    fs::write(dir.path().join("fake.omerta"), b"not encrypted").unwrap();
    omerta()
        .current_dir(dir.path())
        .args(["inspect", "fake.omerta"])
        .assert()
        .code(5);
    decrypt(dir.path(), &["missing.omerta"]).code(4);
    omerta()
        .args(["encrypt", "--algo", "rot13", "x"])
        .assert()
        .code(2);
}

#[test]
fn inspect_shows_header() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("a.txt"), b"x").unwrap();
    encrypt(dir.path(), &["--algo", "cascade", "a.txt"]).success();
    omerta()
        .current_dir(dir.path())
        .args(["inspect", "a.txt.omerta"])
        .assert()
        .success()
        .stdout(predicate::str::contains("cascade"))
        .stdout(predicate::str::contains("Argon2id (m=64 KiB, t=1, p=1)"));
}

#[test]
fn folders_container_and_recursive() {
    let dir = tempfile::tempdir().unwrap();
    let tree = dir.path().join("Carpeta ñ");
    fs::create_dir_all(tree.join("sub").join("deeper")).unwrap();
    fs::write(tree.join("one.txt"), b"1").unwrap();
    fs::write(tree.join("sub").join("deeper").join("two.txt"), b"2").unwrap();

    encrypt(dir.path(), &["--compress", "Carpeta ñ"]).success();
    assert!(dir.path().join("Carpeta ñ.omerta").is_file());
    decrypt(dir.path(), &["Carpeta ñ.omerta", "-o", "restored"]).success();
    assert_eq!(
        fs::read(dir.path().join("restored/sub/deeper/two.txt")).unwrap(),
        b"2"
    );

    encrypt(dir.path(), &["-R", "-o", "enc", "-j", "2", "Carpeta ñ"]).success();
    assert!(
        dir.path()
            .join("enc/Carpeta ñ/sub/deeper/two.txt.omerta")
            .is_file()
    );
    decrypt(dir.path(), &["enc", "-o", "dec"]).success();
    assert_eq!(
        fs::read(dir.path().join("dec/enc/Carpeta ñ/one.txt")).unwrap(),
        b"1"
    );
}

#[test]
fn keygen_asymmetric_signing_and_verify() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    for (name, pq) in [("alice", false), ("bob", true)] {
        let mut command = omerta();
        command.current_dir(path).args([
            "keygen",
            "-o",
            name,
            "--kdf",
            FAST_KDF,
            "--password-env",
            "OMERTA_TEST_PW",
        ]);
        if pq {
            command.arg("--pq");
        }
        command
            .assert()
            .success()
            .stdout(predicate::str::contains("fingerprint:"));
    }
    fs::write(path.join("doc.txt"), b"asymmetric").unwrap();
    omerta()
        .current_dir(path)
        .args([
            "encrypt",
            "-q",
            "--recipient",
            "alice.omerta-pub",
            "--recipient",
            "bob.omerta-pub",
            "--sign",
            "alice.omerta-key",
            "--sign-password-env",
            "OMERTA_TEST_PW",
            "doc.txt",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("signed by"));

    omerta()
        .current_dir(path)
        .args(["verify", "--no-key", "doc.txt.omerta"])
        .assert()
        .success()
        .stdout(predicate::str::contains("signature valid"));

    omerta()
        .current_dir(path)
        .args([
            "decrypt",
            "-q",
            "-i",
            "bob.omerta-key",
            "--password-env",
            "OMERTA_TEST_PW",
            "--signer",
            "alice.omerta-pub",
            "doc.txt.omerta",
            "-o",
            "bob.txt",
        ])
        .assert()
        .success();
    assert_eq!(fs::read(path.join("bob.txt")).unwrap(), b"asymmetric");

    omerta()
        .current_dir(path)
        .args([
            "verify",
            "-i",
            "alice.omerta-key",
            "--password-env",
            "OMERTA_TEST_PW",
            "doc.txt.omerta",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "payload authenticated, signature valid",
        ));

    // Signed by alice, but bob is required.
    omerta()
        .current_dir(path)
        .args([
            "decrypt",
            "-i",
            "bob.omerta-key",
            "--password-env",
            "OMERTA_TEST_PW",
            "--signer",
            "bob.omerta-pub",
            "doc.txt.omerta",
            "-o",
            "nope.txt",
        ])
        .assert()
        .code(3);
}

#[test]
fn stdin_to_stdout_pipeline() {
    let dir = tempfile::tempdir().unwrap();
    let sealed = omerta()
        .args([
            "encrypt",
            "--kdf",
            FAST_KDF,
            "--password-env",
            "OMERTA_TEST_PW",
            "-",
        ])
        .write_stdin("piped data")
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    assert!(sealed.starts_with(b"OMERTA"));
    fs::write(dir.path().join("piped.omerta"), &sealed).unwrap();
    omerta()
        .args(["decrypt", "--password-env", "OMERTA_TEST_PW", "-"])
        .write_stdin(sealed)
        .assert()
        .success()
        .stdout("piped data");
}

#[test]
fn shred_after_encrypt() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("burn.txt"), b"bye").unwrap();
    encrypt(dir.path(), &["--shred", "burn.txt"])
        .success()
        .stderr(predicate::str::contains("SSD"));
    assert!(!dir.path().join("burn.txt").exists());
    assert!(dir.path().join("burn.txt.omerta").exists());
}

#[test]
fn partial_batch_failure_exit_code() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("a.txt"), b"a").unwrap();
    fs::write(dir.path().join("b.txt"), b"b").unwrap();
    encrypt(dir.path(), &["a.txt", "b.txt"]).success();
    fs::write(dir.path().join("b.txt.omerta"), b"OMERTA garbage").unwrap();
    decrypt(dir.path(), &["a.txt.omerta", "b.txt.omerta", "-o", "out"]).code(7);
    assert!(dir.path().join("out/a.txt").is_file());
    assert!(!dir.path().join("out/b.txt").exists());
}

#[test]
fn passwords_are_never_arguments() {
    omerta()
        .args(["encrypt", "--password", "x", "file"])
        .assert()
        .code(2);
}

#[test]
fn formats_of_other_programs() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("a.txt"), b"interoperable").unwrap();
    let run = |args: &[&str]| {
        omerta()
            .current_dir(dir.path())
            .args(["encrypt", "--password-env", "OMERTA_TEST_PW", "-q"])
            .args(args)
            .assert()
    };
    for (format, algorithm) in [
        ("age", "chacha20-poly1305"),
        ("zip", "aes-128"),
        ("7z", "aes-256"),
        ("gpg", "camellia-256"),
    ] {
        let sealed = format!("a.txt.{format}");
        run(&["--format", format, "a.txt"]).success();
        omerta()
            .current_dir(dir.path())
            .args(["inspect", &sealed])
            .assert()
            .success()
            .stdout(predicate::str::contains("password"));
        decrypt(dir.path(), &[&sealed, "-o", "out.txt", "--force"]).success();
        assert_eq!(
            fs::read(dir.path().join("out.txt")).unwrap(),
            b"interoperable"
        );
        run(&["--format", format, "--algo", algorithm, "--force", "a.txt"]).success();
        let verified = omerta()
            .current_dir(dir.path())
            .args(["verify", "--password-env", "OMERTA_TEST_PW", &sealed])
            .assert()
            .success();
        // 7z only has checksums: do not claim more.
        let expected = if format == "7z" {
            "checksums match"
        } else {
            "payload authenticated"
        };
        verified.stdout(predicate::str::contains(expected));
        // Omerta's own algorithms and KDFs are not part of the format.
        run(&["--format", format, "--algo", "aes-256-gcm", "a.txt"]).code(2);
        run(&["--format", format, "--kdf", "argon2id", "a.txt"]).code(2);
    }
    run(&["--format", "rar", "a.txt"]).code(2);
}

#[test]
fn licenses_include_own_and_third_party_texts() {
    omerta()
        .arg("licenses")
        .assert()
        .success()
        .stdout(predicate::str::starts_with("MIT License"))
        .stdout(predicate::str::contains("THIRD-PARTY NOTICES"))
        .stdout(predicate::str::contains("curve25519-dalek"));
}

#[test]
fn update_only_accepts_its_option() {
    omerta()
        .args(["update", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("--check"));
    omerta().args(["update", "other.exe"]).assert().code(2);
}
