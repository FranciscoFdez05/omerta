use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::net::TcpListener;

use super::*;

const NEW: &str = "99.0.0";

/// Serve fixed files on this computer and return the address.
fn serve(files: HashMap<String, Vec<u8>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut lines = BufReader::new(stream.try_clone().unwrap()).lines();
            let request = lines.next().unwrap().unwrap();
            while !lines.next().unwrap().unwrap().is_empty() {}
            let path = request.split(' ').nth(1).unwrap();
            let (status, body) = match files.get(path) {
                Some(body) => ("200 OK", body.as_slice()),
                None => ("404 Not Found", &b""[..]),
            };
            let size = body.len();
            let head =
                format!("HTTP/1.1 {status}\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n");
            // The client may stop early.
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(body);
        }
    });
    address
}

/// The published file of the command line tool, with `program` inside.
fn package(program: &[u8]) -> Vec<u8> {
    #[cfg(windows)]
    {
        program.to_vec()
    }
    #[cfg(not(windows))]
    {
        let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let mut archive = tar::Builder::new(encoder);
        for (name, data) in [("omerta-desktop", &b"other"[..]), ("omerta", program)] {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o755);
            archive
                .append_data(&mut header, format!("omerta-{NEW}/{name}"), data)
                .unwrap();
        }
        archive.into_inner().unwrap().finish().unwrap()
    }
}

fn hex(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn updater(sums: String, name: &str, file: Vec<u8>) -> Updater {
    let address = serve(HashMap::from([
        ("/latest/download/SHA256SUMS".to_string(), sums.into_bytes()),
        (format!("/download/v{NEW}/{name}"), file),
    ]));
    Updater::new(&address, false)
}

fn cli_name() -> String {
    let (prefix, suffix) = Package::Cli.file_name().unwrap();
    format!("{prefix}{NEW}{suffix}")
}

#[test]
fn versions_are_compared_by_number() {
    let version = |text: &str| text.parse::<Version>().unwrap();
    assert!(version("1.10.0") > version("1.9.9"));
    assert!(version("2.0.0") > version("1.99.99"));
    assert_eq!(version("1.2.3").to_string(), "1.2.3");
    for bad in [
        "",
        "1.2",
        "1.2.3.4",
        "1.2.x",
        "1.+2.3",
        "1..3",
        "1.2.3-rc1",
        "1/../2",
    ] {
        assert!(bad.parse::<Version>().is_err(), "{bad}");
    }
}

#[test]
fn finds_the_file_of_this_system() {
    let hash = "A".repeat(64);
    let name = cli_name();
    let sums = format!("{hash}  Omerta-1.0.0-other.exe\n{hash} *{name}\n");
    let release = Release::find(&sums, Package::Cli).unwrap();
    assert_eq!(release.version.to_string(), NEW);
    assert_eq!(release.sha256, "a".repeat(64));
    assert!(release.is_newer());
    assert!(Release::find(&format!("1234  {name}\n"), Package::Cli).is_none());
    assert!(Release::find("<html>Not found</html>", Package::Cli).is_none());
}

#[test]
fn downloads_and_replaces_the_program() {
    let folder = tempfile::tempdir().unwrap();
    let program = folder.path().join("omerta.exe");
    fs::write(&program, "old").unwrap();
    let new = b"new program ".repeat(20_000);
    let file = package(&new);
    let name = cli_name();
    let updater = updater(format!("{}  {name}\n", hex(&file)), &name, file.clone());

    let release = updater.latest(Package::Cli).unwrap();
    let mut last = (0, 0);
    let download = updater
        .download(&release, folder.path(), &mut |done, total| {
            last = (done, total);
            true
        })
        .unwrap();
    assert_eq!(last, (file.len() as u64, file.len() as u64));
    replace_program(&program, download).unwrap();
    assert_eq!(fs::read(&program).unwrap(), new);
    // Nothing else is left.
    assert_eq!(fs::read_dir(folder.path()).unwrap().count(), 1);
}

#[test]
fn discards_altered_and_cancelled_downloads() {
    let folder = tempfile::tempdir().unwrap();
    let name = cli_name();
    let sums = format!("{}  {name}\n", hex(b"the original"));
    let updater = updater(sums, &name, package(b"altered"));
    let release = updater.latest(Package::Cli).unwrap();
    let altered = updater.download(&release, folder.path(), &mut |_, _| true);
    assert!(matches!(altered, Err(Error::Checksum)));
    let cancelled = updater.download(&release, folder.path(), &mut |_, _| false);
    assert!(matches!(cancelled, Err(Error::Cancelled)));
    assert_eq!(fs::read_dir(folder.path()).unwrap().count(), 0);
}

#[test]
fn a_failed_replacement_keeps_the_program() {
    let folder = tempfile::tempdir().unwrap();
    let missing = folder.path().join("missing.exe");
    let new = tempfile::NamedTempFile::new_in(folder.path()).unwrap();
    let result = replace_program(&missing, new.into_temp_path());
    assert!(matches!(result, Err(Error::Replace { .. })));
    assert!(!missing.exists());
}

#[test]
fn only_https_is_accepted() {
    let address = serve(HashMap::new());
    let result = Updater::new(&address, true).latest(Package::Cli);
    assert!(matches!(result, Err(Error::Network(_))));
}

#[test]
fn rejects_a_program_that_does_not_run() {
    let folder = tempfile::tempdir().unwrap();
    let broken = folder.path().join("broken.exe");
    fs::write(&broken, "not a program").unwrap();
    let result = check_runs(&broken, Version::current());
    assert!(matches!(result, Err(Error::DoesNotRun)));
}
