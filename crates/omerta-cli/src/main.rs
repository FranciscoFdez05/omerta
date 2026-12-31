//! `omerta` command line interface.
#![allow(non_snake_case)]
#![deny(unsafe_code)]

mod args;
mod console;
mod secrets;
mod ui;

use std::fs;
use std::io::{self, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use omerta_core::fsops::{Decryptor, Encryptor};
use omerta_core::seal::EncryptKey;
use omerta_core::{
    Algorithm, CancelToken, CompatCipher, CompatInfo, DecryptKey, EncryptOptions, Error,
    FileFormat, FolderMode, Header, JobFlags, KdfParams, OutputInfo, PayloadKind, PublicKeyBundle,
    SecretKeyBundle, inspect_compat, inspect_path, plan_decrypt, plan_encrypt, run_batch, shred,
    verify_path,
};

use args::{
    Cli, Command, DecryptArgs, EncryptArgs, InspectArgs, KeygenArgs, ModeArg, UpdateArgs,
    VerifyArgs,
};
use secrets::PasswordSource;
use ui::{BatchProgress, human_bytes};

const EXIT_ERROR: u8 = 1;
const EXIT_USAGE: u8 = 2;
const EXIT_AUTH: u8 = 3;
const EXIT_IO: u8 = 4;
const EXIT_FORMAT: u8 = 5;
const EXIT_EXISTS: u8 = 6;
const EXIT_PARTIAL: u8 = 7;
const EXIT_CANCELLED: u8 = 130;

/// An error with its exit code.
#[derive(Debug)]
pub struct CliError {
    code: u8,
    message: String,
}

impl CliError {
    pub fn usage(message: String) -> Self {
        Self {
            code: EXIT_USAGE,
            message,
        }
    }
}

fn exit_code_for(error: &Error) -> u8 {
    match error {
        e if e.is_auth_failure() => EXIT_AUTH,
        Error::NotSigned => EXIT_AUTH,
        Error::Io(_) | Error::IoPath { .. } => EXIT_IO,
        Error::BadMagic
        | Error::UnsupportedVersion(_)
        | Error::MalformedHeader(_)
        | Error::InvalidKeyFile(_)
        | Error::UnsafeArchivePath(_) => EXIT_FORMAT,
        Error::OutputExists(_) => EXIT_EXISTS,
        Error::Cancelled => EXIT_CANCELLED,
        Error::InvalidParameter(_) => EXIT_USAGE,
        _ => EXIT_ERROR,
    }
}

impl From<Error> for CliError {
    fn from(error: Error) -> Self {
        Self {
            code: exit_code_for(&error),
            message: error.to_string(),
        }
    }
}

impl From<io::Error> for CliError {
    fn from(error: io::Error) -> Self {
        Self {
            code: EXIT_IO,
            message: format!("I/O error: {error}"),
        }
    }
}

impl From<omerta_update::Error> for CliError {
    fn from(error: omerta_update::Error) -> Self {
        use omerta_update::Error as UpdateError;
        Self {
            code: match &error {
                UpdateError::Checksum => EXIT_AUTH,
                UpdateError::NoPackage | UpdateError::DoesNotRun => EXIT_ERROR,
                UpdateError::Cancelled => EXIT_CANCELLED,
                _ => EXIT_IO,
            },
            message: error.to_string(),
        }
    }
}

type CliResult = Result<(), CliError>;

/// Double clicked in the explorer without arguments: explain instead of
/// flashing the help in a window that closes at once.
fn explainDoubleClick() -> ExitCode {
    use clap::CommandFactory;
    // The published file name includes the version and the architecture.
    let exe = std::env::current_exe()
        .ok()
        .and_then(|path| Some(path.file_name()?.to_string_lossy().into_owned()))
        .unwrap_or_else(|| "omerta.exe".into());
    let _ = Cli::command().print_help();
    println!();
    println!("This is the Omerta command line tool. It runs inside a terminal:");
    println!(
        "  1. Open PowerShell or cmd in this folder (Shift + right click > Open in Terminal)."
    );
    println!("  2. Run, for example:  .\\{exe} encrypt secret.pdf");
    println!("  3. Run .\\{exe} help <command> for the options of each command.");
    println!();
    println!("For the graphical application use the Omerta installer or the portable version.");
    println!();
    print!("Press Enter to close...");
    let _ = io::stdout().flush();
    let mut line = String::new();
    let _ = io::stdin().read_line(&mut line);
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    if std::env::args_os().len() == 1 && console::ownsConsole() {
        return explainDoubleClick();
    }
    let cli = Cli::parse();
    omerta_update::clean_previous();
    let cancel = CancelToken::new();
    {
        let cancel = cancel.clone();
        // Ctrl+C cancels cooperatively: temporary outputs are removed.
        let _ = ctrlc::set_handler(move || cancel.cancel());
    }
    let result = match &cli.command {
        Command::Encrypt(args) => cmd_encrypt(args, cli.quiet, &cancel),
        Command::Decrypt(args) => cmd_decrypt(args, cli.quiet, &cancel),
        Command::Keygen(args) => cmd_keygen(args),
        Command::Inspect(args) => cmd_inspect(args),
        Command::Verify(args) => cmd_verify(args, cli.quiet, &cancel),
        Command::Update(args) => cmd_update(args, cli.quiet, &cancel),
        Command::Licenses => cmd_licenses(),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            if !error.message.is_empty() {
                eprintln!("error: {}", error.message);
            }
            ExitCode::from(error.code)
        }
    }
}

fn cmd_update(args: &UpdateArgs, quiet: bool, cancel: &CancelToken) -> CliResult {
    use omerta_update::{Package, RELEASES_URL, Updater, Version};

    let updater = Updater::default();
    let release = updater.latest(Package::Cli)?;
    let current = Version::current();
    if !release.is_newer() {
        println!("Omerta {current} is up to date.");
        return Ok(());
    }
    let version = release.version;
    if args.check {
        println!("Omerta {version} is available (this is {current}).");
        println!("Changes: {RELEASES_URL}/tag/v{version}");
        println!("Run `omerta update` to install it.");
        return Ok(());
    }

    let program = omerta_update::current_program()?;
    let folder = program.parent().unwrap_or(Path::new("."));
    let bar = ui::download_bar(quiet);
    let download = updater.download(&release, folder, &mut |received, total| {
        bar.set_length(total);
        bar.set_position(received);
        !cancel.is_cancelled()
    });
    bar.finish_and_clear();
    let download = download?;
    omerta_update::check_runs(&download, version)?;
    omerta_update::replace_program(&program, download)?;
    println!("updated: {current} -> {version}");
    println!("Changes: {RELEASES_URL}/tag/v{version}");
    Ok(())
}

/// A closed pipe (`omerta licenses | more`) is not an error.
fn cmd_licenses() -> CliResult {
    let mut out = io::stdout().lock();
    match write!(
        out,
        "{}\n{}",
        omerta_core::LICENSE,
        omerta_core::THIRD_PARTY_NOTICES
    ) {
        Err(error) if error.kind() != io::ErrorKind::BrokenPipe => {
            Err(CliError::from(Error::Io(error)))
        }
        _ => Ok(()),
    }
}

fn is_dash(path: &Path) -> bool {
    path.as_os_str() == "-"
}

fn parse_algorithm(value: &str) -> Result<Algorithm, CliError> {
    value
        .parse()
        .map_err(|e: Error| CliError::usage(e.to_string()))
}

fn parse_kdf(value: &str) -> Result<KdfParams, CliError> {
    KdfParams::parse(value).map_err(|e| CliError::usage(e.to_string()))
}

fn load_identity(path: &Path, source: &PasswordSource) -> Result<Arc<SecretKeyBundle>, CliError> {
    let password = source.read(
        &format!("Password for private key '{}': ", path.display()),
        false,
    )?;
    match SecretKeyBundle::load(path, password.as_bytes()) {
        Ok(identity) => Ok(Arc::new(identity)),
        Err(Error::NoMatchingKey) => Err(CliError {
            code: EXIT_AUTH,
            message: format!("wrong password for private key '{}'", path.display()),
        }),
        Err(other) => Err(other.into()),
    }
}

fn load_public_key(path: &Path) -> Result<PublicKeyBundle, CliError> {
    PublicKeyBundle::load(path).map_err(|e| CliError {
        code: exit_code_for(&e),
        message: format!("cannot load public key '{}': {e}", path.display()),
    })
}

/// Sum the sizes of every file under the given paths (for the progress bar).
fn total_size(paths: impl Iterator<Item = PathBuf>) -> u64 {
    fn size_of(path: &Path) -> u64 {
        match fs::symlink_metadata(path) {
            Ok(m) if m.is_file() => m.len(),
            Ok(m) if m.is_dir() => fs::read_dir(path)
                .map(|entries| {
                    entries
                        .filter_map(|e| e.ok())
                        .map(|e| size_of(&e.path()))
                        .sum()
                })
                .unwrap_or(0),
            _ => 0,
        }
    }
    paths.map(|p| size_of(&p)).sum()
}

/// Print the outcome of a batch and compute the exit code.
fn report(
    verb: &str,
    inputs: &[PathBuf],
    results: Vec<Result<OutputInfo, Error>>,
    progress: &BatchProgress,
) -> CliResult {
    progress.finish();
    let mut failures = Vec::new();
    let mut lastCode = EXIT_ERROR;
    let mut stdout = io::stdout().lock();
    for (input, result) in inputs.iter().zip(results) {
        match result {
            Ok(info) => {
                for warning in &info.warnings {
                    eprintln!("warning: {warning}");
                }
                let _ = writeln!(
                    stdout,
                    "{verb}: {} -> {} ({})",
                    info.input.display(),
                    info.output.display(),
                    human_bytes(info.bytesOut)
                );
                if let Some(signer) = &info.signer {
                    let _ = writeln!(stdout, "  signed by ed25519:{signer}");
                }
            }
            Err(error) => {
                lastCode = exit_code_for(&error);
                eprintln!("failed: {}: {error}", input.display());
                failures.push(error);
            }
        }
    }
    let total = inputs.len();
    match failures.len() {
        0 => Ok(()),
        n if n == total => Err(CliError {
            code: lastCode,
            message: if total == 1 {
                String::new()
            } else {
                format!("all {total} items failed")
            },
        }),
        n => Err(CliError {
            code: EXIT_PARTIAL,
            message: format!("{n} of {total} items failed"),
        }),
    }
}

// ---------------------------------------------------------------- encrypt

fn cmd_encrypt(args: &EncryptArgs, quiet: bool, cancel: &CancelToken) -> CliResult {
    let format: FileFormat = args
        .format
        .parse()
        .map_err(|e: Error| CliError::usage(e.to_string()))?;
    if format != FileFormat::Omerta && args.kdf.is_some() {
        return Err(CliError::usage(format!(
            "--kdf cannot be changed in the {format} format"
        )));
    }
    let (algorithm, compatCipher) = match &args.algo {
        Some(name) if format == FileFormat::Omerta => (parse_algorithm(name)?, None),
        Some(name) => (
            Algorithm::default(),
            Some(CompatCipher::parse_for(format, name)?),
        ),
        None => (Algorithm::default(), None),
    };
    let kdf = parse_kdf(args.kdf.as_deref().unwrap_or("argon2id"))?;
    let mode = match args.mode {
        Some(mode) => mode,
        None if !args.recipient.is_empty() => ModeArg::Asym,
        None => ModeArg::Sym,
    };
    let passwordSource = PasswordSource::from_args(&args.password);
    let streaming = args.paths.len() == 1 && is_dash(&args.paths[0]);
    if args.paths.iter().any(|p| is_dash(p)) && !streaming {
        return Err(CliError::usage(
            "\"-\" (stdin) must be the only input".into(),
        ));
    }
    if streaming && passwordSource.uses_stdin() {
        return Err(CliError::usage(
            "--password-stdin cannot be used while reading data from stdin".into(),
        ));
    }

    let key = match mode {
        ModeArg::Asym => {
            if args.recipient.is_empty() {
                return Err(CliError::usage(
                    "asymmetric mode needs at least one --recipient".into(),
                ));
            }
            if !args.keyfile.is_empty() {
                return Err(CliError::usage(
                    "--keyfile only applies to the symmetric mode".into(),
                ));
            }
            let recipients = args
                .recipient
                .iter()
                .map(|p| load_public_key(p))
                .collect::<Result<Vec<_>, _>>()?;
            EncryptKey::Recipients(recipients)
        }
        ModeArg::Sym => {
            if !args.recipient.is_empty() {
                return Err(CliError::usage("--recipient requires --mode asym".into()));
            }
            let password = passwordSource.read("Password: ", true)?;
            if password.is_empty() && args.keyfile.is_empty() {
                return Err(CliError::usage("the password cannot be empty".into()));
            }
            EncryptKey::Password {
                password,
                kdf,
                keyfiles: args.keyfile.clone(),
            }
        }
    };

    let signer = match &args.sign {
        Some(path) => Some(load_identity(
            path,
            &PasswordSource::from_env_option(args.signPasswordEnv.as_ref()),
        )?),
        None => None,
    };

    let mut options = EncryptOptions::new(key);
    options.format = format;
    options.algorithm = algorithm;
    options.compatCipher = compatCipher;
    options.chunkSizeLog2 = args.chunkLog2;
    options.compress = args.compress;
    options.compressionLevel = args.compressLevel;
    options.signer = signer;
    options.verifyAfterEncrypt = !args.noVerify;
    if !quiet && format == FileFormat::Omerta && matches!(options.key, EncryptKey::Password { .. })
    {
        eprintln!("Deriving key ({})...", kdf.describe());
    }
    let encryptor = Encryptor::new(&options)?;

    if streaming {
        let output = args.output.as_deref().unwrap_or(Path::new("-"));
        return encrypt_stream(&encryptor, output, args.force);
    }

    if args.shred {
        eprintln!("warning: {}", shred::SSD_WARNING);
    }
    let folderMode = if args.recursive {
        FolderMode::PerFile
    } else {
        FolderMode::Container
    };
    if args.output.as_deref().is_some_and(is_dash) {
        return Err(CliError::usage(
            "stdout output is only available when reading from stdin".into(),
        ));
    }
    let requests = plan_encrypt(&args.paths, args.output.as_deref(), folderMode, format)?;
    if requests.is_empty() {
        return Err(CliError::usage("nothing to encrypt".into()));
    }
    let progress = BatchProgress::new(total_size(requests.iter().map(|r| r.input.clone())), quiet);
    let flags = JobFlags {
        force: args.force,
        shred: args.shred,
    };
    let results = run_batch(&requests, args.threads, cancel, |request| {
        encryptor.encrypt(request, flags, &progress, cancel)
    });
    let inputs: Vec<PathBuf> = requests.iter().map(|r| r.input.clone()).collect();
    report("encrypted", &inputs, results, &progress)
}

fn encrypt_stream(encryptor: &Encryptor, output: &Path, force: bool) -> CliResult {
    let stdin = io::stdin().lock();
    if is_dash(output) {
        let stdout = BufWriter::new(io::stdout().lock());
        encryptor.encrypt_stream(BufReader::new(stdin), stdout)?;
        return Ok(());
    }
    if output.exists() && !force {
        return Err(Error::OutputExists(output.to_path_buf()).into());
    }
    // Write next to the target, then rename once complete.
    let temp = output.with_file_name(format!(".omerta-tmp-stdin-{}", std::process::id()));
    let result = (|| -> CliResult {
        let file = fs::File::create(&temp)?;
        encryptor.encrypt_stream(BufReader::new(stdin), BufWriter::new(&file))?;
        file.sync_all()?;
        fs::rename(&temp, output)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

// ---------------------------------------------------------------- decrypt

fn decrypt_key(
    identity: Option<&PathBuf>,
    keyfiles: &[PathBuf],
    mode: Option<ModeArg>,
    passwordSource: &PasswordSource,
    signer: Option<&PathBuf>,
    requireSignature: bool,
) -> Result<DecryptKey, CliError> {
    let mode = match (mode, identity) {
        (Some(ModeArg::Asym), None) => {
            return Err(CliError::usage(
                "asymmetric mode needs --identity <private key>".into(),
            ));
        }
        (Some(ModeArg::Sym), Some(_)) => {
            return Err(CliError::usage("--identity requires --mode asym".into()));
        }
        (Some(mode), _) => mode,
        (None, Some(_)) => ModeArg::Asym,
        (None, None) => ModeArg::Sym,
    };
    let mut key = DecryptKey {
        expectedSigner: signer.map(|p| load_public_key(p)).transpose()?,
        requireSignature,
        ..DecryptKey::default()
    };
    match mode {
        ModeArg::Asym => {
            let path = identity.expect("checked above");
            key.identity = Some(load_identity(path, passwordSource)?);
        }
        ModeArg::Sym => {
            key.password = Some(passwordSource.read("Password: ", false)?);
            key.keyfiles = keyfiles.to_vec();
        }
    }
    Ok(key)
}

fn cmd_decrypt(args: &DecryptArgs, quiet: bool, cancel: &CancelToken) -> CliResult {
    let passwordSource = PasswordSource::from_args(&args.password);
    let streaming = args.paths.len() == 1 && is_dash(&args.paths[0]);
    if args.paths.iter().any(|p| is_dash(p)) && !streaming {
        return Err(CliError::usage(
            "\"-\" (stdin) must be the only input".into(),
        ));
    }
    if streaming && passwordSource.uses_stdin() {
        return Err(CliError::usage(
            "--password-stdin cannot be used while reading data from stdin".into(),
        ));
    }
    let key = decrypt_key(
        args.identity.as_ref(),
        &args.keyfile,
        args.mode,
        &passwordSource,
        args.signer.as_ref(),
        args.requireSignature,
    )?;
    let decryptor = Decryptor::new(key)?;

    let toStdout = match args.output.as_deref() {
        Some(output) => is_dash(output),
        None => streaming,
    };
    if streaming || toStdout {
        return decrypt_stream(&decryptor, args, streaming, toStdout);
    }

    let requests = plan_decrypt(&args.paths, args.output.as_deref())?;
    if requests.is_empty() {
        return Err(CliError::usage("no encrypted files found".into()));
    }
    let progress = BatchProgress::new(total_size(requests.iter().map(|r| r.input.clone())), quiet);
    let flags = JobFlags {
        force: args.force,
        shred: false,
    };
    let results = run_batch(&requests, args.threads, cancel, |request| {
        decryptor.decrypt(request, flags, &progress, cancel)
    });
    let inputs: Vec<PathBuf> = requests.iter().map(|r| r.input.clone()).collect();
    report("decrypted", &inputs, results, &progress)
}

fn decrypt_stream(
    decryptor: &Decryptor,
    args: &DecryptArgs,
    fromStdin: bool,
    toStdout: bool,
) -> CliResult {
    if !toStdout {
        // stdin -> file: decrypt into a temp file, rename after success.
        let output = args.output.as_deref().ok_or_else(|| {
            CliError::usage("reading from stdin needs --output <file> or --output -".into())
        })?;
        if output.exists() && !args.force {
            return Err(Error::OutputExists(output.to_path_buf()).into());
        }
        let temp = output.with_file_name(format!(".omerta-tmp-stdin-{}", std::process::id()));
        let result = (|| -> CliResult {
            let file = fs::File::create(&temp)?;
            decryptor.decrypt_stream(BufReader::new(io::stdin()), BufWriter::new(&file))?;
            file.sync_all()?;
            fs::rename(&temp, output)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temp);
        }
        return result;
    }
    if !fromStdin && args.paths.len() != 1 {
        return Err(CliError::usage(
            "--output - needs exactly one input file".into(),
        ));
    }
    eprintln!(
        "warning: when writing to stdout, data is emitted before the end of the file is \
authenticated; a failure exit code means the output must be discarded"
    );
    let stdout = BufWriter::new(io::stdout().lock());
    if fromStdin {
        decryptor.decrypt_stream(BufReader::new(io::stdin()), stdout)?;
    } else {
        let path = &args.paths[0];
        let file = fs::File::open(path).map_err(|e| Error::IoPath {
            path: path.clone(),
            source: e,
        })?;
        decryptor.decrypt_stream(BufReader::new(file), stdout)?;
    }
    Ok(())
}

// ----------------------------------------------------------------- keygen

fn cmd_keygen(args: &KeygenArgs) -> CliResult {
    let kdf = parse_kdf(&args.kdf)?;
    let base = args.output.as_os_str().to_os_string();
    let mut privatePath = base.clone();
    privatePath.push(".omerta-key");
    let mut publicPath = base;
    publicPath.push(".omerta-pub");
    let privatePath = PathBuf::from(privatePath);
    let publicPath = PathBuf::from(publicPath);
    for path in [&privatePath, &publicPath] {
        if path.exists() && !args.force {
            return Err(Error::OutputExists(path.clone()).into());
        }
    }
    let password = PasswordSource::from_args(&args.password)
        .read("Password to protect the private key: ", true)?;
    if password.is_empty() {
        return Err(CliError::usage(
            "the private key password cannot be empty".into(),
        ));
    }
    let secret = SecretKeyBundle::generate(args.pq)?;
    let armoredSecret = secret.to_encrypted_armored(password.as_bytes(), &kdf)?;
    write_private(&privatePath, armoredSecret.as_bytes())?;
    fs::write(&publicPath, secret.public().to_armored())?;
    println!("private key: {}", privatePath.display());
    println!("public key:  {}", publicPath.display());
    println!("fingerprint: {}", secret.public().fingerprint());
    println!(
        "type:        X25519 + Ed25519{}",
        if args.pq { " + ML-KEM-768" } else { "" }
    );
    eprintln!(
        "Keep the private key secret and backed up: without it, files encrypted to you cannot be recovered."
    );
    Ok(())
}

fn write_private(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(data)?;
    file.sync_all()
}

// ---------------------------------------------------------------- inspect

fn describe_header(path: &Path, header: &Header, size: u64) -> String {
    let mut out = String::new();
    let line = |out: &mut String, key: &str, value: String| {
        out.push_str(&format!("{key:<13}{value}\n"));
    };
    line(&mut out, "File:", path.display().to_string());
    line(
        &mut out,
        "Size:",
        format!("{size} bytes ({})", human_bytes(size)),
    );
    line(&mut out, "Format:", "Omerta v1".to_string());
    line(&mut out, "Payload:", header.payloadKind.name().to_string());
    line(
        &mut out,
        "Algorithm:",
        header.algorithm.display_name().to_string(),
    );
    line(
        &mut out,
        "Compression:",
        header.compression.name().to_string(),
    );
    line(
        &mut out,
        "Chunk size:",
        format!("{} bytes", header.chunk_size()),
    );
    line(
        &mut out,
        "Signed:",
        match &header.signerPublicKey {
            Some(key) => format!(
                "yes, ed25519:{} (not verified by inspect)",
                key.iter().map(|b| format!("{b:02x}")).collect::<String>()
            ),
            None => "no".to_string(),
        },
    );
    line(&mut out, "Key slots:", header.slots.len().to_string());
    for (index, slot) in header.slots.iter().enumerate() {
        out.push_str(&format!("  [{}] {}\n", index + 1, slot.describe()));
    }
    out
}

fn describe_compat(path: &Path, info: &CompatInfo) -> String {
    let mut out = format!(
        "File:        {}\nFormat:      {}\nAlgorithm:   {}\nLocked with: {}\n",
        path.display(),
        info.format.display_name(),
        info.algorithm,
        info.key
    );
    if !info.entries.is_empty() {
        out.push_str(&format!("Entries:     {}\n", info.entries.len()));
        for name in &info.entries {
            // Names come from the file: keep control characters off the terminal.
            out.push_str(&format!("  {}\n", name.escape_debug()));
        }
    }
    out
}

fn describe_file(path: &Path) -> Result<String, Error> {
    if let Some(info) = inspect_compat(path)? {
        return Ok(describe_compat(path, &info));
    }
    let (header, size) = inspect_path(path)?;
    Ok(describe_header(path, &header, size))
}

fn cmd_inspect(args: &InspectArgs) -> CliResult {
    let mut failures = 0;
    for (index, path) in args.paths.iter().enumerate() {
        if index > 0 {
            println!();
        }
        match describe_file(path) {
            Ok(description) => print!("{description}"),
            Err(error) => {
                eprintln!("failed: {}: {error}", path.display());
                failures += 1;
                if args.paths.len() == 1 {
                    return Err(CliError {
                        code: exit_code_for(&error),
                        message: String::new(),
                    });
                }
            }
        }
    }
    match failures {
        0 => Ok(()),
        n => Err(CliError {
            code: EXIT_PARTIAL,
            message: format!("{n} of {} items failed", args.paths.len()),
        }),
    }
}

// ----------------------------------------------------------------- verify

fn cmd_verify(args: &VerifyArgs, quiet: bool, cancel: &CancelToken) -> CliResult {
    let decryptor = if args.noKey {
        None
    } else {
        let passwordSource = PasswordSource::from_args(&args.password);
        let key = decrypt_key(
            args.identity.as_ref(),
            &args.keyfile,
            None,
            &passwordSource,
            args.signer.as_ref(),
            false,
        )?;
        Some(Decryptor::new(key)?)
    };
    let expectedSigner = match &args.signer {
        Some(path) => Some(load_public_key(path)?),
        None => None,
    };
    let requests = plan_decrypt(&args.paths, None)?;
    let inputs: Vec<PathBuf> = requests.into_iter().map(|r| r.input).collect();
    if inputs.is_empty() {
        return Err(CliError::usage("no encrypted files found".into()));
    }
    let progress = BatchProgress::new(total_size(inputs.iter().cloned()), quiet);
    let results = run_batch(&inputs, args.threads, cancel, |input| {
        let info = verify_path(input, decryptor.as_ref(), &progress, cancel)?;
        if let Some(expected) = &expectedSigner
            && info.header.as_ref().and_then(|h| h.signerPublicKey) != Some(expected.ed25519)
        {
            return Err(if info.signer.is_some() {
                Error::UnexpectedSigner
            } else {
                Error::NotSigned
            });
        }
        let status = match (info.payloadAuthenticated, info.signatureVerified) {
            (true, true) => "OK (payload authenticated, signature valid)",
            (true, false) => "OK (payload authenticated)",
            (false, false) if decryptor.is_some() => {
                "OK (checksums match; this format cannot detect deliberate changes)"
            }
            (false, true) => "OK (signature valid; payload not decrypted)",
            (false, false) => "STRUCTURE OK (unsigned; provide a key for a full check)",
        };
        Ok(OutputInfo {
            input: input.clone(),
            output: PathBuf::from(status),
            bytesIn: 0,
            bytesOut: 0,
            payloadKind: info.header.map_or(PayloadKind::File, |h| h.payloadKind),
            signer: info.signer,
            warnings: Vec::new(),
        })
    });
    progress.finish();
    let mut failures = 0;
    let mut lastCode = EXIT_ERROR;
    for (input, result) in inputs.iter().zip(results) {
        match result {
            Ok(info) => {
                println!("{}: {}", input.display(), info.output.display());
                if let Some(signer) = info.signer {
                    println!("  signed by ed25519:{signer}");
                }
            }
            Err(error) => {
                lastCode = exit_code_for(&error);
                println!("{}: FAILED: {error}", input.display());
                failures += 1;
            }
        }
    }
    match failures {
        0 => Ok(()),
        n if n == inputs.len() => Err(CliError {
            code: lastCode,
            message: String::new(),
        }),
        n => Err(CliError {
            code: EXIT_PARTIAL,
            message: format!("{n} of {} items failed", inputs.len()),
        }),
    }
}
