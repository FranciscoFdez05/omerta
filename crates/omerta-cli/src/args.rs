use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

#[derive(Parser, Debug)]
#[command(
    name = "omerta",
    version,
    about = "Omerta: encrypt and decrypt files and folders",
    long_about = "Omerta encrypts files and folders with modern authenticated encryption.\n\n\
Passwords are never accepted as arguments: they are read from an interactive prompt \
(no echo), from standard input (--password-stdin) or from an environment variable you name \
(--password-env).",
    after_help = "Exit codes: 0 ok, 1 error, 2 usage, 3 wrong key or tampered data, \
4 I/O error, 5 not an Omerta file or bad format, 6 output exists, 7 some items failed, \
130 cancelled."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,

    /// Do not show progress bars.
    #[arg(short = 'q', long = "quiet", global = true)]
    pub quiet: bool,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Encrypt files or folders.
    Encrypt(EncryptArgs),
    /// Decrypt .omerta files (folders are searched recursively).
    Decrypt(DecryptArgs),
    /// Generate a key pair for the asymmetric mode.
    Keygen(KeygenArgs),
    /// Show the header of .omerta files without decrypting.
    Inspect(InspectArgs),
    /// Check the integrity of .omerta files.
    Verify(VerifyArgs),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum ModeArg {
    /// Password (and optional keyfiles).
    Sym,
    /// Public keys of the recipients.
    Asym,
}

#[derive(Args, Debug, Clone, Default)]
pub struct PasswordArgs {
    /// Read the password from the first line of standard input.
    #[arg(long = "password-stdin", conflicts_with = "passwordEnv")]
    pub passwordStdin: bool,

    /// Read the password from this environment variable.
    #[arg(long = "password-env", value_name = "VAR")]
    pub passwordEnv: Option<String>,
}

#[derive(Args, Debug)]
pub struct EncryptArgs {
    /// Files or folders to encrypt. Use "-" to read from standard input.
    #[arg(required = true, value_name = "PATH")]
    pub paths: Vec<PathBuf>,

    /// sym: password and keyfiles. asym: recipients' public keys.
    #[arg(long = "mode", value_enum)]
    pub mode: Option<ModeArg>,

    /// aes-256-gcm, xchacha20-poly1305, aes-256-gcm-siv or cascade.
    #[arg(long = "algo", default_value = "xchacha20-poly1305")]
    pub algo: String,

    /// Recipient public key file (.omerta-pub). Repeat for several recipients.
    #[arg(long = "recipient", short = 'r', value_name = "PUBKEY")]
    pub recipient: Vec<PathBuf>,

    /// Keyfile used in addition to the password. Repeatable; order does not matter.
    #[arg(long = "keyfile", short = 'k', value_name = "FILE")]
    pub keyfile: Vec<PathBuf>,

    /// argon2id or scrypt, with optional parameters:
    /// "argon2id:m=262144,t=3,p=4" (m in KiB) or "scrypt:n=17,r=8,p=1" (N = 2^n).
    #[arg(long = "kdf", default_value = "argon2id")]
    pub kdf: String,

    /// Output file, or output folder when there are several inputs. "-" writes to stdout.
    #[arg(long = "output", short = 'o', value_name = "PATH")]
    pub output: Option<PathBuf>,

    /// Encrypt every file inside folders separately, keeping the structure,
    /// instead of packing each folder into a single container.
    #[arg(long = "recursive", short = 'R')]
    pub recursive: bool,

    /// Compress folder containers with zstd.
    #[arg(long = "compress", short = 'z')]
    pub compress: bool,

    /// Securely delete the originals after successful encryption (not reliable on SSDs).
    #[arg(long = "shred")]
    pub shred: bool,

    /// Number of files processed in parallel (0 = one per CPU).
    #[arg(long = "threads", short = 'j', default_value_t = 0)]
    pub threads: usize,

    /// Overwrite existing outputs.
    #[arg(long = "force", short = 'f')]
    pub force: bool,

    /// Sign with the Ed25519 key of this private key file.
    #[arg(long = "sign", value_name = "PRIVKEY")]
    pub sign: Option<PathBuf>,

    /// Environment variable holding the password of the --sign private key.
    #[arg(long = "sign-password-env", value_name = "VAR")]
    pub signPasswordEnv: Option<String>,

    /// Chunk size as a power of two, 12..24 (default 20 = 1 MiB).
    #[arg(long = "chunk-log2", default_value_t = 20)]
    pub chunkLog2: u8,

    /// Skip re-reading and authenticating each output before publishing it.
    #[arg(long = "no-verify")]
    pub noVerify: bool,

    #[command(flatten)]
    pub password: PasswordArgs,
}

#[derive(Args, Debug)]
pub struct DecryptArgs {
    /// .omerta files, or folders to search for them. Use "-" for standard input.
    #[arg(required = true, value_name = "PATH")]
    pub paths: Vec<PathBuf>,

    /// sym: password and keyfiles. asym: your private key (--identity).
    #[arg(long = "mode", value_enum)]
    pub mode: Option<ModeArg>,

    /// Your private key file (.omerta-key) for files encrypted to you.
    #[arg(long = "identity", short = 'i', value_name = "PRIVKEY")]
    pub identity: Option<PathBuf>,

    /// Keyfile used when encrypting. Repeatable.
    #[arg(long = "keyfile", short = 'k', value_name = "FILE")]
    pub keyfile: Vec<PathBuf>,

    /// Output file or folder. "-" writes a single file to stdout.
    #[arg(long = "output", short = 'o', value_name = "PATH")]
    pub output: Option<PathBuf>,

    /// Number of files processed in parallel (0 = one per CPU).
    #[arg(long = "threads", short = 'j', default_value_t = 0)]
    pub threads: usize,

    /// Overwrite existing outputs.
    #[arg(long = "force", short = 'f')]
    pub force: bool,

    /// Require the file to be signed by this public key (.omerta-pub).
    #[arg(long = "signer", value_name = "PUBKEY")]
    pub signer: Option<PathBuf>,

    /// Reject files that are not signed.
    #[arg(long = "require-signature")]
    pub requireSignature: bool,

    #[command(flatten)]
    pub password: PasswordArgs,
}

#[derive(Args, Debug)]
pub struct KeygenArgs {
    /// Base path: writes BASE.omerta-key (private) and BASE.omerta-pub (public).
    #[arg(
        long = "output",
        short = 'o',
        default_value = "identity",
        value_name = "BASE"
    )]
    pub output: PathBuf,

    /// Add an ML-KEM-768 key for hybrid post-quantum encryption.
    #[arg(long = "pq")]
    pub pq: bool,

    /// KDF protecting the private key file.
    #[arg(long = "kdf", default_value = "argon2id")]
    pub kdf: String,

    /// Overwrite existing key files.
    #[arg(long = "force", short = 'f')]
    pub force: bool,

    #[command(flatten)]
    pub password: PasswordArgs,
}

#[derive(Args, Debug)]
pub struct InspectArgs {
    /// .omerta files.
    #[arg(required = true, value_name = "FILE")]
    pub paths: Vec<PathBuf>,
}

#[derive(Args, Debug)]
pub struct VerifyArgs {
    /// .omerta files, or folders to search for them.
    #[arg(required = true, value_name = "PATH")]
    pub paths: Vec<PathBuf>,

    /// Your private key, for files encrypted to you.
    #[arg(long = "identity", short = 'i', value_name = "PRIVKEY")]
    pub identity: Option<PathBuf>,

    /// Keyfile used when encrypting. Repeatable.
    #[arg(long = "keyfile", short = 'k', value_name = "FILE")]
    pub keyfile: Vec<PathBuf>,

    /// Do not ask for any key: check signatures (if signed) and structure only.
    #[arg(long = "no-key", conflicts_with_all = ["identity", "keyfile"])]
    pub noKey: bool,

    /// Require the file to be signed by this public key (.omerta-pub).
    #[arg(long = "signer", value_name = "PUBKEY")]
    pub signer: Option<PathBuf>,

    /// Number of files processed in parallel (0 = one per CPU).
    #[arg(long = "threads", short = 'j', default_value_t = 0)]
    pub threads: usize,

    #[command(flatten)]
    pub password: PasswordArgs,
}
