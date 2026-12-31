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
    /// Decrypt .omerta, .age, .zip, .7z and .gpg files (folders are searched recursively).
    Decrypt(DecryptArgs),
    /// Generate a key pair for the asymmetric mode.
    Keygen(KeygenArgs),
    /// Show the header of encrypted files without decrypting.
    Inspect(InspectArgs),
    /// Check the integrity of encrypted files.
    Verify(VerifyArgs),
    /// Update this program to the latest release on GitHub.
    Update(UpdateArgs),
    /// Show the licenses of Omerta and of the components it includes.
    Licenses,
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

    /// xchacha20-poly1305, aes-256-gcm, aes-256-gcm-siv, chacha20-poly1305,
    /// serpent-256-eax, cascade or triple-cascade. [default: xchacha20-poly1305]
    /// With --format zip: aes-256 (default), aes-192 or aes-128. With --format gpg:
    /// also camellia-256 or twofish-256. age and 7z have a single algorithm.
    #[arg(long = "algo")]
    pub algo: Option<String>,

    /// omerta: every feature, opened only by Omerta. zip: opened by 7-Zip and
    /// WinRAR, with visible file names. 7z: the same programs, with hidden names.
    /// gpg: OpenPGP, opened by GnuPG and Kleopatra. age: opened by age and rage.
    /// All but omerta only support a password; gpg and age hold single files.
    #[arg(long = "format", value_name = "FORMAT", default_value = "omerta")]
    pub format: String,

    /// Recipient public key file (.omerta-pub). Repeat for several recipients.
    #[arg(long = "recipient", short = 'r', value_name = "PUBKEY")]
    pub recipient: Vec<PathBuf>,

    /// Keyfile used in addition to the password. Repeatable; order does not matter.
    #[arg(long = "keyfile", short = 'k', value_name = "FILE")]
    pub keyfile: Vec<PathBuf>,

    /// argon2id or scrypt, with optional parameters:
    /// "argon2id:m=262144,t=3,p=4" (m in KiB) or "scrypt:n=17,r=8,p=1" (N = 2^n).
    /// Only for the omerta format. [default: argon2id]
    #[arg(long = "kdf")]
    pub kdf: Option<String>,

    /// Output file, or output folder when there are several inputs. "-" writes to stdout.
    #[arg(long = "output", short = 'o', value_name = "PATH")]
    pub output: Option<PathBuf>,

    /// Encrypt every file inside folders separately, keeping the structure,
    /// instead of packing each folder into a single container.
    #[arg(long = "recursive", short = 'R')]
    pub recursive: bool,

    /// Compress before encrypting: zstd, or Deflate (zip, gpg) or LZMA2 (7z).
    #[arg(long = "compress", short = 'z')]
    pub compress: bool,

    /// Level, 1 (fastest) to 22 (smallest). zip and 7z stop at 9; gpg has no levels.
    #[arg(long = "compress-level", value_name = "LEVEL", default_value_t = 3, requires = "compress",
        value_parser = clap::value_parser!(i32).range(1..=22))]
    pub compressLevel: i32,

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
    /// Encrypted files, or folders to search for them. Use "-" for standard input.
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
    /// Encrypted files: .omerta, .age, .zip, .7z or .gpg.
    #[arg(required = true, value_name = "FILE")]
    pub paths: Vec<PathBuf>,
}

#[derive(Args, Debug)]
pub struct UpdateArgs {
    /// Only say whether there is a new version.
    #[arg(long = "check")]
    pub check: bool,
}

#[derive(Args, Debug)]
pub struct VerifyArgs {
    /// Encrypted files, or folders to search for them.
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
