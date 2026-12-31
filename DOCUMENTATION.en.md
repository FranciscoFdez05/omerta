# Omertà documentation

Technical reference for the project. To install it and get started, see the [README](README.en.md). [Leer en español](DOCUMENTACION.md).

- [Architecture](#architecture)
- [Folder structure](#folder-structure)
- [The core: omerta-core](#the-core-omerta-core)
- [The command-line tool: omerta-cli](#the-command-line-tool-omerta-cli)
- [Updates](#updates)
- [The desktop app: omerta-desktop](#the-desktop-app-omerta-desktop)
- [File formats](#file-formats)
- [Building](#building)
- [Tests](#tests)
- [Continuous integration](#continuous-integration)
- [Publishing](#publishing)

## Architecture

Omertà is a Cargo workspace with four crates. All the cryptography is in `omerta-core`, which does not use the network; the others only call it.

| Crate | Type | Role |
|---|---|---|
| `omerta-core` | Library | Format, encryption, key derivation, key files and file operations |
| `omerta-update` | Library | Finds, downloads and checks updates |
| `omerta-cli` | `omerta` executable | Command-line tool, built with `clap` |
| `omerta-desktop` | `omerta-desktop` executable | Desktop app: Tauri 2 in Rust, with a TypeScript interface built with Vite |

Plain `cargo build` and `cargo test` only cover the core, the updates and the command-line tool (`default-members`), because the desktop app needs system libraries on Linux. `fuzz` is outside the workspace because it needs nightly Rust.

## Folder structure

| Path | Contents |
|---|---|
| `crates/omerta-core/src/` | Core code |
| `crates/omerta-core/tests/` | Integration tests (`roundtrip.rs`) and the 3 GiB test (`large.rs`) |
| `crates/omerta-update/src/` | Update code and its tests |
| `crates/omerta-cli/src/` | Arguments, commands, password input and progress |
| `crates/omerta-cli/tests/` | Tests for the `omerta` executable |
| `crates/omerta-desktop/index.html`, `src/` | Interface: logic, Spanish and English texts, dropdowns and styles |
| `crates/omerta-desktop/src-tauri/` | Rust side: jobs, keys and system integration |
| `docs/FORMAT.md` | `.omerta` format specification |
| `fuzz/` | `cargo-fuzz` targets |
| `scripts/` | License notices, release files and their trial |
| `assets/` | Logo and screenshots |
| `.github/workflows/ci.yml` | Continuous integration |

## The core: omerta-core

| Module | What it does |
|---|---|
| `algorithm` | Algorithms and nonces of the STREAM construction |
| `serpent256` | Fixes Serpent to 256-bit keys so it can be used in EAX mode |
| `format` | Encodes and reads the header |
| `kdf` | Argon2id, scrypt and keyfiles |
| `keys` | Key pairs, fingerprints, and `.omerta-key` and `.omerta-pub` files |
| `seal` | Wraps and recovers each file's key |
| `stream` | Encrypts and decrypts in chunks; signs and verifies |
| `fsops` | Files, folders, batches and temporary outputs |
| `shred` | Secure deletion |
| `progress` | Progress and cancellation |
| `error` | Errors |

### How a file is encrypted

1. The password goes through Argon2id or scrypt once per batch. In public-key mode, one key slot is prepared per recipient.
2. Each file gets a random 32-byte key, which is stored wrapped in the header.
3. The content is compressed with zstd if requested, and encrypted in 1 MiB chunks. Folders in container mode are packed with tar first.
4. The result is written to `.omerta-tmp-<random>`, next to the destination.
5. Omertà reads that file back and authenticates every chunk. `--no-verify` skips this.
6. The temporary file is renamed. If requested, the original is securely deleted.

When decrypting, the output is also temporary until all the content has been authenticated. If something fails or is cancelled, the temporary output is deleted. The exception is decrypting to standard output: data is emitted before the end is authenticated, and an error code means it must be discarded.

### Algorithms

| Name | Aliases | Tags per chunk |
|---|---|---|
| `xchacha20-poly1305` (default) | `xchacha`, `chacha` | 16 bytes |
| `aes-256-gcm` | `aes-gcm`, `aes` | 16 bytes |
| `aes-256-gcm-siv` | `aes-gcm-siv`, `siv` | 16 bytes |
| `chacha20-poly1305` | | 16 bytes |
| `serpent-256-eax` | `serpent-eax`, `serpent` | 16 bytes |
| `cascade` | | 32 bytes |
| `triple-cascade` | `cascade3` | 48 bytes |

### Formats of other programs

`compat.rs` and the modules in `compat/` write and read these formats through existing crates. When decrypting, the format is recognized by its contents. They only support a password, and each format fixes its KDF.

| Format | Crate | `--algo` (the first is the default) | Integrity | Folders |
|---|---|---|---|---|
| `zip` (WinZip AE-2) | `zip` | `aes-256`, `aes-192`, `aes-128` | HMAC-SHA1 per file | Yes |
| `7z` | `sevenz-rust2` | `aes-256` | CRC-32 only | Yes |
| `gpg` (OpenPGP) | `pgp` | `aes-256`, `aes-192`, `aes-128`, `camellia-256`, `twofish-256` | SHA-1 MDC | No |
| `age` | `age` | `chacha20-poly1305` | Poly1305 per chunk | No |

Other variants are accepted when reading, such as 7z with visible names, armored OpenPGP (`.asc`) or GnuPG's OCB encryption. Unencrypted files inside a ZIP or 7z, and OpenPGP messages without integrity protection, are refused.

### Key derivation

| KDF | Parameters | Default | Limits |
|---|---|---|---|
| `argon2id` | `m` (KiB), `t` (passes), `p` (parallelism) | `m=262144,t=3,p=4` | `m` from 8 × `p` KiB to 4 GiB; `t` and `p` from 1 to 64 |
| `scrypt` | `n` (exponent: N = 2^n), `r`, `p` | `n=17,r=8,p=1` | `n` from 1 to 24, `r` from 1 to 32, `p` from 1 to 16, and at most 4 GiB of memory |

The limits also apply when reading, so that a malicious file cannot exhaust the memory. The order of the keyfiles does not matter, but their content must be identical.

### Files and folders

- `report.pdf` becomes `report.pdf.omerta`, and the `Photos` folder becomes `Photos.omerta`.
- Decrypting removes `.omerta`. If the file does not have that extension, `.decrypted` is added.
- When decrypting or verifying a folder, every `.omerta` file and every encrypted `.zip`, `.7z`, `.gpg`, `.pgp`, `.asc` and `.age` file inside it is found.
- File-by-file mode skips files that are already `.omerta`.
- Symbolic links and special files are skipped. Container mode shows a warning.
- Extracting a container rejects absolute paths, `..` and, on Windows, names that contain `:` or end in a dot or a space.

## The command-line tool: omerta-cli

| Command | Purpose |
|---|---|
| `encrypt` | Encrypts files or folders |
| `decrypt` | Decrypts `.omerta` files |
| `keygen` | Generates a key pair |
| `inspect` | Shows the header without decrypting |
| `verify` | Checks integrity |
| `update` | Updates this program to the latest GitHub release |
| `licenses` | Shows the license of Omertà and those of the included components |

They all accept `-q` or `--quiet`, which hides the progress bars.

### Passwords

They are asked for in the terminal without echo. For scripts, `encrypt`, `decrypt`, `keygen` and `verify` accept:

| Option | Purpose |
|---|---|
| `--password-stdin` | Reads the password from the first line of standard input |
| `--password-env VAR` | Reads it from the `VAR` environment variable |

### encrypt

| Option | Purpose | Default |
|---|---|---|
| `--mode sym\|asym` | Password or public keys | Depends on `--recipient` |
| `--format` | `omerta`, `zip`, `7z`, `gpg` or `age` | `omerta` |
| `--algo` | Algorithm, among those of the chosen format | `xchacha20-poly1305` |
| `-r`, `--recipient` | A recipient's public key; repeatable, up to 64 | |
| `-k`, `--keyfile` | Keyfile; repeatable | |
| `--kdf` | KDF and parameters | `argon2id` |
| `-o`, `--output` | Output file or folder; `-` is standard output | Next to the original |
| `-R`, `--recursive` | Folders file by file | Container |
| `-z`, `--compress` | Compresses with zstd | No |
| `--compress-level` | Level from 1 to 22; requires `--compress` | `3` |
| `--shred` | Securely deletes the original | No |
| `-j`, `--threads` | Files in parallel; `0` is one per CPU | `0` |
| `-f`, `--force` | Overwrites the outputs | No |
| `--sign` | Private key to sign with | |
| `--sign-password-env` | Variable with that key's password | Asks for it |
| `--chunk-log2` | Chunk size as a power of 2, from 12 to 24 | `20` (1 MiB) |
| `--no-verify` | Does not read the output back before publishing it | No |

`-` as the only input reads from standard input and, without `--output`, writes to standard output.

### decrypt

| Option | Purpose | Default |
|---|---|---|
| `--mode sym\|asym` | Password or private key | Depends on `--identity` |
| `-i`, `--identity` | Your private key | |
| `-k`, `--keyfile` | Keyfile used when encrypting; repeatable | |
| `-o`, `--output` | Output file or folder; `-` is standard output | Next to the original |
| `-j`, `--threads` | Files in parallel | `0` |
| `-f`, `--force` | Overwrites the outputs | No |
| `--signer` | Requires this public key's signature | |
| `--require-signature` | Rejects unsigned files | No |

A folder container cannot be decrypted to standard output.

### keygen

| Option | Purpose | Default |
|---|---|---|
| `-o`, `--output` | Base path; creates `BASE.omerta-key` and `BASE.omerta-pub` | `identity` |
| `--pq` | Adds ML-KEM-768 | No |
| `--kdf` | KDF that protects the private key | `argon2id` |
| `-f`, `--force` | Overwrites the key files | No |

### verify

It accepts `--identity`, `--keyfile`, `--signer` and `--threads`, as `decrypt` does, plus `--no-key`, which asks for no key:

| File | What `--no-key` checks |
|---|---|
| Signed | The signature, which covers the header and all the encrypted content |
| Unsigned | Only the structure. The content is not checked |

### update

| Option | Purpose | Default |
|---|---|---|
| `--check` | Only says whether there is a new version | No |

## Updates

1. Omertà downloads `SHA256SUMS` from the latest release. The names of its files include the version, so nothing else is needed to know whether there is a new one. Drafts do not count.
2. If there is, it downloads the file for this system and checks its SHA-256. If it does not match, it is discarded.
3. It installs it according to the type of program:

| Program | How it is updated |
|---|---|
| Installed desktop app (Windows) | Runs the new installer with `/P /R /UPDATE`, which keeps the folder and the data and opens the app at the end |
| Portable desktop app and Linux | Replaces its own file and restarts |
| Command-line tool | Checks that the new version works on this system and replaces its own file |

On Windows, a running program cannot be deleted: the previous version is left as `.omerta-old` and removed the next time the program opens. The desktop app does not update while jobs are running.

Connections always use HTTPS, with the system's certificates and proxy, and send no user data. The files have no signature of their own: see what that means in [SECURITY.md](SECURITY.md). The file names made by `scripts/package.py` must not change, because installed versions look for them.

The exit codes are in the [README](README.en.md#terminal). In `encrypt`, `decrypt` and `verify`, if every item fails, the code is that of the last error; if only some fail, it is `7`.

## The desktop app: omerta-desktop

The interface collects the options and passes them to the Rust side. Each job runs on its own thread and reports progress at most about ten times per second. Password fields are cleared when a job starts.

### Where it stores data

| Data | Place |
|---|---|
| Keys on Windows | `%APPDATA%\io.github.franciscofdez05.omerta\keys` |
| Keys on Linux | `~/.local/share/io.github.franciscofdez05.omerta/keys` |
| Language, theme and checking for updates on opening | WebView local storage |
| Installer downloaded by an update | `updates` folder in the app cache; deleted when the new version opens |
| Windows context menu | `HKCU\Software\Classes\*\shell\OmertaEncrypt` and `HKCU\Software\Classes\Directory\shell\OmertaEncrypt` |

Keys are regular `.omerta-key` and `.omerta-pub` files, which also work in the terminal. The other options are not kept between sessions.

The compression levels in the interface are zstd 1 (fast), 3 (balanced) and 19 (maximum).

### Arguments

| Call | Effect |
|---|---|
| `omerta-desktop --encrypt PATHS` | Gets the paths ready to encrypt |
| `omerta-desktop --decrypt PATHS` | Gets the paths ready to decrypt |
| `omerta-desktop PATHS` | Same as `--decrypt` |

There is a single instance: if the app is already open, it receives the paths.

### Internal communication

| Tauri command | Purpose |
|---|---|
| `start_job`, `cancel_job` | Starts or cancels a job |
| `inspect_file` | Reads a file's header |
| `list_keys`, `generate_key`, `import_key`, `export_public_key`, `delete_key`, `key_directory` | Key manager |
| `initial_request` | Paths received at startup |
| `shell_integration_status`, `set_shell_integration` | Windows context menu |
| `check_update`, `install_update` | Finds and installs updates |
| `default_threads`, `shred_warning`, `licenses` | Number of CPUs, secure deletion warning and licenses |

| Event | When it is emitted |
|---|---|
| `job://progress` | During a job |
| `job://finished` | When a job ends |
| `update://progress` | During the download of an update |
| `shell://open` | When another instance sends paths |

The data structures are in `crates/omerta-desktop/src/api.ts` and must match those in `src-tauri/src/jobs.rs`.

## File formats

| Extension | Contents |
|---|---|
| `.omerta` | Encrypted file or folder |
| `.age` | Password-encrypted file in the age format |
| `.zip` | File or folder in an AES ZIP |
| `.7z` | File or folder in an AES-256 7z with encrypted names |
| `.gpg` | Password-encrypted file in the OpenPGP format |
| `.omerta-pub` | Public key: X25519, Ed25519 and, if hybrid, ML-KEM-768 |
| `.omerta-key` | Private key, encrypted with a password |

The full specification is in [docs/FORMAT.md](docs/FORMAT.md) and the threat model is in [SECURITY.md](SECURITY.md). Both are in English.

## Building

The requirements are in the [README](README.en.md#-requirements).

| Command | Folder | Result |
|---|---|---|
| `cargo build -p omerta-cli --release` | Root | `target/release/omerta` |
| `npm ci` | `crates/omerta-desktop` | Installs the interface dependencies |
| `npx tauri dev` | `crates/omerta-desktop` | Opens the app in development mode |
| `npx tauri build` | `crates/omerta-desktop` | App and installers in `target/release/bundle/` |
| `npx tauri build --no-bundle` | `crates/omerta-desktop` | Only the executable |

Development mode uses port 1420, which must be free. The installers are NSIS on Windows, and `.deb` and AppImage on Linux.

## Tests

| Command | What it checks |
|---|---|
| `cargo fmt --all --check` | Code formatting |
| `cargo clippy --workspace --all-targets -- -D warnings` | Compiler and Clippy warnings |
| `cargo test` | Core, updates and command-line tool |
| `cargo test -p omerta-desktop` | Rust side of the desktop app |
| `cargo test -p omerta-core --release --test large -- --ignored` | A file over 3 GiB; writes about 3 GiB to the temporary folder |
| `npm run typecheck` | Interface types; from `crates/omerta-desktop` |
| `cargo +nightly fuzz run header` | Fuzzing; the targets are `header`, `public_key` and `signed_stream` |

Fuzzing needs nightly Rust and `cargo install cargo-fuzz --locked`.

## Continuous integration

`.github/workflows/ci.yml` runs on pushes to `main`, on `v*` tags, on pull requests and manually.

| Job | What it does |
|---|---|
| `lint` | Formatting and Clippy for the core and the command-line tool |
| `test` | Core and command-line tests, including the 3 GiB one, on Windows and Linux |
| `package` | Desktop Clippy and tests, release files and a trial of those files, on Windows (x64, x86 and ARM64) and Ubuntu 22.04 (x64 and ARM64) |
| `fuzz` | 60 seconds per target |
| `release` | Only for a `v*` tag: creates the draft release |

## Publishing

1. Change the version in these files:

   | File | Field |
   |---|---|
   | `Cargo.toml` | `workspace.package.version` |
   | `crates/omerta-desktop/package.json` | `version` |
   | `crates/omerta-desktop/src-tauri/tauri.conf.json` | `version` |

2. Run `cargo build` and `npm install --package-lock-only` to update `Cargo.lock` and `package-lock.json`. `fuzz/Cargo.lock` also stores the `omerta-core` version.
3. If the dependencies have changed, run `python scripts/third_party_notices.py` to regenerate `THIRD-PARTY-NOTICES.txt`.
4. Add the `## X.Y.Z (date)` section to [CHANGELOG.md](CHANGELOG.md), in Spanish. CI uses it as the release description and appends `.github/release-install.md`.
5. Update the version badge and the download links in both READMEs.
6. Push the changes, wait for CI to pass and push the `vX.Y.Z` tag. CI creates a draft release with all the files and `SHA256SUMS`.
7. Check the draft and publish it.
