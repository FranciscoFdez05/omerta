<p align="center">
	<a href="README.md"><img src="https://img.shields.io/badge/Espa%C3%B1ol-30363D?style=for-the-badge" alt="Leer en español" /></a>
	<a href="README.en.md"><img src="https://img.shields.io/badge/English-238636?style=for-the-badge" alt="English (current language)" /></a>
</p>

<p align="center">
	<img src="assets/logo.svg" alt="Omertà logo" width="140" />
</p>

<h1 align="center">Omertà</h1>

<p align="center">
	<a href="CHANGELOG.md"><img src="https://img.shields.io/badge/version-0.1.0-3DDC97" alt="Version 0.1.0" /></a>
	<a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT license" /></a>
</p>

<p align="center">
	<img src="https://img.shields.io/badge/Windows-10%20%7C%2011-0078D4" alt="Windows 10 and 11" />
	<img src="https://img.shields.io/badge/Linux-compatible-E95420" alt="Linux compatible" />
	<img src="https://img.shields.io/badge/Rust-1.100-B7410E" alt="Rust 1.100" />
	<img src="https://img.shields.io/badge/TypeScript-7.1-3178C6" alt="TypeScript 7.1" />
	<img src="https://img.shields.io/badge/Node.js-22-5FA04E" alt="Node.js 22" />
	<img src="https://img.shields.io/badge/Tauri-2-24C8DB" alt="Tauri 2" />
</p>

Omertà encrypts individual files and folders with authenticated encryption. It is inspired by VeraCrypt, but it doesn't use volumes: you pick the files, set a password or choose the recipients, and get `.omerta` files that only someone with the key can open. It is for anyone who wants to store or send encrypted files, from a desktop app or from the terminal, on Windows and Linux.

> [!NOTE]
> Omertà is an independent project. It is not an official VeraCrypt product and is not endorsed by that company.

<p align="center">
	<img src="assets/preview.en.png" alt="Omertà main window" width="840" />
</p>

## ✨ Features ✨

- **Files and folders**, one at a time or in batches, with several files in parallel.
- **Two folder modes**: container (the whole folder in a single file) or file by file (keeps the structure).
- **Seven algorithms**: XChaCha20-Poly1305 (default), AES-256-GCM, AES-256-GCM-SIV, ChaCha20-Poly1305, Serpent-256-EAX, an AES-256-GCM + XChaCha20-Poly1305 cascade and an AES-256 + Serpent-256 + XChaCha20 triple cascade. The cascades use independent keys derived with HKDF.
- **Works with other programs**: with a password, it also encrypts and decrypts [age](https://age-encryption.org) files (ChaCha20-Poly1305) and AES-256 ZIP files (7-Zip, WinRAR and others).
- **Optional zstd compression** before encrypting, for files and folders.
- **Password mode** with Argon2id (default) or scrypt, with configurable parameters. Keyfiles can be added on top of the password.
- **Public-key mode** for one or more recipients: every file has its own random key, wrapped with X25519 + HKDF. Keys can be post-quantum hybrids with ML-KEM-768.
- **Optional Ed25519 signatures**. The private key is stored encrypted with a password.
- **Very large files**: encrypts in chunks (STREAM construction) with constant memory, progress and cancellation. An automated test covers a file over 3 GiB.
- **No partial results**: writes to a temporary file and renames it only after everything has been verified. Detects tampering, truncation and reordered chunks.
- **Inspection and verification**: `inspect` shows the header without decrypting, and `verify` checks integrity, even without a key if the file is signed.
- **Optional secure deletion** of the original, with a warning because it is unreliable on SSDs.
- **No passwords in arguments**: the terminal asks for them without echo, or reads them from standard input or an environment variable. Keys and passwords are wiped from memory with `zeroize` once they are no longer needed.
- **Desktop app** in Spanish and English, with light and dark themes, drag and drop, a job queue, a key manager, `.omerta` file association and, on Windows, an entry in the Explorer context menu.
- **Its own versioned file format**, documented in [docs/FORMAT.md](docs/FORMAT.md).

## 🖥 Requirements

**To use it**

| | Windows | Linux |
|---|---|---|
| Terminal (`omerta`) | 64-bit Windows 10 or 11 | x86_64, recent distribution |
| Desktop | 64-bit Windows 10 or 11 with WebView2 (included in Windows 11) | x86_64 with WebKitGTK 4.1 |

On an older Linux system, build the command-line tool from source: the CI binary is built on `ubuntu-latest`.

**To build it**

| What | Version |
|---|---|
| [Rust](https://rustup.rs) | Stable, 1.94 or later (1.89 if you only build the command-line tool) |
| Windows | Visual Studio Build Tools with "Desktop development with C++" |
| [Node.js](https://nodejs.org), desktop only | 20.19 or later in the 20 branch, or 22.12 or later |
| Linux, desktop only | `libwebkit2gtk-4.1-dev`, `libappindicator3-dev`, `librsvg2-dev` and `patchelf` |

## 📦 Installation guide ⚙

### Download the CI binaries

There are no published versions in Releases yet. CI generates these artifacts on every run, and you can download them from the [Actions](https://github.com/FranciscoFdez05/omerta/actions) tab with a GitHub account:

| Artifact | Contents |
|---|---|
| `omerta-desktop-windows-installer` | Desktop app installer for Windows |
| `omerta-desktop-linux` | Desktop app for Linux: `.deb` package and AppImage |
| `omerta-windows-x64` | Portable `omerta.exe` for the terminal, no installation needed |
| `omerta-linux-x64` | `omerta` for the Linux terminal |

1. Open the latest successful run and download the artifact for your system.
2. Unzip the file.
3. For the desktop app, open the installer, the `.deb` or the AppImage. The Windows installer does not need administrator rights.
4. For the terminal, copy `omerta.exe` or `omerta` to a folder on your `PATH`.

### Build from source

1. Get the code:

   ```bash
   git clone https://github.com/FranciscoFdez05/omerta.git
   cd omerta
   ```

2. For the command-line tool:

   ```bash
   cargo build -p omerta-cli --release
   ```

   The result is in `target/release/omerta` (`omerta.exe` on Windows).

3. For the desktop app:

   ```bash
   cd crates/omerta-desktop
   npm ci
   npx tauri build
   ```

   The installers are in `target/release/bundle/`.

## 📋 User guide 🕹

### Desktop app

1. In **Encrypt and decrypt**, choose **Encrypt**, **Decrypt** or **Verify**.
2. Drop files or folders onto the window, or use **Add files** and **Add folder**. If everything you drop is `.omerta`, the app switches to **Decrypt** by itself.
3. Choose the mode: **Password** or **Public keys**.
4. When encrypting, choose the algorithm and the compression. Signing, folder mode, secure deletion and output folder are under **Advanced options**.
5. Press the **Encrypt**, **Decrypt** or **Verify** button at the end. The job appears in the **Job queue** with its progress, and you can cancel it.

| Tab | What you can do |
|---|---|
| **Keys** | Generate key pairs, import other people's public keys or your own private keys, export your public key and delete keys |
| **Settings** | Change the language and theme and, on Windows, add "Encrypt with Omertà" to the Explorer context menu |

When you double-click a `.omerta` file, Omertà opens with it ready to decrypt.

| Setting | Default |
|---|---|
| Algorithm | XChaCha20-Poly1305 |
| Compression | None |
| Key derivation | Argon2id standard (256 MiB) |
| Sign with | Do not sign |
| Folders | Single file (container) |
| Securely delete the original | Off |
| Output folder | Next to the original |
| Overwrite existing outputs | Off |
| Files in parallel | 0 (automatic) |
| Language | The system language: Spanish if it is set to Spanish, otherwise English |
| Theme | The system theme |

### Terminal

```bash
# Encrypt a file with a password (asked without echo) -> report.pdf.omerta
omerta encrypt report.pdf

# Decrypt it
omerta decrypt report.pdf.omerta

# A folder into a single compressed file, with AES-256-GCM
omerta encrypt --compress --algo aes-256-gcm Photos/

# Every file in the folder separately, 4 at a time, into another folder
omerta encrypt --recursive --threads 4 --output Encrypted/ Projects/

# Password, keyfile and custom Argon2id parameters
omerta encrypt --keyfile key.bin --kdf "argon2id:m=1048576,t=4,p=4" secret.txt

# Securely delete the original after encrypting (unreliable on SSDs)
omerta encrypt --shred diary.txt
```

**Files for other programs**

Only Omertà opens `.omerta` files. If the other person does not have it, choose another format:

```bash
omerta encrypt --format zip Photos/         # Photos.zip, for 7-Zip, WinRAR...
omerta encrypt --format age report.pdf      # report.pdf.age, for age, rage...
omerta decrypt Photos.zip report.pdf.age    # also files made by those programs
```

| Format | Algorithm | Folders | Limitations |
|---|---|---|---|
| `omerta` | All seven | Yes | Only Omertà opens it |
| `zip` | AES-256 | Yes | Names stay visible and weak passwords are less protected: use a long one |
| `age` | ChaCha20-Poly1305 | File by file only (`--recursive`) | No compression |

`zip` and `age` only support a password: no keyfiles, Omertà public keys or signatures. The other algorithms have no format in common with other programs. Windows Explorer cannot open AES ZIP files: use 7-Zip or similar.

**Public keys and signatures**

```bash
# Generate a post-quantum hybrid key pair
# -> ana.omerta-key (private, encrypted with a password) and ana.omerta-pub (public)
omerta keygen --output ana --pq

# Encrypt for several recipients and sign
omerta encrypt --recipient ana.omerta-pub --recipient luis.omerta-pub --sign me.omerta-key contract.pdf

# Decrypt with your private key and require the sender's signature
omerta decrypt --identity ana.omerta-key --signer me.omerta-pub contract.pdf.omerta
```

**Inspect and verify**

```bash
omerta inspect contract.pdf.omerta                             # header, no decryption
omerta verify --identity ana.omerta-key contract.pdf.omerta    # full integrity check
omerta verify --no-key contract.pdf.omerta                     # signature only, no key
```

**Passwords in scripts**

```bash
echo "$PASS" | omerta encrypt --password-stdin data.csv
omerta decrypt --password-env MY_PASS data.csv.omerta
tar c folder | omerta encrypt - > folder.tar.omerta   # standard input to standard output
```

| `encrypt` option | Description | Default |
|---|---|---|
| `--algo` | `xchacha20-poly1305`, `aes-256-gcm`, `aes-256-gcm-siv`, `chacha20-poly1305`, `serpent-256-eax`, `cascade` or `triple-cascade` | `xchacha20-poly1305` |
| `--format` | `omerta`, `age` or `zip` | `omerta` |
| `--mode sym\|asym` | Password or public keys | Depends on `--recipient` |
| `--recipient` | Recipient's public key; repeatable | |
| `--keyfile` | Keyfile on top of the password; repeatable | |
| `--kdf` | `argon2id` or `scrypt`, with optional parameters | `argon2id` |
| `--output` | Output file or folder | Next to the original |
| `--recursive` | Encrypts folders file by file | Container |
| `--compress` | Compresses with zstd before encrypting | No |
| `--compress-level` | zstd level, from 1 (fast) to 22 (smallest); requires `--compress` | `3` |
| `--sign` | Signs with this private key | No |
| `--shred` | Securely deletes the original | No |
| `--threads` | Files in parallel (`0` = one per CPU) | `0` |
| `--force` | Overwrites existing outputs | No |

`omerta help <command>` shows every option of each command.

**Exit codes**

| Code | Meaning |
|---|---|
| `0` | Success |
| `1` | Generic error |
| `2` | Usage error |
| `3` | Wrong key, invalid signature or tampered data |
| `4` | Input or output error |
| `5` | Invalid format |
| `6` | The output already exists |
| `7` | Some items in the batch failed |
| `130` | Cancelled |

### Limitations

- It is not VeraCrypt: it creates no volumes and offers no plausible deniability.
- If you lose the password, the keyfile or the private key, the data cannot be recovered.
- The names and sizes of encrypted files are visible. With compression, the size also reveals how compressible the content is.
- Secure deletion is unreliable on SSDs, flash media and synced folders.
- It has not had an independent security audit.

Read [SECURITY.md](SECURITY.md) for the full threat model.

### Troubleshooting

| Problem | Solution |
|---|---|
| `omerta.exe` only shows the help when you double-click it | It is the command-line tool: run it from PowerShell or cmd, or use the desktop app |
| The output already exists | Use `--force` or turn on **Overwrite existing outputs** |
| The app says you have no private key | Generate a pair or import your `.omerta-key` file in **Keys** |
| It won't decrypt even though the password is right | Check that you add the same keyfiles and that not a single byte of them has changed |

### Documentation

- [Full documentation](DOCUMENTATION.en.md)
- [Changelog](CHANGELOG.md)

## 🤝 Contributing 🤝

1. Fork the repository and create a branch: `git checkout -b my-improvement`.
2. Check that everything passes:

   ```bash
   cargo fmt --all
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test
   ```

3. Open a pull request and explain the change.

Code rules:

- Variables, parameters and fields in camelCase.
- No emojis in code, logs or terminal output.
- All cryptography lives in `omerta-core` and uses existing crates (RustCrypto, dalek), with no home-made ciphers.

If you find a security problem, **do not open a public issue**: follow the instructions in [SECURITY.md](SECURITY.md).

### Publishing a version

1. Change the version in `Cargo.toml`, `crates/omerta-desktop/package.json` and `crates/omerta-desktop/src-tauri/tauri.conf.json`.
2. Write down the changes in [CHANGELOG.md](CHANGELOG.md).
3. Push a `vX.Y.Z` tag. CI runs the tests and builds the binaries.
4. Create the release on GitHub and attach the binaries. This step is manual.

## 📜 License

Omertà is distributed under the MIT license. See [LICENSE](LICENSE).

Dependencies keep their own licenses. The main ones, such as RustCrypto and Tauri, use MIT or Apache-2.0; dalek and the `zstd` crate use BSD-3-Clause.

---

<p align="center">Developed with ❤ by <a href="https://github.com/FranciscoFdez05">Francisco</a></p>
