<p align="center">
	<a href="README.md"><img src="https://img.shields.io/badge/Espa%C3%B1ol-30363D?style=for-the-badge" alt="Leer en español" /></a>
	<a href="README.en.md"><img src="https://img.shields.io/badge/English-238636?style=for-the-badge" alt="English (current language)" /></a>
</p>

<p align="center">
	<img src="assets/logo.svg" alt="Omertà logo" width="140" />
</p>

<h1 align="center">Omertà</h1>

<p align="center">
	<a href="CHANGELOG.md"><img src="https://img.shields.io/badge/version-1.2.0-3DDC97" alt="Version 1.2.0" /></a>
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
- **Works with other programs**: with a password, it also encrypts and decrypts ZIP and 7z (7-Zip, WinRAR and others), OpenPGP (GnuPG, Kleopatra and others) and [age](https://age-encryption.org) files. In ZIP and OpenPGP you can choose the algorithm.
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
- **Updates** from GitHub, in the app settings or with `omerta update`. It only looks for them if you ask or turn it on.
- **Its own versioned file format**, documented in [docs/FORMAT.md](docs/FORMAT.md).

## 🖥 Requirements

**To use it**

| | Windows | Linux |
|---|---|---|
| Terminal (`omerta`) | Windows 10 or 11 | glibc 2.35 or later |
| Desktop | Windows 10 or 11 with WebView2 | glibc 2.35 or later and WebKitGTK 4.1 |

There are versions for x64, x86 and ARM64 on Windows, and for x64 and ARM64 on Linux. WebView2 comes with Windows 11 and with up-to-date Windows 10; the installer downloads it if it is missing. Ubuntu 22.04 and Debian 12 meet the Linux requirements; on an older one, build the command-line tool from source.

**To build it**

| What | Version |
|---|---|
| [Rust](https://rustup.rs) | Stable, 1.94 or later (1.93 if you only build the command-line tool) |
| Windows | Visual Studio Build Tools with "Desktop development with C++" |
| [Node.js](https://nodejs.org), desktop only | 20.19 or later in the 20 branch, or 22.12 or later |
| Linux, desktop only | `libwebkit2gtk-4.1-dev`, `libappindicator3-dev`, `librsvg2-dev` and `patchelf` |

## 📦 Installation guide ⚙

### Download

| Windows | Installer | Portable | Terminal |
|---|---|---|---|
| x64 (AMD or Intel) | [Installer](https://github.com/FranciscoFdez05/omerta/releases/download/v1.2.0/Omerta-1.2.0-win-x64-setup.exe) | [Portable](https://github.com/FranciscoFdez05/omerta/releases/download/v1.2.0/Omerta-1.2.0-win-x64-portable.exe) | [Terminal](https://github.com/FranciscoFdez05/omerta/releases/download/v1.2.0/omerta-cli-1.2.0-win-x64.exe) |
| x86 (32-bit) | [Installer](https://github.com/FranciscoFdez05/omerta/releases/download/v1.2.0/Omerta-1.2.0-win-x86-setup.exe) | [Portable](https://github.com/FranciscoFdez05/omerta/releases/download/v1.2.0/Omerta-1.2.0-win-x86-portable.exe) | [Terminal](https://github.com/FranciscoFdez05/omerta/releases/download/v1.2.0/omerta-cli-1.2.0-win-x86.exe) |
| ARM64 | [Installer](https://github.com/FranciscoFdez05/omerta/releases/download/v1.2.0/Omerta-1.2.0-win-arm64-setup.exe) | [Portable](https://github.com/FranciscoFdez05/omerta/releases/download/v1.2.0/Omerta-1.2.0-win-arm64-portable.exe) | [Terminal](https://github.com/FranciscoFdez05/omerta/releases/download/v1.2.0/omerta-cli-1.2.0-win-arm64.exe) |

| Linux | Desktop and terminal |
|---|---|
| x64 | [Download](https://github.com/FranciscoFdez05/omerta/releases/download/v1.2.0/omerta-1.2.0-linux-x64.tar.gz) |
| ARM64 | [Download](https://github.com/FranciscoFdez05/omerta/releases/download/v1.2.0/omerta-1.2.0-linux-arm64.tar.gz) |

If in doubt, choose **x64**. All the files are in the [latest version](https://github.com/FranciscoFdez05/omerta/releases/latest).

- **Installer**: does not need administrator rights. It creates the Start menu entry and associates `.omerta` files; the desktop icon is optional. If you already had Omertà, it updates it. Before uninstalling, turn off the context menu entry in **Settings** if you added it.
- **Portable**: the desktop app in a single `.exe`, no installation. Keys are stored in your Windows user profile, not next to the `.exe`.
- **Terminal**: rename the file to `omerta.exe` and copy it to a folder on your `PATH`.
- **Linux**: extract the file with `tar -xzf` and copy `omerta` (terminal) and `omerta-desktop` (desktop) to a folder on your `PATH`.

The `.exe` files are not digitally signed, so Windows SmartScreen may show a warning. To check a download, compare the result of `Get-FileHash file.exe` with the [SHA256SUMS](https://github.com/FranciscoFdez05/omerta/releases/download/v1.2.0/SHA256SUMS) file.

### Update

From version 1.2.0, Omertà updates itself when you ask it to. If you have 1.1.0 or earlier, download the new version by hand once.

- **Desktop app**: in **Settings**, press **Check for updates** and then **Update**. The app closes and opens again already updated; your keys are kept. You can also turn on **Check for updates when the app opens**.
- **Terminal**: `omerta update` installs the latest version, and `omerta update --check` only tells you whether there is one.

The portable app, the command-line tool and the Linux versions replace their own file, so they need permission to write to their folder. On Linux, the app and the command-line tool are updated separately.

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

   The executable is in `target/release/` and the installers in `target/release/bundle/`.

## 📋 User guide 🕹

### Desktop app

1. In **Encrypt and decrypt**, choose **Encrypt**, **Decrypt** or **Verify**.
2. Drop files or folders onto the window, or use **Add files** and **Add folder**. If everything you drop is `.omerta`, `.age` or `.gpg`, the app switches to **Decrypt** by itself.
3. Choose the mode: **Password** or **Public keys**.
4. When encrypting, choose the format (`.omerta`, ZIP, 7z, OpenPGP or age), the algorithm and the compression. Signing, folder mode, secure deletion and output folder are under **Advanced options**.
5. Press the **Encrypt**, **Decrypt** or **Verify** button at the end. The job appears in the **Job queue** with its progress, and you can cancel it.

| Tab | What you can do |
|---|---|
| **Keys** | Generate key pairs, import other people's public keys or your own private keys, export your public key and delete keys |
| **Settings** | Change the language and theme, check for updates and, on Windows, add "Encrypt with Omertà" to the Explorer context menu |

When you double-click a `.omerta` file, Omertà opens with it ready to decrypt.

| Setting | Default |
|---|---|
| Format | Omertà (`.omerta`) |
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
| Check for updates when the app opens | Off |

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
omerta encrypt --format 7z Photos/          # Photos.7z, the same with hidden names
omerta encrypt --format gpg report.pdf      # report.pdf.gpg, for GnuPG, Kleopatra...
omerta encrypt --format age report.pdf      # report.pdf.age, for age, rage...
omerta encrypt --format gpg --algo camellia-256 report.pdf    # with another algorithm
omerta decrypt Photos.7z report.pdf.gpg     # also files made by those programs
```

| Format | Algorithm | Folders | Limitations |
|---|---|---|---|
| `omerta` | All seven | Yes | Only Omertà opens it |
| `zip` | `aes-256` (default), `aes-192`, `aes-128` | Yes | Names stay visible and weak passwords are less protected: use a long one |
| `7z` | `aes-256` | Yes | Hides the names, but does not detect if someone alters the file on purpose |
| `gpg` | `aes-256` (default), `aes-192`, `aes-128`, `camellia-256`, `twofish-256` | File by file only (`--recursive`) | Compression has no levels |
| `age` | `chacha20-poly1305` | File by file only (`--recursive`) | No compression |

These formats only support a password: no keyfiles, public keys or signatures. The other Omertà algorithms have no format in common with other programs. Windows Explorer cannot open AES ZIP or 7z files: use 7-Zip or similar.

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
| `--algo` | `xchacha20-poly1305`, `aes-256-gcm`, `aes-256-gcm-siv`, `chacha20-poly1305`, `serpent-256-eax`, `cascade` or `triple-cascade`. In other formats, those in the table above | `xchacha20-poly1305` |
| `--format` | `omerta`, `zip`, `7z`, `gpg` or `age` | `omerta` |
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

`omerta help <command>` shows every option of each command, and `omerta licenses` the licenses of the included components.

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
| The command-line tool only shows the help when you double-click it | It is the command-line tool: run it from PowerShell or cmd, or use the desktop app |
| The output already exists | Use `--force` or turn on **Overwrite existing outputs** |
| The app says you have no private key | Generate a pair or import your `.omerta-key` file in **Keys** |
| The update says it cannot write to the folder | Move Omertà to a folder of yours, or download the new version by hand. On Linux, `sudo omerta update` also works |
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

The steps are in the [documentation](DOCUMENTATION.en.md#publishing). When a `vX.Y.Z` tag is pushed, CI runs the tests, builds every file and creates a draft release.

## 📜 License

Omertà is distributed under the MIT license. See [LICENSE](LICENSE).

Dependencies keep their own licenses. The main ones, such as RustCrypto and Tauri, use MIT or Apache-2.0; dalek and the `zstd` crate use BSD-3-Clause. The full list is in [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt) and also inside the program: under **Settings > Licenses** and with `omerta licenses`.

---

<p align="center">Developed with ❤ by <a href="https://github.com/FranciscoFdez05">Francisco</a></p>
