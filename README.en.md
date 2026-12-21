<p align="center">
  <a href="README.md"><img src="https://img.shields.io/badge/idioma-Español-c9a04a?style=for-the-badge" alt="Español"></a>
  <a href="README.en.md"><img src="https://img.shields.io/badge/lang-English-5a2236?style=for-the-badge" alt="English"></a>
</p>

<p align="center">
  <img src="assets/logo.svg" alt="Omertà logo" width="140">
</p>

<h1 align="center">Omertà</h1>

<p align="center">
  <a href="https://github.com/FranciscoFdez05/omerta/actions/workflows/ci.yml"><img src="https://github.com/FranciscoFdez05/omerta/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green" alt="MIT license"></a>
  <img src="https://img.shields.io/badge/Rust-2024-orange?logo=rust" alt="Rust">
  <img src="https://img.shields.io/badge/Tauri-2-24C8DB?logo=tauri" alt="Tauri 2">
  <img src="https://img.shields.io/badge/platforms-Windows%20%7C%20Linux-lightgrey" alt="Windows and Linux">
</p>

Omertà encrypts individual files and folders with modern authenticated encryption. It is inspired by VeraCrypt, but instead of mountable volumes it works directly on files: drop them in, choose a password or recipients, and get `.omerta` files that only the key holders can open. It ships a desktop app for Windows and a command-line tool for Windows and Linux.

<p align="center">
  <img src="docs/screenshot.png" alt="Screenshot of the Omertà desktop app" width="860">
</p>

## ✨ Features ✨

- **Files and folders**, one at a time or in batches, with configurable parallelism.
  - Folders in **container mode** (tar + optional zstd + encryption into a single file) or **per-file mode** (keeps the structure).
- **Selectable algorithms**: XChaCha20-Poly1305 (default), AES-256-GCM, AES-256-GCM-SIV and an AES-256-GCM + XChaCha20-Poly1305 **cascade** with independent HKDF-derived keys.
- **Password mode** with Argon2id (default) or scrypt. Parameters are configurable and stored in the header. Optional **keyfiles** can be added on top of the password.
- **Public-key mode**: every file gets its own random key, wrapped for one or more recipients with X25519 + HKDF.
  - Optional **post-quantum hybrid** with ML-KEM-768.
  - Optional **Ed25519 signatures**. Private keys are stored encrypted with a password.
- **Huge files**: chunked streaming encryption (STREAM construction), constant memory, progress and cancellation. Tested with files over 3 GiB.
- **Never leaves partial data**: output goes to a temporary file that is renamed only after everything has been verified. Tampering, truncation and reordered chunks are detected.
- **Own versioned file format**, documented in [docs/FORMAT.md](docs/FORMAT.md).
- **Extra tools**:
  - `inspect` shows the header without decrypting.
  - `verify` checks integrity, even without a key if the file is signed.
  - `--shred` securely deletes the original (with a warning: unreliable on SSDs).
- **Secret hygiene**: every secret is wiped from memory with `zeroize`. Passwords are never taken as arguments: they come from a no-echo prompt, stdin or an environment variable.
- **Desktop app**:
  - drag and drop, job queue with progress and key manager;
  - light and dark themes, Spanish and English interface;
  - "Encrypt with Omertà" entry in the Explorer context menu and `.omerta` file association.

> Omertà is **not VeraCrypt**: it creates no volumes and offers no plausible deniability. Read [SECURITY.md](SECURITY.md) for the threat model.

## 🖥 Requirements

**To use the binaries**

| | Windows | Linux |
|---|---|---|
| CLI (`omerta`) | 64-bit Windows 10 or 11 | x86_64, recent distribution (built on `ubuntu-latest`; on older systems, build from source) |
| Desktop | Windows 10 or 11 with WebView2 (preinstalled on Windows 11) | WebKitGTK 4.1 (`.deb` package or AppImage) |

**To build from source**

- Stable [Rust](https://rustup.rs) (2024 edition).
- On Windows: Visual Studio Build Tools with the "Desktop development with C++" workload.
- For the desktop app: [Node.js](https://nodejs.org) 20 or later.
  - On Linux, also: `libwebkit2gtk-4.1-dev`, `libappindicator3-dev`, `librsvg2-dev` and `patchelf`.

## 📦 Installation guide ⚙

### Prebuilt binaries

Every CI run publishes these artifacts in the [Actions](https://github.com/FranciscoFdez05/omerta/actions) tab:

| Artifact | Contents |
|---|---|
| `omerta-windows-x64` | portable `omerta.exe`, no installation needed |
| `omerta-linux-x64` | `omerta` binary for Linux |
| `omerta-desktop-windows-installer` | desktop app installer (NSIS) |
| `omerta-desktop-linux` | `.deb` package and AppImage |

To use the CLI from any terminal, copy `omerta.exe` or `omerta` to a folder on your `PATH`.

### Build from source

```bash
git clone https://github.com/FranciscoFdez05/omerta.git
cd omerta

# CLI
cargo build -p omerta-cli --release
# binary in target/release/omerta(.exe)

# Tests
cargo test

# Desktop app
cd crates/omerta-desktop
npm install
npx tauri build      # installer in target/release/bundle/
npx tauri dev        # development mode
```

## 📋 Usage guide 🕹

### Terminal

```bash
# Encrypt a file with a password (asked without echo)
omerta encrypt report.pdf
# -> report.pdf.omerta

# Decrypt
omerta decrypt report.pdf.omerta

# A folder into a single compressed file, with AES-256-GCM
omerta encrypt --compress --algo aes-256-gcm Photos/

# Every file in the folder separately, 4 at a time, into another folder
omerta encrypt --recursive --threads 4 --output Encrypted/ Projects/

# Password + keyfiles and custom Argon2id parameters
omerta encrypt --keyfile key.bin --kdf "argon2id:m=1048576,t=4,p=4" secret.txt

# Securely delete the original after encrypting (unreliable on SSDs)
omerta encrypt --shred diary.txt
```

**Public keys and signatures**

```bash
# Generate a key pair (with post-quantum hybrid)
omerta keygen --output ana --pq
# -> ana.omerta-key (private, password-protected) and ana.omerta-pub (public)

# Encrypt for several recipients and sign
omerta encrypt --recipient ana.omerta-pub --recipient luis.omerta-pub --sign me.omerta-key contract.pdf

# Decrypt with your private key, requiring the sender's signature
omerta decrypt --identity ana.omerta-key --signer me.omerta-pub contract.pdf.omerta
```

**Inspect and verify**

```bash
omerta inspect contract.pdf.omerta           # header, no decryption
omerta verify contract.pdf.omerta            # full integrity check (asks for the key)
omerta verify --no-key contract.pdf.omerta   # signature only, no key
```

**Passwords in scripts.** Passwords are never arguments:

```bash
echo "$PASS" | omerta encrypt --password-stdin data.csv
omerta decrypt --password-env MY_PASS data.csv.omerta
tar c folder | omerta encrypt - > folder.tar.omerta   # stdin -> stdout
```

| Option | Description |
|---|---|
| `--algo` | `xchacha20-poly1305` (default), `aes-256-gcm`, `aes-256-gcm-siv`, `cascade` |
| `--mode sym\|asym` | password or public keys (inferred from `--recipient`/`--identity`) |
| `--recipient` | recipient public key; repeatable |
| `--keyfile` | keyfile in addition to the password; repeatable |
| `--kdf` | `argon2id` or `scrypt`, with optional parameters |
| `--output` | output file or folder |
| `--recursive` | folders file by file instead of a container |
| `--compress` | compress containers with zstd |
| `--shred` | securely delete the original |
| `--threads` | files in parallel (0 = one per CPU) |
| `--force` | overwrite existing outputs |

**Exit codes**:

| Code | Meaning |
|---|---|
| `0` | success |
| `1` | generic error |
| `2` | usage error |
| `3` | wrong key or tampered data |
| `4` | I/O error |
| `5` | invalid format |
| `6` | output already exists |
| `7` | some items in the batch failed |
| `130` | cancelled |

### Desktop app

1. Drop files or folders onto the window, or use "Add files" / "Add folder".
2. Choose **Encrypt**, **Decrypt** or **Verify**, and the mode: **Password** or **Public keys**.
3. Adjust the algorithm and the advanced options: signing, folder mode, compression, secure deletion and output folder.
4. Press **Start**. Each job appears in the queue with its progress and can be cancelled.
5. In **Keys** you can generate key pairs, import other people's public keys and export yours.
6. In **Settings** you choose language and theme, and enable the "Encrypt with Omertà" entry in the Explorer context menu.

Double-clicking a `.omerta` file opens Omertà ready to decrypt it.

## 🤝 Contributing 🤝

Contributions are welcome!

1. Fork the repository and create a branch: `git checkout -b my-improvement`.
2. Before submitting, make sure everything passes:
   ```bash
   cargo fmt --all
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test
   ```
3. Open a pull request describing the change.

Code rules:

- Variables, parameters and fields in camelCase.
- No emojis in code, logs or CLI output.
- All cryptography lives in `omerta-core` and uses audited crates only.

If you find a security problem, **do not open a public issue**: follow the instructions in [SECURITY.md](SECURITY.md).

## 📜 License

Distributed under the MIT license. See [LICENSE](LICENSE).

---

<p align="center">Developed with ❤ by <a href="https://github.com/FranciscoFdez05">Francisco</a></p>
