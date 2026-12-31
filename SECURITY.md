# Security policy and threat model

Omertà encrypts individual files and folders. This document explains what it
protects against, what it does not, and how to report problems. Please read
it before trusting Omertà with anything important.

> **Status:** Omertà has **not** had an independent security audit. It is
> built from widely used primitives (RustCrypto, dalek, ml-kem) and standard
> constructions, but the way they are combined has only been
> reviewed by its author.

## Reporting a vulnerability

Please do **not** open a public issue for security problems. Use GitHub's
private vulnerability reporting ("Security" tab -> "Report a vulnerability")
on this repository. Include the version, platform and, if possible, a file or
steps that reproduce the issue. You should get an answer within 14 days.

## What Omertà is (and is not)

Omertà is **not VeraCrypt** and does not try to be:

- **No encrypted volumes.** There is no mounted container or virtual disk.
  You encrypt a file or folder, and to use it you decrypt it back to disk.
  While decrypted, the plaintext is an ordinary file, visible to every
  program, backup tool, indexer and sync client on the machine.
- **No plausible deniability.** `.omerta` files start with the `OMERTA`
  magic bytes and a readable header (algorithm, KDF parameters, number and
  type of key slots, signer public key). Anyone can tell that a file was made
  by Omertà and roughly how. There are no hidden volumes or decoy passwords.
- **No metadata hiding.** File sizes are visible (ciphertext size is
  plaintext size plus a small, predictable overhead). With compression, the
  size also reveals how compressible the content is; leave it off if an
  attacker can influence part of the content you encrypt. Encrypted file names
  are the original names plus `.omerta`, unless you rename them. Inside a
  folder container, names and structure are encrypted; in per-file mode they
  are not.
- **No system or full-disk encryption.** Use BitLocker, LUKS or FileVault
  for that, ideally together with Omertà.

## What it protects against

Assuming a strong password (or safe private keys) and an uncompromised
computer while you use Omertà:

- **Confidentiality at rest and in transit**: someone who obtains `.omerta`
  files (stolen laptop, cloud storage, email) cannot read them.
- **Integrity**: any modification, truncation, extension, reordering or
  substitution of chunks, or any change to the header, is detected.
  Decryption fails and no output appears under the final name.
- **Offline password guessing** is slowed by Argon2id (default: 256 MiB,
  3 passes) or scrypt. This only helps up to a point: a short or common
  password can still be guessed.
- **Authenticity (optional)**: with `--sign`, recipients can check that a
  file was produced by the holder of a given Ed25519 key, even without
  decrypting it.
- **Harvest-now, decrypt-later (optional)**: key pairs generated with
  `--pq` use a hybrid X25519 + ML-KEM-768 slot, which stays secure if either
  algorithm holds.

## What it does not protect against

- **A compromised computer.** Malware, keyloggers, a malicious administrator
  or someone with physical access while the machine is unlocked can capture
  passwords, keys and plaintext. Nothing in user space can prevent this.
- **Weak passwords.** The KDF raises the cost per guess; it does not make a
  weak password strong. Use a long passphrase or a password manager.
- **Loss of keys.** There is no recovery. Forget the password, lose the
  keyfile or the private key, and the data is gone. Keyfiles must stay
  byte-for-byte identical (do not re-save an image used as a keyfile).
- **Memory forensics.** Secrets are wiped from memory (`zeroize`) when no
  longer needed, but copies can still exist in swap/pagefile, hibernation
  files, crash dumps, or buffers held by the OS, the terminal or the WebView.
  The desktop app passes passwords from the WebView to Rust through IPC;
  JavaScript strings cannot be reliably wiped.
- **Traffic and usage analysis**: sizes, timestamps and the fact that you use
  encryption are visible.
- **Side channels** on shared hardware. The primitives used are designed to be
  constant-time, but Omertà has not been evaluated against such attacks.
- **Decrypting to stdout.** When you pipe decryption to stdout, data is
  emitted before the end of the file is authenticated. A non-zero exit code
  means the output must be discarded. Decrypting to a file does not have this
  problem: the output is only published after full authentication.
- **Sender identity without signatures.** In public-key mode anyone who has
  your public key can create a file for you. Use `--sign` and `--signer` if
  you need to know who made it. Signatures are encrypt-then-sign: they prove
  who produced the ciphertext, not who wrote the plaintext.

## Updates and network use

Omertà only uses the network for updates: when you press **Check for updates**,
run `omerta update`, or turn on the check when the app opens (off by default).
GitHub then sees your IP address, as with any download.

Downloads use HTTPS and must match the SHA-256 published with the release. That
detects damaged or altered downloads, but the hash comes from the same place as
the file: updates are **not signed** with a separate key, so someone able to
publish releases in the GitHub repository could distribute a malicious version.
Downloading by hand has the same limit.

## Outputs for other programs

`--format age`, `gpg`, `zip` and `7z` exist so that other programs can open the
files. They only support a password, and the guarantees above change:

- **age**: scrypt (N = 2^18) and authenticated ChaCha20-Poly1305 in chunks.
  Tampering and truncation are detected.
- **OpenPGP (`gpg`)**: the key comes from iterated SHA-256 at the highest cost
  of the format, which GPUs still try far faster than Argon2id or scrypt: use a
  long password. The data uses CFB mode with an encrypted SHA-1 digest (MDC), so
  tampering and truncation are detected. AES-256 is the default. Files without
  integrity protection are refused. Signatures inside files made by other
  programs are not checked; Omertà warns about them.
- **7z (AES-256)** encrypts the names of the files too, and derives the key with
  2^19 rounds of SHA-256. It has **no authentication**: CBC mode and CRC-32
  checksums detect a wrong password and accidental damage, but someone able to
  modify the file could alter it without being detected. `verify` says so. Files
  that are not encrypted inside the archive are refused.
- **ZIP (WinZip AE-2, AES)** is weaker. The key comes from PBKDF2 with only
  1000 iterations, so passwords can be guessed far faster than with Argon2id:
  use a long random one. File names, sizes and dates are not encrypted. Each
  file is authenticated on its own (80-bit HMAC-SHA1), but the list of files is
  not: someone could remove, rename or empty files without being detected.
  Omertà refuses non-empty entries that are not encrypted with AES.

None of them can satisfy `--signer` or `--require-signature`.

## Secure deletion (`--shred`) and SSDs

`--shred` overwrites the original file once with random data, flushes it,
truncates it, renames it and deletes it. This is **best effort** and is
**not reliable** on:

- SSDs, NVMe drives, USB sticks and SD cards (wear levelling and
  over-provisioning keep old blocks; TRIM behaviour varies);
- copy-on-write or journaling file systems (Btrfs, ZFS, APFS, and NTFS with
  shadow copies / System Restore);
- cloud-synced folders (OneDrive, Dropbox, Google Drive keep versions);
- virtual machine disks, snapshots and backups.

On those, the original may remain recoverable. If the plaintext must not
survive, keep it on a fully encrypted disk from the start and never write it
anywhere else.

## Cryptographic design summary

Full details in [docs/FORMAT.md](docs/FORMAT.md).

| Purpose | Construction |
|---|---|
| Payload | AES-256-GCM, XChaCha20-Poly1305 (default), AES-256-GCM-SIV, ChaCha20-Poly1305, Serpent-256-EAX, a cascade of AES-256-GCM and XChaCha20-Poly1305, or a triple cascade that adds Serpent-256-EAX, always with independent keys |
| Large files | STREAM (chunked AEAD with counter and last-chunk flag), constant memory |
| Header integrity | SHA-256 of the raw header as associated data of every chunk |
| Password | Argon2id (default) or scrypt, then HKDF-SHA256; optional keyfiles mixed in through HKDF |
| Per-file key | 32 random bytes from the OS CSPRNG, wrapped with XChaCha20-Poly1305 |
| Public key | X25519 + HKDF-SHA256, optionally hybrid with ML-KEM-768 (FIPS 203) |
| Signatures | Ed25519 over SHA-512 of header and ciphertext, strict verification |
| Private key files | Argon2id + HKDF + XChaCha20-Poly1305 |

Implementation notes:

- No custom ciphers or modes. The RustCrypto `serpent` and `eax` crates, used
  by Serpent-256-EAX and the triple cascade, are less widely reviewed than
  the AES and ChaCha20 ones: prefer the default unless you specifically want
  a non-AES block cipher. In the triple cascade they are only one of three
  independent layers.
- `#![forbid(unsafe_code)]` in all Omertà crates.
- The header parser bounds-checks everything, caps KDF parameters to avoid
  denial-of-service files, and is fuzzed with `cargo-fuzz` (`fuzz/`).
- Passwords are never accepted as command-line arguments (they would leak
  through shell history and process listings).
- Outputs are written to a temporary file and renamed only after full
  verification.

## Supported versions

Only the latest release receives security fixes.
