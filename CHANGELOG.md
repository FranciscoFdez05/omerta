# Changelog

Omertà has no tagged releases yet. The entries below come from the commit history and the current code.

## Unreleased

### Added

- age and AES-256 ZIP formats, to exchange password-encrypted files with other programs. CLI: `--format`; desktop: format selector. `decrypt`, `verify` and `inspect` recognize them.
- Algorithms: ChaCha20-Poly1305, Serpent-256-EAX and the AES-256-GCM + Serpent-256-EAX + XChaCha20-Poly1305 triple cascade.
- zstd compression for single files and streams, not only for folder containers.
- CLI: `--compress-level`, from 1 to 22.
- Desktop: compression level selector, hint when there is no private key to sign with, and status bar with the selection count and the version.

### Changed

- Desktop: redesigned interface.
- Documentation: new READMEs, full documentation in Spanish and English, new screenshots and this changelog.

### Compatibility

- Builds made before these changes reject compressed single files and files that use the new algorithms.

## 0.1.0 (development, 2026-12-21 to 2026-12-22)

### Added

- `omerta-core`: `.omerta` file format, STREAM payload encryption, password and public-key slots, Argon2id and scrypt, key files, signatures and file operations.
- `omerta` command-line tool: `encrypt`, `decrypt`, `keygen`, `inspect` and `verify`.
- Desktop app built with Tauri 2: job queue, drag and drop, key manager, themes and Explorer integration.
- Desktop: private key import, and an explanation when no private key is available.
- File format specification, security policy and threat model.
- Fuzz targets for header, public key and signed stream parsing.
- CI: build and test on Windows and Linux, desktop bundles and fuzzing.

### Changed

- CLI: the window stays open when `omerta.exe` is started by double click.
- Desktop: themed dropdowns replace the native select popups.
