# Omertà file format, version 1

This document specifies the `.omerta` format implemented by `omerta-core`
(`crates/omerta-core/src/format.rs`, `seal.rs`, `stream.rs`). All integers are
little-endian unless stated otherwise. Every construction below is a standard
one, built from existing primitives: nothing here is a custom cipher or mode.

## 1. Overview

```
+---------------------------+
| Preamble (12 bytes)       |  magic, version, header body length
+---------------------------+
| Header body               |  algorithm, payload kind, nonce prefix,
|                           |  key slots, optional signer key
+---------------------------+
| Chunk 0                   |  AEAD(chunkSize bytes) || tag(s)
| Chunk 1                   |
| ...                       |
| Final chunk               |  AEAD(0..chunkSize bytes) || tag(s), "last" flag set
+---------------------------+
| Signature (64 bytes)      |  only if the header says the file is signed
+---------------------------+
```

1. A random 32-byte **file key** is generated for every file (OS CSPRNG).
2. The file key is **wrapped** once per key slot (password, or one per recipient).
3. The **payload** is encrypted in chunks with keys derived from the file key,
   using the STREAM construction. The SHA-256 of the raw header is the
   associated data of every chunk, so any header change breaks decryption.
4. Optionally, an **Ed25519 signature** covers the header and every ciphertext byte.

## 2. Preamble

| Offset | Size | Field           | Value                                    |
|-------:|-----:|-----------------|------------------------------------------|
| 0      | 6    | magic           | ASCII `OMERTA`                           |
| 6      | 2    | formatVersion   | `1`                                      |
| 8      | 4    | headerBodyLen   | length of the header body, 1..=1 048 576 |

Readers must reject other magic values, other versions and out-of-range lengths.

## 3. Header body

| Size      | Field          | Notes                                                          |
|----------:|----------------|----------------------------------------------------------------|
| 1         | algorithm      | `1` AES-256-GCM, `2` XChaCha20-Poly1305, `3` AES-256-GCM-SIV, `4` cascade, `5` ChaCha20-Poly1305, `6` Serpent-256-EAX, `7` triple cascade |
| 1         | payloadKind    | `1` single file, `2` folder container (tar)                    |
| 1         | compression    | `0` none, `1` zstd (applied before encryption)                 |
| 1         | flags          | bit 0: signed. Other bits must be zero                          |
| 1         | chunkSizeLog2  | 12..=24 (4 KiB .. 16 MiB). Default 20 (1 MiB)                  |
| 19        | noncePrefix    | random                                                          |
| 1         | slotCount      | 1..=64                                                          |
| variable  | slots          | `slotCount` key slots, see below                                |
| 32        | signerPublicKey| Ed25519 public key, present only if flag bit 0 is set           |

The body must be consumed exactly; trailing bytes are an error.

### 3.1 Key slots

Each slot is `slotType (1) || slotLen (u16) || slotBody (slotLen bytes)`.
Every slot body ends with `wrapNonce (24) || wrappedKey (48)`.

**Type 1, password**

| Size | Field        |
|-----:|--------------|
| 1    | kdfId: `1` Argon2id, `2` scrypt |
| 12 / 9 | KDF parameters: Argon2id `memoryKiB u32, iterations u32, parallelism u32`; scrypt `logN u8, r u32, p u32` |
| 32   | salt         |
| 1    | usesKeyfiles (`0` or `1`) |
| 24   | wrapNonce    |
| 48   | wrappedKey   |

Accepted ranges when reading (to stop resource-exhaustion files): Argon2id
memory 8*p KiB..4 GiB, iterations 1..64, parallelism 1..64; scrypt logN 1..24,
r 1..32, p 1..16 and 128*r*2^logN <= 4 GiB.

**Type 2, X25519 recipient**: `ephemeralPublic (32) || wrapNonce (24) || wrappedKey (48)`.

**Type 3, X25519 + ML-KEM-768 recipient**: `ephemeralPublic (32) || mlkemCiphertext (1088) || wrapNonce (24) || wrappedKey (48)`.

Slots carry no recipient identifier; the reader tries each slot.

## 4. Key wrapping

The file key is encrypted with **XChaCha20-Poly1305** under a key-encryption
key (KEK):

```
wrappedKey = XChaCha20-Poly1305(KEK, wrapNonce, fileKey,
             aad = "omerta/v1/wrap" || slotType || slotBody-before-wrapNonce)
```

`wrapNonce` is 24 random bytes. Binding the slot parameters as associated
data means a modified KDF parameter, salt or ephemeral key makes the slot fail.

KEK derivation (HKDF is HKDF-SHA256, RFC 5869):

- **Password**:
  `stretched = Argon2id(password, salt, params)` (v1.3, 32-byte output) or
  `scrypt(password, salt, params)`.
  `KEK = HKDF(salt = salt, ikm = stretched || keyfilesDigest?, info = "omerta/v1/kek/password")`.
  `keyfilesDigest` is present only if `usesKeyfiles = 1`:
  `SHA-256("omerta/v1/keyfiles" || sort(SHA-256(keyfile_1), ..., SHA-256(keyfile_n)))`.
  Sorting makes the keyfile order irrelevant. The password is used as raw UTF-8
  bytes (no Unicode normalization).
- **X25519**: the sender generates an ephemeral key pair per slot.
  `shared = X25519(ephemeralSecret, recipientPublic)`; all-zero (non-contributory)
  results are rejected.
  `KEK = HKDF(salt = ephemeralPublic || recipientPublic, ikm = shared, info = "omerta/v1/kek/x25519")`.
- **X25519 + ML-KEM-768** (FIPS 203): `(mlkemCiphertext, mlkemSecret) = ML-KEM-768.Encaps(recipientMlkemKey)`.
  `salt = SHA-256("omerta/v1/hybrid" || ephemeralPublic || recipientX25519Public || mlkemCiphertext)`,
  `KEK = HKDF(salt, ikm = mlkemSecret || shared, info = "omerta/v1/kek/x25519-mlkem768")`.
  The KEK stays secure as long as either X25519 or ML-KEM-768 is unbroken.

Within one batch the password KDF runs once and the same salt and KEK wrap
every file's (distinct, random) file key. This reveals that the files were
encrypted together, and nothing else.

## 5. Payload

### 5.1 Keys

```
payloadKey = HKDF(salt = noncePrefix, ikm = fileKey, info = "omerta/v1/payload/<name>")
```

with `<name>` one of `aes-256-gcm`, `xchacha20-poly1305`, `aes-256-gcm-siv`,
`chacha20-poly1305`, `serpent-256-eax`.
The cascade derives two independent keys with
`omerta/v1/payload/cascade/aes-256-gcm` and `omerta/v1/payload/cascade/xchacha20-poly1305`.
The triple cascade derives three, with `omerta/v1/payload/triple-cascade/` followed by
`aes-256-gcm`, `serpent-256-eax` and `xchacha20-poly1305`.

Serpent-256-EAX is Serpent with a 256-bit key in EAX mode (Bellare, Rogaway,
Wagner, 2004) with a 128-bit nonce and a 128-bit tag.

### 5.2 STREAM

Chunks follow the STREAM construction (Hoang, Reyhanitabar, Rogaway, Vizar,
"Online Authenticated-Encryption and its Nonce-Reuse Misuse-Resistance", 2015),
like `aead-stream`'s `StreamBE32`:

```
nonce(i, last) = prefix || uint32_be(i) || uint8(last ? 1 : 0)
```

- 96-bit nonce algorithms (AES-256-GCM, AES-256-GCM-SIV, ChaCha20-Poly1305): `prefix = noncePrefix[0..7]`.
- Serpent-256-EAX (128-bit nonce): `prefix = noncePrefix[0..11]`.
- XChaCha20-Poly1305 (192-bit nonce): `prefix = noncePrefix[0..19]`.

```
aad = SHA-256("omerta/v1/header" || rawHeader)   // preamble + body, as stored
chunk_i = AEAD(payloadKey, nonce(i, i == final), plaintext_i, aad)
```

Every chunk holds exactly `2^chunkSizeLog2` plaintext bytes except the final
one, which holds 0..=`2^chunkSizeLog2` bytes and is the only one sealed with
`last = 1`. An empty file is a single empty final chunk (just a tag). If the
plaintext size is an exact multiple of the chunk size, the last full chunk is
the final one. The counter must not wrap.

Cascade: `chunk_i = XChaCha20-Poly1305(k2, nonce192, AES-256-GCM(k1, nonce96, plaintext_i, aad), aad)`,
so each chunk carries 32 bytes of tags.

Triple cascade: AES-256-GCM, then Serpent-256-EAX, then XChaCha20-Poly1305, each over
the output of the previous one, with the same `aad` and its own key and nonce size.
Each chunk carries 48 bytes of tags.

A reader detects the final chunk by looking ahead: a chunk is final when the
stream ends (minus the 64-byte signature if signed) right after it. Because
the flag is authenticated, truncation, extension, reordering, duplication and
chunk swapping are all detected.

### 5.3 Payload kinds

- **File**: the raw file bytes, optionally compressed as one zstd frame.
  Version 0.1.0 of Omertà rejects compressed files with a header error.
- **Folder container**: a POSIX/GNU tar stream with paths relative to the
  folder root (`/` separators, GNU long names for long paths), regular files
  and directories only, optionally compressed as one zstd frame. Readers must
  reject absolute paths, `..` components, and (on Windows) names containing
  `:` or ending in `.` or space; other entry types are skipped.

## 6. Signature

If flag bit 0 is set, the final chunk is followed by a 64-byte Ed25519
signature by `signerPublicKey`:

```
transcript = SHA-512(rawHeader || chunk_0 || ... || chunk_final)
signature  = Ed25519.Sign(signingKey, "omerta/v1/signature" || transcript)
```

Verification uses strict Ed25519 verification. Because it covers ciphertext,
the signature can be checked without any decryption key (`omerta verify --no-key`).
It is encrypt-then-sign: it proves who produced this ciphertext, not who
originally wrote the plaintext.

## 7. Writing and publishing outputs

Implementations write to a temporary file next to the target
(`.omerta-tmp-<random>`), `fsync` it and only rename it over the target after:

- encryption: re-reading the output and authenticating every chunk with the
  in-memory file key (disable with `--no-verify`);
- decryption: authenticating the final chunk and the signature.

Folder containers are extracted into a temporary folder that is renamed only
after the whole stream has been authenticated. On any error, the temporary
output is deleted. Partial data never appears under the final name.

## 8. Key files

Public key, armored as `-----BEGIN OMERTA PUBLIC KEY-----` + base64:

```
"OMPK" || version (1) || flags (bit 0: has ML-KEM) || x25519Public (32) || ed25519Public (32) || [mlkemEncapsulationKey (1184)]
```

Fingerprint: first 16 bytes of SHA-256 of these bytes, hex, grouped by 4.

Private key, armored as `-----BEGIN OMERTA PRIVATE KEY-----`:

```
"OMSK" || version (1) || kdf (as in password slots) || salt (32) || nonce (24) || ciphertext
ciphertext = XChaCha20-Poly1305(HKDF(salt, KDF(password, salt), "omerta/v1/private-key"), nonce,
             flags || x25519Secret (32) || ed25519Seed (32) || [mlkemSeed (64)],
             aad = every byte before the ciphertext)
```

The ML-KEM key is stored as its 64-byte seed (FIPS 203 `d || z`).

## 9. Versioning

Any incompatible change increments `formatVersion`. New algorithms, slot
types, payload kinds or flags may be added within version 1 only if old
readers reject them cleanly (they do: unknown ids and flags are errors).
