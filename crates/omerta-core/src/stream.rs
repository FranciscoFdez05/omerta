//! Streaming payload encryption with constant memory.
//!
//! Layout after the header: a sequence of chunks, each `chunkSize`
//! plaintext bytes plus the AEAD tag(s); the final chunk may be shorter
//! (even empty) and is sealed with the STREAM "last" flag. If the file is
//! signed, a 64-byte Ed25519 signature follows the final chunk.

use std::io::{self, Read, Write};
use std::sync::Arc;

use ed25519_dalek::{Signature, Signer, VerifyingKey};
use sha2::{Digest, Sha512};
use zeroize::Zeroizing;

use crate::algorithm::ChunkCipher;
use crate::error::{Error, Result};
use crate::format::{Header, SIGNATURE_LEN, header_digest};
use crate::keys::SecretKeyBundle;
use crate::seal::Prepared;

const SIGNATURE_CONTEXT: &[u8] = b"omerta/v1/signature";

fn signature_message(transcript: Sha512) -> Vec<u8> {
    let mut message = Vec::with_capacity(SIGNATURE_CONTEXT.len() + 64);
    message.extend_from_slice(SIGNATURE_CONTEXT);
    message.extend_from_slice(&transcript.finalize());
    message
}

fn to_io(error: Error) -> io::Error {
    match error {
        Error::Io(inner) => inner,
        other => io::Error::other(other),
    }
}

/// Recover an `Error` that was tunneled through `io::Error`.
pub(crate) fn from_io(error: io::Error) -> Error {
    if crate::progress::is_cancelled_io(&error) {
        return Error::Cancelled;
    }
    if error.get_ref().is_some_and(|inner| inner.is::<Error>()) {
        let inner = error.into_inner().expect("checked above");
        return *inner.downcast::<Error>().expect("checked above");
    }
    Error::Io(error)
}

/// `Write` adapter that encrypts everything written to it.
/// Call [`EncryptWriter::finish`]; dropping it leaves an incomplete file.
pub struct EncryptWriter<W: Write> {
    inner: W,
    cipher: ChunkCipher,
    noncePrefix: [u8; crate::algorithm::NONCE_PREFIX_LEN],
    aad: [u8; 32],
    chunkSize: usize,
    buffer: Zeroizing<Vec<u8>>,
    counter: u32,
    transcript: Option<(Sha512, Arc<SecretKeyBundle>)>,
    bytesOut: u64,
}

impl<W: Write> EncryptWriter<W> {
    pub(crate) fn new(mut inner: W, prepared: &Prepared) -> Result<Self> {
        inner.write_all(&prepared.rawHeader)?;
        let header = &prepared.header;
        let transcript = prepared.signer.as_ref().map(|signer| {
            let mut hasher = Sha512::new();
            hasher.update(&prepared.rawHeader);
            (hasher, Arc::clone(signer))
        });
        let chunkSize = header.chunk_size();
        Ok(Self {
            inner,
            cipher: ChunkCipher::new(header.algorithm, &prepared.fileKey, &header.noncePrefix),
            noncePrefix: header.noncePrefix,
            aad: header_digest(&prepared.rawHeader),
            chunkSize,
            buffer: Zeroizing::new(Vec::with_capacity(
                chunkSize + header.algorithm.tag_overhead(),
            )),
            counter: 0,
            transcript,
            bytesOut: prepared.rawHeader.len() as u64,
        })
    }

    fn flush_chunk(&mut self, isLast: bool) -> Result<()> {
        self.cipher.seal(
            &self.noncePrefix,
            self.counter,
            isLast,
            &self.aad,
            &mut self.buffer,
        )?;
        self.inner.write_all(&self.buffer)?;
        if let Some((hasher, _)) = &mut self.transcript {
            hasher.update(&*self.buffer);
        }
        self.bytesOut += self.buffer.len() as u64;
        self.buffer.clear();
        if !isLast {
            self.counter = self
                .counter
                .checked_add(1)
                .ok_or_else(|| Error::InvalidParameter("input too large for chunk size".into()))?;
        }
        Ok(())
    }

    /// Seal the final chunk, append the signature and return the writer.
    pub fn finish(mut self) -> Result<(W, u64)> {
        self.flush_chunk(true)?;
        if let Some((hasher, signer)) = self.transcript.take() {
            let signature: Signature = signer.signing_key().sign(&signature_message(hasher));
            self.inner.write_all(&signature.to_bytes())?;
            self.bytesOut += SIGNATURE_LEN as u64;
        }
        self.inner.flush()?;
        Ok((self.inner, self.bytesOut))
    }
}

impl<W: Write> Write for EncryptWriter<W> {
    fn write(&mut self, mut data: &[u8]) -> io::Result<usize> {
        let total = data.len();
        while !data.is_empty() {
            // A full buffer is only sealed once more data arrives, so the
            // final chunk can always be marked as last.
            if self.buffer.len() == self.chunkSize {
                self.flush_chunk(false).map_err(to_io)?;
            }
            let room = self.chunkSize - self.buffer.len();
            let take = room.min(data.len());
            self.buffer.extend_from_slice(&data[..take]);
            data = &data[take..];
        }
        Ok(total)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// `Read` adapter that authenticates and decrypts. A read returns an error
/// as soon as any chunk fails; EOF is only reported once the final chunk
/// (and signature, if any) has been verified.
pub struct DecryptReader<R: Read> {
    inner: R,
    cipher: ChunkCipher,
    noncePrefix: [u8; crate::algorithm::NONCE_PREFIX_LEN],
    aad: [u8; 32],
    chunkCipherLen: usize,
    tagLen: usize,
    trailerLen: usize,
    raw: Vec<u8>,
    plain: Zeroizing<Vec<u8>>,
    plainPos: usize,
    counter: u32,
    finished: bool,
    transcript: Option<(Sha512, VerifyingKey)>,
}

impl<R: Read> DecryptReader<R> {
    pub(crate) fn new(
        inner: R,
        header: &Header,
        rawHeader: &[u8],
        fileKey: &[u8; 32],
    ) -> Result<Self> {
        let tagLen = header.algorithm.tag_overhead();
        let chunkCipherLen = header.chunk_size() + tagLen;
        let transcript = match &header.signerPublicKey {
            Some(signer) => {
                let verifyingKey =
                    VerifyingKey::from_bytes(signer).map_err(|_| Error::BadSignature)?;
                let mut hasher = Sha512::new();
                hasher.update(rawHeader);
                Some((hasher, verifyingKey))
            }
            None => None,
        };
        let trailerLen = if transcript.is_some() {
            SIGNATURE_LEN
        } else {
            0
        };
        Ok(Self {
            inner,
            cipher: ChunkCipher::new(header.algorithm, fileKey, &header.noncePrefix),
            noncePrefix: header.noncePrefix,
            aad: header_digest(rawHeader),
            chunkCipherLen,
            tagLen,
            trailerLen,
            raw: Vec::with_capacity(chunkCipherLen + trailerLen + 1),
            plain: Zeroizing::new(Vec::with_capacity(chunkCipherLen)),
            plainPos: 0,
            counter: 0,
            finished: false,
            transcript,
        })
    }

    /// Read until `raw` holds `target` bytes or EOF. Returns true on EOF.
    fn fill_raw(&mut self, target: usize) -> io::Result<bool> {
        while self.raw.len() < target {
            let start = self.raw.len();
            self.raw.resize(target, 0);
            match self.inner.read(&mut self.raw[start..]) {
                Ok(0) => {
                    self.raw.truncate(start);
                    return Ok(true);
                }
                Ok(readCount) => self.raw.truncate(start + readCount),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => self.raw.truncate(start),
                Err(e) => {
                    self.raw.truncate(start);
                    return Err(e);
                }
            }
        }
        Ok(false)
    }

    fn next_chunk(&mut self) -> Result<()> {
        let lookahead = self.chunkCipherLen + self.trailerLen + 1;
        let reachedEof = self.fill_raw(lookahead)?;
        let isLast = reachedEof;
        let chunkLen = if isLast {
            if self.raw.len() < self.trailerLen + self.tagLen {
                return Err(Error::Truncated);
            }
            self.raw.len() - self.trailerLen
        } else {
            self.chunkCipherLen
        };
        self.plain.clear();
        self.plain.extend_from_slice(&self.raw[..chunkLen]);
        if let Some((hasher, _)) = &mut self.transcript {
            hasher.update(&self.raw[..chunkLen]);
        }
        self.cipher.open(
            &self.noncePrefix,
            self.counter,
            isLast,
            &self.aad,
            &mut self.plain,
        )?;
        self.plainPos = 0;
        self.raw.drain(..chunkLen);
        if isLast {
            if let Some((hasher, verifyingKey)) = self.transcript.take() {
                let signature =
                    Signature::from_slice(&self.raw).map_err(|_| Error::BadSignature)?;
                verifyingKey
                    .verify_strict(&signature_message(hasher), &signature)
                    .map_err(|_| Error::BadSignature)?;
            }
            self.raw.clear();
            self.finished = true;
        } else {
            self.counter = self
                .counter
                .checked_add(1)
                .ok_or(Error::AuthenticationFailed)?;
        }
        Ok(())
    }

    /// Drain and authenticate whatever is left, discarding the plaintext.
    pub fn finish(mut self) -> Result<R> {
        let mut sink = [0u8; 8192];
        loop {
            match self.read(&mut sink) {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) => return Err(from_io(e)),
            }
        }
        Ok(self.inner)
    }
}

impl<R: Read> Read for DecryptReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.plainPos == self.plain.len() {
            if self.finished {
                return Ok(0);
            }
            self.next_chunk().map_err(to_io)?;
        }
        let available = &self.plain[self.plainPos..];
        let count = available.len().min(out.len());
        out[..count].copy_from_slice(&available[..count]);
        self.plainPos += count;
        Ok(count)
    }
}

/// Verify the Ed25519 signature of a signed file without decrypting it:
/// the signature covers the header and every ciphertext byte.
pub fn verify_signature_only<R: Read>(mut reader: R) -> Result<(Header, [u8; 32])> {
    let (header, rawHeader) = Header::read_from(&mut reader)?;
    let signer = header.signerPublicKey.ok_or(Error::NotSigned)?;
    let verifyingKey = VerifyingKey::from_bytes(&signer).map_err(|_| Error::BadSignature)?;
    let mut hasher = Sha512::new();
    hasher.update(&rawHeader);
    // Keep the last 64 bytes back: they are the signature.
    let mut tail: Vec<u8> = Vec::with_capacity(SIGNATURE_LEN + 64 * 1024);
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let readCount = reader.read(&mut buffer)?;
        if readCount == 0 {
            break;
        }
        tail.extend_from_slice(&buffer[..readCount]);
        if tail.len() > SIGNATURE_LEN {
            let excess = tail.len() - SIGNATURE_LEN;
            hasher.update(&tail[..excess]);
            tail.drain(..excess);
        }
    }
    if tail.len() < SIGNATURE_LEN {
        return Err(Error::Truncated);
    }
    let signature = Signature::from_slice(&tail).map_err(|_| Error::BadSignature)?;
    verifyingKey
        .verify_strict(&signature_message(hasher), &signature)
        .map_err(|_| Error::BadSignature)?;
    Ok((header, signer))
}
