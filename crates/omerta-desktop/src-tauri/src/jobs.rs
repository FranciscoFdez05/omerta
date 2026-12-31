//! Background jobs: each job runs on its own thread, reports progress
//! through events and can be cancelled.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use omerta_core::fsops::{Decryptor, Encryptor};
use omerta_core::seal::EncryptKey;
use omerta_core::{
    Algorithm, CancelToken, CompatCipher, DecryptKey, EncryptOptions, Error, FileFormat,
    FolderMode, JobFlags, KdfParams, OutputInfo, PayloadKind, ProgressSink, plan_decrypt,
    plan_encrypt, run_batch, verify_path,
};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, State};
use zeroize::{Zeroize, Zeroizing};

use crate::keystore;

/// Error sent to the frontend: a stable kind for translations plus the
/// English message from omerta-core.
#[derive(Debug, Serialize)]
pub struct UiError {
    kind: &'static str,
    message: String,
}

impl UiError {
    pub fn new(kind: &'static str, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    pub fn usage(message: impl Into<String>) -> Self {
        Self {
            kind: "usage",
            message: message.into(),
        }
    }
}

pub fn error_kind(error: &Error) -> &'static str {
    match error {
        Error::NoMatchingKey => "wrongKey",
        e if e.is_auth_failure() => "tampered",
        Error::NotSigned => "notSigned",
        Error::Io(_) | Error::IoPath { .. } => "io",
        Error::BadMagic
        | Error::UnsupportedVersion(_)
        | Error::MalformedHeader(_)
        | Error::InvalidKeyFile(_)
        | Error::UnsafeArchivePath(_) => "format",
        Error::OutputExists(_) => "exists",
        Error::Cancelled => "cancelled",
        Error::InvalidParameter(_) => "usage",
        _ => "other",
    }
}

impl From<Error> for UiError {
    fn from(error: Error) -> Self {
        Self {
            kind: error_kind(&error),
            message: error.to_string(),
        }
    }
}

impl From<std::io::Error> for UiError {
    fn from(error: std::io::Error) -> Self {
        Self {
            kind: "io",
            message: error.to_string(),
        }
    }
}

#[derive(Default)]
pub struct JobRegistry {
    nextId: AtomicU64,
    running: Mutex<HashMap<u64, CancelToken>>,
    /// An update is being installed: no job can start. Only changed while
    /// `running` is locked.
    blocked: AtomicBool,
}

impl JobRegistry {
    /// Refuse new jobs. Fails if there are jobs running or it was already blocked.
    pub fn block(&self) -> Result<(), UiError> {
        let running = self.running.lock().expect("registry lock");
        if !running.is_empty() || self.blocked.swap(true, Ordering::SeqCst) {
            return Err(UiError::new("busy", "there is work in progress"));
        }
        Ok(())
    }

    pub fn unblock(&self) {
        self.blocked.store(false, Ordering::SeqCst);
    }

    fn add(&self, jobId: u64, cancel: CancelToken) -> Result<(), UiError> {
        let mut running = self.running.lock().expect("registry lock");
        if self.blocked.load(Ordering::SeqCst) {
            return Err(UiError::new("busy", "an update is being installed"));
        }
        running.insert(jobId, cancel);
        Ok(())
    }
}

/// Everything the frontend sends to start a job. Field names match the
/// TypeScript `JobSpec` interface.
#[derive(Deserialize)]
pub struct JobSpec {
    action: String,
    paths: Vec<PathBuf>,
    outputDir: Option<PathBuf>,
    mode: String,
    /// "omerta", "zip", "7z", "gpg" or "age".
    format: String,
    /// One of the algorithms of `format`.
    algorithm: String,
    kdf: String,
    password: Option<String>,
    keyfiles: Vec<PathBuf>,
    recipients: Vec<String>,
    signKey: Option<String>,
    signPassword: Option<String>,
    identity: Option<String>,
    identityPassword: Option<String>,
    signer: Option<String>,
    folderMode: String,
    /// zstd level, or null to store without compression.
    compressionLevel: Option<i32>,
    shred: bool,
    force: bool,
    threads: usize,
}

impl Drop for JobSpec {
    fn drop(&mut self) {
        for secret in [
            &mut self.password,
            &mut self.signPassword,
            &mut self.identityPassword,
        ]
        .into_iter()
        .flatten()
        {
            secret.zeroize();
        }
    }
}

fn take_secret(value: &mut Option<String>) -> Option<Zeroizing<String>> {
    value.take().map(Zeroizing::new)
}

#[derive(Clone, Serialize)]
struct ProgressEvent {
    jobId: u64,
    processed: u64,
    total: u64,
    current: String,
    itemsDone: usize,
    itemsTotal: usize,
}

#[derive(Clone, Serialize)]
struct ItemResult {
    input: String,
    output: Option<String>,
    ok: bool,
    errorKind: Option<&'static str>,
    error: Option<String>,
    signer: Option<String>,
    warnings: Vec<String>,
    detail: Option<String>,
}

#[derive(Clone, Serialize)]
struct FinishedEvent {
    jobId: u64,
    status: &'static str,
    items: Vec<ItemResult>,
    error: Option<UiError>,
}

impl Clone for UiError {
    fn clone(&self) -> Self {
        Self {
            kind: self.kind,
            message: self.message.clone(),
        }
    }
}

/// Aggregates per-item progress and throttles events to ~10 per second.
struct EventProgress {
    app: AppHandle,
    jobId: u64,
    total: u64,
    itemsTotal: usize,
    state: Mutex<ProgressState>,
}

struct ProgressState {
    perItem: HashMap<String, u64>,
    processed: u64,
    itemsDone: usize,
    lastEmit: Instant,
}

impl EventProgress {
    fn emit(&self, state: &ProgressState, current: &str) {
        let _ = self.app.emit(
            "job://progress",
            ProgressEvent {
                jobId: self.jobId,
                processed: state.processed,
                total: self.total,
                current: current.to_string(),
                itemsDone: state.itemsDone,
                itemsTotal: self.itemsTotal,
            },
        );
    }

    fn item_done(&self) {
        let mut state = self.state.lock().expect("progress lock");
        state.itemsDone += 1;
        state.lastEmit = Instant::now();
        self.emit(&state, "");
    }
}

impl ProgressSink for EventProgress {
    fn on_progress(&self, label: &str, processed: u64, _total: u64) {
        let mut state = self.state.lock().expect("progress lock");
        let previous = state
            .perItem
            .insert(label.to_string(), processed)
            .unwrap_or(0);
        state.processed += processed.saturating_sub(previous);
        if state.lastEmit.elapsed() >= Duration::from_millis(100) {
            state.lastEmit = Instant::now();
            self.emit(&state, label);
        }
    }
}

fn total_size(paths: &[PathBuf]) -> u64 {
    fn size_of(path: &std::path::Path) -> u64 {
        match std::fs::symlink_metadata(path) {
            Ok(m) if m.is_file() => m.len(),
            Ok(m) if m.is_dir() => std::fs::read_dir(path)
                .map(|entries| {
                    entries
                        .filter_map(|e| e.ok())
                        .map(|e| size_of(&e.path()))
                        .sum()
                })
                .unwrap_or(0),
            _ => 0,
        }
    }
    paths.iter().map(|p| size_of(p)).sum()
}

fn item_from(input: &std::path::Path, result: Result<OutputInfo, Error>) -> ItemResult {
    match result {
        Ok(info) => ItemResult {
            input: input.display().to_string(),
            output: Some(info.output.display().to_string()),
            ok: true,
            errorKind: None,
            error: None,
            signer: info.signer,
            warnings: info.warnings,
            detail: None,
        },
        Err(error) => ItemResult {
            input: input.display().to_string(),
            output: None,
            ok: false,
            errorKind: Some(error_kind(&error)),
            error: Some(error.to_string()),
            signer: None,
            warnings: Vec::new(),
            detail: None,
        },
    }
}

#[tauri::command]
pub fn start_job(
    app: AppHandle,
    registry: State<'_, JobRegistry>,
    spec: JobSpec,
) -> Result<u64, UiError> {
    if spec.paths.is_empty() {
        return Err(UiError::usage("no files selected"));
    }
    let jobId = registry.nextId.fetch_add(1, Ordering::SeqCst) + 1;
    let cancel = CancelToken::new();
    registry.add(jobId, cancel.clone())?;
    let appForThread = app.clone();
    std::thread::spawn(move || {
        let outcome = run_job(&appForThread, jobId, spec, &cancel);
        let event = match outcome {
            Ok((status, items)) => FinishedEvent {
                jobId,
                status,
                items,
                error: None,
            },
            Err(error) => FinishedEvent {
                jobId,
                status: if error.kind == "cancelled" {
                    "cancelled"
                } else {
                    "failed"
                },
                items: Vec::new(),
                error: Some(error),
            },
        };
        let _ = appForThread.emit("job://finished", event);
        if let Some(registry) = appForThread.try_state::<JobRegistry>() {
            registry
                .running
                .lock()
                .expect("registry lock")
                .remove(&jobId);
        }
    });
    Ok(jobId)
}

#[tauri::command]
pub fn cancel_job(registry: State<'_, JobRegistry>, jobId: u64) {
    if let Some(token) = registry.running.lock().expect("registry lock").get(&jobId) {
        token.cancel();
    }
}

fn run_job(
    app: &AppHandle,
    jobId: u64,
    mut spec: JobSpec,
    cancel: &CancelToken,
) -> Result<(&'static str, Vec<ItemResult>), UiError> {
    let threads = spec.threads;
    let flags = JobFlags {
        force: spec.force,
        shred: spec.shred,
    };
    let makeProgress = |total: u64, itemsTotal: usize| EventProgress {
        app: app.clone(),
        jobId,
        total,
        itemsTotal,
        state: Mutex::new(ProgressState {
            perItem: HashMap::new(),
            processed: 0,
            itemsDone: 0,
            lastEmit: Instant::now() - Duration::from_secs(1),
        }),
    };

    let results: Vec<(PathBuf, Result<OutputInfo, Error>)> = match spec.action.as_str() {
        "encrypt" => {
            let options = encrypt_options(app, &mut spec)?;
            let encryptor = Encryptor::new(&options)?;
            let folderMode = if spec.folderMode == "perFile" {
                FolderMode::PerFile
            } else {
                FolderMode::Container
            };
            let requests = plan_encrypt(
                &spec.paths,
                spec.outputDir.as_deref(),
                folderMode,
                options.format,
            )?;
            let inputs: Vec<PathBuf> = requests.iter().map(|r| r.input.clone()).collect();
            let progress = makeProgress(total_size(&inputs), requests.len());
            let results = run_batch(&requests, threads, cancel, |request| {
                let result = encryptor.encrypt(request, flags, &progress, cancel);
                progress.item_done();
                result
            });
            inputs.into_iter().zip(results).collect()
        }
        "decrypt" | "verify" => {
            let key = decrypt_key(app, &mut spec)?;
            let decryptor = Decryptor::new(key)?;
            let output = if spec.action == "verify" {
                None
            } else {
                spec.outputDir.as_deref()
            };
            let requests = plan_decrypt(&spec.paths, output)?;
            let inputs: Vec<PathBuf> = requests.iter().map(|r| r.input.clone()).collect();
            let progress = makeProgress(total_size(&inputs), requests.len());
            let verifying = spec.action == "verify";
            let results = run_batch(&requests, threads, cancel, |request| {
                let result = if verifying {
                    verify_path(&request.input, Some(&decryptor), &progress, cancel).map(|info| {
                        OutputInfo {
                            input: request.input.clone(),
                            output: request.input.clone(),
                            bytesIn: 0,
                            bytesOut: 0,
                            payloadKind: info.header.map_or(PayloadKind::File, |h| h.payloadKind),
                            signer: info.signer,
                            warnings: if info.format.is_authenticated() {
                                Vec::new()
                            } else {
                                vec!["checksums match, but this format cannot detect deliberate changes".into()]
                            },
                        }
                    })
                } else {
                    decryptor.decrypt(request, flags, &progress, cancel)
                };
                progress.item_done();
                result
            });
            inputs.into_iter().zip(results).collect()
        }
        other => return Err(UiError::usage(format!("unknown action '{other}'"))),
    };

    if results.is_empty() {
        return Err(UiError::usage("nothing to process"));
    }
    let failures = results.iter().filter(|(_, r)| r.is_err()).count();
    let cancelled = results
        .iter()
        .any(|(_, r)| matches!(r, Err(Error::Cancelled)));
    let status = if failures == 0 {
        "ok"
    } else if cancelled {
        "cancelled"
    } else if failures == results.len() {
        "failed"
    } else {
        "partial"
    };
    let items = results
        .into_iter()
        .map(|(input, result)| item_from(&input, result))
        .collect();
    Ok((status, items))
}

fn encrypt_options(app: &AppHandle, spec: &mut JobSpec) -> Result<EncryptOptions, UiError> {
    let format: FileFormat = spec.format.parse()?;
    let kdf = KdfParams::parse(&spec.kdf)?;
    let key = match spec.mode.as_str() {
        "asym" => {
            if spec.recipients.is_empty() {
                return Err(UiError::usage("select at least one recipient"));
            }
            let recipients = spec
                .recipients
                .iter()
                .map(|name| keystore::load_public(app, name))
                .collect::<Result<Vec<_>, _>>()?;
            EncryptKey::Recipients(recipients)
        }
        _ => {
            let password = take_secret(&mut spec.password).unwrap_or_default();
            if password.is_empty() && spec.keyfiles.is_empty() {
                return Err(UiError::usage("a password or keyfile is required"));
            }
            EncryptKey::Password {
                password,
                kdf,
                keyfiles: spec.keyfiles.clone(),
            }
        }
    };
    let mut options = EncryptOptions::new(key);
    options.format = format;
    if format == FileFormat::Omerta {
        options.algorithm = spec.algorithm.parse::<Algorithm>()?;
    } else {
        options.compatCipher = Some(CompatCipher::parse_for(format, &spec.algorithm)?);
    }
    if let Some(level) = spec.compressionLevel {
        options.compress = true;
        options.compressionLevel = level;
    }
    if let Some(name) = spec.signKey.clone() {
        let password = take_secret(&mut spec.signPassword).unwrap_or_default();
        options.signer = Some(keystore::load_private(app, &name, &password)?);
    }
    Ok(options)
}

fn decrypt_key(app: &AppHandle, spec: &mut JobSpec) -> Result<DecryptKey, UiError> {
    let mut key = DecryptKey::default();
    if let Some(name) = &spec.signer {
        key.expectedSigner = Some(keystore::load_public(app, name)?);
    }
    match spec.mode.as_str() {
        "asym" => {
            let name = spec
                .identity
                .clone()
                .ok_or_else(|| UiError::usage("select your private key"))?;
            let password = take_secret(&mut spec.identityPassword).unwrap_or_default();
            key.identity = Some(keystore::load_private(app, &name, &password)?);
        }
        _ => {
            key.password = take_secret(&mut spec.password);
            key.keyfiles = spec.keyfiles.clone();
        }
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The frontend sends exactly this shape (see `JobSpec` in src/api.ts).
    #[test]
    fn job_spec_matches_frontend_shape() {
        let json = r#"{
            "action": "encrypt",
            "paths": ["C:\\data\\a.txt"],
            "outputDir": null,
            "mode": "sym",
            "format": "zip",
            "algorithm": "aes-192",
            "kdf": "argon2id",
            "password": "pw",
            "keyfiles": [],
            "recipients": [],
            "signKey": null,
            "signPassword": null,
            "identity": null,
            "identityPassword": null,
            "signer": null,
            "folderMode": "perFile",
            "compressionLevel": 3,
            "shred": false,
            "force": false,
            "threads": 0
        }"#;
        let spec: JobSpec = serde_json::from_str(json).unwrap();
        assert_eq!(spec.action, "encrypt");
        assert_eq!(spec.folderMode, "perFile");
        assert_eq!(spec.format.parse::<FileFormat>().unwrap(), FileFormat::Zip);
        assert_eq!(
            CompatCipher::parse_for(FileFormat::Zip, &spec.algorithm).unwrap(),
            CompatCipher::Aes192
        );
        assert_eq!(spec.password.as_deref(), Some("pw"));
        assert_eq!(spec.compressionLevel, Some(3));
    }
}
