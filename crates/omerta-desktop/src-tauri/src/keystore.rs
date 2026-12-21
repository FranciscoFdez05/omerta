//! Key manager: key pairs and imported public keys live in the app data
//! folder as regular `.omerta-key` / `.omerta-pub` files, so they are
//! interchangeable with the CLI.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use omerta_core::{KdfParams, PublicKeyBundle, SecretKeyBundle};
use serde::Serialize;
use tauri::{AppHandle, Manager};
use zeroize::Zeroizing;

use crate::jobs::UiError;

const PUBLIC_EXT: &str = "omerta-pub";
const PRIVATE_EXT: &str = "omerta-key";

#[derive(Serialize)]
pub struct KeyEntry {
    name: String,
    fingerprint: String,
    postQuantum: bool,
    hasPrivate: bool,
    publicPath: String,
}

fn keys_dir(app: &AppHandle) -> Result<PathBuf, UiError> {
    let dir = app
        .path()
        .app_data_dir()
        .map_err(|e| UiError::usage(format!("no app data folder: {e}")))?
        .join("keys");
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn validate_name(name: &str) -> Result<(), UiError> {
    let trimmed = name.trim();
    let bad = trimmed.is_empty()
        || trimmed.len() > 64
        || trimmed != name
        || trimmed.starts_with('.')
        || trimmed
            .chars()
            .any(|c| c.is_control() || "\\/:*?\"<>|".contains(c));
    if bad {
        return Err(UiError::usage(
            "invalid key name: use letters, digits, spaces, '-' or '_' (max 64)",
        ));
    }
    Ok(())
}

fn path_for(app: &AppHandle, name: &str, extension: &str) -> Result<PathBuf, UiError> {
    validate_name(name)?;
    Ok(keys_dir(app)?.join(format!("{name}.{extension}")))
}

pub fn load_public(app: &AppHandle, name: &str) -> Result<PublicKeyBundle, UiError> {
    Ok(PublicKeyBundle::load(&path_for(app, name, PUBLIC_EXT)?)?)
}

pub fn load_private(
    app: &AppHandle,
    name: &str,
    password: &str,
) -> Result<Arc<SecretKeyBundle>, UiError> {
    let path = path_for(app, name, PRIVATE_EXT)?;
    Ok(Arc::new(SecretKeyBundle::load(&path, password.as_bytes())?))
}

fn entry_for(dir: &Path, name: &str) -> Result<KeyEntry, UiError> {
    let publicPath = dir.join(format!("{name}.{PUBLIC_EXT}"));
    let public = PublicKeyBundle::load(&publicPath)?;
    Ok(KeyEntry {
        name: name.to_string(),
        fingerprint: public.fingerprint(),
        postQuantum: public.has_post_quantum(),
        hasPrivate: dir.join(format!("{name}.{PRIVATE_EXT}")).is_file(),
        publicPath: publicPath.display().to_string(),
    })
}

#[tauri::command]
pub fn key_directory(app: AppHandle) -> Result<String, UiError> {
    Ok(keys_dir(&app)?.display().to_string())
}

#[tauri::command]
pub fn list_keys(app: AppHandle) -> Result<Vec<KeyEntry>, UiError> {
    let dir = keys_dir(&app)?;
    let mut entries = Vec::new();
    for item in fs::read_dir(&dir)? {
        let path = item?.path();
        if path.extension().and_then(|e| e.to_str()) != Some(PUBLIC_EXT) {
            continue;
        }
        if let Some(name) = path.file_stem().and_then(|s| s.to_str())
            && let Ok(entry) = entry_for(&dir, name)
        {
            entries.push(entry);
        }
    }
    entries.sort_by(|a, b| {
        b.hasPrivate
            .cmp(&a.hasPrivate)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    Ok(entries)
}

#[tauri::command]
pub fn generate_key(
    app: AppHandle,
    name: String,
    password: String,
    postQuantum: bool,
) -> Result<KeyEntry, UiError> {
    let password = Zeroizing::new(password);
    if password.is_empty() {
        return Err(UiError::usage("the private key password cannot be empty"));
    }
    let publicPath = path_for(&app, &name, PUBLIC_EXT)?;
    let privatePath = path_for(&app, &name, PRIVATE_EXT)?;
    if publicPath.exists() || privatePath.exists() {
        return Err(UiError::usage(format!(
            "a key named '{name}' already exists"
        )));
    }
    let secret = SecretKeyBundle::generate(postQuantum)?;
    let armored = secret.to_encrypted_armored(password.as_bytes(), &KdfParams::default())?;
    write_private(&privatePath, armored.as_bytes())?;
    fs::write(&publicPath, secret.public().to_armored())?;
    entry_for(&keys_dir(&app)?, &name)
}

fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(data)?;
    file.sync_all()
}

/// Import a key file under a local name: someone's public key (`.omerta-pub`)
/// or one of your own private keys (`.omerta-key`, for example made with
/// `omerta keygen`). A private key is opened with its password first, so a
/// wrong password or a damaged file is reported now and not at decryption
/// time; it is stored as is, still encrypted with that password.
#[tauri::command]
pub fn import_key(
    app: AppHandle,
    path: String,
    name: String,
    password: Option<String>,
) -> Result<KeyEntry, UiError> {
    let source = Path::new(&path);
    let isPrivate = source
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case(PRIVATE_EXT));
    let publicTarget = path_for(&app, &name, PUBLIC_EXT)?;

    if !isPrivate {
        let public = PublicKeyBundle::load(source)?;
        if publicTarget.exists() {
            return Err(UiError::usage(format!(
                "a key named '{name}' already exists"
            )));
        }
        fs::write(&publicTarget, public.to_armored())?;
        return entry_for(&keys_dir(&app)?, &name);
    }

    let password = Zeroizing::new(password.unwrap_or_default());
    if password.is_empty() {
        return Err(UiError::usage(
            "enter the password of the private key to import it",
        ));
    }
    let armored = Zeroizing::new(fs::read_to_string(source)?);
    let secret = SecretKeyBundle::from_encrypted_armored(&armored, password.as_bytes())?;
    let privateTarget = path_for(&app, &name, PRIVATE_EXT)?;
    if privateTarget.exists() {
        return Err(UiError::usage(format!(
            "a private key named '{name}' already exists"
        )));
    }
    // An existing public key under this name must be the matching half.
    let publicArmored = secret.public().to_armored();
    if publicTarget.exists() {
        let existing = PublicKeyBundle::load(&publicTarget)?;
        if existing.to_armored() != publicArmored {
            return Err(UiError::usage(format!(
                "a different key named '{name}' already exists"
            )));
        }
    } else {
        fs::write(&publicTarget, publicArmored)?;
    }
    write_private(&privateTarget, armored.as_bytes())?;
    entry_for(&keys_dir(&app)?, &name)
}

#[tauri::command]
pub fn export_public_key(app: AppHandle, name: String, destination: String) -> Result<(), UiError> {
    let public = load_public(&app, &name)?;
    fs::write(destination, public.to_armored())?;
    Ok(())
}

#[tauri::command]
pub fn delete_key(app: AppHandle, name: String) -> Result<(), UiError> {
    for extension in [PRIVATE_EXT, PUBLIC_EXT] {
        let path = path_for(&app, &name, extension)?;
        if path.exists() {
            fs::remove_file(path)?;
        }
    }
    Ok(())
}
