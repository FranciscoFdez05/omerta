//! Updates from the GitHub releases. The installed app runs the new installer;
//! the portable app and the Linux one replace their own file.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use omerta_update::{Package, Updater, Version};
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, State};

use crate::jobs::{JobRegistry, UiError};

#[derive(Serialize)]
pub struct UpdateInfo {
    current: String,
    latest: String,
    available: bool,
}

#[derive(Clone, Serialize)]
struct UpdateProgress {
    processed: u64,
    total: u64,
}

impl From<omerta_update::Error> for UiError {
    fn from(error: omerta_update::Error) -> Self {
        use omerta_update::Error;
        let kind = match &error {
            Error::Network(_) | Error::Interrupted(_) => "network",
            Error::NoPackage | Error::DoesNotRun => "noPackage",
            Error::Checksum => "checksum",
            Error::Replace { .. } => "replace",
            Error::Cancelled => "cancelled",
            Error::Io(_) => "io",
        };
        Self::new(kind, error.to_string())
    }
}

/// True when the installer registered the folder of this program.
#[cfg(windows)]
fn is_installed(app: &AppHandle) -> bool {
    use winreg::{RegKey, enums::HKEY_CURRENT_USER};

    let name = &app.package_info().name;
    let key = format!(r"Software\Microsoft\Windows\CurrentVersion\Uninstall\{name}");
    let registered = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey(key)
        .and_then(|key| key.get_value::<String, _>("InstallLocation"))
        .and_then(|folder| std::fs::canonicalize(folder.trim_matches('"')));
    match (registered, omerta_update::current_program()) {
        (Ok(folder), Ok(program)) => program.parent() == Some(folder.as_path()),
        _ => false,
    }
}

#[cfg(not(windows))]
fn is_installed(_app: &AppHandle) -> bool {
    false
}

fn package(app: &AppHandle) -> Package {
    if is_installed(app) {
        Package::Installer
    } else {
        Package::Desktop
    }
}

/// Downloaded installers. It only has files during an update.
fn installer_folder(app: &AppHandle) -> Result<PathBuf, UiError> {
    let cache = app
        .path()
        .app_cache_dir()
        .map_err(|e| UiError::new("io", e.to_string()))?;
    Ok(cache.join("updates"))
}

/// Delete what the previous update left. It may still be closing.
pub fn clean(app: &AppHandle) {
    let folder = installer_folder(app).ok();
    std::thread::spawn(move || {
        for _ in 0..10 {
            let programClean = omerta_update::clean_previous();
            let folderClean = folder.as_ref().is_none_or(|folder| {
                let _ = std::fs::remove_dir_all(folder);
                !folder.exists()
            });
            if programClean && folderClean {
                break;
            }
            std::thread::sleep(Duration::from_secs(2));
        }
    });
}

async fn blocking<T: Send + 'static>(
    task: impl FnOnce() -> Result<T, UiError> + Send + 'static,
) -> Result<T, UiError> {
    tauri::async_runtime::spawn_blocking(task)
        .await
        .map_err(|e| UiError::new("other", e.to_string()))?
}

#[tauri::command]
pub async fn check_update(app: AppHandle) -> Result<UpdateInfo, UiError> {
    blocking(move || {
        let release = Updater::default().latest(package(&app))?;
        Ok(UpdateInfo {
            current: Version::current().to_string(),
            latest: release.version.to_string(),
            available: release.is_newer(),
        })
    })
    .await
}

/// Download the newest version, install it and open it. It only returns if
/// there is nothing newer or something fails.
#[tauri::command]
pub async fn install_update(app: AppHandle) -> Result<(), UiError> {
    blocking(move || {
        let registry: State<'_, JobRegistry> = app.state();
        // No job can start from here on: the app is going to close.
        registry.block()?;
        let result = install(&app);
        registry.unblock();
        result
    })
    .await
}

fn install(app: &AppHandle) -> Result<(), UiError> {
    let updater = Updater::default();
    let package = package(app);
    let release = updater.latest(package)?;
    if !release.is_newer() {
        return Ok(());
    }

    let program = omerta_update::current_program()?;
    let folder = if package == Package::Installer {
        let folder = installer_folder(app)?;
        std::fs::create_dir_all(&folder)?;
        folder
    } else {
        program.parent().map(PathBuf::from).unwrap_or_default()
    };
    let mut lastEmit: Option<Instant> = None;
    let download = updater.download(&release, &folder, &mut |processed, total| {
        if lastEmit.is_none_or(|last| last.elapsed() >= Duration::from_millis(100)) {
            lastEmit = Some(Instant::now());
            let _ = app.emit("update://progress", UpdateProgress { processed, total });
        }
        true
    })?;

    if package == Package::Installer {
        // Passive (only shows its progress), and opens the app at the end.
        std::process::Command::new(&download)
            .args(["/P", "/R", "/UPDATE"])
            .spawn()?;
        // The installer needs its file: `clean` deletes it on the next start.
        let _ = download.keep();
        app.exit(0);
        // Do not accept jobs while the app closes.
        loop {
            std::thread::sleep(Duration::MAX);
        }
    }
    omerta_update::replace_program(&program, download)?;
    app.restart()
}
