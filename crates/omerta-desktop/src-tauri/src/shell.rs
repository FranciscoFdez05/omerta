//! Integration with the operating system shell.
//!
//! - Command line: `omerta-desktop --encrypt <paths>` queues paths for
//!   encryption (used by the Explorer context menu); plain paths are
//!   queued for decryption (used by the `.omerta` file association).
//! - Windows: optional "Encrypt with Omerta" entry in the Explorer context
//!   menu for files and folders, written under HKCU (no admin rights).

use std::path::PathBuf;

use serde::Serialize;

use crate::jobs::UiError;

#[derive(Clone, Serialize, Default)]
pub struct ShellRequest {
    action: Option<&'static str>,
    paths: Vec<String>,
}

pub fn request_from_args(args: impl Iterator<Item = String>) -> ShellRequest {
    let mut action = None;
    let mut paths = Vec::new();
    for arg in args {
        match arg.as_str() {
            "--encrypt" => action = Some("encrypt"),
            "--decrypt" => action = Some("decrypt"),
            _ if arg.starts_with("--") => {}
            _ => {
                if PathBuf::from(&arg).exists() {
                    paths.push(arg);
                }
            }
        }
    }
    if action.is_none() && !paths.is_empty() {
        action = Some("decrypt");
    }
    ShellRequest { action, paths }
}

#[tauri::command]
pub fn initial_request() -> ShellRequest {
    request_from_args(std::env::args().skip(1))
}

#[cfg(windows)]
mod registry {
    use winreg::RegKey;
    use winreg::enums::HKEY_CURRENT_USER;

    const VERB: &str = "OmertaEncrypt";
    const TARGETS: [&str; 2] = [
        r"Software\Classes\*\shell",
        r"Software\Classes\Directory\shell",
    ];

    pub fn is_enabled() -> bool {
        let root = RegKey::predef(HKEY_CURRENT_USER);
        TARGETS
            .iter()
            .all(|base| root.open_subkey(format!(r"{base}\{VERB}\command")).is_ok())
    }

    pub fn enable(label: &str) -> std::io::Result<()> {
        let exe = std::env::current_exe()?;
        let exe = exe.display().to_string();
        let root = RegKey::predef(HKEY_CURRENT_USER);
        for base in TARGETS {
            let (verbKey, _) = root.create_subkey(format!(r"{base}\{VERB}"))?;
            verbKey.set_value("", &label)?;
            verbKey.set_value("Icon", &format!("\"{exe}\",0"))?;
            let (commandKey, _) = verbKey.create_subkey("command")?;
            commandKey.set_value("", &format!("\"{exe}\" --encrypt \"%1\""))?;
        }
        Ok(())
    }

    pub fn disable() -> std::io::Result<()> {
        let root = RegKey::predef(HKEY_CURRENT_USER);
        for base in TARGETS {
            match root.delete_subkey_all(format!(r"{base}\{VERB}")) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

#[tauri::command]
pub fn shell_integration_status() -> Option<bool> {
    #[cfg(windows)]
    {
        Some(registry::is_enabled())
    }
    #[cfg(not(windows))]
    {
        None
    }
}

#[tauri::command]
pub fn set_shell_integration(enabled: bool, label: String) -> Result<(), UiError> {
    #[cfg(windows)]
    {
        if enabled {
            registry::enable(&label)?;
        } else {
            registry::disable()?;
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = (enabled, label);
        Err(UiError::usage(
            "Explorer integration is only available on Windows",
        ))
    }
}
