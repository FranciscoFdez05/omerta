//! Omerta desktop app (Tauri 2). All cryptography is delegated to omerta-core.
#![allow(non_snake_case)]
#![forbid(unsafe_code)]
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod jobs;
mod keystore;
mod shell;
mod update;

use serde::Serialize;
use tauri::{Emitter, Manager};

/// Header details shown by the "inspect" panel.
#[derive(Serialize)]
struct InspectInfo {
    path: String,
    size: u64,
    payload: String,
    algorithm: String,
    compression: String,
    chunkSize: usize,
    signer: Option<String>,
    slots: Vec<String>,
    needsIdentity: bool,
    needsPassword: bool,
}

#[tauri::command]
fn inspect_file(path: String) -> Result<InspectInfo, jobs::UiError> {
    let (header, size) = omerta_core::inspect_path(std::path::Path::new(&path))?;
    Ok(InspectInfo {
        path,
        size,
        payload: header.payloadKind.name().to_string(),
        algorithm: header.algorithm.display_name().to_string(),
        compression: header.compression.name().to_string(),
        chunkSize: header.chunk_size(),
        signer: header
            .signerPublicKey
            .map(|k| k.iter().map(|b| format!("{b:02x}")).collect()),
        needsIdentity: header
            .slots
            .iter()
            .any(|s| !matches!(s, omerta_core::Slot::Password { .. })),
        needsPassword: header
            .slots
            .iter()
            .any(|s| matches!(s, omerta_core::Slot::Password { .. })),
        slots: header.slots.iter().map(|s| s.describe()).collect(),
    })
}

#[tauri::command]
fn default_threads() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
}

#[tauri::command]
fn shred_warning() -> &'static str {
    omerta_core::shred::SSD_WARNING
}

#[tauri::command]
fn licenses() -> String {
    format!(
        "{}\n{}",
        omerta_core::LICENSE,
        omerta_core::THIRD_PARTY_NOTICES
    )
}

fn main() {
    tauri::Builder::default()
        // Must be first: a second launch (Explorer verb, double click on a
        // .omerta file) forwards its arguments here and exits.
        .plugin(tauri_plugin_single_instance::init(|app, argv, _cwd| {
            let request = shell::request_from_args(argv.iter().skip(1).cloned());
            let _ = app.emit("shell://open", request);
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.unminimize();
                let _ = window.set_focus();
            }
        }))
        .plugin(tauri_plugin_dialog::init())
        .manage(jobs::JobRegistry::default())
        .setup(|app| {
            update::clean(app.handle());
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            inspect_file,
            default_threads,
            shred_warning,
            licenses,
            jobs::start_job,
            jobs::cancel_job,
            keystore::list_keys,
            keystore::generate_key,
            keystore::import_key,
            keystore::export_public_key,
            keystore::delete_key,
            keystore::key_directory,
            shell::initial_request,
            shell::shell_integration_status,
            shell::set_shell_integration,
            update::check_update,
            update::install_update,
        ])
        .run(tauri::generate_context!())
        .expect("error while running the Omerta desktop app");
}
