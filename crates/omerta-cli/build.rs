//! Windows only: icon and version details of `omerta.exe`, and a static VC
//! runtime so that it runs on a clean system (the desktop app does the same).

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed={ICON}");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    static_vcruntime::metabuild();
    let mut resource = winresource::WindowsResource::new();
    resource
        .set_icon(ICON)
        .set("ProductName", "Omertà")
        .set("FileDescription", "Omertà command line file encryption")
        .set("CompanyName", "FranciscoFdez05")
        .set("LegalCopyright", "© 2026 FranciscoFdez05")
        .set("OriginalFilename", "omerta.exe")
        .set("InternalName", "omerta");
    resource
        .compile()
        .expect("cannot compile the Windows resources");
}

const ICON: &str = "../omerta-desktop/src-tauri/icons/icon.ico";
