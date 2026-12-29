### Instalación

- **Windows, con instalador:** `Omerta-{version}-win-x64-setup.exe`. No necesita permisos de administrador. En un Windows de 32 bits usa el archivo `x86`, y en un equipo ARM, el `arm64`.
- **Windows, sin instalar:** `Omerta-{version}-win-x64-portable.exe` es la aplicación de escritorio en un único archivo, y `omerta-cli-{version}-win-x64.exe`, la herramienta de terminal. La aplicación necesita WebView2, que ya viene con Windows 11 y con los Windows 10 actualizados; el instalador lo descarga si falta.
- **Linux:** `omerta-{version}-linux-x64.tar.gz` (o `linux-arm64`) trae la herramienta de terminal, `omerta`, y la aplicación, `omerta-desktop`, que necesita WebKitGTK 4.1.

Los `.exe` no llevan firma digital, así que Windows SmartScreen puede mostrar una advertencia. Puedes comprobar que la descarga es la original con `SHA256SUMS`: `Get-FileHash archivo.exe` en PowerShell o `sha256sum -c SHA256SUMS --ignore-missing` en Linux.
