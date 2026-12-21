<p align="center">
  <a href="README.md"><img src="https://img.shields.io/badge/idioma-Español-c9a04a?style=for-the-badge" alt="Español"></a>
  <a href="README.en.md"><img src="https://img.shields.io/badge/lang-English-5a2236?style=for-the-badge" alt="English"></a>
</p>

<p align="center">
  <img src="assets/logo.svg" alt="Logo de Omertà" width="140">
</p>

<h1 align="center">Omertà</h1>

<p align="center">
  <a href="https://github.com/FranciscoFdez05/omerta/actions/workflows/ci.yml"><img src="https://github.com/FranciscoFdez05/omerta/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/licencia-MIT-green" alt="Licencia MIT"></a>
  <img src="https://img.shields.io/badge/Rust-2024-orange?logo=rust" alt="Rust">
  <img src="https://img.shields.io/badge/Tauri-2-24C8DB?logo=tauri" alt="Tauri 2">
  <img src="https://img.shields.io/badge/plataformas-Windows%20%7C%20Linux-lightgrey" alt="Windows y Linux">
</p>

Omertà cifra archivos y carpetas sueltos con cifrado autenticado moderno. Se inspira en VeraCrypt, pero en lugar de volúmenes montables trabaja directamente con archivos: los arrastras, eliges contraseña o destinatarios, y obtienes archivos `.omerta` que solo podrá abrir quien tenga la clave. Incluye una aplicación de escritorio para Windows y una herramienta de terminal que funciona en Windows y Linux.

<p align="center">
  <img src="docs/screenshot.png" alt="Captura de la aplicación de escritorio de Omertà" width="860">
</p>

## ✨ Características ✨

- **Archivos y carpetas**, de uno en uno o por lotes, con paralelismo configurable.
  - Carpetas en **modo contenedor** (tar + zstd opcional + cifrado en un único archivo) o en **modo por archivo** (conserva la estructura).
- **Algoritmos a elegir**: XChaCha20-Poly1305 (por defecto), AES-256-GCM, AES-256-GCM-SIV y **cascada** AES-256-GCM + XChaCha20-Poly1305 con claves independientes derivadas con HKDF.
- **Modo contraseña** con Argon2id (por defecto) o scrypt. Los parámetros se pueden configurar y se guardan en la cabecera. Admite **keyfiles** opcionales además de la contraseña.
- **Modo de clave pública**: cada archivo tiene su propia clave aleatoria, envuelta para uno o varios destinatarios con X25519 + HKDF.
  - **Híbrido post-cuántico** opcional con ML-KEM-768.
  - **Firma** opcional con Ed25519. La clave privada se guarda cifrada con contraseña.
- **Archivos enormes**: cifrado en streaming por bloques (construcción STREAM), memoria constante, barra de progreso y cancelación. Probado con archivos de más de 3 GiB.
- **Nunca deja datos a medias**: escribe en un archivo temporal y solo lo renombra cuando todo se ha verificado. Detecta manipulaciones, truncados y bloques reordenados.
- **Formato propio, versionado y documentado** en [docs/FORMAT.md](docs/FORMAT.md).
- **Herramientas extra**:
  - `inspect` muestra la cabecera sin descifrar.
  - `verify` comprueba la integridad, incluso sin clave si el archivo está firmado.
  - `--shred` hace un borrado seguro del original (con aviso: en SSD no es fiable).
- **Higiene de secretos**: todos los secretos se borran de memoria con `zeroize`. Las contraseñas nunca se aceptan como argumento: se piden sin eco o se leen de stdin o de una variable de entorno.
- **Aplicación de escritorio**:
  - arrastrar y soltar, cola de trabajos con progreso y gestor de claves;
  - tema claro y oscuro, interfaz en español e inglés;
  - entrada "Cifrar con Omertà" en el menú contextual del Explorador y asociación de la extensión `.omerta`.

> Omertà **no es VeraCrypt**: no crea volúmenes ni ofrece negación plausible. Lee [SECURITY.md](SECURITY.md) para conocer el modelo de amenazas.

## 🖥 Requisitos

**Para usar los binarios**

| | Windows | Linux |
|---|---|---|
| CLI (`omerta`) | Windows 10 u 11 de 64 bits | x86_64, distribución reciente (se compila en `ubuntu-latest`; en sistemas antiguos, compílalo desde el código) |
| Escritorio | Windows 10 u 11 con WebView2 (ya incluido en Windows 11) | WebKitGTK 4.1 (paquete `.deb` o AppImage) |

**Para compilar desde el código**

- [Rust](https://rustup.rs) estable (edición 2024).
- En Windows: Visual Studio Build Tools con el componente "Desarrollo para el escritorio con C++".
- Para la aplicación de escritorio: [Node.js](https://nodejs.org) 20 o superior.
  - En Linux, además: `libwebkit2gtk-4.1-dev`, `libappindicator3-dev`, `librsvg2-dev` y `patchelf`.

## 📦 Guía de instalación ⚙

### Binarios precompilados

Cada ejecución de CI publica estos artefactos en la pestaña [Actions](https://github.com/FranciscoFdez05/omerta/actions):

| Artefacto | Contenido |
|---|---|
| `omerta-windows-x64` | `omerta.exe` portable, sin instalación |
| `omerta-linux-x64` | binario `omerta` para Linux |
| `omerta-desktop-windows-installer` | instalador de la app de escritorio (NSIS) |
| `omerta-desktop-linux` | paquete `.deb` y AppImage |

Para tener la CLI disponible en cualquier terminal, copia `omerta.exe` u `omerta` a una carpeta que esté en tu `PATH`.

### Compilar desde el código

```bash
git clone https://github.com/FranciscoFdez05/omerta.git
cd omerta

# CLI
cargo build -p omerta-cli --release
# binario en target/release/omerta(.exe)

# Tests
cargo test

# Aplicación de escritorio
cd crates/omerta-desktop
npm install
npx tauri build      # instalador en target/release/bundle/
npx tauri dev        # modo desarrollo
```

## 📋 Guía de uso 🕹

### Terminal

```bash
# Cifrar un archivo con contraseña (te la pedirá sin mostrarla)
omerta encrypt informe.pdf
# -> informe.pdf.omerta

# Descifrar
omerta decrypt informe.pdf.omerta

# Una carpeta en un único archivo comprimido, con AES-256-GCM
omerta encrypt --compress --algo aes-256-gcm Fotos/

# Cada archivo de la carpeta por separado, 4 en paralelo, en otra carpeta
omerta encrypt --recursive --threads 4 --output Cifrados/ Proyectos/

# Contraseña + keyfiles y Argon2id con parámetros propios
omerta encrypt --keyfile llave.bin --kdf "argon2id:m=1048576,t=4,p=4" secreto.txt

# Borrar el original de forma segura tras cifrar (no es fiable en SSD)
omerta encrypt --shred diario.txt
```

**Claves públicas y firma**

```bash
# Generar un par de claves (con híbrido post-cuántico)
omerta keygen --output ana --pq
# -> ana.omerta-key (privada, cifrada con contraseña) y ana.omerta-pub (pública)

# Cifrar para varios destinatarios y firmarlo
omerta encrypt --recipient ana.omerta-pub --recipient luis.omerta-pub --sign yo.omerta-key contrato.pdf

# Descifrar con tu clave privada, exigiendo la firma de quien lo envía
omerta decrypt --identity ana.omerta-key --signer yo.omerta-pub contrato.pdf.omerta
```

**Inspeccionar y verificar**

```bash
omerta inspect contrato.pdf.omerta           # cabecera, sin descifrar
omerta verify contrato.pdf.omerta            # integridad completa (pide la clave)
omerta verify --no-key contrato.pdf.omerta   # solo la firma, sin clave
```

**Contraseñas en scripts.** Las contraseñas nunca van como argumento:

```bash
echo "$PASS" | omerta encrypt --password-stdin datos.csv
omerta decrypt --password-env MI_PASS datos.csv.omerta
tar c carpeta | omerta encrypt - > carpeta.tar.omerta   # stdin -> stdout
```

| Opción | Descripción |
|---|---|
| `--algo` | `xchacha20-poly1305` (por defecto), `aes-256-gcm`, `aes-256-gcm-siv`, `cascade` |
| `--mode sym\|asym` | contraseña o claves públicas (se deduce de `--recipient`/`--identity`) |
| `--recipient` | clave pública del destinatario; se puede repetir |
| `--keyfile` | keyfile además de la contraseña; se puede repetir |
| `--kdf` | `argon2id` o `scrypt`, con parámetros opcionales |
| `--output` | archivo o carpeta de salida |
| `--recursive` | carpetas archivo por archivo en lugar de contenedor |
| `--compress` | comprime los contenedores con zstd |
| `--shred` | borrado seguro del original |
| `--threads` | archivos en paralelo (0 = uno por CPU) |
| `--force` | sobrescribe salidas existentes |

**Códigos de salida**:

| Código | Significado |
|---|---|
| `0` | correcto |
| `1` | error genérico |
| `2` | uso incorrecto |
| `3` | clave incorrecta o datos manipulados |
| `4` | error de E/S |
| `5` | formato no válido |
| `6` | la salida ya existe |
| `7` | algunos elementos del lote fallaron |
| `130` | cancelado |

### Aplicación de escritorio

1. Arrastra archivos o carpetas a la ventana, o usa "Añadir archivos" / "Añadir carpeta".
2. Elige **Cifrar**, **Descifrar** o **Verificar**, y el modo: **Contraseña** o **Claves públicas**.
3. Ajusta el algoritmo y las opciones avanzadas: firma, modo de carpeta, compresión, borrado seguro y carpeta de salida.
4. Pulsa **Iniciar**. Cada trabajo aparece en la cola con su progreso y se puede cancelar.
5. En **Claves** puedes generar pares de claves, importar las claves públicas de otras personas y exportar la tuya.
6. En **Ajustes** eliges el idioma y el tema, y activas la entrada "Cifrar con Omertà" del menú contextual del Explorador.

Al hacer doble clic en un archivo `.omerta` se abre Omertà listo para descifrarlo.

## 🤝 Contribuciones 🤝

¡Las contribuciones son bienvenidas!

1. Haz un fork y crea una rama: `git checkout -b mi-mejora`.
2. Antes de enviar, comprueba que todo pasa:
   ```bash
   cargo fmt --all
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test
   ```
3. Abre un pull request explicando el cambio.

Normas del código:

- Variables, parámetros y campos en camelCase.
- Sin emojis en el código, los logs ni la salida de la CLI.
- Toda la criptografía vive en `omerta-core` y solo usa crates auditados.

Si encuentras un problema de seguridad, **no abras un issue público**: sigue las instrucciones de [SECURITY.md](SECURITY.md).

## 📜 Licencia

Distribuido bajo la licencia MIT. Consulta [LICENSE](LICENSE).

---

<p align="center">Developed with ❤ by <a href="https://github.com/FranciscoFdez05">Francisco</a></p>
