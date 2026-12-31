<p align="center">
	<a href="README.md"><img src="https://img.shields.io/badge/Espa%C3%B1ol-238636?style=for-the-badge" alt="Español (idioma actual)" /></a>
	<a href="README.en.md"><img src="https://img.shields.io/badge/English-30363D?style=for-the-badge" alt="Read in English" /></a>
</p>

<p align="center">
	<img src="assets/logo.svg" alt="Logo de Omertà" width="140" />
</p>

<h1 align="center">Omertà</h1>

<p align="center">
	<a href="CHANGELOG.md"><img src="https://img.shields.io/badge/versi%C3%B3n-1.2.0-3DDC97" alt="Versión 1.2.0" /></a>
	<a href="LICENSE"><img src="https://img.shields.io/badge/licencia-MIT-blue" alt="Licencia MIT" /></a>
</p>

<p align="center">
	<img src="https://img.shields.io/badge/Windows-10%20%7C%2011-0078D4" alt="Windows 10 y 11" />
	<img src="https://img.shields.io/badge/Linux-compatible-E95420" alt="Compatible con Linux" />
	<img src="https://img.shields.io/badge/Rust-1.100-B7410E" alt="Rust 1.100" />
	<img src="https://img.shields.io/badge/TypeScript-7.1-3178C6" alt="TypeScript 7.1" />
	<img src="https://img.shields.io/badge/Node.js-22-5FA04E" alt="Node.js 22" />
	<img src="https://img.shields.io/badge/Tauri-2-24C8DB" alt="Tauri 2" />
</p>

Omertà cifra archivos y carpetas sueltos con cifrado autenticado. Se inspira en VeraCrypt, pero no usa volúmenes: eliges los archivos, pones una contraseña o indicas los destinatarios, y obtienes archivos `.omerta` que solo puede abrir quien tenga la clave. Es para quien quiere guardar o enviar archivos cifrados, desde una aplicación de escritorio o desde la terminal, en Windows y Linux.

> [!NOTE]
> Omertà es un proyecto independiente. No es un producto oficial de VeraCrypt ni está respaldado por esa empresa.

<p align="center">
	<img src="assets/preview.png" alt="Ventana principal de Omertà" width="840" />
</p>

## ✨ Características ✨

- **Archivos y carpetas**, de uno en uno o por lotes, con varios archivos en paralelo.
- **Dos modos para carpetas**: contenedor (toda la carpeta en un único archivo) o archivo por archivo (conserva la estructura).
- **Siete algoritmos**: XChaCha20-Poly1305 (por defecto), AES-256-GCM, AES-256-GCM-SIV, ChaCha20-Poly1305, Serpent-256-EAX, cascada AES-256-GCM + XChaCha20-Poly1305 y triple cascada AES-256 + Serpent-256 + XChaCha20. Las cascadas usan claves independientes derivadas con HKDF.
- **Compatible con otros programas**: con contraseña, también cifra y descifra en ZIP y 7z (7-Zip, WinRAR y otros), OpenPGP (GnuPG, Kleopatra y otros) y [age](https://age-encryption.org). En ZIP y OpenPGP puedes elegir el algoritmo.
- **Compresión zstd** opcional antes de cifrar, para archivos y carpetas.
- **Modo contraseña** con Argon2id (por defecto) o scrypt, de parámetros configurables. Admite keyfiles además de la contraseña.
- **Modo de clave pública** para uno o varios destinatarios: cada archivo tiene su propia clave aleatoria, envuelta con X25519 + HKDF. Las claves pueden ser híbridas post-cuánticas con ML-KEM-768.
- **Firma** opcional con Ed25519. La clave privada se guarda cifrada con contraseña.
- **Archivos muy grandes**: cifra por bloques (construcción STREAM) con memoria constante, progreso y cancelación. Hay una prueba automática con un archivo de más de 3 GiB.
- **Sin resultados a medias**: escribe en un archivo temporal y lo renombra solo cuando todo se ha verificado. Detecta manipulaciones, truncados y bloques reordenados.
- **Inspección y verificación**: `inspect` muestra la cabecera sin descifrar y `verify` comprueba la integridad, incluso sin clave si el archivo está firmado.
- **Borrado seguro** opcional del original, con aviso porque no es fiable en SSD.
- **Contraseñas fuera de los argumentos**: la terminal las pide sin mostrarlas, o las lee de la entrada estándar o de una variable de entorno. Las claves y contraseñas se borran de la memoria con `zeroize` al dejar de usarse.
- **Aplicación de escritorio** en español e inglés, con tema claro y oscuro, arrastrar y soltar, cola de trabajos, gestor de claves, asociación de los archivos `.omerta` y, en Windows, entrada en el menú contextual del Explorador.
- **Actualizaciones** desde GitHub, en los ajustes de la aplicación o con `omerta update`. Solo se buscan si tú lo pides o lo activas.
- **Formato propio, versionado y documentado** en [docs/FORMAT.md](docs/FORMAT.md).

## 🖥 Requisitos

**Para usarlo**

| | Windows | Linux |
|---|---|---|
| Terminal (`omerta`) | Windows 10 u 11 | glibc 2.35 o posterior |
| Escritorio | Windows 10 u 11 con WebView2 | glibc 2.35 o posterior y WebKitGTK 4.1 |

Hay versiones para x64, x86 y ARM64 en Windows, y para x64 y ARM64 en Linux. WebView2 viene con Windows 11 y con los Windows 10 actualizados; el instalador lo descarga si falta. Ubuntu 22.04 y Debian 12 cumplen los requisitos de Linux; en uno más antiguo, compila la herramienta de terminal desde el código.

**Para compilarlo**

| Qué | Versión |
|---|---|
| [Rust](https://rustup.rs) | Estable, 1.94 o posterior (1.93 si solo compilas la herramienta de terminal) |
| Windows | Visual Studio Build Tools con "Desarrollo para el escritorio con C++" |
| [Node.js](https://nodejs.org), solo para el escritorio | 20.19 o posterior de la rama 20, o 22.12 o posterior |
| Linux, solo para el escritorio | `libwebkit2gtk-4.1-dev`, `libappindicator3-dev`, `librsvg2-dev` y `patchelf` |

## 📦 Guía de instalación ⚙

### Descargar

| Windows | Instalador | Portable | Terminal |
|---|---|---|---|
| x64 (AMD o Intel) | [Instalador](https://github.com/FranciscoFdez05/omerta/releases/download/v1.2.0/Omerta-1.2.0-win-x64-setup.exe) | [Portable](https://github.com/FranciscoFdez05/omerta/releases/download/v1.2.0/Omerta-1.2.0-win-x64-portable.exe) | [Terminal](https://github.com/FranciscoFdez05/omerta/releases/download/v1.2.0/omerta-cli-1.2.0-win-x64.exe) |
| x86 (32 bits) | [Instalador](https://github.com/FranciscoFdez05/omerta/releases/download/v1.2.0/Omerta-1.2.0-win-x86-setup.exe) | [Portable](https://github.com/FranciscoFdez05/omerta/releases/download/v1.2.0/Omerta-1.2.0-win-x86-portable.exe) | [Terminal](https://github.com/FranciscoFdez05/omerta/releases/download/v1.2.0/omerta-cli-1.2.0-win-x86.exe) |
| ARM64 | [Instalador](https://github.com/FranciscoFdez05/omerta/releases/download/v1.2.0/Omerta-1.2.0-win-arm64-setup.exe) | [Portable](https://github.com/FranciscoFdez05/omerta/releases/download/v1.2.0/Omerta-1.2.0-win-arm64-portable.exe) | [Terminal](https://github.com/FranciscoFdez05/omerta/releases/download/v1.2.0/omerta-cli-1.2.0-win-arm64.exe) |

| Linux | Escritorio y terminal |
|---|---|
| x64 | [Descargar](https://github.com/FranciscoFdez05/omerta/releases/download/v1.2.0/omerta-1.2.0-linux-x64.tar.gz) |
| ARM64 | [Descargar](https://github.com/FranciscoFdez05/omerta/releases/download/v1.2.0/omerta-1.2.0-linux-arm64.tar.gz) |

Si dudas, elige **x64**. Todos los archivos están en la [última versión](https://github.com/FranciscoFdez05/omerta/releases/latest).

- **Instalador**: no necesita permisos de administrador. Crea el acceso en el menú Inicio y asocia los archivos `.omerta`; el icono del escritorio es opcional. Si ya tenías Omertà, la actualiza. Antes de desinstalar, desactiva en **Ajustes** la entrada del menú contextual, si la añadiste.
- **Portable**: la aplicación de escritorio en un único `.exe`, sin instalación. Las claves se guardan en tu usuario de Windows, no junto al `.exe`.
- **Terminal**: cambia el nombre del archivo a `omerta.exe` y cópialo a una carpeta que esté en tu `PATH`.
- **Linux**: descomprime el archivo con `tar -xzf` y copia `omerta` (terminal) y `omerta-desktop` (escritorio) a una carpeta que esté en tu `PATH`.

Los `.exe` no llevan firma digital, así que Windows SmartScreen puede mostrar una advertencia. Para comprobar una descarga, compara el resultado de `Get-FileHash archivo.exe` con el archivo [SHA256SUMS](https://github.com/FranciscoFdez05/omerta/releases/download/v1.2.0/SHA256SUMS).

### Actualizar

Desde la 1.2.0, Omertà se actualiza sola cuando se lo pides. Si tienes la 1.1.0 o una anterior, descarga la nueva a mano una vez.

- **Aplicación de escritorio**: en **Ajustes**, pulsa **Buscar actualizaciones** y después **Actualizar**. La aplicación se cierra y se abre ya actualizada; tus claves se conservan. También puedes activar **Buscar actualizaciones al abrir la aplicación**.
- **Terminal**: `omerta update` instala la última versión y `omerta update --check` solo dice si la hay.

La portable, la terminal y las versiones de Linux sustituyen su propio archivo, así que necesitan permiso para escribir en su carpeta. En Linux, la aplicación y la terminal se actualizan por separado.

### Compilar desde el código

1. Descarga el código:

   ```bash
   git clone https://github.com/FranciscoFdez05/omerta.git
   cd omerta
   ```

2. Para la herramienta de terminal:

   ```bash
   cargo build -p omerta-cli --release
   ```

   El resultado queda en `target/release/omerta` (`omerta.exe` en Windows).

3. Para la aplicación de escritorio:

   ```bash
   cd crates/omerta-desktop
   npm ci
   npx tauri build
   ```

   El ejecutable queda en `target/release/` y los instaladores, en `target/release/bundle/`.

## 📋 Guía de uso 🕹

### Aplicación de escritorio

1. En **Cifrar y descifrar**, elige **Cifrar**, **Descifrar** o **Verificar**.
2. Arrastra archivos o carpetas a la ventana, o usa **Añadir archivos** y **Añadir carpeta**. Si todos los que sueltas son `.omerta`, `.age` o `.gpg`, la aplicación pasa sola a **Descifrar**.
3. Elige el modo: **Contraseña** o **Claves públicas**.
4. Si vas a cifrar, elige el formato (`.omerta`, ZIP, 7z, OpenPGP o age), el algoritmo y la compresión. La firma, el modo de carpeta, el borrado seguro y la carpeta de salida están en **Opciones avanzadas**.
5. Pulsa el botón **Cifrar**, **Descifrar** o **Verificar** del final. El trabajo aparece en la **Cola de trabajos** con su progreso, y se puede cancelar.

| Pestaña | Qué puedes hacer |
|---|---|
| **Claves** | Generar pares de claves, importar claves públicas de otras personas o tus propias claves privadas, exportar tu clave pública y eliminar claves |
| **Ajustes** | Cambiar el idioma y el tema, buscar actualizaciones y, en Windows, añadir "Cifrar con Omertà" al menú contextual del Explorador |

Al abrir un archivo `.omerta` con doble clic, Omertà lo deja listo para descifrar.

| Ajuste | Valor por defecto |
|---|---|
| Formato | Omertà (`.omerta`) |
| Algoritmo | XChaCha20-Poly1305 |
| Compresión | Sin comprimir |
| Derivación de clave | Argon2id estándar (256 MiB) |
| Firmar con | No firmar |
| Carpetas | Un único archivo (contenedor) |
| Borrado seguro del original | Desactivado |
| Carpeta de salida | Junto al original |
| Sobrescribir si ya existe | Desactivado |
| Archivos en paralelo | 0 (automático) |
| Idioma | El del sistema: español si está en español; si no, inglés |
| Tema | El del sistema |
| Buscar actualizaciones al abrir | Desactivado |

### Terminal

```bash
# Cifrar un archivo con contraseña (la pide sin mostrarla) -> informe.pdf.omerta
omerta encrypt informe.pdf

# Descifrarlo
omerta decrypt informe.pdf.omerta

# Una carpeta en un único archivo comprimido, con AES-256-GCM
omerta encrypt --compress --algo aes-256-gcm Fotos/

# Cada archivo de la carpeta por separado, 4 en paralelo, en otra carpeta
omerta encrypt --recursive --threads 4 --output Cifrados/ Proyectos/

# Contraseña, keyfile y Argon2id con parámetros propios
omerta encrypt --keyfile llave.bin --kdf "argon2id:m=1048576,t=4,p=4" secreto.txt

# Borrar el original de forma segura después de cifrar (no es fiable en SSD)
omerta encrypt --shred diario.txt
```

**Archivos para otros programas**

Los `.omerta` solo los abre Omertà. Si la otra persona no lo tiene, elige otro formato:

```bash
omerta encrypt --format zip Fotos/          # Fotos.zip, para 7-Zip, WinRAR...
omerta encrypt --format 7z Fotos/           # Fotos.7z, igual pero con los nombres ocultos
omerta encrypt --format gpg informe.pdf     # informe.pdf.gpg, para GnuPG, Kleopatra...
omerta encrypt --format age informe.pdf     # informe.pdf.age, para age, rage...
omerta encrypt --format gpg --algo camellia-256 informe.pdf    # con otro algoritmo
omerta decrypt Fotos.7z informe.pdf.gpg     # también los creados con esos programas
```

| Formato | Algoritmo | Carpetas | Limitaciones |
|---|---|---|---|
| `omerta` | Los siete | Sí | Solo lo abre Omertà |
| `zip` | `aes-256` (por defecto), `aes-192`, `aes-128` | Sí | Los nombres quedan a la vista y protege peor las contraseñas débiles: usa una larga |
| `7z` | `aes-256` | Sí | Oculta los nombres, pero no detecta si alguien modifica el archivo a propósito |
| `gpg` | `aes-256` (por defecto), `aes-192`, `aes-128`, `camellia-256`, `twofish-256` | Solo archivo por archivo (`--recursive`) | La compresión no tiene niveles |
| `age` | `chacha20-poly1305` | Solo archivo por archivo (`--recursive`) | Sin compresión |

Estos formatos solo admiten contraseña: no tienen keyfiles, claves públicas ni firma. Los demás algoritmos de Omertà no tienen un formato común con otros programas. El Explorador de Windows no abre ZIP ni 7z con AES: hace falta 7-Zip o similar.

**Claves públicas y firma**

```bash
# Generar un par de claves híbrido post-cuántico
# -> ana.omerta-key (privada, cifrada con contraseña) y ana.omerta-pub (pública)
omerta keygen --output ana --pq

# Cifrar para varios destinatarios y firmar
omerta encrypt --recipient ana.omerta-pub --recipient luis.omerta-pub --sign yo.omerta-key contrato.pdf

# Descifrar con tu clave privada y exigir la firma de quien lo envía
omerta decrypt --identity ana.omerta-key --signer yo.omerta-pub contrato.pdf.omerta
```

**Inspeccionar y verificar**

```bash
omerta inspect contrato.pdf.omerta                             # cabecera, sin descifrar
omerta verify --identity ana.omerta-key contrato.pdf.omerta    # integridad completa
omerta verify --no-key contrato.pdf.omerta                     # solo la firma, sin clave
```

**Contraseñas en scripts**

```bash
echo "$PASS" | omerta encrypt --password-stdin datos.csv
omerta decrypt --password-env MI_PASS datos.csv.omerta
tar c carpeta | omerta encrypt - > carpeta.tar.omerta   # de la entrada a la salida estándar
```

| Opción de `encrypt` | Descripción | Por defecto |
|---|---|---|
| `--algo` | `xchacha20-poly1305`, `aes-256-gcm`, `aes-256-gcm-siv`, `chacha20-poly1305`, `serpent-256-eax`, `cascade` o `triple-cascade`. En otros formatos, los de la tabla anterior | `xchacha20-poly1305` |
| `--format` | `omerta`, `zip`, `7z`, `gpg` o `age` | `omerta` |
| `--mode sym\|asym` | Contraseña o claves públicas | Según `--recipient` |
| `--recipient` | Clave pública del destinatario; se puede repetir | |
| `--keyfile` | Keyfile además de la contraseña; se puede repetir | |
| `--kdf` | `argon2id` o `scrypt`, con parámetros opcionales | `argon2id` |
| `--output` | Archivo o carpeta de salida | Junto al original |
| `--recursive` | Cifra las carpetas archivo por archivo | Contenedor |
| `--compress` | Comprime con zstd antes de cifrar | No |
| `--compress-level` | Nivel de zstd, de 1 (rápido) a 22 (más pequeño); necesita `--compress` | `3` |
| `--sign` | Firma con esta clave privada | No |
| `--shred` | Borrado seguro del original | No |
| `--threads` | Archivos en paralelo (`0` = uno por CPU) | `0` |
| `--force` | Sobrescribe las salidas que ya existan | No |

`omerta help <comando>` muestra todas las opciones de cada comando, y `omerta licenses`, las licencias de los componentes incluidos.

**Códigos de salida**

| Código | Significado |
|---|---|
| `0` | Correcto |
| `1` | Error genérico |
| `2` | Uso incorrecto |
| `3` | Clave incorrecta, firma no válida o datos manipulados |
| `4` | Error de entrada o salida |
| `5` | Formato no válido |
| `6` | La salida ya existe |
| `7` | Fallaron algunos elementos del lote |
| `130` | Cancelado |

### Limitaciones

- No es VeraCrypt: no crea volúmenes ni ofrece negación plausible.
- Si pierdes la contraseña, el keyfile o la clave privada, los datos no se pueden recuperar.
- El nombre y el tamaño de los archivos cifrados quedan a la vista. Con compresión, el tamaño también revela cuánto se comprime el contenido.
- El borrado seguro no es fiable en SSD, memorias flash ni carpetas sincronizadas.
- No ha pasado una auditoría de seguridad independiente.

Lee [SECURITY.md](SECURITY.md) para conocer el modelo de amenazas completo.

### Problemas frecuentes

| Problema | Solución |
|---|---|
| La herramienta de terminal solo muestra la ayuda al abrirlo con doble clic | Es la herramienta de terminal: ejecútala desde PowerShell o cmd, o usa la aplicación de escritorio |
| La salida ya existe | Usa `--force` o activa **Sobrescribir si ya existe** |
| La aplicación dice que no tienes ninguna clave privada | Genera un par o importa tu archivo `.omerta-key` en **Claves** |
| La actualización dice que no se puede escribir en la carpeta | Mueve Omertà a una carpeta tuya, o descarga la nueva versión a mano. En Linux también sirve `sudo omerta update` |
| No se puede descifrar aunque la contraseña es correcta | Comprueba que añades los mismos keyfiles y que no han cambiado ni un byte |

### Documentación

- [Documentación completa](DOCUMENTACION.md)
- [Historial de cambios](CHANGELOG.md)

## 🤝 Contribuciones 🤝

1. Haz un fork y crea una rama: `git checkout -b mi-mejora`.
2. Comprueba que todo pasa:

   ```bash
   cargo fmt --all
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test
   ```

3. Abre un pull request y explica el cambio.

Normas del código:

- Variables, parámetros y campos en camelCase.
- Sin emojis en el código, los registros ni la salida de la terminal.
- Toda la criptografía está en `omerta-core` y usa crates existentes (RustCrypto, dalek), sin cifradores propios.

Si encuentras un problema de seguridad, **no abras un issue público**: sigue las instrucciones de [SECURITY.md](SECURITY.md).

### Publicar una versión

Los pasos están en la [documentación](DOCUMENTACION.md#publicación). Al subir una etiqueta `vX.Y.Z`, el CI pasa las pruebas, genera todos los archivos y crea la release en borrador.

## 📜 Licencia

Omertà se distribuye bajo la licencia MIT. Consulta [LICENSE](LICENSE).

Las dependencias conservan sus propias licencias. Las principales, como RustCrypto y Tauri, usan MIT o Apache-2.0; dalek y el crate `zstd` usan BSD-3-Clause. La lista completa está en [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt) y también dentro del programa: en **Ajustes > Licencias** y con `omerta licenses`.

---

<p align="center">Developed with ❤ by <a href="https://github.com/FranciscoFdez05">Francisco</a></p>
