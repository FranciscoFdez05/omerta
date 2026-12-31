# Documentación de Omertà

Referencia técnica del proyecto. Para instalarlo y empezar a usarlo, consulta el [README](README.md). [Read in English](DOCUMENTATION.en.md).

- [Arquitectura](#arquitectura)
- [Estructura de carpetas](#estructura-de-carpetas)
- [El núcleo: omerta-core](#el-núcleo-omerta-core)
- [La herramienta de terminal: omerta-cli](#la-herramienta-de-terminal-omerta-cli)
- [Actualizaciones](#actualizaciones)
- [La aplicación de escritorio: omerta-desktop](#la-aplicación-de-escritorio-omerta-desktop)
- [Formatos de archivo](#formatos-de-archivo)
- [Compilación](#compilación)
- [Pruebas](#pruebas)
- [Integración continua](#integración-continua)
- [Publicación](#publicación)

## Arquitectura

Omertà es un workspace de Cargo con cuatro crates. Toda la criptografía está en `omerta-core`, que no usa la red; los demás solo lo llaman.

| Crate | Tipo | Función |
|---|---|---|
| `omerta-core` | Biblioteca | Formato, cifrado, derivación de claves, archivos de claves y operaciones con archivos |
| `omerta-update` | Biblioteca | Busca, descarga y comprueba las actualizaciones |
| `omerta-cli` | Ejecutable `omerta` | Herramienta de terminal, con `clap` |
| `omerta-desktop` | Ejecutable `omerta-desktop` | Aplicación de escritorio: Tauri 2 en Rust e interfaz en TypeScript con Vite |

`cargo build` y `cargo test`, sin más opciones, solo tratan el núcleo, las actualizaciones y la herramienta de terminal (`default-members`), porque el escritorio necesita bibliotecas del sistema en Linux. `fuzz` queda fuera del workspace porque necesita Rust nightly.

## Estructura de carpetas

| Ruta | Contenido |
|---|---|
| `crates/omerta-core/src/` | Código del núcleo |
| `crates/omerta-core/tests/` | Pruebas de integración (`roundtrip.rs`) y prueba de 3 GiB (`large.rs`) |
| `crates/omerta-update/src/` | Código de las actualizaciones y sus pruebas |
| `crates/omerta-cli/src/` | Argumentos, comandos, lectura de contraseñas y progreso |
| `crates/omerta-cli/tests/` | Pruebas del ejecutable `omerta` |
| `crates/omerta-desktop/index.html`, `src/` | Interfaz: lógica, textos en español e inglés, desplegables y estilos |
| `crates/omerta-desktop/src-tauri/` | Parte en Rust: trabajos, claves e integración con el sistema |
| `docs/FORMAT.md` | Especificación del formato `.omerta` |
| `fuzz/` | Objetivos de `cargo-fuzz` |
| `scripts/` | Avisos de licencia, archivos de la release y su prueba |
| `assets/` | Logo y capturas |
| `.github/workflows/ci.yml` | Integración continua |

## El núcleo: omerta-core

| Módulo | Qué hace |
|---|---|
| `algorithm` | Algoritmos y nonces de la construcción STREAM |
| `serpent256` | Fija Serpent a claves de 256 bits para usarlo en modo EAX |
| `format` | Codifica y lee la cabecera |
| `kdf` | Argon2id, scrypt y keyfiles |
| `keys` | Pares de claves, huellas y archivos `.omerta-key` y `.omerta-pub` |
| `seal` | Envuelve y recupera la clave de cada archivo |
| `stream` | Cifra y descifra por bloques; firma y verifica |
| `fsops` | Archivos, carpetas, lotes y salidas temporales |
| `shred` | Borrado seguro |
| `progress` | Progreso y cancelación |
| `error` | Errores |

### Cómo se cifra un archivo

1. La contraseña pasa por Argon2id o scrypt una sola vez por lote. En modo de clave pública, se prepara un acceso por destinatario.
2. Cada archivo recibe una clave aleatoria de 32 bytes, que se guarda envuelta en la cabecera.
3. El contenido se comprime con zstd si se ha pedido, y se cifra en bloques de 1 MiB. Las carpetas en modo contenedor se empaquetan antes con tar.
4. El resultado se escribe en `.omerta-tmp-<aleatorio>`, junto al destino.
5. Omertà vuelve a leer ese archivo y autentica todos los bloques. Se puede omitir con `--no-verify`.
6. El archivo temporal se renombra. Si se pidió, el original se borra de forma segura.

Al descifrar, la salida también es temporal hasta que se autentica todo el contenido. Si algo falla o se cancela, el temporal se elimina. La excepción es descifrar a la salida estándar: los datos salen antes de autenticar el final, y un código de error obliga a descartarlos.

### Algoritmos

| Nombre | Alias | Etiquetas por bloque |
|---|---|---|
| `xchacha20-poly1305` (por defecto) | `xchacha`, `chacha` | 16 bytes |
| `aes-256-gcm` | `aes-gcm`, `aes` | 16 bytes |
| `aes-256-gcm-siv` | `aes-gcm-siv`, `siv` | 16 bytes |
| `chacha20-poly1305` | | 16 bytes |
| `serpent-256-eax` | `serpent-eax`, `serpent` | 16 bytes |
| `cascade` | | 32 bytes |
| `triple-cascade` | `cascade3` | 48 bytes |

### Formatos de otros programas

`compat.rs` y los módulos de `compat/` escriben y leen estos formatos mediante crates existentes. Al descifrar, el formato se reconoce por el contenido. Solo admiten contraseña y el KDF lo fija cada formato.

| Formato | Crate | `--algo` (el primero, por defecto) | Integridad | Carpetas |
|---|---|---|---|---|
| `zip` (WinZip AE-2) | `zip` | `aes-256`, `aes-192`, `aes-128` | HMAC-SHA1 por archivo | Sí |
| `7z` | `sevenz-rust2` | `aes-256` | Solo CRC-32 | Sí |
| `gpg` (OpenPGP) | `pgp` | `aes-256`, `aes-192`, `aes-128`, `camellia-256`, `twofish-256` | MDC con SHA-1 | No |
| `age` | `age` | `chacha20-poly1305` | Poly1305 por bloque | No |

Al leer se aceptan además otras variantes, como 7z con los nombres a la vista, OpenPGP en texto (`.asc`) o el cifrado OCB de GnuPG. No se aceptan archivos sin cifrar dentro de un ZIP o 7z, ni mensajes OpenPGP sin protección de integridad.

### Derivación de clave

| KDF | Parámetros | Por defecto | Límites |
|---|---|---|---|
| `argon2id` | `m` (KiB), `t` (pasadas), `p` (paralelismo) | `m=262144,t=3,p=4` | `m` de 8 × `p` KiB a 4 GiB; `t` y `p` de 1 a 64 |
| `scrypt` | `n` (exponente: N = 2^n), `r`, `p` | `n=17,r=8,p=1` | `n` de 1 a 24, `r` de 1 a 32, `p` de 1 a 16, y 4 GiB de memoria como máximo |

Los límites se aplican también al leer, para que un archivo malicioso no agote la memoria. El orden de los keyfiles no importa, pero su contenido debe ser idéntico.

### Archivos y carpetas

- `informe.pdf` da `informe.pdf.omerta`, y la carpeta `Fotos` da `Fotos.omerta`.
- Al descifrar se quita `.omerta`. Si el archivo no tiene esa extensión, se añade `.decrypted`.
- Al descifrar o verificar una carpeta, se buscan dentro todos los archivos `.omerta` y los cifrados `.zip`, `.7z`, `.gpg`, `.pgp`, `.asc` y `.age`.
- En modo archivo por archivo se omiten los que ya son `.omerta`.
- Los enlaces simbólicos y los archivos especiales se omiten. En modo contenedor se muestra un aviso.
- Al extraer un contenedor se rechazan las rutas absolutas, `..` y, en Windows, los nombres con `:` o terminados en punto o espacio.

## La herramienta de terminal: omerta-cli

| Comando | Función |
|---|---|
| `encrypt` | Cifra archivos o carpetas |
| `decrypt` | Descifra archivos `.omerta` |
| `keygen` | Genera un par de claves |
| `inspect` | Muestra la cabecera sin descifrar |
| `verify` | Comprueba la integridad |
| `update` | Actualiza este programa a la última release de GitHub |
| `licenses` | Muestra la licencia de Omertà y las de los componentes incluidos |

Todos aceptan `-q` o `--quiet`, que oculta las barras de progreso.

### Contraseñas

Se piden en la terminal sin mostrarlas. Para scripts, `encrypt`, `decrypt`, `keygen` y `verify` aceptan:

| Opción | Función |
|---|---|
| `--password-stdin` | Lee la contraseña de la primera línea de la entrada estándar |
| `--password-env VAR` | La lee de la variable de entorno `VAR` |

### encrypt

| Opción | Función | Por defecto |
|---|---|---|
| `--mode sym\|asym` | Contraseña o claves públicas | Según `--recipient` |
| `--format` | `omerta`, `zip`, `7z`, `gpg` o `age` | `omerta` |
| `--algo` | Algoritmo, entre los del formato elegido | `xchacha20-poly1305` |
| `-r`, `--recipient` | Clave pública de un destinatario; se puede repetir, hasta 64 | |
| `-k`, `--keyfile` | Keyfile; se puede repetir | |
| `--kdf` | KDF y parámetros | `argon2id` |
| `-o`, `--output` | Archivo o carpeta de salida; `-` es la salida estándar | Junto al original |
| `-R`, `--recursive` | Carpetas archivo por archivo | Contenedor |
| `-z`, `--compress` | Comprime con zstd | No |
| `--compress-level` | Nivel de 1 a 22; necesita `--compress` | `3` |
| `--shred` | Borrado seguro del original | No |
| `-j`, `--threads` | Archivos en paralelo; `0` es uno por CPU | `0` |
| `-f`, `--force` | Sobrescribe las salidas | No |
| `--sign` | Clave privada para firmar | |
| `--sign-password-env` | Variable con la contraseña de esa clave | La pide |
| `--chunk-log2` | Tamaño de bloque como potencia de 2, de 12 a 24 | `20` (1 MiB) |
| `--no-verify` | No vuelve a leer la salida antes de publicarla | No |

`-` como única entrada lee de la entrada estándar y, sin `--output`, escribe en la salida estándar.

### decrypt

| Opción | Función | Por defecto |
|---|---|---|
| `--mode sym\|asym` | Contraseña o clave privada | Según `--identity` |
| `-i`, `--identity` | Tu clave privada | |
| `-k`, `--keyfile` | Keyfile usado al cifrar; se puede repetir | |
| `-o`, `--output` | Archivo o carpeta de salida; `-` es la salida estándar | Junto al original |
| `-j`, `--threads` | Archivos en paralelo | `0` |
| `-f`, `--force` | Sobrescribe las salidas | No |
| `--signer` | Exige la firma de esta clave pública | |
| `--require-signature` | Rechaza los archivos sin firmar | No |

Una carpeta en modo contenedor no se puede descifrar a la salida estándar.

### keygen

| Opción | Función | Por defecto |
|---|---|---|
| `-o`, `--output` | Ruta base; crea `BASE.omerta-key` y `BASE.omerta-pub` | `identity` |
| `--pq` | Añade ML-KEM-768 | No |
| `--kdf` | KDF que protege la clave privada | `argon2id` |
| `-f`, `--force` | Sobrescribe los archivos de claves | No |

### verify

Acepta `--identity`, `--keyfile`, `--signer` y `--threads`, igual que `decrypt`, y además `--no-key`, que no pide ninguna clave:

| Archivo | Qué comprueba `--no-key` |
|---|---|
| Firmado | La firma, que cubre la cabecera y todo el contenido cifrado |
| Sin firmar | Solo la estructura. El contenido no queda comprobado |

### update

| Opción | Función | Por defecto |
|---|---|---|
| `--check` | Solo dice si hay una versión nueva | No |

## Actualizaciones

1. Omertà descarga `SHA256SUMS` de la última release. Los nombres de sus archivos llevan la versión, así que no hace falta nada más para saber si hay una nueva. Los borradores no cuentan.
2. Si la hay, descarga el archivo de este sistema y comprueba su SHA-256. Si no coincide, lo descarta.
3. Lo instala según el tipo de programa:

| Programa | Cómo se actualiza |
|---|---|
| Escritorio instalado (Windows) | Ejecuta el instalador nuevo con `/P /R /UPDATE`, que conserva la carpeta y los datos y abre la aplicación al terminar |
| Escritorio portable y Linux | Sustituye su propio archivo y se reinicia |
| Terminal | Comprueba que la nueva versión funciona en este sistema y sustituye su propio archivo |

En Windows, un programa en marcha no se puede borrar: la versión anterior queda como `.omerta-old` y se elimina la siguiente vez que se abre el programa. El escritorio no se actualiza con trabajos en curso.

Las conexiones usan siempre HTTPS, con los certificados y el proxy del sistema, y no envían ningún dato del usuario. Los archivos no llevan una firma propia: consulta qué implica en [SECURITY.md](SECURITY.md). Los nombres de archivo que genera `scripts/package.py` no deben cambiar, porque las versiones ya instaladas los buscan.

Los códigos de salida están en el [README](README.md#terminal). En `encrypt`, `decrypt` y `verify`, si todos los elementos fallan, el código es el del último error; si solo fallan algunos, es `7`.

## La aplicación de escritorio: omerta-desktop

La interfaz recoge las opciones y se las pasa a la parte en Rust. Cada trabajo se ejecuta en su propio hilo e informa de su progreso como máximo unas diez veces por segundo. Los campos de contraseña se vacían al iniciar un trabajo.

### Dónde guarda los datos

| Dato | Lugar |
|---|---|
| Claves en Windows | `%APPDATA%\io.github.franciscofdez05.omerta\keys` |
| Claves en Linux | `~/.local/share/io.github.franciscofdez05.omerta/keys` |
| Idioma, tema y búsqueda de actualizaciones al abrir | Almacenamiento local del WebView |
| Instalador descargado al actualizar | Carpeta `updates` de la caché de la aplicación; se borra al abrir la nueva versión |
| Menú contextual de Windows | `HKCU\Software\Classes\*\shell\OmertaEncrypt` y `HKCU\Software\Classes\Directory\shell\OmertaEncrypt` |

Las claves son archivos `.omerta-key` y `.omerta-pub` normales, válidos también en la terminal. Las demás opciones no se guardan entre sesiones.

Los niveles de compresión de la interfaz equivalen a zstd 1 (rápida), 3 (equilibrada) y 19 (máxima).

### Argumentos

| Llamada | Efecto |
|---|---|
| `omerta-desktop --encrypt RUTAS` | Prepara las rutas para cifrarlas |
| `omerta-desktop --decrypt RUTAS` | Prepara las rutas para descifrarlas |
| `omerta-desktop RUTAS` | Igual que `--decrypt` |

Solo hay una instancia: si la aplicación ya está abierta, recibe las rutas.

### Comunicación interna

| Comando de Tauri | Función |
|---|---|
| `start_job`, `cancel_job` | Inicia o cancela un trabajo |
| `inspect_file` | Lee la cabecera de un archivo |
| `list_keys`, `generate_key`, `import_key`, `export_public_key`, `delete_key`, `key_directory` | Gestor de claves |
| `initial_request` | Rutas recibidas al arrancar |
| `shell_integration_status`, `set_shell_integration` | Menú contextual de Windows |
| `check_update`, `install_update` | Busca e instala actualizaciones |
| `default_threads`, `shred_warning`, `licenses` | Número de CPU, aviso del borrado seguro y licencias |

| Evento | Cuándo se emite |
|---|---|
| `job://progress` | Durante un trabajo |
| `job://finished` | Al terminar un trabajo |
| `update://progress` | Durante la descarga de una actualización |
| `shell://open` | Cuando otra instancia envía rutas |

La estructura de los datos está en `crates/omerta-desktop/src/api.ts` y debe coincidir con la de `src-tauri/src/jobs.rs`.

## Formatos de archivo

| Extensión | Contenido |
|---|---|
| `.omerta` | Archivo o carpeta cifrados |
| `.age` | Archivo cifrado con contraseña en formato age |
| `.zip` | Archivo o carpeta en ZIP con AES |
| `.7z` | Archivo o carpeta en 7z con AES-256 y los nombres cifrados |
| `.gpg` | Archivo cifrado con contraseña en formato OpenPGP |
| `.omerta-pub` | Clave pública: X25519, Ed25519 y, si es híbrida, ML-KEM-768 |
| `.omerta-key` | Clave privada, cifrada con contraseña |

La especificación completa está en [docs/FORMAT.md](docs/FORMAT.md) y el modelo de amenazas, en [SECURITY.md](SECURITY.md). Los dos están en inglés.

## Compilación

Los requisitos están en el [README](README.md#-requisitos).

| Comando | Carpeta | Resultado |
|---|---|---|
| `cargo build -p omerta-cli --release` | Raíz | `target/release/omerta` |
| `npm ci` | `crates/omerta-desktop` | Instala las dependencias de la interfaz |
| `npx tauri dev` | `crates/omerta-desktop` | Abre la aplicación en modo desarrollo |
| `npx tauri build` | `crates/omerta-desktop` | Aplicación e instaladores en `target/release/bundle/` |
| `npx tauri build --no-bundle` | `crates/omerta-desktop` | Solo el ejecutable |

El modo desarrollo usa el puerto 1420, que debe estar libre. Los instaladores son NSIS en Windows, y `.deb` y AppImage en Linux.

## Pruebas

| Comando | Qué comprueba |
|---|---|
| `cargo fmt --all --check` | Formato del código |
| `cargo clippy --workspace --all-targets -- -D warnings` | Avisos del compilador y de Clippy |
| `cargo test` | Núcleo, actualizaciones y herramienta de terminal |
| `cargo test -p omerta-desktop` | Parte en Rust del escritorio |
| `cargo test -p omerta-core --release --test large -- --ignored` | Archivo de más de 3 GiB; escribe unos 3 GiB en la carpeta temporal |
| `npm run typecheck` | Tipos de la interfaz; desde `crates/omerta-desktop` |
| `cargo +nightly fuzz run header` | Fuzzing; los objetivos son `header`, `public_key` y `signed_stream` |

El fuzzing necesita Rust nightly y `cargo install cargo-fuzz --locked`.

## Integración continua

`.github/workflows/ci.yml` se ejecuta al subir cambios a `main`, con etiquetas `v*`, en los pull requests y a mano.

| Trabajo | Qué hace |
|---|---|
| `lint` | Formato y Clippy del núcleo y la terminal |
| `test` | Pruebas del núcleo y la terminal, incluida la de 3 GiB, en Windows y Linux |
| `package` | Clippy y pruebas del escritorio, archivos de la release y prueba de esos archivos, en Windows (x64, x86 y ARM64) y Ubuntu 22.04 (x64 y ARM64) |
| `fuzz` | 60 segundos por objetivo |
| `release` | Solo con una etiqueta `v*`: crea la release en borrador |

## Publicación

1. Cambia la versión en estos archivos:

   | Archivo | Campo |
   |---|---|
   | `Cargo.toml` | `workspace.package.version` |
   | `crates/omerta-desktop/package.json` | `version` |
   | `crates/omerta-desktop/src-tauri/tauri.conf.json` | `version` |

2. Ejecuta `cargo build` y `npm install --package-lock-only` para actualizar `Cargo.lock` y `package-lock.json`. `fuzz/Cargo.lock` también guarda la versión de `omerta-core`.
3. Si han cambiado las dependencias, ejecuta `python scripts/third_party_notices.py` para regenerar `THIRD-PARTY-NOTICES.txt`.
4. Añade a [CHANGELOG.md](CHANGELOG.md) la sección `## X.Y.Z (fecha)`, en español. El CI la usa como descripción de la release y le añade `.github/release-install.md`.
5. Actualiza la insignia de versión y los enlaces de descarga en los dos README.
6. Sube los cambios, espera a que pase el CI y sube la etiqueta `vX.Y.Z`. El CI crea la release en borrador con todos los archivos y `SHA256SUMS`.
7. Revisa el borrador y publícalo.
