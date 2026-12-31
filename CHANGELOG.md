# Historial de cambios

## 1.2.0 (2026-12-31)

### Añadido

- Omertà se puede actualizar desde sus releases de GitHub, sin descargar los archivos a mano. Hasta ahora había que entrar en la página para saber si había una versión nueva. Si tienes la 1.1.0 o una anterior, instala esta a mano una última vez.
- En la aplicación de escritorio, **Ajustes > Buscar actualizaciones** dice si hay una versión nueva y permite instalarla. La aplicación se cierra y se abre ya actualizada, y las claves se conservan. No se actualiza mientras haya trabajos en curso.
- Opción **Buscar actualizaciones al abrir la aplicación**, desactivada por defecto. Solo avisa: no instala nada por su cuenta. Omertà no se conecta a Internet para nada más.
- En la terminal, `omerta update` instala la última versión y `omerta update --check` solo dice si la hay.
- Cada descarga se hace por HTTPS y se comprueba con el SHA-256 publicado en la release; si no coincide, se descarta. Los archivos no llevan una firma propia: [SECURITY.md](https://github.com/FranciscoFdez05/omerta/blob/main/SECURITY.md) explica qué implica.

## 1.1.0 (2026-12-30)

### Cambiado

- La lista de algoritmos de la aplicación depende del formato: muestra solo los que admite y recuerda el último que elegiste para cada uno mientras la aplicación está abierta. Antes no se mostraba ninguno al elegir ZIP o age.
- En la herramienta de terminal, `--algo` también sirve con los formatos de otros programas. Antes daba un error con ZIP y age.
- `inspect` indica si un ZIP usa AES-128, AES-192 o AES-256. Antes solo decía AES.
- Al soltar en la ventana archivos `.gpg` o `.pgp`, la aplicación pasa sola a **Descifrar**, como ya hacía con `.omerta` y `.age`.

### Añadido

- Formato 7z con AES-256, para archivos y carpetas. Se abre con 7-Zip y programas compatibles y, a diferencia de ZIP, oculta los nombres de los archivos. No detecta si alguien modifica el archivo a propósito: la aplicación lo avisa al elegirlo y al verificar.
- Formato OpenPGP (`.gpg`), que se abre con GnuPG y programas compatibles. Admite AES-256, AES-192, AES-128, Camellia-256 y Twofish-256. Las carpetas se cifran archivo por archivo.
- En ZIP se puede elegir AES-256 (por defecto), AES-192 o AES-128.
- Omertà también descifra los 7z y los OpenPGP con contraseña creados con otros programas, incluidos los OpenPGP en texto (`.asc`). Como ZIP y age, estos formatos solo admiten contraseña.

### Corregido

- Seguridad, solo en la aplicación de escritorio para Linux: se actualizan `zbus` y `zvariant`, las bibliotecas que la comunican con el sistema. Otro programa del mismo equipo podía bloquear la aplicación o hacer que gastara mucha memoria. No afecta a los archivos cifrados. Conviene actualizar.

## 1.0.0 (2026-12-29)

Primera versión publicada de Omertà, para Windows y Linux.

### Añadido

- Cifrado autenticado de archivos y carpetas en archivos `.omerta`, con contraseña o con claves públicas. Una carpeta puede ir entera en un único archivo o cifrarse archivo por archivo, conservando su estructura.
- Siete algoritmos: XChaCha20-Poly1305 (por defecto), AES-256-GCM, AES-256-GCM-SIV, ChaCha20-Poly1305, Serpent-256-EAX, la cascada AES-256-GCM + XChaCha20-Poly1305 y la triple cascada, que añade Serpent-256-EAX.
- Contraseñas protegidas con Argon2id o scrypt, con parámetros configurables. También se pueden exigir uno o varios keyfiles además de la contraseña.
- Cifrado para uno o varios destinatarios con sus claves públicas (X25519), con la opción de claves híbridas post-cuánticas (ML-KEM-768).
- Firma Ed25519 opcional. Al descifrar o verificar se puede exigir la firma de una persona concreta.
- Formatos ZIP con AES-256 y age, para intercambiar archivos con quien no tiene Omertà: los abren 7-Zip, WinRAR, age y otros programas. Solo admiten contraseña. En ZIP, los nombres de los archivos quedan a la vista y las contraseñas débiles están menos protegidas.
- Compresión zstd opcional antes de cifrar, con nivel configurable, para archivos y carpetas.
- Archivos de cualquier tamaño con memoria constante, con progreso y cancelación. El resultado solo aparece cuando se ha verificado entero, así que un fallo no deja archivos a medias.
- Verificación de archivos sin descifrarlos en disco. Si están firmados, se puede hacer incluso sin la clave.
- Borrado seguro opcional del original, con un aviso porque no es fiable en discos SSD.
- Aplicación de escritorio en español e inglés, con tema claro y oscuro: arrastrar y soltar, cola de trabajos, y gestor para crear, importar y exportar claves.
- En Windows, los archivos `.omerta` se abren con doble clic si usas el instalador, y se puede añadir «Cifrar con Omertà» al menú contextual del Explorador desde **Ajustes**.
- Herramienta de terminal `omerta`, con los comandos `encrypt`, `decrypt`, `keygen`, `inspect`, `verify` y `licenses`. Nunca recibe contraseñas como argumento: las pide sin mostrarlas o las lee de la entrada estándar o de una variable de entorno.
- Instalador y versión portable para Windows x64, x86 y ARM64, y paquetes para Linux x64 y ARM64.
