# Historial de cambios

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
