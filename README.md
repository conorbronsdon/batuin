# batuin

Atuin-compatible shell history CLI, TUI fuzzy search, and Sync v2 client written in **Blood** (`anomalyco/blood`).

- Clean-room MIT implementation (zero MPL-2.0 / GPL dependencies)
- Drop-in SQLite schema compatibility with existing Atuin `history.db`, `records.db`, and `meta.db`
- Fast shell hooks (`preexec`/`precmd`), interactive `Ctrl+R` TUI + fuzzy search (`pkg/tui`, `pkg/fuzzy`)
- Atuin Sync v2 (`PASETO`/`PASERK` v4 + `XChaCha20-Poly1305` + `BLAKE2b`) backed by audited C FFI (`libsodium`, `libssl`/`libcrypto`, `libsqlite3`)
