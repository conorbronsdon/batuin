# batuin

Pure **MIT clean-room** reimplementation of the Atuin shell history CLI, interactive `Ctrl+R` TUI fuzzy search, and Sync v2 client written in **Blood** (`anomalyco/blood`).

## Highlights

- **100% MIT clean-room**: Zero copyleft (`MPL-2.0` / `GPL`) code or dependencies. Interactive fuzzy search uses Blood's 1st-party MIT `pkg/fuzzy` + `pkg/tui` (`atuin-nucleo` is never used or ported).
- **Drop-in Atuin 18.24.5 compatibility**: Reads and writes identical SQLite schemas (`history.db`, `records.db`, `meta.db` + `_sqlx_migrations`), `~/.config/atuin/config.toml` + `ATUIN_*` env overrides, and shell-hook protocol (`__atuin_accept__:`).
- **Audited C FFI cryptography & TLS**:
  - All cryptography (`PASETO v4.local`, `PASERK v4` `k4.local.` / `k4.lid.` / `k4.local-wrap.pie.`, `BLAKE2b`, `XChaCha20-Poly1305`, `Argon2id`, `SHA-256`, CSPRNG, constant-time verify) runs through `libsodium` (`csrc/batuin_sodium.c`).
  - All HTTPS transport runs through OpenSSL 3.x (`csrc/batuin_openssl.c` + `OpenSslTls` layer on `pkg/http`), with full TLS 1.3 and system/custom CA (`BATUIN_CA_CERT`) verification.
  - Zero usage of Blood pre-alpha `std.crypto`, `pkg/tls`, or `pkg/jwt`.
- **Small & fast**: ~2.35 MiB release binary (**21.4× smaller** than `atuin 18.24.5`'s 50.23 MiB), ~8.5 MiB shell-hook RSS (**2.6×–2.8× lower**), and **<1 ms p50** per-keystroke TUI fuzzy search + frame render on a 67.4 MiB / 126K-row real history database.

## Prerequisites

- Blood compiler (`blood 0.0.22+`)
- System C libraries: `libsqlite3`, `libsodium`, `libssl`, `libcrypto`

## Build & Test

```bash
# Release build
blood build batuin.main -o build/batuin

# Unit + headless TUI tests
blood test --show-output
```

## Supported Commands

- **Shell hooks**: `batuin init zsh|bash|fish [--disable-ctrl-r] [--disable-up-arrow]`
- **History**: `batuin history start|end|last|list|prune|init-store`
- **Search & TUI**: `batuin search [-i|--interactive] [--cmd-only] [--limit N] [--search-mode fuzzy|prefix|fulltext|skim] [--filter-mode global|host|session|directory|workspace] [--cwd ...] [--exit N] [--before ...] [--after ...] [--delete]`
- **Stats & Import**: `batuin stats`, `batuin import zsh|bash|fish|auto`
- **Sync v2 & Store**: `batuin key [--base64|--paserk]`, `batuin register`, `batuin login`, `batuin logout`, `batuin status`, `batuin sync [--force]`, `batuin store status|verify|rebuild|push|pull`
- **Diagnostics**: `batuin doctor`, `batuin uuid`

## Drop-in Replacement for `atuin`

`batuin` shares Atuin's `~/.config/atuin/config.toml` and `~/.local/share/atuin/{history.db,records.db,meta.db,key,session}` directly.

### Option 1: Shell init hook (recommended)

```zsh
# ~/.zshrc
eval "$(batuin init zsh)"
```

```bash
# ~/.bashrc
eval "$(batuin init bash)"
```

```fish
# ~/.config/fish/config.fish
batuin init fish | source
```

### Option 2: Direct alias / PATH swap

```bash
install -m 0755 build/batuin ~/.local/bin/batuin
# Optional: keep existing `atuin` scripts working transparently
alias atuin=batuin
```

## License

MIT — see [LICENSE](./LICENSE).
