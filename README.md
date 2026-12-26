<p align="center">
  <img src="./assets/banner.png" alt="batuin: Atuin 18.24.5 shell history, rewritten in Blood" width="100%" />
</p>

# batuin

Pure **MIT clean-room** reimplementation of the Atuin shell history CLI, interactive `Ctrl+R` TUI fuzzy search, and Sync v2 client written in **Blood** (`anomalyco/blood`).

## Highlights

- **100% MIT clean-room**: Zero copyleft (`MPL-2.0` / `GPL`) code or dependencies. Interactive fuzzy search uses Blood's 1st-party MIT `pkg/fuzzy` + `pkg/tui` (`atuin-nucleo` is never used or ported).
- **Drop-in Atuin 18.24.5 compatibility**: Reads and writes identical SQLite schemas (`history.db`, `records.db`, `meta.db` + `_sqlx_migrations`), `~/.config/atuin/config.toml` + `ATUIN_*` env overrides, and shell-hook protocol (`__atuin_accept__:`).
- **Audited C FFI cryptography & TLS**:
  - All cryptography (`PASETO v4.local`, `PASERK v4` `k4.local.` / `k4.lid.` / `k4.local-wrap.pie.`, `BLAKE2b`, `XChaCha20-Poly1305`, `Argon2id`, `SHA-256`, CSPRNG, constant-time verify) runs through `libsodium` (`csrc/batuin_sodium.c`).
  - All HTTPS transport runs through OpenSSL 3.x (`csrc/batuin_openssl.c` + `OpenSslTls` layer on `pkg/http`), with full TLS 1.3 and system/custom CA (`BATUIN_CA_CERT`) verification.
  - Zero usage of Blood pre-alpha `std.crypto`, `pkg/tls`, or `pkg/jwt`.
- **Small & fast**: `4.65 MiB` release binary (**10.8× smaller** than `atuin 18.24.5`'s `50.23 MiB`), `~8.5 MiB` shell-hook RSS (**2.7× lower**), and **<1 ms p50** per-keystroke TUI fuzzy search + frame render on a `67.4 MiB` / 126K-row real history database.

## Benchmarks vs. Atuin 18.24.5

Measured on Linux x86_64 against a real `67.4 MiB` / `126,418`-row `history.db`:

| Metric | `atuin 18.24.5` (Rust) | `batuin` (Blood) | Delta |
| --- | --- | --- | --- |
| Release binary size | `50.23 MiB` | **`4.65 MiB`** | **10.8× smaller** |
| Shell-hook RSS | `~22.8 MiB` | **`~8.5 MiB`** | **2.7× lower** |
| `Ctrl+R` fuzzy TUI p50 | — | **`<1 ms`** | 126K rows, per-keystroke search + render |
| Config keys (`config.toml`) | 81 | **81 / 81** | 100% schema parity |
| Shell hooks | 6 | **6 / 6** | zsh, bash, fish, nu, xonsh, pwsh |
| License | MIT + MPL-2.0 deps | **Pure MIT** | Zero copyleft dependencies |
| Test suite (`blood test`) | — | **67 / 67 passed** | Unit + headless TUI + Sync/Daemon |

## Quick Install (Prebuilt Binary)

Prebuilt Linux `x86_64` binaries (`glibc >= 2.34`, `libsodium` statically linked; requires system `libsqlite3` and OpenSSL 3) are published on [GitHub Releases](https://github.com/minpeter/batuin/releases):

```bash
mkdir -p ~/.local/bin
curl -fsSL https://github.com/minpeter/batuin/releases/download/v0.1.0/batuin-v0.1.0-linux-x86_64.tar.gz \
  | tar -xz -C ~/.local/bin batuin
batuin --version
```

## Build from Source

### Prerequisites

- Blood compiler (`blood 0.0.22+`) + `clang` (16+) & `lld`
- System C libraries: `libsqlite3`, `libsodium`, `libssl`, `libcrypto`

### Build & Test

```bash
# Fetch locked Blood packages
blood pkg fetch

# Release build
blood build batuin.main -o ~/.local/bin/batuin

# Unit + headless TUI tests
blood test --show-output
```

## Supported Commands (100% Atuin 18.24.5 CLI Surface)

- **Core**:
  - `batuin search [-i|--interactive] [--cmd-only] [--limit N] [--offset N] [--search-mode fuzzy|prefix|fulltext|skim|daemon-fuzzy] [--filter-mode global|host|session|directory|workspace] [--cwd ...] [--exclude-cwd ...] [-e|--exit N] [--exclude-exit N] [--author ...] [--shell ...] [--before ...] [--after ...] [--human] [--tz ...] [--keymap-mode emacs|vim-normal|vim-insert] [--inline-height N] [--include-duplicates] [--delete|--delete-it-all]` (TUI supports matched-character highlighting, Vim/Emacs keymaps, `Alt+1..9` quick-run, `Ctrl+O` inspector, `Ctrl+Y` OSC-52 clipboard copy)
  - `batuin history start|end|last|list|prune|dedup|init-store|tail` (with POSIX ERE `history_filter`/`cwd_filter` & non-blocking `auto_sync`)
  - `batuin output search|show|list|capture|clean` (local `output.db` with FTS search & line-range slicing)
  - `batuin stats [-c N] [-n N] [--filter-mode ...] [PERIOD...]` & `batuin wrapped [YEAR]`
- **AI, Threads & MCP**:
  - `batuin ai [inline] [-v] [--api-endpoint URL] [--api-token TOK] [--model M] <PROMPT...>` (OpenSSL HTTPS)
  - `batuin threads list|show|search|push|tail|import|resume|enable` & `batuin resume [--print] [--in HARNESS] [--fork] [--filter-mode ...]`
  - `batuin mcp [install [AGENT]]` (JSON-RPC 2.0 stdio server exposing `atuin_history`, `atuin_output`, `atuin_output_search`, `atuin_threads_list`, `atuin_threads_search`, `atuin_threads_read`, `atuin_stats`)
  - `batuin hook [install claude-code | claude-code]` (non-destructive JSON settings merge + runtime PreToolUse/PostToolUse capture)
- **Sync v2 & Account**:
  - `batuin register`, `batuin login`, `batuin logout`, `batuin status`, `batuin sync [--force]`
  - `batuin account login|register|logout|delete|change-password|link` (flag, env, stdin, and POSIX termios no-echo TTY prompt paths)
- **Synced Data Stores**:
  - `batuin kv set|get|delete|list|rebuild` (`kv.db` + encrypted `records.db`)
  - `batuin store status|rebuild|rekey|compact|purge|verify|push|pull` (`history|kv|dotfiles|scripts|all`, 129B compact binary CEK & PASETO v4)
  - `batuin dotfiles alias|var|rebuild` (`dotfiles.db` + `config-shell-alias`/`dotfiles-var`)
  - `batuin scripts new|run|list|get|edit|delete|rebuild` (`scripts.db`, `{{ var | default(...) }}` templating, `$EDITOR`, shebang exec)
- **Setup & Diagnostics**:
  - `batuin init zsh|bash|fish|nu|xonsh|powershell [--disable-ctrl-r] [--disable-up-arrow] [--disable-ai] [--bind-ai-resume]`
  - `batuin import auto|zsh|zsh-hist-db|bash|fish|nu|nu-hist-db|xonsh|xonsh-sqlite|powershell|replxx|resh`
  - `batuin config get|set|enable|disable|print`, `batuin default-config`, `batuin info`, `batuin gen-completions`, `batuin setup`, `batuin update`, `batuin doctor`, `batuin contributors`
- **Advanced**:
  - `batuin daemon start|status|stop|restart` (Unix domain socket NDJSON IPC + background sync + live `history tail`)
  - `batuin pty-proxy [--debug-markers] [--shell ...] [init [SHELL]]` (transparent PTY proxy + OSC `18188735` capture)
  - `batuin key [--base64|--paserk]`, `batuin uuid`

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
