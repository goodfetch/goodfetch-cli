# Goodfetch CLI

Standalone open-source Rust CLI for [Goodfetch](https://goodfetch.dev).

## Installation

### macOS & Linux (standalone installer)

```sh
curl -fsSL https://goodfetch.dev/install/cli.sh | sh
```

### Windows (PowerShell)

```powershell
irm https://goodfetch.dev/install/cli.ps1 | iex
```

### Homebrew (macOS & Linux)

```sh
brew install goodfetch/tap/goodfetch
```

### npm (thin native launcher)

```sh
npm install -g @goodfetch/cli
```

Every installer and launcher verifies the release archive's SHA-256 digest against `SHA256SUMS.txt` before extracting and makes zero pre-consent telemetry or IP geolocation requests.

## Upgrading

Run `goodfetch upgrade` (or `goodfetch upgrade --check` to inspect without installing). Standalone installs verify `SHA256SUMS.txt` before extracting and replace the binary atomically; Homebrew and npm installs direct you to your package manager instead of overwriting managed files. No other command ever performs background update checks.

## Machine-Readable Output & Semantic Exit Codes

Pass `--json` on any command to keep `stdout` strictly valid JSON while routing all human text, notices, warnings, and telemetry logs to `stderr`.

| Exit Code | Meaning |
| --- | --- |
| `0` | Success |
| `1` | Run, build, or general failure |
| `2` | Authentication or permission failure |
| `3` | Invalid manifest, input, argument, or schema |
| `4` | Timeout or aborted operation |
| `5` | Resource, Recipe, version, or file not found |

## Multi-OS Encrypted Vault

Credentials, local Secrets (up to 64 KiB each, readable offline), and pairing material live in strictly isolated namespaces inside `~/.config/goodfetch/vault.enc` (mode `0600`, AES-256-GCM authenticated encryption) under a single 32-byte master key:

- `--credential-store auto` (default): uses the native OS keychain (macOS Keychain, Windows Credential Manager, Linux Desktop Secret Service), falls back to a configured `age` keyfile/passphrase if present, and otherwise **fails closed**.
- `--credential-store keychain`: requires the native OS keychain.
- `--credential-store age`: encrypts the master key with `age` (`--age-identity <path>`, `GOODFETCH_AGE_IDENTITY`, or `GOODFETCH_AGE_PASSPHRASE`).
- `--credential-store file`: explicit opt-in local keyfile (`0600`) with a warning written to `stderr`. Never used silently.

## Transparent Region-Aware EU Telemetry

- Zero hidden pre-consent IP pings.
- In opt-in regions (EU/EEA, UK, Switzerland, Brazil) and on unknown/offline first runs, telemetry defaults **off** until an interactive TTY `[y/N]` prompt records your choice. Non-interactive, CI, and `--json` runs never prompt or block.
- `DO_NOT_TRACK=1` and `GOODFETCH_TELEMETRY=0` always disable telemetry.
- `GOODFETCH_TELEMETRY=log` prints the exact allow-listed JSON event to `stderr` without sending anything.
- Manage telemetry anytime via `goodfetch telemetry status | enable | disable | log`.
- Only allow-listed metadata leaves the machine (`cli_version`, `os`, `arch`, `command`, flag names only, `runtime_kind`, `exit_code`, `duration_ms`, `is_ci`, `coding_agent`, rotating anonymous `install_id`) — never file paths, Recipe names, URLs, arguments, inputs, code, logs, error messages, secrets, or tokens.

## Workspace Layout

- `crates/goodfetch-core`: Recipe tree digest (matching the `goodfetch/goodfetch` `#1664` conformance suite), `.goodfetchignore` + `ALWAYS_IGNORED` selection, deterministic deflated ZIP pack/extract, exit codes, `--json` helpers, config paths.
- `crates/goodfetch-vault`: AES-256-GCM encrypted multi-namespace vault + OS keychain / `age` / explicit file backends.
- `crates/goodfetch-telemetry`: Region-aware EU telemetry consent, allow-list payload, and non-blocking collector client.
- `crates/goodfetch-cloud-client`: Goodfetch Cloud authentication, secrets, registry, and API commands.
- `crates/goodfetch-step-format`: Canonical AST, validation, caps, RE2 checks, access/inputs derivation, JSON Schema, and conformance vectors for step-list Recipes (`steps.json`, `format = "1"`).
- `crates/goodfetch-step-runner`: Strict native-ops step-list executor for step-list Recipes over `goodfetch-protocol`.
- `crates/goodfetch-local`: Local Recipe runner, validation, scaffolding, and diagnostics. Third-party `MIT-0` Starters are mirrored under `crates/goodfetch-local/starters/` with their source commit and canonical tree digests recorded in `STARTERS_SYNC.json`; refresh or verify the mirror against a local Starters checkout with `cargo run -p goodfetch-local --example sync_starters -- --source <path> [--check]`.
- `crates/goodfetch-cli`: `goodfetch` binary entry point and `upgrade` command.

## License

Dual-licensed under either of:

- MIT License ([LICENSE-MIT](LICENSE-MIT))
- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))

at your option.

Files scaffolded by `goodfetch init` are licensed under [MIT-0](crates/goodfetch-local/starters/LICENSE) (MIT No Attribution).
