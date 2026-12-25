# `osm-cli` (Read-Only CLI Utility & Secret-Env Runner)

`osm-cli` is a small, `#![forbid(unsafe_code)]`, read-only command-line utility
built directly on `osm-vault-core` for headless terminal workflows, automated
backup verification scripts, TOTP generation, SSH public key export, and
ephemeral `osm://` secret injection into child processes without writing
plaintext `.env` files to disk.

## Installation

### Prebuilt signed release archives

Cross-platform archives are built by
[`.github/workflows/release-cli.yml`](../.github/workflows/release-cli.yml) for:

- macOS Apple Silicon: `osm-cli-<version>-macos-arm64.tar.gz`
- macOS Intel: `osm-cli-<version>-macos-x64.tar.gz`
- Linux x86_64: `osm-cli-<version>-linux-x64.tar.gz`
- Linux arm64: `osm-cli-<version>-linux-arm64.tar.gz`
- Windows x64: `osm-cli-<version>-windows-x64.zip`

Every release carries `SHA256SUMS`, per-archive GitHub OIDC Sigstore SLSA v1
provenance bundles (`<archive>.sigstore.json`), and an offline 2-of-2 hybrid
`Ed25519 + ML-DSA-65` signed `release-manifest.json` /
`release-manifest.json.sig` (see
[ADR-0003](adr/0003-verified-update-delivery.md)).

### Verifying a downloaded archive (2-of-2)

```sh
# 1. Verify SHA-256 checksum
shasum -a 256 -c SHA256SUMS --ignore-missing

# 2. Verify GitHub Actions Sigstore SLSA provenance bundle offline
gh attestation verify osm-cli-<version>-macos-arm64.tar.gz \
  --bundle osm-cli-<version>-macos-arm64.tar.gz.sigstore.json \
  --owner tksuns12

# 3. Verify 2-of-2 (offline hybrid Ed25519 + ML-DSA-65 manifest + Sigstore)
cargo run --locked -p osm-update-verify --features cli --bin osm-release-sign -- \
  verify-cli --current 0.0.0 --target macos-arm64 --dir /path/to/release-dir
```

### Homebrew (macOS & Linux)

The Homebrew Formula lives in
[`packaging/homebrew/osm-cli.rb`](../packaging/homebrew/osm-cli.rb) and is
published to `tksuns12/homebrew-tap` (`Formula/osm-cli.rb`, installing `bash`,
`zsh`, and `fish` completions automatically):

```sh
brew install tksuns12/tap/osm-cli
```

### Building from source

```sh
cargo build --release --locked -p osm-cli
# Binary at: target/release/osm-cli
```

## Security model

- **Read-only vault access:** `osm-cli` never creates, edits, or deletes vault
  items, modifies backup files, or syncs. When opening a local `vault.sqlite3`
  (`list`, `totp`, `ssh-pubkey`, `run`, or `verify-backup --vault`),
  `Vault::open` / `Vault::unlock` follows standard `osm-vault-core` behavior
  and opens SQLite read-write so SQLite can recover an unclean journal or
  migrate an older vault format. Offline `verify-backup` with a recovery key
  does not open any vault database.
- **No secrets in command-line arguments:** `--password`, `-p` (including
  attached forms such as `-p<secret>`), `--recovery-key`, and `-k` (including
  `-k<key>`) are rejected before `--` (exit code `2`) so vault passwords and
  recovery keys never leak into process listings (`ps`) or shell history.
  Arguments after `--` in `osm-cli run` belong solely to the child command and
  are forwarded unchanged.
- **Hidden TTY or explicit stdin only:** Provide credentials at the hidden
  terminal prompt (on Unix) or explicitly via `--password-stdin` /
  `--recovery-key-stdin`. Secrets are read with a 4 KiB line bound into
  `Zeroizing<String>`, and vaults are locked immediately via an RAII drop
  guard (`LockedOnDrop`).
- **Vault locked before child execution:** In `osm-cli run`, every `osm://`
  reference is resolved first, the vault is explicitly locked and zeroized
  before spawning or waiting on the child process, and resolved environment
  strings are wrapped in `Zeroizing<String>` and dropped immediately after
  `spawn()`.
- **Fail-closed lookup:** Missing items, ambiguous item titles, unresolved
  revision conflicts, missing/empty fields, and literal plaintext secrets inside
  `--env-file` all fail closed before spawning any child process, without
  echoing secret values in stdout, stderr, or error messages.
- **Output handling / masking note for `osm-cli run`:** `osm-cli run` inherits
  the child's stdin/stdout/stderr directly rather than buffering or rewriting
  output streams so interactive TTY programs, binary stdout pipes, and exact
  child exit codes work reliably. Because child output is not scrubbed, never
  run commands like `env`, `printenv`, or `echo "$SECRET"` inside `osm-cli run`
  when logs or CI consoles are captured.
- **Metadata-only listing:** `osm-cli list` prints only item IDs, kinds,
  titles, usernames, URLs, tags, and boolean flags—never passwords, TOTP seeds,
  card numbers, notes, custom field values, or SSH private keys.

## Vault path & keyfile resolution

When `--vault <path>` is omitted, `osm-cli` checks:

1. The `OSM_VAULT_PATH` environment variable (a `vault.sqlite3` file or the
   folder containing it).
2. The default Desktop app data directory (`OpenSecretManager/vault.sqlite3`).

For vaults protected by optional local keyfile 2FA ([ADR-0007](adr/0007-two-factor-vault-unlock.md)),
pass `--keyfile <path>` alongside any vault-opening subcommand (`list`, `totp`,
`ssh-pubkey`, `run`, or `verify-backup --vault`). Keyfile bytes are hashed inside
native `Zeroizing` memory and never printed; symlinks, empty files, and files
larger than 1 MiB are rejected fail-closed.

## Subcommands

### `verify-backup`

Cryptographically verifies a v4 or streaming v5 `.osmbackup` archive without
modifying any vault.

```sh
# Offline verification with a recovery key (prompted on TTY or via stdin):
osm-cli verify-backup ~/backups/vault-2026-12-17.osmbackup --recovery-key-stdin < /path/to/recovery.key

# Machine-readable JSON output for cron / monitoring scripts:
osm-cli verify-backup ~/backups/vault-2026-12-17.osmbackup --recovery-key-stdin --json < /path/to/recovery.key

# Verify against an existing unlocked vault instead of an offline recovery key:
osm-cli verify-backup ~/backups/vault-2026-12-17.osmbackup --vault /path/to/vault.sqlite3
```

### `list`

Lists live vault items (metadata only), optionally filtered by tag and/or kind.

```sh
osm-cli list --vault /path/to/vault.sqlite3
osm-cli list --tag work --kind login --json
```

### `totp`

Computes the current 6- or 8-digit RFC 6238 one-time code and remaining
validity window for an item matched by exact ID or case-insensitive title, then
immediately locks the vault. If multiple items share a title, `osm-cli` fails
closed and lists the matching IDs.

```sh
osm-cli totp "GitHub"
osm-cli totp <item-id> --json
```

### `ssh-pubkey`

Prints OpenSSH `authorized_keys`-formatted public key lines from the vault
(never private keys).

```sh
# All SSH public keys in the vault:
osm-cli ssh-pubkey

# One key by title or exact item ID (or JSON with SHA256 fingerprint):
osm-cli ssh-pubkey "Prod SSH Key"
osm-cli ssh-pubkey "Prod SSH Key" --json
```

### `run`

Resolves explicit `osm://<item-id-or-title>/<field>` references found in the
current process environment and/or one or more `--env-file` files, locks the
vault, injects the resolved values strictly into the spawned child process
environment, and exits with the child's exit code.

Supported `<field>` selectors:

| Field | Description |
| --- | --- |
| `password` | Item password |
| `username` | Item username |
| `url` | Item website URL |
| `notes` | Item notes body |
| `totp` | Live RFC 6238 TOTP code computed at invocation time |
| `ssh-public-key` | OpenSSH public key line (never private key) |
| `field:<name>` | Exact custom field value by `<name>` |

Every entry inside `--env-file` **must** use an `osm://` reference (blank lines,
`#` comments, optional `export ` prefixes, and matching single/double quotes
are supported). Literal plaintext secrets in `--env-file` are rejected with exit
code `2` without echoing their values. If no `osm://` references are present in
either the environment or `--env-file`, `osm-cli run` executes the child command
directly without unlocking the vault.

```sh
# Inject directly from environment references:
DB_PASSWORD="osm://Prod Database/password" \
API_TOKEN="osm://GitHub/field:API Token" \
osm-cli run -- ./deploy.sh --env prod

# Or keep safe, committable reference-only env files (zero plaintext secrets):
cat > .env.osm <<'EOF'
DB_USER=osm://Prod Database/username
DB_PASS=osm://Prod Database/password
EOF

osm-cli run --env-file .env.osm -- ./migrate.sh
```

### `completions`

Emits static, zero-dependency shell completion scripts for `bash`, `zsh`, or
`fish` (subcommands and flags only — never dynamic vault or secret completion).

```sh
# Bash
osm-cli completions bash > "${XDG_DATA_HOME:-$HOME/.local/share}/bash-completion/completions/osm-cli"

# Zsh
osm-cli completions zsh > "${fpath[1]}/_osm-cli"

# Fish
osm-cli completions fish > ~/.config/fish/completions/osm-cli.fish
```

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success (or backup verified intact / child exited `0`) |
| `1` | Verification, authentication, lookup, conflict, or vault error |
| `2` | CLI usage error, plaintext `--env-file` value, or forbidden secret-in-argv flag |
| `N` | For `osm-cli run`, the spawned child command's exit code is propagated directly |
