#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Read-only CLI implementation for Open Secret Manager (`osm-cli`).
//!
//! Security invariants:
//! - Never accepts vault passwords or recovery keys via command-line arguments.
//! - Reads secrets strictly from a hidden TTY prompt or `--password-stdin` /
//!   `--recovery-key-stdin` into `Zeroizing<String>` with bounded input size.
//! - Locks every unlocked vault immediately on scope exit via an RAII guard.
//! - Never prints vault passwords, TOTP seeds, notes, card numbers, custom
//!   fields, or SSH private keys in stdout, stderr, or error messages.

use std::collections::{BTreeMap, HashMap};
use std::env;
use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use osm_vault_core::{
    BackupVerification, Error as VaultError, Item, ItemKind, ItemSummary, RecoveryKey, Vault,
    VaultSshKey, VAULT_FILE_NAME,
};
use serde::Serialize;
use zeroize::{Zeroize, Zeroizing};

/// Upper bound on bytes read for a single password or recovery key line.
const MAX_SECRET_LINE_BYTES: u64 = 4096;

/// Upper bound on bytes read for a single `--env-file` passed to `osm-cli run`.
const MAX_ENV_FILE_BYTES: u64 = 1024 * 1024;

/// Maximum number of `--env-file` flags accepted by `osm-cli run`.
const MAX_ENV_FILES: usize = 16;

/// Maximum number of `osm://` environment references resolved in a single `run`.
const MAX_ENV_REFS: usize = 256;

/// Prefix marking a vault reference inside an environment variable or `--env-file`.
const OSM_REF_PREFIX: &str = "osm://";

/// Environment variable overriding the default vault path when `--vault` is omitted.
pub const VAULT_PATH_ENV: &str = "OSM_VAULT_PATH";

/// Process exit codes returned by `osm-cli`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitCode {
    Ok = 0,
    Failure = 1,
    Usage = 2,
}

#[derive(Debug)]
pub struct CliError {
    pub code: ExitCode,
    pub message: String,
}

impl CliError {
    fn usage(message: impl Into<String>) -> Self {
        Self {
            code: ExitCode::Usage,
            message: message.into(),
        }
    }

    fn failure(message: impl Into<String>) -> Self {
        Self {
            code: ExitCode::Failure,
            message: message.into(),
        }
    }
}

fn format_vault_error(err: &VaultError) -> String {
    match err {
        VaultError::InvalidCredentials => "invalid vault password, keyfile, or recovery key".into(),
        VaultError::KeyfileRequired => {
            "vault requires its local keyfile to unlock; pass --keyfile <path>".into()
        }
        VaultError::InvalidKeyfile(msg) => format!("invalid keyfile: {msg}"),
        VaultError::InvalidRecoveryKey => "invalid recovery key format".into(),
        VaultError::Locked => "vault is locked".into(),
        VaultError::NotFound => "item not found".into(),
        VaultError::Unresolved => {
            "item has an unresolved conflict; resolve it in the Desktop app first".into()
        }
        VaultError::InvalidBackup(msg) => format!("backup verification failed: {msg}"),
        VaultError::InvalidItem(msg) => format!("invalid item: {msg}"),
        VaultError::InvalidSignature => "cryptographic signature verification failed".into(),
        VaultError::UnsupportedVersion(v) => format!("unsupported vault format version {v}"),
        VaultError::RecoveryNotEnabled => "recovery is not enabled on this vault".into(),
        VaultError::Crypto => "cryptographic verification failed".into(),
        VaultError::Io(io_err) => format!("I/O error: {}", io_err.kind()),
        _ => "vault operation failed".into(),
    }
}

/// Ensures an opened `Vault` is always locked when dropped.
struct LockedOnDrop(Vault);

impl Drop for LockedOnDrop {
    fn drop(&mut self) {
        self.0.lock();
    }
}

/// Signal-immune Unix watchdog process that restores TTY echo if `osm-cli`
/// terminates abruptly (e.g. `SIGINT`/Ctrl+C, `SIGTERM`, `SIGHUP`, `SIGKILL`)
/// before [`EchoGuard::drop`] can run. No secret bytes ever pass through this
/// process: it only waits for `"ok\n"` (normal disarm) or EOF (abrupt exit).
#[cfg(unix)]
struct EchoWatchdog {
    child: std::process::Child,
}

#[cfg(unix)]
impl EchoWatchdog {
    const SCRIPT: &'static str = "\
trap '' INT TERM HUP QUIT TTOU
have_fd3=0
if ( : <\"$3\" ) 2>/dev/null; then
  exec 3<\"$3\"
  have_fd3=1
fi
printf 'r\\n'
IFS= read -r done_flag
if [ \"$done_flag\" != \"ok\" ]; then
  if [ \"$have_fd3\" = \"1\" ]; then
    \"$1\" \"$2\" <&3 2>/dev/null || \"$1\" echo <&3 2>/dev/null
  else
    \"$1\" \"$2\" <\"$3\" 2>/dev/null || \"$1\" echo <\"$3\" 2>/dev/null
  fi
fi
";

    fn spawn(stty_path: &Path, restore_mode: &str, tty_path: &Path) -> Option<Self> {
        let sh_path = Path::new("/bin/sh");
        if !sh_path.is_file() {
            return None;
        }
        let mut child = std::process::Command::new(sh_path)
            .arg("-c")
            .arg(Self::SCRIPT)
            .arg("osm-cli-tty-guard")
            .arg(stty_path)
            .arg(restore_mode)
            .arg(tty_path)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .ok()?;

        // Wait until the watchdog has installed `trap '' INT TERM HUP QUIT TTOU`
        // and opened the controlling terminal before we disable echo.
        let ready = if let Some(mut stdout) = child.stdout.take() {
            let mut marker = [0u8; 2];
            stdout.read_exact(&mut marker).is_ok() && marker == *b"r\n"
        } else {
            false
        };
        if !ready {
            drop(child.stdin.take());
            let _ = child.wait();
            return None;
        }
        Some(Self { child })
    }

    /// Tells the watchdog that [`EchoGuard`] restored echo normally and reaps it.
    fn disarm(mut self) {
        if let Some(mut stdin) = self.child.stdin.take() {
            let _ = stdin.write_all(b"ok\n");
            let _ = stdin.flush();
        }
        let _ = self.child.wait();
    }
}

/// Restores terminal echo on drop (and via [`EchoWatchdog`] on `SIGINT`,
/// `SIGTERM`, `SIGHUP`, `SIGQUIT`, or crash) when prompting interactively on Unix.
#[cfg(unix)]
struct EchoGuard {
    stty_path: &'static Path,
    saved_mode: Option<String>,
    watchdog: Option<EchoWatchdog>,
    active: bool,
}

#[cfg(unix)]
impl EchoGuard {
    fn find_stty() -> Result<&'static Path, CliError> {
        for candidate in ["/bin/stty", "/usr/bin/stty"] {
            let path = Path::new(candidate);
            if path.is_file() {
                return Ok(path);
            }
        }
        Err(CliError::failure(
            "could not find /bin/stty or /usr/bin/stty to disable terminal echo; pass --password-stdin or --recovery-key-stdin instead",
        ))
    }

    fn save_mode(stty_path: &Path) -> Option<String> {
        let output = std::process::Command::new(stty_path)
            .arg("-g")
            .stdin(std::process::Stdio::inherit())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let mode = String::from_utf8(output.stdout).ok()?.trim().to_owned();
        if mode.is_empty() || mode.starts_with('-') || mode.contains('\0') {
            return None;
        }
        Some(mode)
    }

    fn disable() -> Result<Self, CliError> {
        let stty_path = Self::find_stty()?;
        let saved_mode = Self::save_mode(stty_path);
        let restore_arg = saved_mode.as_deref().unwrap_or("echo");
        let watchdog = EchoWatchdog::spawn(stty_path, restore_arg, Path::new("/dev/tty"));

        let status = std::process::Command::new(stty_path)
            .arg("-echo")
            .stdin(std::process::Stdio::inherit())
            .status();
        let ok = status.is_ok_and(|s| s.success());
        if !ok {
            if let Some(watchdog) = watchdog {
                watchdog.disarm();
            }
            return Err(CliError::failure(
                "could not disable terminal echo; pass --password-stdin or --recovery-key-stdin instead",
            ));
        }
        Ok(Self {
            stty_path,
            saved_mode,
            watchdog,
            active: true,
        })
    }
}

#[cfg(unix)]
impl Drop for EchoGuard {
    fn drop(&mut self) {
        if self.active {
            let restore_arg = self.saved_mode.as_deref().unwrap_or("echo");
            let restored = std::process::Command::new(self.stty_path)
                .arg(restore_arg)
                .stdin(std::process::Stdio::inherit())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok_and(|s| s.success());
            if !restored && restore_arg != "echo" {
                let _ = std::process::Command::new(self.stty_path)
                    .arg("echo")
                    .stdin(std::process::Stdio::inherit())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status();
            }
        }
        if let Some(watchdog) = self.watchdog.take() {
            watchdog.disarm();
        }
    }
}

fn read_bounded_line(reader: &mut dyn Read) -> Result<Zeroizing<String>, CliError> {
    let mut limited = reader.take(MAX_SECRET_LINE_BYTES + 1);
    // Pre-allocate full capacity so `buf.push` never reallocates and frees
    // unzeroized prefixes of the password or recovery key.
    let mut buf = Zeroizing::new(Vec::with_capacity(MAX_SECRET_LINE_BYTES as usize));
    let mut byte = Zeroizing::new([0u8; 1]);
    loop {
        match limited.read(&mut *byte) {
            Ok(0) => break,
            Ok(_) => {
                if buf.len() as u64 >= MAX_SECRET_LINE_BYTES {
                    return Err(CliError::usage(
                        "secret input exceeds maximum allowed length",
                    ));
                }
                if byte[0] == b'\n' {
                    break;
                }
                buf.push(byte[0]);
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(CliError::failure(format!(
                    "failed to read input: {}",
                    err.kind()
                )))
            }
        }
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    let text = String::from_utf8(std::mem::take(&mut *buf)).map_err(|err| {
        let mut bytes = err.into_bytes();
        bytes.zeroize();
        CliError::usage("secret input must be valid UTF-8")
    })?;
    let secret = Zeroizing::new(text);
    if secret.trim().is_empty() {
        return Err(CliError::usage("secret input cannot be empty"));
    }
    Ok(secret)
}

fn read_secret(
    prompt: &str,
    from_stdin: bool,
    stdin_flag: &str,
) -> Result<Zeroizing<String>, CliError> {
    if from_stdin {
        let mut stdin = io::stdin().lock();
        return read_bounded_line(&mut stdin);
    }

    if !io::stdin().is_terminal() {
        return Err(CliError::usage(format!(
            "stdin is not an interactive terminal; pass {stdin_flag} to read from stdin"
        )));
    }

    #[cfg(unix)]
    {
        let mut stderr = io::stderr().lock();
        let _ = write!(stderr, "{prompt}");
        let _ = stderr.flush();
        let _guard = EchoGuard::disable()?;
        let mut stdin = io::stdin().lock();
        let result = read_bounded_line(&mut stdin);
        drop(_guard);
        let _ = writeln!(stderr);
        result
    }

    #[cfg(not(unix))]
    {
        let _ = prompt;
        Err(CliError::usage(format!(
            "hidden TTY prompts are unavailable on this platform; pass {stdin_flag} instead"
        )))
    }
}

fn check_no_secret_in_argv(args: &[String]) -> Result<(), CliError> {
    for arg in args {
        if arg == "--" {
            break;
        }
        let flag = arg.split('=').next().unwrap_or(arg.as_str());
        let attached_short_secret =
            (flag.starts_with("-p") || flag.starts_with("-k")) && !flag.starts_with("--");
        if attached_short_secret
            || matches!(
                flag,
                "--password" | "--passphrase" | "--recovery-key" | "--secret"
            )
        {
            return Err(CliError::usage(
                "passwords and recovery keys are never accepted as command-line arguments (visible in process listings and shell history); use an interactive TTY prompt or --password-stdin / --recovery-key-stdin",
            ));
        }
    }
    Ok(())
}

fn require_flag_value<'a>(
    args: &'a [String],
    idx: &mut usize,
    flag: &str,
) -> Result<&'a str, CliError> {
    let next = args
        .get(*idx + 1)
        .ok_or_else(|| CliError::usage(format!("{flag} requires a value")))?;
    if next.is_empty() || next.starts_with('-') {
        return Err(CliError::usage(format!("{flag} requires a non-flag value")));
    }
    *idx += 1;
    Ok(next.as_str())
}

fn resolve_vault_path(explicit: Option<PathBuf>) -> Result<PathBuf, CliError> {
    let candidate = if let Some(path) = explicit {
        path
    } else if let Ok(from_env) = env::var(VAULT_PATH_ENV) {
        if from_env.trim().is_empty() {
            return Err(CliError::usage(format!("{VAULT_PATH_ENV} is empty")));
        }
        PathBuf::from(from_env)
    } else {
        default_desktop_vault_path().ok_or_else(|| {
            CliError::usage(format!(
                "could not determine default vault path; pass --vault <path> or set {VAULT_PATH_ENV}"
            ))
        })?
    };

    if candidate.is_dir() {
        Ok(candidate.join(VAULT_FILE_NAME))
    } else {
        Ok(candidate)
    }
}

fn default_desktop_vault_path() -> Option<PathBuf> {
    const APP_DIR: &str = "OpenSecretManager";
    #[cfg(target_os = "macos")]
    {
        let home = env::var_os("HOME")?;
        Some(
            PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join(APP_DIR)
                .join(VAULT_FILE_NAME),
        )
    }
    #[cfg(target_os = "linux")]
    {
        if let Some(xdg) = env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
            return Some(PathBuf::from(xdg).join(APP_DIR).join(VAULT_FILE_NAME));
        }
        let home = env::var_os("HOME")?;
        Some(
            PathBuf::from(home)
                .join(".local")
                .join("share")
                .join(APP_DIR)
                .join(VAULT_FILE_NAME),
        )
    }
    #[cfg(target_os = "windows")]
    {
        let appdata = env::var_os("APPDATA")?;
        Some(PathBuf::from(appdata).join(APP_DIR).join(VAULT_FILE_NAME))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        None
    }
}

fn open_and_unlock_vault(
    vault_path: &Path,
    password_stdin: bool,
    keyfile_path: Option<&Path>,
) -> Result<LockedOnDrop, CliError> {
    if !vault_path.exists() {
        return Err(CliError::failure(format!(
            "vault file not found: {}",
            vault_path.display()
        )));
    }
    let mut vault =
        Vault::open(vault_path).map_err(|e| CliError::failure(format_vault_error(&e)))?;
    match (vault.keyfile_required(), keyfile_path) {
        (true, None) => {
            return Err(CliError::failure(
                "vault requires its local keyfile to unlock; pass --keyfile <path>",
            ));
        }
        (false, Some(_)) => {
            return Err(CliError::failure(
                "vault does not use local keyfile 2FA; omit --keyfile",
            ));
        }
        _ => {}
    }
    let password = read_secret("Vault password: ", password_stdin, "--password-stdin")?;
    match keyfile_path {
        Some(path) => vault
            .unlock_with_keyfile(password.as_str(), path)
            .map_err(|e| CliError::failure(format_vault_error(&e)))?,
        None => vault
            .unlock(password.as_str())
            .map_err(|e| CliError::failure(format_vault_error(&e)))?,
    }
    drop(password);
    Ok(LockedOnDrop(vault))
}

fn hex_prefix(bytes: &[u8], count: usize) -> String {
    bytes
        .iter()
        .take(count)
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn kind_name(kind: ItemKind) -> &'static str {
    match kind {
        ItemKind::Login => "login",
        ItemKind::SecureNote => "secure_note",
        ItemKind::Card => "card",
        ItemKind::Identity => "identity",
    }
}

fn parse_kind(raw: &str) -> Result<ItemKind, CliError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "login" => Ok(ItemKind::Login),
        "secure_note" | "note" => Ok(ItemKind::SecureNote),
        "card" => Ok(ItemKind::Card),
        "identity" => Ok(ItemKind::Identity),
        _ => Err(CliError::usage(format!(
            "unknown item kind `{raw}` (expected login, card, identity, or secure_note)"
        ))),
    }
}

fn unix_now() -> Result<u64, CliError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| CliError::failure("system clock is before UNIX epoch"))
}

fn print_root_usage(out: &mut dyn Write) {
    let _ = writeln!(
        out,
        "osm-cli — read-only command-line utility and secret-env runner for Open Secret Manager\n\n\
         Usage:\n  \
           osm-cli verify-backup <file.osmbackup> [--recovery-key-stdin | --vault <path> [--keyfile <path>] [--password-stdin]] [--json]\n  \
           osm-cli list [--vault <path>] [--keyfile <path>] [--password-stdin] [--tag <tag>] [--kind <login|card|identity|secure_note>] [--json]\n  \
           osm-cli totp <item-id-or-title> [--vault <path>] [--keyfile <path>] [--password-stdin] [--json]\n  \
           osm-cli ssh-pubkey [item-id-or-title] [--vault <path>] [--keyfile <path>] [--password-stdin] [--json]\n  \
           osm-cli run [--vault <path>] [--keyfile <path>] [--password-stdin] [--env-file <path>]... -- <command> [args...]\n  \
           osm-cli completions <bash|zsh|fish>\n\n\
         Security:\n  \
           Vault passwords and recovery keys are never accepted on the command line.\n  \
           Provide them at the hidden TTY prompt or via --password-stdin / --recovery-key-stdin.\n\n\
         Environment:\n  \
           {VAULT_PATH_ENV}    Default vault file or directory path when --vault is omitted."
    );
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct VerifyBackupOutput {
    verified: bool,
    format_version: u32,
    vault_id_prefix: String,
    items: usize,
    revisions: usize,
    held: usize,
    attachments: usize,
}

fn cmd_verify_backup(args: &[String], out: &mut dyn Write) -> Result<(), CliError> {
    check_no_secret_in_argv(args)?;
    let mut backup_path: Option<PathBuf> = None;
    let mut recovery_key_stdin = false;
    let mut vault_path: Option<PathBuf> = None;
    let mut keyfile_path: Option<PathBuf> = None;
    let mut password_stdin = false;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                let _ = writeln!(
                    out,
                    "Usage: osm-cli verify-backup <file.osmbackup> [--recovery-key-stdin | --vault <path> [--keyfile <path>] [--password-stdin]] [--json]"
                );
                return Ok(());
            }
            "--recovery-key-stdin" => recovery_key_stdin = true,
            "--password-stdin" => password_stdin = true,
            "--vault" => {
                if vault_path.is_some() {
                    return Err(CliError::usage("--vault may only be specified once"));
                }
                vault_path = Some(PathBuf::from(require_flag_value(args, &mut i, "--vault")?));
            }
            "--keyfile" => {
                if keyfile_path.is_some() {
                    return Err(CliError::usage("--keyfile may only be specified once"));
                }
                keyfile_path = Some(PathBuf::from(require_flag_value(
                    args,
                    &mut i,
                    "--keyfile",
                )?));
            }
            "--json" => as_json = true,
            flag if flag.starts_with('-') => {
                return Err(CliError::usage(format!("unknown flag: {flag}")));
            }
            positional => {
                if backup_path.is_some() {
                    return Err(CliError::usage("expected a single backup file path"));
                }
                backup_path = Some(PathBuf::from(positional));
            }
        }
        i += 1;
    }

    let backup_path = backup_path
        .ok_or_else(|| CliError::usage("verify-backup requires a <file.osmbackup> path"))?;
    if !backup_path.is_file() {
        return Err(CliError::failure(format!(
            "backup file not found: {}",
            backup_path.display()
        )));
    }
    if recovery_key_stdin && (vault_path.is_some() || password_stdin || keyfile_path.is_some()) {
        return Err(CliError::usage(
            "cannot combine --recovery-key-stdin with --vault, --keyfile, or --password-stdin",
        ));
    }

    let verified: BackupVerification =
        if vault_path.is_some() || password_stdin || keyfile_path.is_some() {
            let resolved = resolve_vault_path(vault_path)?;
            let unlocked =
                open_and_unlock_vault(&resolved, password_stdin, keyfile_path.as_deref())?;
            unlocked
                .0
                .verify_backup_with_vault(&backup_path)
                .map_err(|e| CliError::failure(format_vault_error(&e)))?
        } else {
            let raw_key = read_secret(
                "Recovery key (OSM-RK1-...): ",
                recovery_key_stdin,
                "--recovery-key-stdin",
            )?;
            let recovery = RecoveryKey::parse(raw_key.trim())
                .map_err(|e| CliError::failure(format_vault_error(&e)))?;
            drop(raw_key);
            Vault::verify_backup_file(&backup_path, &recovery)
                .map_err(|e| CliError::failure(format_vault_error(&e)))?
        };

    let summary = VerifyBackupOutput {
        verified: true,
        format_version: verified.format_version,
        vault_id_prefix: hex_prefix(&verified.vault_id, 8),
        items: verified.check.items,
        revisions: verified.check.revisions,
        held: verified.check.held,
        attachments: verified.check.attachments,
    };

    if as_json {
        let rendered = serde_json::to_string_pretty(&summary)
            .map_err(|_| CliError::failure("failed to serialize JSON output"))?;
        let _ = writeln!(out, "{rendered}");
    } else {
        let _ = writeln!(
            out,
            "OK  format=v{}  vault={}  items={}  revisions={}  held={}  attachments={}",
            summary.format_version,
            summary.vault_id_prefix,
            summary.items,
            summary.revisions,
            summary.held,
            summary.attachments
        );
    }
    Ok(())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ListItemOutput {
    id: String,
    kind: &'static str,
    title: String,
    username: String,
    url: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    extra_urls: Vec<String>,
    favorite: bool,
    tags: Vec<String>,
    has_totp: bool,
    has_ssh_key: bool,
    passkeys: usize,
    attachments: usize,
    conflict: bool,
}

impl From<&ItemSummary> for ListItemOutput {
    fn from(item: &ItemSummary) -> Self {
        Self {
            id: item.id.clone(),
            kind: kind_name(item.kind),
            title: item.title.clone(),
            username: item.username.clone(),
            url: item.url.clone(),
            extra_urls: item.extra_urls.clone(),
            favorite: item.favorite,
            tags: item.tags.clone(),
            has_totp: item.has_totp,
            has_ssh_key: item.has_ssh_key,
            passkeys: item.passkeys,
            attachments: item.attachments,
            conflict: item.conflict,
        }
    }
}

fn cmd_list(args: &[String], out: &mut dyn Write) -> Result<(), CliError> {
    check_no_secret_in_argv(args)?;
    let mut vault_path: Option<PathBuf> = None;
    let mut keyfile_path: Option<PathBuf> = None;
    let mut password_stdin = false;
    let mut tag_filters: Vec<String> = Vec::new();
    let mut kind_filter: Option<ItemKind> = None;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                let _ = writeln!(
                    out,
                    "Usage: osm-cli list [--vault <path>] [--keyfile <path>] [--password-stdin] [--tag <tag>] [--kind <login|card|identity|secure_note>] [--json]"
                );
                return Ok(());
            }
            "--vault" => {
                if vault_path.is_some() {
                    return Err(CliError::usage("--vault may only be specified once"));
                }
                vault_path = Some(PathBuf::from(require_flag_value(args, &mut i, "--vault")?));
            }
            "--keyfile" => {
                if keyfile_path.is_some() {
                    return Err(CliError::usage("--keyfile may only be specified once"));
                }
                keyfile_path = Some(PathBuf::from(require_flag_value(
                    args,
                    &mut i,
                    "--keyfile",
                )?));
            }
            "--password-stdin" => password_stdin = true,
            "--tag" => tag_filters.push(require_flag_value(args, &mut i, "--tag")?.to_lowercase()),
            "--kind" => {
                if kind_filter.is_some() {
                    return Err(CliError::usage("--kind may only be specified once"));
                }
                kind_filter = Some(parse_kind(require_flag_value(args, &mut i, "--kind")?)?);
            }
            "--json" => as_json = true,
            other => return Err(CliError::usage(format!("unexpected argument: {other}"))),
        }
        i += 1;
    }

    let resolved = resolve_vault_path(vault_path)?;
    let unlocked = open_and_unlock_vault(&resolved, password_stdin, keyfile_path.as_deref())?;
    let mut entries = unlocked
        .0
        .list()
        .map_err(|e| CliError::failure(format_vault_error(&e)))?;
    drop(unlocked);

    entries.retain(|entry| {
        if let Some(kind) = kind_filter {
            if entry.kind != kind {
                return false;
            }
        }
        for wanted in &tag_filters {
            if !entry.tags.iter().any(|t| t.to_lowercase() == *wanted) {
                return false;
            }
        }
        true
    });

    if as_json {
        let payload: Vec<ListItemOutput> = entries.iter().map(ListItemOutput::from).collect();
        let rendered = serde_json::to_string_pretty(&payload)
            .map_err(|_| CliError::failure("failed to serialize JSON output"))?;
        let _ = writeln!(out, "{rendered}");
    } else {
        for entry in &entries {
            let mut flags = Vec::new();
            if entry.favorite {
                flags.push("fav");
            }
            if entry.has_totp {
                flags.push("totp");
            }
            if entry.has_ssh_key {
                flags.push("ssh");
            }
            if entry.passkeys > 0 {
                flags.push("passkey");
            }
            if entry.attachments > 0 {
                flags.push("files");
            }
            let tags_col = if entry.tags.is_empty() {
                "-".to_owned()
            } else {
                entry.tags.join(",")
            };
            let user_col = if entry.username.is_empty() {
                "-"
            } else {
                entry.username.as_str()
            };
            let urls: Vec<&str> = entry.all_urls().collect();
            let url_col = if urls.is_empty() {
                "-".to_owned()
            } else {
                urls.join(",")
            };
            let flags_col = if flags.is_empty() {
                "-".to_owned()
            } else {
                flags.join(",")
            };
            let _ = writeln!(
                out,
                "{}\t{}\t{}\t{}\t{}\t{}\t{}",
                entry.id,
                kind_name(entry.kind),
                entry.title,
                user_col,
                url_col,
                tags_col,
                flags_col
            );
        }
    }
    Ok(())
}

fn resolve_item_summary<'a>(
    entries: &'a [ItemSummary],
    selector: &str,
) -> Result<&'a ItemSummary, CliError> {
    if let Some(exact_id) = entries.iter().find(|e| e.id == selector) {
        return Ok(exact_id);
    }
    let needle = selector.trim().to_lowercase();
    let matches: Vec<&ItemSummary> = entries
        .iter()
        .filter(|e| e.title.trim().to_lowercase() == needle)
        .collect();
    match matches.as_slice() {
        [] => Err(CliError::failure(format!("no item matching `{selector}`"))),
        [single] => Ok(single),
        many => {
            let list = many
                .iter()
                .map(|e| format!("  {}  {}", e.id, e.title))
                .collect::<Vec<_>>()
                .join("\n");
            Err(CliError::failure(format!(
                "multiple items match `{selector}`; specify an exact item ID:\n{list}"
            )))
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TotpOutput {
    item_id: String,
    title: String,
    code: String,
    remaining_seconds: u64,
    period: u64,
}

fn cmd_totp(args: &[String], out: &mut dyn Write) -> Result<(), CliError> {
    check_no_secret_in_argv(args)?;
    let mut selector: Option<String> = None;
    let mut vault_path: Option<PathBuf> = None;
    let mut keyfile_path: Option<PathBuf> = None;
    let mut password_stdin = false;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                let _ = writeln!(
                    out,
                    "Usage: osm-cli totp <item-id-or-title> [--vault <path>] [--keyfile <path>] [--password-stdin] [--json]"
                );
                return Ok(());
            }
            "--vault" => {
                if vault_path.is_some() {
                    return Err(CliError::usage("--vault may only be specified once"));
                }
                vault_path = Some(PathBuf::from(require_flag_value(args, &mut i, "--vault")?));
            }
            "--keyfile" => {
                if keyfile_path.is_some() {
                    return Err(CliError::usage("--keyfile may only be specified once"));
                }
                keyfile_path = Some(PathBuf::from(require_flag_value(
                    args,
                    &mut i,
                    "--keyfile",
                )?));
            }
            "--password-stdin" => password_stdin = true,
            "--json" => as_json = true,
            flag if flag.starts_with('-') => {
                return Err(CliError::usage(format!("unknown flag: {flag}")));
            }
            positional => {
                if selector.is_some() {
                    return Err(CliError::usage("expected a single item ID or title"));
                }
                selector = Some(positional.to_owned());
            }
        }
        i += 1;
    }

    let selector =
        selector.ok_or_else(|| CliError::usage("totp requires an <item-id-or-title> argument"))?;
    let resolved = resolve_vault_path(vault_path)?;
    let unlocked = open_and_unlock_vault(&resolved, password_stdin, keyfile_path.as_deref())?;
    let entries = unlocked
        .0
        .list()
        .map_err(|e| CliError::failure(format_vault_error(&e)))?;
    let matched = resolve_item_summary(&entries, &selector)?;
    let item_id = matched.id.clone();
    let title = matched.title.clone();
    let now = unix_now()?;
    let totp = unlocked
        .0
        .item_totp_with_ttl(&item_id, now)
        .map_err(|e| CliError::failure(format_vault_error(&e)))?;
    drop(unlocked);

    if as_json {
        let payload = TotpOutput {
            item_id,
            title,
            code: totp.code.clone(),
            remaining_seconds: totp.remaining_seconds,
            period: totp.period,
        };
        let rendered = serde_json::to_string_pretty(&payload)
            .map_err(|_| CliError::failure("failed to serialize JSON output"))?;
        let _ = writeln!(out, "{rendered}");
    } else {
        let _ = writeln!(
            out,
            "{}  ({}s remaining / {}s period)",
            totp.code, totp.remaining_seconds, totp.period
        );
    }
    Ok(())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SshPubkeyOutput {
    item_id: String,
    title: String,
    key_type: String,
    fingerprint: String,
    comment: String,
    public_key: String,
}

impl From<&VaultSshKey> for SshPubkeyOutput {
    fn from(k: &VaultSshKey) -> Self {
        Self {
            item_id: k.item_id.clone(),
            title: k.title.clone(),
            key_type: k.summary.key_type.clone(),
            fingerprint: k.summary.fingerprint.clone(),
            comment: k.summary.comment.clone(),
            public_key: k.summary.public_key.clone(),
        }
    }
}

fn cmd_ssh_pubkey(args: &[String], out: &mut dyn Write) -> Result<(), CliError> {
    check_no_secret_in_argv(args)?;
    let mut selector: Option<String> = None;
    let mut vault_path: Option<PathBuf> = None;
    let mut keyfile_path: Option<PathBuf> = None;
    let mut password_stdin = false;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                let _ = writeln!(
                    out,
                    "Usage: osm-cli ssh-pubkey [item-id-or-title] [--vault <path>] [--keyfile <path>] [--password-stdin] [--json]"
                );
                return Ok(());
            }
            "--vault" => {
                if vault_path.is_some() {
                    return Err(CliError::usage("--vault may only be specified once"));
                }
                vault_path = Some(PathBuf::from(require_flag_value(args, &mut i, "--vault")?));
            }
            "--keyfile" => {
                if keyfile_path.is_some() {
                    return Err(CliError::usage("--keyfile may only be specified once"));
                }
                keyfile_path = Some(PathBuf::from(require_flag_value(
                    args,
                    &mut i,
                    "--keyfile",
                )?));
            }
            "--password-stdin" => password_stdin = true,
            "--json" => as_json = true,
            flag if flag.starts_with('-') => {
                return Err(CliError::usage(format!("unknown flag: {flag}")));
            }
            positional => {
                if selector.is_some() {
                    return Err(CliError::usage("expected at most one item ID or title"));
                }
                selector = Some(positional.to_owned());
            }
        }
        i += 1;
    }

    let resolved = resolve_vault_path(vault_path)?;
    let unlocked = open_and_unlock_vault(&resolved, password_stdin, keyfile_path.as_deref())?;
    let keys = unlocked
        .0
        .list_ssh_keys()
        .map_err(|e| CliError::failure(format_vault_error(&e)))?;
    drop(unlocked);

    let selected: Vec<&VaultSshKey> = if let Some(ref query) = selector {
        if let Some(exact_id) = keys.iter().find(|k| k.item_id == *query) {
            vec![exact_id]
        } else {
            let needle = query.trim().to_lowercase();
            let matches: Vec<&VaultSshKey> = keys
                .iter()
                .filter(|k| k.title.trim().to_lowercase() == needle)
                .collect();
            match matches.as_slice() {
                [] => {
                    return Err(CliError::failure(format!("no SSH key matching `{query}`")));
                }
                [single] => vec![*single],
                many => {
                    let list = many
                        .iter()
                        .map(|k| {
                            format!("  {}  {}  ({})", k.item_id, k.title, k.summary.fingerprint)
                        })
                        .collect::<Vec<_>>()
                        .join("\n");
                    return Err(CliError::failure(format!(
                        "multiple SSH keys match `{query}`; specify an exact item ID:\n{list}"
                    )));
                }
            }
        }
    } else {
        keys.iter().collect()
    };

    if as_json {
        let payload: Vec<SshPubkeyOutput> =
            selected.iter().map(|k| SshPubkeyOutput::from(*k)).collect();
        let rendered = serde_json::to_string_pretty(&payload)
            .map_err(|_| CliError::failure("failed to serialize JSON output"))?;
        let _ = writeln!(out, "{rendered}");
    } else {
        for key in selected {
            let _ = writeln!(out, "{}", key.summary.public_key);
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum OsmField {
    Password,
    Username,
    Url,
    Notes,
    Totp,
    SshPublicKey,
    Custom(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OsmReference {
    selector: String,
    field: OsmField,
}

fn parse_osm_reference(env_key: &str, raw: &str) -> Result<OsmReference, CliError> {
    let body = raw.strip_prefix(OSM_REF_PREFIX).ok_or_else(|| {
        CliError::usage(format!(
            "environment variable `{env_key}` must start with `{OSM_REF_PREFIX}`"
        ))
    })?;
    let (selector, field_raw) = body.split_once('/').ok_or_else(|| {
        CliError::usage(format!(
            "invalid reference for `{env_key}` (expected `osm://<item-id-or-title>/<field>`)"
        ))
    })?;
    let selector = selector.trim();
    if selector.is_empty() || selector.contains('\0') {
        return Err(CliError::usage(format!(
            "invalid item selector in reference for `{env_key}`"
        )));
    }
    let field = match field_raw {
        "password" => OsmField::Password,
        "username" => OsmField::Username,
        "url" => OsmField::Url,
        "notes" => OsmField::Notes,
        "totp" => OsmField::Totp,
        "ssh-public-key" | "ssh_public_key" => OsmField::SshPublicKey,
        other => {
            if let Some(custom) = other.strip_prefix("field:") {
                if custom.is_empty() || custom.contains('\0') {
                    return Err(CliError::usage(format!(
                        "custom field name in reference for `{env_key}` cannot be empty"
                    )));
                }
                OsmField::Custom(custom.to_owned())
            } else {
                return Err(CliError::usage(format!(
                    "unsupported field in reference for `{env_key}` (expected password, username, url, notes, totp, ssh-public-key, or field:<name>)"
                )));
            }
        }
    };
    Ok(OsmReference {
        selector: selector.to_owned(),
        field,
    })
}

fn is_valid_env_name(name: &str) -> bool {
    !name.is_empty()
        && !name.contains('=')
        && !name.contains('\0')
        && !name.chars().any(char::is_whitespace)
}

fn parse_env_file_contents(
    path: &Path,
    contents: &str,
    out: &mut BTreeMap<String, OsmReference>,
) -> Result<(), CliError> {
    for (idx, raw_line) in contents.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let stripped = line.strip_prefix("export ").map(str::trim).unwrap_or(line);
        let Some((raw_key, raw_val)) = stripped.split_once('=') else {
            return Err(CliError::usage(format!(
                "invalid line {line_no} in `{}` (expected KEY=osm://<item>/<field>)",
                path.display()
            )));
        };
        let key = raw_key.trim();
        if !is_valid_env_name(key) {
            return Err(CliError::usage(format!(
                "invalid variable name on line {line_no} of `{}`",
                path.display()
            )));
        }
        let val_trimmed = raw_val.trim();
        let unquoted = if val_trimmed.len() >= 2
            && ((val_trimmed.starts_with('"') && val_trimmed.ends_with('"'))
                || (val_trimmed.starts_with('\'') && val_trimmed.ends_with('\'')))
        {
            &val_trimmed[1..val_trimmed.len() - 1]
        } else {
            val_trimmed
        };
        if !unquoted.starts_with(OSM_REF_PREFIX) {
            // Never echo `unquoted`: the owner may have accidentally written a
            // literal secret in an env file.
            return Err(CliError::usage(format!(
                "refusing plaintext value for `{key}` on line {line_no} of `{}`: --env-file entries must use `osm://<item>/<field>` references",
                path.display()
            )));
        }
        let parsed = parse_osm_reference(key, unquoted)?;
        out.insert(key.to_owned(), parsed);
        if out.len() > MAX_ENV_REFS {
            return Err(CliError::usage(format!(
                "too many osm:// references (maximum {MAX_ENV_REFS})"
            )));
        }
    }
    Ok(())
}

fn read_bounded_env_file(path: &Path) -> Result<String, CliError> {
    let file = fs::File::open(path)
        .map_err(|err| CliError::failure(format!("cannot open env file: {}", err.kind())))?;
    let meta = file
        .metadata()
        .map_err(|err| CliError::failure(format!("cannot stat env file: {}", err.kind())))?;
    if !meta.is_file() {
        return Err(CliError::usage("env file path must be a regular file"));
    }
    if meta.len() > MAX_ENV_FILE_BYTES {
        return Err(CliError::usage("env file exceeds maximum allowed size"));
    }
    let mut raw = Vec::new();
    file.take(MAX_ENV_FILE_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|err| CliError::failure(format!("cannot read env file: {}", err.kind())))?;
    if raw.len() as u64 > MAX_ENV_FILE_BYTES {
        return Err(CliError::usage("env file exceeds maximum allowed size"));
    }
    String::from_utf8(raw).map_err(|_| CliError::usage("env file must be valid UTF-8"))
}

fn resolve_osm_references(
    vault_path: &Path,
    password_stdin: bool,
    keyfile_path: Option<&Path>,
    refs: &BTreeMap<String, OsmReference>,
) -> Result<Vec<(String, Zeroizing<String>)>, CliError> {
    let unlocked = open_and_unlock_vault(vault_path, password_stdin, keyfile_path)?;
    let entries = unlocked
        .0
        .list()
        .map_err(|e| CliError::failure(format_vault_error(&e)))?;

    let mut item_cache: HashMap<String, Item> = HashMap::new();
    let mut resolved: Vec<(String, Zeroizing<String>)> = Vec::with_capacity(refs.len());

    for (env_key, reference) in refs {
        let matched = resolve_item_summary(&entries, &reference.selector)?;
        if matched.conflict {
            return Err(CliError::failure(format!(
                "cannot inject `{env_key}`: item `{}` has an unresolved conflict; resolve it in the Desktop app first",
                matched.id
            )));
        }
        let item_id = matched.id.clone();

        let value = match &reference.field {
            OsmField::Totp => {
                let now = unix_now()?;
                let totp = unlocked.0.item_totp_with_ttl(&item_id, now).map_err(|e| {
                    CliError::failure(format!(
                        "cannot resolve TOTP for `{env_key}`: {}",
                        format_vault_error(&e)
                    ))
                })?;
                Zeroizing::new(totp.code.clone())
            }
            other => {
                if !item_cache.contains_key(&item_id) {
                    let fetched = unlocked
                        .0
                        .get(&item_id)
                        .map_err(|e| CliError::failure(format_vault_error(&e)))?;
                    if fetched.conflict {
                        return Err(CliError::failure(format!(
                            "cannot inject `{env_key}`: item `{item_id}` has an unresolved conflict; resolve it in the Desktop app first"
                        )));
                    }
                    item_cache.insert(item_id.clone(), fetched.item);
                }
                let item = &item_cache[&item_id];
                let raw = match other {
                    OsmField::Password => {
                        if item.password.is_empty() {
                            return Err(CliError::failure(format!(
                                "cannot resolve `{env_key}`: item `{item_id}` has no password"
                            )));
                        }
                        item.password.clone()
                    }
                    OsmField::Username => {
                        if item.username.is_empty() {
                            return Err(CliError::failure(format!(
                                "cannot resolve `{env_key}`: item `{item_id}` has no username"
                            )));
                        }
                        item.username.clone()
                    }
                    OsmField::Url => {
                        if item.url.is_empty() {
                            return Err(CliError::failure(format!(
                                "cannot resolve `{env_key}`: item `{item_id}` has no URL"
                            )));
                        }
                        item.url.clone()
                    }
                    OsmField::Notes => {
                        if item.notes.is_empty() {
                            return Err(CliError::failure(format!(
                                "cannot resolve `{env_key}`: item `{item_id}` has no notes"
                            )));
                        }
                        item.notes.clone()
                    }
                    OsmField::SshPublicKey => item
                        .ssh_key
                        .as_ref()
                        .map(|k| k.summary().public_key)
                        .ok_or_else(|| {
                            CliError::failure(format!(
                                "cannot resolve `{env_key}`: item `{item_id}` has no SSH key"
                            ))
                        })?,
                    OsmField::Custom(name) => match item.custom_fields.get(name) {
                        Some(val) if !val.is_empty() => val.clone(),
                        _ => {
                            return Err(CliError::failure(format!(
                                "cannot resolve `{env_key}`: item `{item_id}` has no custom field `{name}`"
                            )));
                        }
                    },
                    OsmField::Totp => unreachable!("handled above"),
                };
                Zeroizing::new(raw)
            }
        };
        resolved.push((env_key.clone(), value));
    }

    // Drop cached items and lock the vault explicitly before returning so the
    // vault is always locked before any child process spawns or runs.
    drop(item_cache);
    drop(unlocked);
    Ok(resolved)
}

fn cmd_run(args: &[String], out: &mut dyn Write) -> Result<i32, CliError> {
    let sep = args.iter().position(|arg| arg == "--");
    let (own_args, child_args) = match sep {
        Some(idx) => (&args[..idx], &args[idx + 1..]),
        None => (args, &[][..]),
    };

    check_no_secret_in_argv(own_args)?;

    let mut vault_path: Option<PathBuf> = None;
    let mut keyfile_path: Option<PathBuf> = None;
    let mut password_stdin = false;
    let mut env_files: Vec<PathBuf> = Vec::new();

    let mut i = 0;
    while i < own_args.len() {
        match own_args[i].as_str() {
            "-h" | "--help" => {
                let _ = writeln!(
                    out,
                    "Usage: osm-cli run [--vault <path>] [--keyfile <path>] [--password-stdin] [--env-file <path>]... -- <command> [args...]"
                );
                return Ok(ExitCode::Ok as i32);
            }
            "--vault" => {
                if vault_path.is_some() {
                    return Err(CliError::usage("--vault may only be specified once"));
                }
                vault_path = Some(PathBuf::from(require_flag_value(
                    own_args, &mut i, "--vault",
                )?));
            }
            "--keyfile" => {
                if keyfile_path.is_some() {
                    return Err(CliError::usage("--keyfile may only be specified once"));
                }
                keyfile_path = Some(PathBuf::from(require_flag_value(
                    own_args,
                    &mut i,
                    "--keyfile",
                )?));
            }
            "--password-stdin" => password_stdin = true,
            "--env-file" => {
                if env_files.len() >= MAX_ENV_FILES {
                    return Err(CliError::usage(format!(
                        "too many --env-file flags (maximum {MAX_ENV_FILES})"
                    )));
                }
                env_files.push(PathBuf::from(require_flag_value(
                    own_args,
                    &mut i,
                    "--env-file",
                )?));
            }
            other => {
                return Err(CliError::usage(format!(
                    "unexpected argument `{other}` before `--` (usage: osm-cli run [flags] -- <command> [args...])"
                )));
            }
        }
        i += 1;
    }

    let Some((program, program_args)) = child_args.split_first() else {
        return Err(CliError::usage(
            "run requires `-- <command> [args...]` after osm-cli options",
        ));
    };
    if program.is_empty() {
        return Err(CliError::usage("command name after `--` cannot be empty"));
    }

    // Collect `osm://` references from current environment first, then apply
    // `--env-file` overlays in order (which strictly reject plaintext values).
    let mut refs: BTreeMap<String, OsmReference> = BTreeMap::new();
    for (key, value) in env::vars() {
        if value.starts_with(OSM_REF_PREFIX) {
            let parsed = parse_osm_reference(&key, &value)?;
            refs.insert(key, parsed);
            if refs.len() > MAX_ENV_REFS {
                return Err(CliError::usage(format!(
                    "too many osm:// references (maximum {MAX_ENV_REFS})"
                )));
            }
        }
    }
    for env_file in &env_files {
        let contents = read_bounded_env_file(env_file)?;
        parse_env_file_contents(env_file, &contents, &mut refs)?;
    }

    // Resolve and immediately lock/drop the vault before spawning the child.
    let resolved: Vec<(String, Zeroizing<String>)> = if refs.is_empty() {
        Vec::new()
    } else {
        let resolved_path = resolve_vault_path(vault_path)?;
        resolve_osm_references(
            &resolved_path,
            password_stdin,
            keyfile_path.as_deref(),
            &refs,
        )?
    };

    let mut command = Command::new(program);
    command
        .args(program_args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    for (key, val) in &resolved {
        command.env(key, val.as_str());
    }

    let mut child = command.spawn().map_err(|err| {
        CliError::failure(format!("failed to execute `{program}`: {}", err.kind()))
    })?;
    drop(resolved);

    let status = child.wait().map_err(|err| {
        CliError::failure(format!("failed waiting on `{program}`: {}", err.kind()))
    })?;
    Ok(status.code().unwrap_or(ExitCode::Failure as i32))
}

const BASH_COMPLETIONS: &str = r#"_osm_cli_completions() {
    local cur prev subcmd
    COMPREPLY=()
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"

    if [[ ${COMP_CWORD} -eq 1 ]]; then
        COMPREPLY=( $(compgen -W "verify-backup list totp ssh-pubkey run completions help --help --version" -- "${cur}") )
        return 0
    fi

    subcmd="${COMP_WORDS[1]}"
    case "${prev}" in
        --vault|--keyfile|--env-file)
            COMPREPLY=( $(compgen -f -- "${cur}") )
            return 0
            ;;
        --kind)
            COMPREPLY=( $(compgen -W "login card identity secure_note" -- "${cur}") )
            return 0
            ;;
    esac

    case "${subcmd}" in
        verify-backup)
            COMPREPLY=( $(compgen -W "--recovery-key-stdin --vault --keyfile --password-stdin --json --help" -- "${cur}") )
            ;;
        list)
            COMPREPLY=( $(compgen -W "--vault --keyfile --password-stdin --tag --kind --json --help" -- "${cur}") )
            ;;
        totp|ssh-pubkey)
            COMPREPLY=( $(compgen -W "--vault --keyfile --password-stdin --json --help" -- "${cur}") )
            ;;
        run)
            COMPREPLY=( $(compgen -W "--vault --keyfile --password-stdin --env-file --help --" -- "${cur}") )
            ;;
        completions)
            COMPREPLY=( $(compgen -W "bash zsh fish --help" -- "${cur}") )
            ;;
    esac
}
complete -F _osm_cli_completions osm-cli
"#;

const ZSH_COMPLETIONS: &str = r#"#compdef osm-cli

_osm_cli() {
    local -a commands
    commands=(
        'verify-backup:Cryptographically verify a v4 or v5 .osmbackup archive'
        'list:List live vault items (metadata only)'
        'totp:Compute the current RFC 6238 one-time code for an item'
        'ssh-pubkey:Print OpenSSH public keys from the vault'
        'run:Inject osm:// secret references into a child command environment'
        'completions:Generate static shell completion scripts'
        'help:Show usage information'
    )

    _arguments -C \
        '(-h --help)'{-h,--help}'[Show usage information]' \
        '(-V --version)'{-V,--version}'[Show osm-cli version]' \
        '1:command:->cmd' \
        '*::arg:->args'

    case "$state" in
        cmd)
            _describe -t commands 'osm-cli command' commands
            ;;
        args)
            case "${words[1]}" in
                verify-backup)
                    _arguments \
                        '--recovery-key-stdin[Read recovery key from stdin]' \
                        '--vault[Vault file or directory path]:vault:_files' \
                        '--keyfile[Local keyfile path for 2FA vaults]:keyfile:_files' \
                        '--password-stdin[Read vault password from stdin]' \
                        '--json[Emit JSON output]' \
                        '(-h --help)'{-h,--help}'[Show command usage]' \
                        '1:backup file:_files -g "*.osmbackup"'
                    ;;
                list)
                    _arguments \
                        '--vault[Vault file or directory path]:vault:_files' \
                        '--keyfile[Local keyfile path for 2FA vaults]:keyfile:_files' \
                        '--password-stdin[Read vault password from stdin]' \
                        '*--tag[Filter by tag]:tag:' \
                        '--kind[Filter by item kind]:kind:(login card identity secure_note)' \
                        '--json[Emit JSON output]' \
                        '(-h --help)'{-h,--help}'[Show command usage]'
                    ;;
                totp|ssh-pubkey)
                    _arguments \
                        '--vault[Vault file or directory path]:vault:_files' \
                        '--keyfile[Local keyfile path for 2FA vaults]:keyfile:_files' \
                        '--password-stdin[Read vault password from stdin]' \
                        '--json[Emit JSON output]' \
                        '(-h --help)'{-h,--help}'[Show command usage]'
                    ;;
                run)
                    _arguments \
                        '--vault[Vault file or directory path]:vault:_files' \
                        '--keyfile[Local keyfile path for 2FA vaults]:keyfile:_files' \
                        '--password-stdin[Read vault password from stdin]' \
                        '*--env-file[Env file with osm:// references only]:env file:_files' \
                        '(-h --help)'{-h,--help}'[Show command usage]'
                    ;;
                completions)
                    _arguments \
                        '(-h --help)'{-h,--help}'[Show command usage]' \
                        '1:shell:(bash zsh fish)'
                    ;;
            esac
            ;;
    esac
}

compdef _osm_cli osm-cli
"#;

const FISH_COMPLETIONS: &str = r#"complete -c osm-cli -f
complete -c osm-cli -n '__fish_use_subcommand' -a 'verify-backup' -d 'Verify a v4 or v5 .osmbackup archive'
complete -c osm-cli -n '__fish_use_subcommand' -a 'list' -d 'List live vault items (metadata only)'
complete -c osm-cli -n '__fish_use_subcommand' -a 'totp' -d 'Generate a current RFC 6238 TOTP code'
complete -c osm-cli -n '__fish_use_subcommand' -a 'ssh-pubkey' -d 'Print OpenSSH public keys'
complete -c osm-cli -n '__fish_use_subcommand' -a 'run' -d 'Inject osm:// env references into a child command'
complete -c osm-cli -n '__fish_use_subcommand' -a 'completions' -d 'Generate static shell completion scripts'
complete -c osm-cli -n '__fish_use_subcommand' -a 'help' -d 'Show usage information'
complete -c osm-cli -n '__fish_use_subcommand' -s h -l help -d 'Show usage information'
complete -c osm-cli -n '__fish_use_subcommand' -s V -l version -d 'Show osm-cli version'

complete -c osm-cli -n '__fish_seen_subcommand_from verify-backup' -l recovery-key-stdin -d 'Read recovery key from stdin'
complete -c osm-cli -n '__fish_seen_subcommand_from verify-backup' -l vault -r -F -d 'Vault file or directory path'
complete -c osm-cli -n '__fish_seen_subcommand_from verify-backup' -l keyfile -r -F -d 'Local keyfile path for 2FA vaults'
complete -c osm-cli -n '__fish_seen_subcommand_from verify-backup' -l password-stdin -d 'Read vault password from stdin'
complete -c osm-cli -n '__fish_seen_subcommand_from verify-backup' -l json -d 'Emit JSON output'

complete -c osm-cli -n '__fish_seen_subcommand_from list' -l vault -r -F -d 'Vault file or directory path'
complete -c osm-cli -n '__fish_seen_subcommand_from list' -l keyfile -r -F -d 'Local keyfile path for 2FA vaults'
complete -c osm-cli -n '__fish_seen_subcommand_from list' -l password-stdin -d 'Read vault password from stdin'
complete -c osm-cli -n '__fish_seen_subcommand_from list' -l tag -r -d 'Filter by tag'
complete -c osm-cli -n '__fish_seen_subcommand_from list' -l kind -r -a 'login card identity secure_note' -d 'Filter by item kind'
complete -c osm-cli -n '__fish_seen_subcommand_from list' -l json -d 'Emit JSON output'

complete -c osm-cli -n '__fish_seen_subcommand_from totp ssh-pubkey' -l vault -r -F -d 'Vault file or directory path'
complete -c osm-cli -n '__fish_seen_subcommand_from totp ssh-pubkey' -l keyfile -r -F -d 'Local keyfile path for 2FA vaults'
complete -c osm-cli -n '__fish_seen_subcommand_from totp ssh-pubkey' -l password-stdin -d 'Read vault password from stdin'
complete -c osm-cli -n '__fish_seen_subcommand_from totp ssh-pubkey' -l json -d 'Emit JSON output'

complete -c osm-cli -n '__fish_seen_subcommand_from run' -l vault -r -F -d 'Vault file or directory path'
complete -c osm-cli -n '__fish_seen_subcommand_from run' -l keyfile -r -F -d 'Local keyfile path for 2FA vaults'
complete -c osm-cli -n '__fish_seen_subcommand_from run' -l password-stdin -d 'Read vault password from stdin'
complete -c osm-cli -n '__fish_seen_subcommand_from run' -l env-file -r -F -d 'Env file with osm:// references only'

complete -c osm-cli -n '__fish_seen_subcommand_from completions' -a 'bash zsh fish' -d 'Target shell'
"#;

fn cmd_completions(args: &[String], out: &mut dyn Write) -> Result<(), CliError> {
    check_no_secret_in_argv(args)?;
    let mut shell: Option<&str> = None;
    for arg in args {
        match arg.as_str() {
            "-h" | "--help" => {
                let _ = writeln!(out, "Usage: osm-cli completions <bash|zsh|fish>");
                return Ok(());
            }
            flag if flag.starts_with('-') => {
                return Err(CliError::usage(format!("unknown flag: {flag}")));
            }
            positional => {
                if shell.is_some() {
                    return Err(CliError::usage(
                        "expected a single shell name (bash, zsh, or fish)",
                    ));
                }
                shell = Some(positional);
            }
        }
    }
    let script = match shell {
        Some("bash") => BASH_COMPLETIONS,
        Some("zsh") => ZSH_COMPLETIONS,
        Some("fish") => FISH_COMPLETIONS,
        Some(other) => {
            return Err(CliError::usage(format!(
                "unsupported shell `{other}` (expected bash, zsh, or fish)"
            )));
        }
        None => {
            return Err(CliError::usage(
                "completions requires a shell name: bash, zsh, or fish",
            ));
        }
    };
    let _ = write!(out, "{script}");
    Ok(())
}

/// Dispatches CLI arguments (excluding argv[0]) and returns an OS exit status
/// code (propagating child exit codes for `osm-cli run`).
pub fn run_with_status(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    if let Err(cli_err) = check_no_secret_in_argv(args) {
        let _ = writeln!(err, "error: {}", cli_err.message);
        return cli_err.code as i32;
    }

    let Some(command) = args.first().map(String::as_str) else {
        print_root_usage(err);
        return ExitCode::Usage as i32;
    };

    let result: Result<i32, CliError> = match command {
        "-h" | "--help" | "help" => {
            print_root_usage(out);
            return ExitCode::Ok as i32;
        }
        "-V" | "--version" => {
            let _ = writeln!(out, "osm-cli {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::Ok as i32;
        }
        "verify-backup" => cmd_verify_backup(&args[1..], out).map(|()| ExitCode::Ok as i32),
        "list" => cmd_list(&args[1..], out).map(|()| ExitCode::Ok as i32),
        "totp" => cmd_totp(&args[1..], out).map(|()| ExitCode::Ok as i32),
        "ssh-pubkey" => cmd_ssh_pubkey(&args[1..], out).map(|()| ExitCode::Ok as i32),
        "run" => cmd_run(&args[1..], out),
        "completions" => cmd_completions(&args[1..], out).map(|()| ExitCode::Ok as i32),
        other => Err(CliError::usage(format!(
            "unknown subcommand `{other}` (run `osm-cli --help` for usage)"
        ))),
    };

    match result {
        Ok(code) => code,
        Err(cli_err) => {
            let _ = writeln!(err, "error: {}", cli_err.message);
            cli_err.code as i32
        }
    }
}

/// Dispatches CLI arguments (excluding argv[0]) and returns a coarse [`ExitCode`].
pub fn run(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> ExitCode {
    match run_with_status(args, out, err) {
        0 => ExitCode::Ok,
        2 => ExitCode::Usage,
        _ => ExitCode::Failure,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_secret_flags_in_argv() {
        for forbidden in [
            vec!["list", "--password", "hunter2"],
            vec!["list", "--password=hunter2"],
            vec!["list", "-p", "hunter2"],
            vec!["list", "-phunter2"],
            vec![
                "verify-backup",
                "a.osmbackup",
                "--recovery-key",
                "OSM-RK1-TEST",
            ],
            vec!["verify-backup", "a.osmbackup", "-k", "OSM-RK1-TEST"],
            vec!["verify-backup", "a.osmbackup", "-kOSM-RK1-TEST"],
        ] {
            let args: Vec<String> = forbidden.into_iter().map(String::from).collect();
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run(&args, &mut out, &mut err);
            assert_eq!(code, ExitCode::Usage);
            let err_str = String::from_utf8(err).unwrap();
            assert!(!err_str.contains("hunter2"));
            assert!(!err_str.contains("OSM-RK1-TEST"));
        }
    }

    #[test]
    fn rejects_duplicate_vault_and_kind_flags() {
        for dup in [
            vec!["list", "--vault", "a.sqlite3", "--vault", "b.sqlite3"],
            vec!["list", "--kind", "login", "--kind", "card"],
            vec![
                "totp",
                "GitHub",
                "--vault",
                "a.sqlite3",
                "--vault",
                "b.sqlite3",
            ],
            vec!["ssh-pubkey", "--vault", "a.sqlite3", "--vault", "b.sqlite3"],
            vec![
                "verify-backup",
                "a.osmbackup",
                "--vault",
                "a.sqlite3",
                "--vault",
                "b.sqlite3",
            ],
        ] {
            let args: Vec<String> = dup.into_iter().map(String::from).collect();
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run(&args, &mut out, &mut err);
            assert_eq!(code, ExitCode::Usage);
            let err_str = String::from_utf8(err).unwrap();
            assert!(
                err_str.contains("may only be specified once"),
                "unexpected error: {err_str}"
            );
        }
    }

    #[test]
    fn formats_unresolved_conflict_actionably() {
        let msg = format_vault_error(&VaultError::Unresolved);
        assert!(msg.contains("unresolved conflict"), "{msg}");
        assert!(msg.contains("Desktop app"), "{msg}");
    }

    #[test]
    fn default_desktop_vault_path_matches_desktop_app_directory() {
        if let Some(path) = default_desktop_vault_path() {
            assert_eq!(
                path.file_name().and_then(|s| s.to_str()),
                Some(VAULT_FILE_NAME)
            );
            assert_eq!(
                path.parent()
                    .and_then(|p| p.file_name())
                    .and_then(|s| s.to_str()),
                Some("OpenSecretManager")
            );
        }
    }

    #[test]
    fn read_bounded_line_trims_crlf_and_enforces_max_len() {
        let mut input: &[u8] = b"my-strong-password\r\nsecond-line\n";
        let secret = read_bounded_line(&mut input).unwrap();
        assert_eq!(secret.as_str(), "my-strong-password");
        assert_eq!(secret.capacity(), MAX_SECRET_LINE_BYTES as usize);

        // Exact max-length input succeeds without reallocating beyond the bound.
        let exact = vec![b'x'; MAX_SECRET_LINE_BYTES as usize];
        let mut exact_slice = exact.as_slice();
        let exact_secret = read_bounded_line(&mut exact_slice).unwrap();
        assert_eq!(exact_secret.len(), MAX_SECRET_LINE_BYTES as usize);
        assert_eq!(exact_secret.capacity(), MAX_SECRET_LINE_BYTES as usize);

        let huge = vec![b'a'; (MAX_SECRET_LINE_BYTES + 10) as usize];
        let mut slice = huge.as_slice();
        let err = read_bounded_line(&mut slice).unwrap_err();
        assert_eq!(err.code, ExitCode::Usage);

        // Invalid UTF-8 is rejected (zeroizing the raw secret bytes on error).
        let mut bad_utf8: &[u8] = &[b'p', b'w', 0xff, 0xfe, b'\n'];
        let err = read_bounded_line(&mut bad_utf8).unwrap_err();
        assert_eq!(err.code, ExitCode::Usage);
    }

    #[cfg(unix)]
    #[test]
    fn echo_watchdog_restores_on_unclean_eof_and_skips_on_normal_disarm() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("restored.log");
        let fake_stty = dir.path().join("fake-stty");
        std::fs::write(
            &fake_stty,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$1\" >> '{}'\n",
                log_path.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake_stty, std::fs::Permissions::from_mode(0o700)).unwrap();

        // Normal disarm writes "ok\n" and exits without invoking stty restore.
        let normal = EchoWatchdog::spawn(&fake_stty, "saved-mode-1", Path::new("/dev/null"))
            .expect("watchdog should spawn on Unix");
        normal.disarm();
        assert!(
            !log_path.exists(),
            "disarmed watchdog must not run duplicate stty restore"
        );

        // Dropping stdin without "ok\n" mirrors kernel fd teardown on SIGINT/SIGTERM/SIGKILL.
        let mut interrupted =
            EchoWatchdog::spawn(&fake_stty, "saved-mode-2", Path::new("/dev/null"))
                .expect("watchdog should spawn on Unix");
        drop(interrupted.child.stdin.take());
        let status = interrupted.child.wait().unwrap();
        assert!(status.success());
        let logged = std::fs::read_to_string(&log_path).unwrap();
        assert_eq!(logged.trim(), "saved-mode-2");
    }
}
