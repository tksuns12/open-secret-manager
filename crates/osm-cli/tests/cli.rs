#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! End-to-end integration tests for the read-only `osm-cli` binary (Issue #59).

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::process::{Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use osm_vault_core::{
    totp_code, Item, ItemKind, PendingFileAttachment, SshKey, SshKeyAlgorithm, Vault,
};
use serde_json::Value;
use tempfile::tempdir;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_osm-cli")
}

fn run_cli(args: &[&str], stdin_data: Option<&str>) -> Output {
    let mut cmd = Command::new(bin());
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().expect("spawn osm-cli");
    if let Some(input) = stdin_data {
        let mut handle = child.stdin.take().expect("stdin pipe");
        if let Err(err) = handle.write_all(input.as_bytes()) {
            assert_eq!(
                err.kind(),
                std::io::ErrorKind::BrokenPipe,
                "write stdin: {err}"
            );
        }
    }
    child.wait_with_output().expect("wait osm-cli")
}

fn test_vault_pw() -> String {
    ["test", "vault", "unlock", "fixture", "01"].join("-")
}

#[test]
fn verify_backup_v4_and_v5_valid_tampered_wrong_key_and_vault_mode() {
    let dir = tempdir().unwrap();
    let vault_path = dir.path().join("vault.sqlite3");
    let vault_pw = test_vault_pw();
    let (mut vault, recovery) = Vault::create(&vault_path, &vault_pw).unwrap();

    let mut login = Item::new("Example Login");
    login.username = "alice@example.test".into();
    login.password = ["fixture", "entry", "value"].join("-");
    login.url = "https://example.test".into();
    vault.put(login).unwrap();

    // 1. Export and verify Backup v4 (no attachments).
    let backup_v4 = dir.path().join("backup-v4.osmbackup");
    vault.export_backup(&backup_v4).unwrap();

    let out = run_cli(
        &[
            "verify-backup",
            backup_v4.to_str().unwrap(),
            "--recovery-key-stdin",
        ],
        Some(&format!("{recovery}\n")),
    );
    assert!(
        out.status.success(),
        "v4 verify failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("OK"), "{stdout}");
    assert!(stdout.contains("format=v4"), "{stdout}");
    assert!(stdout.contains("items=1"), "{stdout}");
    assert!(stdout.contains("attachments=0"), "{stdout}");

    // JSON output for v4.
    let out_json = run_cli(
        &[
            "verify-backup",
            backup_v4.to_str().unwrap(),
            "--recovery-key-stdin",
            "--json",
        ],
        Some(&format!("{recovery}\n")),
    );
    assert!(out_json.status.success());
    let parsed: Value = serde_json::from_slice(&out_json.stdout).unwrap();
    assert_eq!(parsed["verified"], true);
    assert_eq!(parsed["formatVersion"], 4);
    assert_eq!(parsed["items"], 1);
    assert_eq!(parsed["attachments"], 0);

    // 2. Tamper v4 backup and verify fail-closed exit 1.
    let tampered_v4 = dir.path().join("tampered-v4.osmbackup");
    let mut bytes = fs::read(&backup_v4).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0x01;
    fs::write(&tampered_v4, &bytes).unwrap();
    let bad = run_cli(
        &[
            "verify-backup",
            tampered_v4.to_str().unwrap(),
            "--recovery-key-stdin",
        ],
        Some(&format!("{recovery}\n")),
    );
    assert_eq!(bad.status.code(), Some(1));

    // 3. Add encrypted attachment -> Backup v5.
    let sample_file = dir.path().join("recovery.txt");
    fs::write(&sample_file, b"sample-attachment-contents").unwrap();
    let mut note = Item::new("Encrypted File Note");
    note.kind = ItemKind::SecureNote;
    vault
        .put_with_attachments(
            note,
            &[PendingFileAttachment {
                path: &sample_file,
                filename: Some("recovery.txt"),
                mime_type: Some("text/plain"),
            }],
        )
        .unwrap();

    let backup_v5 = dir.path().join("backup-v5.osmbackup");
    vault.export_backup(&backup_v5).unwrap();
    vault.lock();
    drop(vault);

    let out_v5 = run_cli(
        &[
            "verify-backup",
            backup_v5.to_str().unwrap(),
            "--recovery-key-stdin",
            "--json",
        ],
        Some(&format!("{recovery}\n")),
    );
    assert!(
        out_v5.status.success(),
        "v5 verify failed: {}",
        String::from_utf8_lossy(&out_v5.stderr)
    );
    let parsed_v5: Value = serde_json::from_slice(&out_v5.stdout).unwrap();
    assert_eq!(parsed_v5["verified"], true);
    assert_eq!(parsed_v5["formatVersion"], 5);
    assert_eq!(parsed_v5["items"], 2);
    assert_eq!(parsed_v5["attachments"], 1);

    // 4. Tamper v5 backup -> fail closed.
    let tampered_v5 = dir.path().join("tampered-v5.osmbackup");
    let mut v5_bytes = fs::read(&backup_v5).unwrap();
    let last = v5_bytes.len() - 10;
    v5_bytes[last] ^= 0xff;
    fs::write(&tampered_v5, &v5_bytes).unwrap();
    let bad_v5 = run_cli(
        &[
            "verify-backup",
            tampered_v5.to_str().unwrap(),
            "--recovery-key-stdin",
        ],
        Some(&format!("{recovery}\n")),
    );
    assert_eq!(bad_v5.status.code(), Some(1));

    // 5. Wrong recovery key (from a different vault) -> fail closed.
    let other_vault_path = dir.path().join("other.sqlite3");
    let (_other, wrong_recovery) = Vault::create(&other_vault_path, &vault_pw).unwrap();
    let wrong = run_cli(
        &[
            "verify-backup",
            backup_v5.to_str().unwrap(),
            "--recovery-key-stdin",
        ],
        Some(&format!("{wrong_recovery}\n")),
    );
    assert_eq!(wrong.status.code(), Some(1));

    // 6. Verify backup using `--vault` + `--password-stdin`.
    let via_vault = run_cli(
        &[
            "verify-backup",
            backup_v5.to_str().unwrap(),
            "--vault",
            vault_path.to_str().unwrap(),
            "--password-stdin",
        ],
        Some(&format!("{vault_pw}\n")),
    );
    assert!(
        via_vault.status.success(),
        "verify via vault failed: {}",
        String::from_utf8_lossy(&via_vault.stderr)
    );
    assert!(String::from_utf8(via_vault.stdout)
        .unwrap()
        .contains("format=v5"));
}

#[test]
fn list_totp_ssh_pubkey_and_secret_redaction_invariants() {
    let dir = tempdir().unwrap();
    let vault_path = dir.path().join("vault.sqlite3");
    let vault_pw = test_vault_pw();
    let (mut vault, _recovery) = Vault::create(&vault_path, &vault_pw).unwrap();

    let hidden_login_value = ["never", "print", "this", "value", "99"].join("-");
    let hidden_note_body = "TOP-SECRET-NOTE-BODY-NEVER-PRINT";
    let hidden_custom_value = "TOP-SECRET-CUSTOM-FIELD-VALUE";
    // Standard RFC 6238 test base32 seed ("12345678901234567890").
    let totp_seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    let ed_key = SshKey::generate(SshKeyAlgorithm::Ed25519, "dev@workstation", 1_797_000_000)
        .expect("generate ed25519");
    let ed_pubkey = ed_key.summary().public_key;

    let mut github = Item::new("GitHub");
    github.username = "octocat".into();
    github.password = hidden_login_value.clone();
    github.url = "https://github.com".into();
    github.extra_urls = vec![
        "https://gist.github.com".into(),
        "https://api.github.com".into(),
    ];
    github.notes = hidden_note_body.into();
    github.favorite = true;
    github.tags = vec!["Work".into(), "Dev".into()];
    github.totp_secret = Some(totp_seed.into());
    github.ssh_key = Some(ed_key);
    github.custom_fields = BTreeMap::from([("API Token".into(), hidden_custom_value.into())]);
    let github_id = github.id.clone();
    vault.put(github).unwrap();

    let p256_key = SshKey::generate(SshKeyAlgorithm::EcdsaP256, "ops@prod", 1_797_000_001)
        .expect("generate p256");
    let p256_pubkey = p256_key.summary().public_key;

    let mut ops_note = Item::new("Prod SSH Key");
    ops_note.kind = ItemKind::SecureNote;
    ops_note.notes = "private-note-never-shown".into();
    ops_note.tags = vec!["Ops".into()];
    ops_note.ssh_key = Some(p256_key);
    let ops_id = ops_note.id.clone();
    vault.put(ops_note).unwrap();

    // Two items sharing a title to verify ambiguity handling in `totp`.
    let mut dup1 = Item::new("Duplicate Entry");
    dup1.totp_secret = Some(totp_seed.into());
    let dup1_id = dup1.id.clone();
    vault.put(dup1).unwrap();

    let mut dup2 = Item::new("Duplicate Entry");
    dup2.totp_secret = Some(totp_seed.into());
    let dup2_id = dup2.id.clone();
    vault.put(dup2).unwrap();

    vault.lock();
    drop(vault);

    // 1. `list` prints metadata only and never leaks secrets.
    let list_out = run_cli(
        &[
            "list",
            "--vault",
            vault_path.to_str().unwrap(),
            "--password-stdin",
        ],
        Some(&format!("{vault_pw}\n")),
    );
    assert!(
        list_out.status.success(),
        "list failed: {}",
        String::from_utf8_lossy(&list_out.stderr)
    );
    let list_stdout = String::from_utf8(list_out.stdout).unwrap();
    let list_stderr = String::from_utf8(list_out.stderr).unwrap();
    assert!(list_stdout.contains("GitHub"));
    assert!(list_stdout.contains("octocat"));
    assert!(
        list_stdout.contains("https://github.com,https://gist.github.com,https://api.github.com")
    );
    assert!(list_stdout.contains("Prod SSH Key"));
    for forbidden in [
        hidden_login_value.as_str(),
        hidden_note_body,
        hidden_custom_value,
        totp_seed,
        "OPENSSH PRIVATE KEY",
        "private-note-never-shown",
    ] {
        assert!(
            !list_stdout.contains(forbidden),
            "leaked `{forbidden}` in stdout"
        );
        assert!(
            !list_stderr.contains(forbidden),
            "leaked `{forbidden}` in stderr"
        );
    }

    // 2. `list --tag work --kind login --json` filters accurately and still leaks no secrets.
    let filtered = run_cli(
        &[
            "list",
            "--vault",
            vault_path.to_str().unwrap(),
            "--password-stdin",
            "--tag",
            "work",
            "--kind",
            "login",
            "--json",
        ],
        Some(&format!("{vault_pw}\n")),
    );
    assert!(filtered.status.success());
    let filtered_text = String::from_utf8(filtered.stdout).unwrap();
    assert!(!filtered_text.contains(&hidden_login_value));
    assert!(!filtered_text.contains(totp_seed));
    let filtered_json: Value = serde_json::from_str(&filtered_text).unwrap();
    let arr = filtered_json.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["id"], github_id);
    assert_eq!(
        arr[0]["extraUrls"],
        serde_json::json!(["https://gist.github.com", "https://api.github.com"])
    );
    assert_eq!(arr[0]["hasTotp"], true);
    assert_eq!(arr[0]["hasSshKey"], true);

    // 3. `totp` by title (case-insensitive) and by exact ID.
    let before_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let totp_out = run_cli(
        &[
            "totp",
            "github",
            "--vault",
            vault_path.to_str().unwrap(),
            "--password-stdin",
            "--json",
        ],
        Some(&format!("{vault_pw}\n")),
    );
    let after_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(
        totp_out.status.success(),
        "totp failed: {}",
        String::from_utf8_lossy(&totp_out.stderr)
    );
    let totp_json: Value = serde_json::from_slice(&totp_out.stdout).unwrap();
    let code = totp_json["code"].as_str().unwrap();
    let expected_before = totp_code(totp_seed, before_ts).unwrap();
    let expected_after = totp_code(totp_seed, after_ts).unwrap();
    assert!(
        code == expected_before || code == expected_after,
        "unexpected TOTP code {code}"
    );
    assert_eq!(totp_json["period"], 30);
    assert!(totp_json["remainingSeconds"].as_u64().unwrap() >= 1);

    // Ambiguous title fails closed listing both IDs.
    let ambig = run_cli(
        &[
            "totp",
            "Duplicate Entry",
            "--vault",
            vault_path.to_str().unwrap(),
            "--password-stdin",
        ],
        Some(&format!("{vault_pw}\n")),
    );
    assert_eq!(ambig.status.code(), Some(1));
    let ambig_err = String::from_utf8(ambig.stderr).unwrap();
    assert!(ambig_err.contains(&dup1_id));
    assert!(ambig_err.contains(&dup2_id));

    // Disambiguated by exact ID succeeds.
    let by_id = run_cli(
        &[
            "totp",
            &dup1_id,
            "--vault",
            vault_path.to_str().unwrap(),
            "--password-stdin",
        ],
        Some(&format!("{vault_pw}\n")),
    );
    assert!(by_id.status.success());

    // Item without TOTP fails closed.
    let no_totp = run_cli(
        &[
            "totp",
            &ops_id,
            "--vault",
            vault_path.to_str().unwrap(),
            "--password-stdin",
        ],
        Some(&format!("{vault_pw}\n")),
    );
    assert_eq!(no_totp.status.code(), Some(1));

    // 4. `ssh-pubkey` lists all keys and filters by item, never leaking private keys.
    let all_ssh = run_cli(
        &[
            "ssh-pubkey",
            "--vault",
            vault_path.to_str().unwrap(),
            "--password-stdin",
        ],
        Some(&format!("{vault_pw}\n")),
    );
    assert!(all_ssh.status.success());
    let ssh_stdout = String::from_utf8(all_ssh.stdout).unwrap();
    assert!(ssh_stdout.contains(&ed_pubkey));
    assert!(ssh_stdout.contains(&p256_pubkey));
    assert!(!ssh_stdout.contains("PRIVATE KEY"));

    let one_ssh = run_cli(
        &[
            "ssh-pubkey",
            "prod ssh key",
            "--vault",
            vault_path.to_str().unwrap(),
            "--password-stdin",
            "--json",
        ],
        Some(&format!("{vault_pw}\n")),
    );
    assert!(one_ssh.status.success());
    let ssh_json: Value = serde_json::from_slice(&one_ssh.stdout).unwrap();
    let ssh_arr = ssh_json.as_array().unwrap();
    assert_eq!(ssh_arr.len(), 1);
    assert_eq!(ssh_arr[0]["itemId"], ops_id);
    assert_eq!(ssh_arr[0]["publicKey"], p256_pubkey);
    assert!(ssh_arr[0]["fingerprint"]
        .as_str()
        .unwrap()
        .starts_with("SHA256:"));

    // 5. Security checks: wrong password -> exit 1; non-TTY without --password-stdin -> exit 2;
    //    secret on argv -> exit 2 without echoing secret.
    let wrong_pw = run_cli(
        &[
            "list",
            "--vault",
            vault_path.to_str().unwrap(),
            "--password-stdin",
        ],
        Some("wrong-input-value\n"),
    );
    assert_eq!(wrong_pw.status.code(), Some(1));

    let no_tty = run_cli(&["list", "--vault", vault_path.to_str().unwrap()], None);
    assert_eq!(no_tty.status.code(), Some(2));

    let argv_marker = "DO-NOT-ECHO-ARGV-TOKEN";
    let bad_argv = run_cli(&["list", "--password", argv_marker], None);
    assert_eq!(bad_argv.status.code(), Some(2));
    let bad_err = String::from_utf8(bad_argv.stderr).unwrap();
    assert!(!bad_err.contains(argv_marker));
}

fn run_cli_with_env(args: &[&str], stdin_data: Option<&str>, envs: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(bin());
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().expect("spawn osm-cli");
    if let Some(input) = stdin_data {
        let mut handle = child.stdin.take().expect("stdin pipe");
        if let Err(err) = handle.write_all(input.as_bytes()) {
            assert_eq!(
                err.kind(),
                std::io::ErrorKind::BrokenPipe,
                "write stdin: {err}"
            );
        }
    }
    child.wait_with_output().expect("wait osm-cli")
}

#[test]
fn run_injects_env_and_env_file_refs_propagates_exit_code_and_redacts_secrets() {
    let dir = tempdir().unwrap();
    let vault_path = dir.path().join("vault.sqlite3");
    let vault_pw = test_vault_pw();
    let (mut vault, _recovery) = Vault::create(&vault_path, &vault_pw).unwrap();

    let secret_pw = ["injected", "vault", "pass", "99"].join("-");
    let secret_custom = ["injected", "api", "token", "77"].join("-");
    let secret_notes = ["injected", "note", "body", "55"].join("-");
    let totp_seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    let ed_key = SshKey::generate(SshKeyAlgorithm::Ed25519, "run@test", 1_797_000_000).unwrap();
    let ed_pubkey = ed_key.summary().public_key;

    let mut item = Item::new("Deploy Service");
    item.username = "deployer@example.test".into();
    item.password = secret_pw.clone();
    item.url = "https://deploy.example.test".into();
    item.notes = secret_notes.clone();
    item.totp_secret = Some(totp_seed.into());
    item.ssh_key = Some(ed_key);
    item.custom_fields = BTreeMap::from([("API Token".into(), secret_custom.clone())]);
    let item_id = item.id.clone();
    vault.put(item).unwrap();
    vault.lock();
    drop(vault);

    // `--env-file` overlays an env ref (and strips comments/export/quotes).
    let env_file = dir.path().join("service.osm.env");
    fs::write(
        &env_file,
        format!(
            "# comment line\n\
             \n\
             export SVC_TOKEN=\"osm://{item_id}/field:API Token\"\n\
             SVC_NOTES='osm://Deploy Service/notes'\n\
             SVC_PUB=osm://Deploy Service/ssh-public-key\n"
        ),
    )
    .unwrap();

    let capture_file = dir.path().join("captured.txt");
    let before_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    #[cfg(unix)]
    let out = run_cli_with_env(
        &[
            "run",
            "--vault",
            vault_path.to_str().unwrap(),
            "--password-stdin",
            "--env-file",
            env_file.to_str().unwrap(),
            "--",
            "/bin/sh",
            "-c",
            "printf '%s\\n%s\\n%s\\n%s\\n%s\\n%s\\n%s\\n' \"$SVC_PASS\" \"$SVC_USER\" \"$SVC_TOKEN\" \"$SVC_NOTES\" \"$SVC_TOTP\" \"$SVC_PUB\" \"$1:$2\" > \"$CAPTURE_FILE\"; exit 42",
            "_",
            "-p",
            "8080",
        ],
        Some(&format!("{vault_pw}\n")),
        &[
            ("SVC_PASS", "osm://Deploy Service/password"),
            ("SVC_USER", "osm://Deploy Service/username"),
            ("SVC_TOTP", "osm://Deploy Service/totp"),
            ("CAPTURE_FILE", capture_file.to_str().unwrap()),
        ],
    );

    #[cfg(windows)]
    let out = {
        let script_file = dir.path().join("capture.ps1");
        fs::write(
            &script_file,
            "[IO.File]::WriteAllText($env:CAPTURE_FILE, (@($env:SVC_PASS, $env:SVC_USER, $env:SVC_TOKEN, $env:SVC_NOTES, $env:SVC_TOTP, $env:SVC_PUB, ($args -join ':')) -join \"`n\") + \"`n\")\nexit 42\n",
        )
        .unwrap();
        run_cli_with_env(
            &[
                "run",
                "--vault",
                vault_path.to_str().unwrap(),
                "--password-stdin",
                "--env-file",
                env_file.to_str().unwrap(),
                "--",
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                script_file.to_str().unwrap(),
                "-p",
                "8080",
            ],
            Some(&format!("{vault_pw}\n")),
            &[
                ("SVC_PASS", "osm://Deploy Service/password"),
                ("SVC_USER", "osm://Deploy Service/username"),
                ("SVC_TOTP", "osm://Deploy Service/totp"),
                ("CAPTURE_FILE", capture_file.to_str().unwrap()),
            ],
        )
    };

    let after_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    assert_eq!(
        out.status.code(),
        Some(42),
        "child exit code must propagate; stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    for secret in [
        secret_pw.as_str(),
        secret_custom.as_str(),
        secret_notes.as_str(),
        totp_seed,
        vault_pw.as_str(),
    ] {
        assert!(!stdout.contains(secret), "secret leaked to stdout");
        assert!(!stderr.contains(secret), "secret leaked to stderr");
    }

    let captured = fs::read_to_string(&capture_file).unwrap();
    let lines: Vec<&str> = captured.lines().collect();
    assert_eq!(lines.len(), 7, "captured={captured:?}");
    assert_eq!(lines[0], secret_pw);
    assert_eq!(lines[1], "deployer@example.test");
    assert_eq!(lines[2], secret_custom);
    assert_eq!(lines[3], secret_notes);
    let expected_before = totp_code(totp_seed, before_ts).unwrap();
    let expected_after = totp_code(totp_seed, after_ts).unwrap();
    assert!(lines[4] == expected_before || lines[4] == expected_after);
    assert_eq!(lines[5], ed_pubkey);
    assert_eq!(lines[6], "-p:8080");
}

#[test]
fn run_fails_closed_on_ambiguity_conflict_plaintext_env_file_and_secret_argv() {
    let dir = tempdir().unwrap();
    let vault_a_path = dir.path().join("a.sqlite3");
    let vault_b_path = dir.path().join("b.sqlite3");
    let vault_pw = test_vault_pw();
    let (mut a, recovery) = Vault::create(&vault_a_path, &vault_pw).unwrap();

    // Create a clean item, duplicate-title items, and a conflicted item.
    let mut dup1 = Item::new("Shared Title");
    dup1.password = "never-leak-dup-secret-1".into();
    a.put(dup1).unwrap();
    let mut dup2 = Item::new("Shared Title");
    dup2.password = "never-leak-dup-secret-2".into();
    a.put(dup2).unwrap();

    let mut conflicted = Item::new("Conflicted Cred");
    conflicted.password = "never-leak-conflict-base".into();
    let base = a.put(conflicted.clone()).unwrap();

    // Clone via backup to second device, edit concurrently, and merge back -> unresolved conflict.
    let backup = dir.path().join("sync.osmbackup");
    a.export_backup(&backup).unwrap();
    let mut b = Vault::restore_backup(&backup, &vault_b_path, &recovery, &vault_pw).unwrap();
    a.authorize_device(b.device_id().unwrap(), b.device_public_key().unwrap())
        .unwrap();

    let mut edit_a = conflicted.clone();
    edit_a.password = "never-leak-conflict-a".into();
    a.update(edit_a, &base.revision).unwrap();

    let mut edit_b = conflicted.clone();
    edit_b.password = "never-leak-conflict-b".into();
    let rev_b = b.update(edit_b, &base.revision).unwrap();
    let wire_b = b
        .encrypted_revisions()
        .unwrap()
        .into_iter()
        .find(|r| r.revision_id() == rev_b.revision)
        .unwrap();
    a.apply_encrypted_revision(wire_b).unwrap();
    assert!(a.get(&conflicted.id).unwrap().conflict);
    a.lock();
    drop(a);
    b.lock();
    drop(b);

    let marker_file = dir.path().join("child-ran.txt");
    #[cfg(unix)]
    let touch_cmd = [
        "/bin/sh",
        "-c",
        &format!("echo ran > '{}'", marker_file.display()),
    ];
    #[cfg(windows)]
    let touch_cmd = [
        "cmd",
        "/C",
        &format!("echo ran > \"{}\"", marker_file.display()),
    ];

    // 1. Ambiguous title fails closed before spawning child.
    let mut ambig_args = vec![
        "run",
        "--vault",
        vault_a_path.to_str().unwrap(),
        "--password-stdin",
        "--",
    ];
    ambig_args.extend_from_slice(&touch_cmd);
    let ambig = run_cli_with_env(
        &ambig_args,
        Some(&format!("{vault_pw}\n")),
        &[("SECRET_VAL", "osm://Shared Title/password")],
    );
    assert_eq!(ambig.status.code(), Some(1));
    assert!(!marker_file.exists(), "child must not run on ambiguity");
    let ambig_err = String::from_utf8(ambig.stderr).unwrap();
    assert!(ambig_err.contains("multiple items match"));
    assert!(!ambig_err.contains("never-leak-dup-secret"));

    // 2. Unresolved conflict fails closed before spawning child.
    let conflict_out = run_cli_with_env(
        &ambig_args,
        Some(&format!("{vault_pw}\n")),
        &[("SECRET_VAL", "osm://Conflicted Cred/password")],
    );
    assert_eq!(conflict_out.status.code(), Some(1));
    assert!(!marker_file.exists(), "child must not run on conflict");
    let conflict_err = String::from_utf8(conflict_out.stderr).unwrap();
    assert!(
        conflict_err.contains("unresolved conflict"),
        "{conflict_err}"
    );
    assert!(!conflict_err.contains("never-leak-conflict"));

    // 3. Plaintext secret in `--env-file` fails closed with exit 2 and zero echo.
    let bad_env = dir.path().join("bad.env");
    let plaintext_marker = "PLAINTEXT-SECRET-MUST-NEVER-BE-ECHOED";
    fs::write(&bad_env, format!("API_KEY={plaintext_marker}\n")).unwrap();
    let mut bad_env_args = vec![
        "run",
        "--vault",
        vault_a_path.to_str().unwrap(),
        "--password-stdin",
        "--env-file",
        bad_env.to_str().unwrap(),
        "--",
    ];
    bad_env_args.extend_from_slice(&touch_cmd);
    let bad_env_out = run_cli_with_env(&bad_env_args, Some(&format!("{vault_pw}\n")), &[]);
    assert_eq!(bad_env_out.status.code(), Some(2));
    assert!(
        !marker_file.exists(),
        "child must not run on plaintext env-file"
    );
    let bad_env_err = String::from_utf8(bad_env_out.stderr).unwrap();
    assert!(!bad_env_err.contains(plaintext_marker));

    // 4. Secret flag BEFORE `--` is still rejected (exit 2) without echoing secret.
    let bad_flag = run_cli(&["run", "-p", "forbidden-argv-pw", "--", "true"], None);
    assert_eq!(bad_flag.status.code(), Some(2));
    assert!(!String::from_utf8(bad_flag.stderr)
        .unwrap()
        .contains("forbidden-argv-pw"));
}

#[test]
fn completions_emits_static_scripts_for_bash_zsh_fish_and_rejects_unknown() {
    for (shell, expected_marker) in [
        ("bash", "_osm_cli_completions"),
        ("zsh", "#compdef osm-cli"),
        ("fish", "complete -c osm-cli"),
    ] {
        let out = run_cli(&["completions", shell], None);
        assert!(
            out.status.success(),
            "completions {shell} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let script = String::from_utf8(out.stdout).unwrap();
        assert!(script.contains(expected_marker));
        for subcmd in [
            "verify-backup",
            "list",
            "totp",
            "ssh-pubkey",
            "run",
            "completions",
        ] {
            assert!(
                script.contains(subcmd),
                "{shell} completion missing subcommand `{subcmd}`"
            );
        }
        #[cfg(unix)]
        if shell == "bash" && std::path::Path::new("/bin/bash").is_file() {
            let mut check = Command::new("/bin/bash")
                .arg("-n")
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn bash -n");
            check
                .stdin
                .take()
                .unwrap()
                .write_all(script.as_bytes())
                .unwrap();
            let res = check.wait_with_output().unwrap();
            assert!(
                res.status.success(),
                "bash -n rejected completion script: {}",
                String::from_utf8_lossy(&res.stderr)
            );
        }
    }

    let bad = run_cli(&["completions", "powershell"], None);
    assert_eq!(bad.status.code(), Some(2));
}

#[test]
fn keyfile_2fa_unlock_across_cli_commands_and_fail_closed_errors() {
    let dir = tempdir().unwrap();
    let vault_path = dir.path().join("vault.sqlite3");
    let kf_path = dir.path().join("device.key");
    let wrong_kf = dir.path().join("wrong.key");
    let backup_path = dir.path().join("vault.osmbackup");
    osm_vault_core::generate_keyfile(&kf_path).unwrap();
    osm_vault_core::generate_keyfile(&wrong_kf).unwrap();

    let vault_pw = osm_vault_core::generate_password(&osm_vault_core::PasswordPolicy::default())
        .expect("random vault pw");
    let (mut vault, _recovery) = Vault::create(&vault_path, &vault_pw).unwrap();

    let mut login = Item::new("Keyfile Service");
    login.username = "ops@example.test".into();
    login.password = osm_vault_core::generate_password(&osm_vault_core::PasswordPolicy::default())
        .expect("random login pw");
    login.url = "https://ops.example.test".into();
    vault.put(login).unwrap();
    vault.export_backup(&backup_path).unwrap();
    vault.enable_keyfile(&vault_pw, &kf_path).unwrap();
    vault.lock();
    drop(vault);

    // 1. Missing --keyfile fails closed with actionable error.
    let missing = run_cli(
        &[
            "list",
            "--vault",
            vault_path.to_str().unwrap(),
            "--password-stdin",
        ],
        Some(&format!("{vault_pw}\n")),
    );
    assert_eq!(missing.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&missing.stderr).contains("--keyfile"),
        "{}",
        String::from_utf8_lossy(&missing.stderr)
    );

    // 2. Wrong --keyfile fails closed.
    let wrong = run_cli(
        &[
            "list",
            "--vault",
            vault_path.to_str().unwrap(),
            "--keyfile",
            wrong_kf.to_str().unwrap(),
            "--password-stdin",
        ],
        Some(&format!("{vault_pw}\n")),
    );
    assert_eq!(wrong.status.code(), Some(1));

    // 3. Correct --keyfile works for `list` and `verify-backup --vault`.
    let listed = run_cli(
        &[
            "list",
            "--vault",
            vault_path.to_str().unwrap(),
            "--keyfile",
            kf_path.to_str().unwrap(),
            "--password-stdin",
            "--json",
        ],
        Some(&format!("{vault_pw}\n")),
    );
    assert!(
        listed.status.success(),
        "list --keyfile failed: {}",
        String::from_utf8_lossy(&listed.stderr)
    );
    let items: Value = serde_json::from_slice(&listed.stdout).unwrap();
    assert_eq!(items.as_array().unwrap().len(), 1);
    assert_eq!(items[0]["title"], "Keyfile Service");

    let verified = run_cli(
        &[
            "verify-backup",
            backup_path.to_str().unwrap(),
            "--vault",
            vault_path.to_str().unwrap(),
            "--keyfile",
            kf_path.to_str().unwrap(),
            "--password-stdin",
        ],
        Some(&format!("{vault_pw}\n")),
    );
    assert!(
        verified.status.success(),
        "verify-backup --keyfile failed: {}",
        String::from_utf8_lossy(&verified.stderr)
    );
    assert!(String::from_utf8_lossy(&verified.stdout).contains("OK"));

    // 4. Rejects --keyfile on a password-only vault.
    let plain_path = dir.path().join("plain.sqlite3");
    let (mut plain, _) = Vault::create(&plain_path, &vault_pw).unwrap();
    plain.lock();
    drop(plain);
    let extra = run_cli(
        &[
            "list",
            "--vault",
            plain_path.to_str().unwrap(),
            "--keyfile",
            kf_path.to_str().unwrap(),
            "--password-stdin",
        ],
        Some(&format!("{vault_pw}\n")),
    );
    assert_eq!(extra.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&extra.stderr).contains("omit --keyfile"));

    // 5. Rejects duplicate --keyfile (exit 2).
    let dup = run_cli(
        &[
            "list",
            "--vault",
            vault_path.to_str().unwrap(),
            "--keyfile",
            kf_path.to_str().unwrap(),
            "--keyfile",
            wrong_kf.to_str().unwrap(),
            "--password-stdin",
        ],
        Some(&format!("{vault_pw}\n")),
    );
    assert_eq!(dup.status.code(), Some(2));
}
