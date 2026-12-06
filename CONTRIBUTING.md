# Contributing to Open Secret Manager

Thank you for your interest in Open Secret Manager. Contributions—especially
security reviews, bug reports, tests, and fixes—are welcome.

## Reporting bugs and security issues

- **Security vulnerabilities:** do **not** open a public issue. Use GitHub's
  private vulnerability reporting form as described in [SECURITY.md](SECURITY.md).
- **Bugs and enhancements:** open an issue on
  [GitHub Issues](https://github.com/tksuns12/open-secret-manager/issues)
  with reproduction steps, platform/version details, and expected vs. actual
  behavior.

## Pull request process and requirements

1. Fork the repository and create a topic branch from `main`.
2. Keep changes focused and respect the repository's security boundaries
   ([docs/threat-model.md](docs/threat-model.md), [docs/formats.md](docs/formats.md),
   and [docs/review-packet.md](docs/review-packet.md)).
   - `unsafe` Rust code is forbidden everywhere except the isolated OS
     integration crates (`apps/desktop/src-tauri/session`, `crates/unix-peer-cred`,
     `crates/win-pipe-acl`).
   - Do not expose write-only secrets (stored passwords, TOTP secrets, card
     numbers/CVVs, identity government IDs, custom field values) to UI state.
   - Follow frozen vault/backup/wire format compatibility rules in
     [docs/formats.md](docs/formats.md).
3. Format and lint cleanly with zero warnings:
   - Rust: `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets --locked -- -D warnings`
     (across root, `apps/desktop/src-tauri`, and `fuzz` workspaces).
   - TypeScript: `npm run typecheck` in `apps/desktop` and `apps/browser-extension`.
   - Full local verification script: `scripts/check.sh`.
4. Pull requests targeting `main` must pass all required GitHub Actions checks
   (Linux CI, macOS CI, Windows CI, and CodeQL across Actions,
   JavaScript/TypeScript, and Rust).

## Testing policy

Major new functionality and bug fixes **must** include automated tests:

- **Unit and integration tests** covering the new behavior and error/boundary
  paths (`cargo test`, Playwright window/E2E tests, mobile FFI/UI tests).
- **Regression tests** for every bug fix and security fix so resolved defects
  cannot silently return.
- **Property tests and fuzzing:** any new or modified parser handling untrusted
  input (imports, network/IPC frames, vault/backup formats, passkey options)
  must add property tests and extend the relevant `libFuzzer` target and corpus
  in `fuzz/`.

## License

All contributions are licensed under **GPL-3.0-only** ([LICENSE](LICENSE)).
