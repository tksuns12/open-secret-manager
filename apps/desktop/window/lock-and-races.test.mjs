// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// Regression tests for GitHub Issue #102:
// 1) Verified update handoff (`lock_and_open_verified_update`) clears all
//    unlocked/sensitive React state before & after IPC, refreshes vault slot
//    badges, cancels pending SSH key imports, and handles post-lock failures.
// 2) Monotonic workspace epoch & lock guards discard stale async IPC responses
//    from `reloadActiveWorkspace`, `selectSlot`, `unlock`, `unlockWithBiometrics`,
//    `runBreachCheck`, and `vault-changed` across slot switches and locks, while
//    closing transient modals and cancelling staged SSH key imports.

import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import { start, titles } from "./harness.mjs";

/**
 * Installs a deterministic `__TAURI__` IPC & event bridge inside the page
 * before app boot, exposing `globalThis.__osmTest` to defer, resolve, reject,
 * inspect calls, and emit Tauri events without timing-sensitive sleeps.
 */
async function installControlledBridge(page) {
  await page.addInitScript(() => {
    const listeners = {};
    const calls = [];
    const deferredQueues = {};
    const armedDefers = {};

    const state = {
      activeSlotId: "default",
      failUpdateAfterLock: false,
      slots: [
        {
          slotId: "default",
          name: "Personal",
          badgeColor: "cobalt",
          order: 0,
          status: "unlocked",
          recoveryKey: "OSM-RK1-SECRET-PERSONAL-DO-NOT-LEAK",
          entries: [
            { id: "p-1", title: "Personal Bank", kind: "login", username: "me@personal.test", url: "https://bank.personal.test", favorite: true, tags: ["finance"] },
            { id: "p-2", title: "Personal Note", kind: "secure_note", favorite: false, tags: ["personal"] },
          ],
          details: {
            "p-1": { id: "p-1", title: "Personal Bank", kind: "login", username: "me@personal.test", url: "https://bank.personal.test", notes: "Personal routing notes", favorite: true, hasPassword: true, hasTotp: false, fields: ["PIN"], passkeys: [], attachments: [], tags: ["finance"], revision: "p-rev-1" },
            "p-2": { id: "p-2", title: "Personal Note", kind: "secure_note", username: "", url: "", notes: "Secret personal note", favorite: false, hasPassword: false, hasTotp: false, fields: [], passkeys: [], attachments: [], tags: ["personal"], revision: "p-rev-2" },
          },
          health: { weak: [{ id: "p-1", reasons: ["too_short"] }], reused: [] },
        },
        {
          slotId: "work",
          name: "Work",
          badgeColor: "emerald",
          order: 1,
          status: "unlocked",
          recoveryKey: "OSM-RK1-STALE-WORK-KEY",
          entries: [
            { id: "work-1", title: "Work Secret", kind: "login", username: "eng@corp.test", url: "https://corp.test", favorite: true, tags: ["work"] },
          ],
          details: {
            "work-1": { id: "work-1", title: "Work Secret", kind: "login", username: "eng@corp.test", url: "https://corp.test", notes: "Corp prod token notes", favorite: true, hasPassword: true, hasTotp: false, fields: [], passkeys: [], attachments: [], tags: ["work"], revision: "w-rev-1" },
          },
          health: { weak: [], reused: [] },
        },
        {
          slotId: "finance",
          name: "Finance",
          badgeColor: "amber",
          order: 2,
          status: "locked",
          recoveryKey: "OSM-RK1-FINANCE-KEY",
          entries: [
            { id: "fin-1", title: "Finance Vault Item", kind: "login", username: "cfo@corp.test", url: "https://treasury.test", favorite: false, tags: ["finance"] },
          ],
          details: {
            "fin-1": { id: "fin-1", title: "Finance Vault Item", kind: "login", username: "cfo@corp.test", url: "https://treasury.test", notes: "", favorite: false, hasPassword: true, hasTotp: false, fields: [], passkeys: [], attachments: [], tags: ["finance"], revision: "f-rev-1" },
          },
          health: { weak: [], reused: [] },
        },
        {
          slotId: "archive",
          name: "ArchiveVault",
          badgeColor: "slate",
          order: 3,
          status: "locked",
          recoveryKey: null,
          entries: [
            { id: "arc-1", title: "Archive Record", kind: "login", username: "old@corp.test", url: "https://archive.test", favorite: false, tags: [] },
          ],
          details: {
            "arc-1": { id: "arc-1", title: "Archive Record", kind: "login", username: "old@corp.test", url: "https://archive.test", notes: "", favorite: false, hasPassword: true, hasTotp: false, fields: [], passkeys: [], attachments: [], tags: [], revision: "a-rev-1" },
          },
          health: { weak: [], reused: [] },
        },
      ],
    };

    function activeSlot() {
      return state.slots.find((slot) => slot.slotId === state.activeSlotId) ?? state.slots[0];
    }

    function slotSummaries() {
      return state.slots.map((slot) => ({
        slotId: slot.slotId,
        name: slot.name,
        badgeColor: slot.badgeColor,
        order: slot.order,
        status: slot.status,
        active: slot.slotId === state.activeSlotId,
        itemCount: slot.status === "unlocked" ? slot.entries.length : null,
        sync: { state: "local", devices: 0, pending: 0, replaced: [] },
      }));
    }

    function maybeDefer(cmd, defaultRunner) {
      const armed = armedDefers[cmd];
      if (!armed || armed.length === 0) return Promise.resolve().then(defaultRunner);
      const spec = armed.shift();
      return new Promise((resolve, reject) => {
        (deferredQueues[cmd] ??= []).push({
          resolve: (override) => {
            try {
              const value = override !== undefined ? override : defaultRunner();
              resolve(value);
            } catch (err) {
              reject(err);
            }
          },
          reject,
          tag: spec?.tag ?? null,
        });
      });
    }

    globalThis.__osmTest = {
      state,
      calls,
      armDefer(cmd, tag = null) {
        (armedDefers[cmd] ??= []).push({ tag });
      },
      pendingCount(cmd) {
        return (deferredQueues[cmd] ?? []).length;
      },
      resolveNext(cmd, override) {
        const next = (deferredQueues[cmd] ?? []).shift();
        if (!next) throw new Error(`no pending deferred call for ${cmd}`);
        next.resolve(override);
      },
      rejectNext(cmd, err) {
        const next = (deferredQueues[cmd] ?? []).shift();
        if (!next) throw new Error(`no pending deferred call for ${cmd}`);
        next.reject(err);
      },
      emit(event, payload) {
        for (const handler of listeners[event] ?? []) handler({ payload });
      },
      callCount(cmd) {
        return calls.filter((entry) => entry.cmd === cmd).length;
      },
      clearCalls() {
        calls.length = 0;
      },
    };

    const invoke = async (cmd, args) => {
      calls.push({ cmd, args: args ?? null, slotId: state.activeSlotId });
      switch (cmd) {
        case "startup_problem":
        case "vault_problem":
        case "fill_request":
        case "ssh_sign_request":
          return null;
        case "list_vault_slots":
          return maybeDefer(cmd, () => slotSummaries());
        case "select_vault_slot":
          return maybeDefer(cmd, () => {
            state.activeSlotId = args.slotId;
            return slotSummaries();
          });
        case "vault_status":
          return maybeDefer(cmd, () => activeSlot().status);
        case "list_entries": {
          const snapshot = activeSlot().entries.map((e) => ({ ...e }));
          return maybeDefer(cmd, () => snapshot);
        }
        case "get_entry": {
          const detail = activeSlot().details[args.id];
          return maybeDefer(cmd, () => {
            if (!detail) throw { code: "not_found", message: "item not found" };
            return { ...detail };
          });
        }
        case "password_health": {
          const health = activeSlot().health;
          return maybeDefer(cmd, () => health);
        }
        case "check_breached_passwords":
          return maybeDefer(cmd, () => ({
            breached: [{ id: activeSlot().entries[0]?.id ?? "p-1", count: 4821 }],
            checkedLogins: 1,
            truncated: false,
          }));
        case "pending_recovery_key": {
          const key = activeSlot().recoveryKey;
          return maybeDefer(cmd, () => key);
        }
        case "confirm_recovery_key":
          activeSlot().recoveryKey = null;
          return null;
        case "rows_changed":
        case "rows_unchecked":
          return false;
        case "backup_age":
          return { days: 2, due: false, device: null };
        case "list_held":
          return [];
        case "sync_status":
          return { state: "local", devices: 0, pending: 0, replaced: [] };
        case "devices":
          return { setup: "none", members: [], epoch: 0, quorum: 0 };
        case "recovery_status":
          return true;
        case "biometric_unlock_status":
          return { available: true, enabled: true, label: "Touch ID", blockedByKeyfile: false };
        case "keyfile_status":
          return { enabled: false, currentFileName: null, newFileName: null };
        case "settings":
          return {
            autoLockMinutes: 5,
            copyTotpOnFill: true,
            checkUpdatesPeriodically: false,
            sshAgentEnabled: false,
            generator: {
              length: 20,
              lowercase: true,
              uppercase: true,
              digits: true,
              symbols: true,
              avoidLookAlike: true,
              passphrase: false,
              words: 5,
              separator: "-",
              capitalize: false,
              includeNumber: false,
            },
          };
        case "lock_when_idle":
        case "cancel_ssh_key_import":
        case "cancel_invite":
        case "cancel_join":
        case "cancel_import":
        case "close_archive":
        case "clear_pending_attachments":
          return null;
        case "lock_vault":
          for (const slot of state.slots) {
            if (slot.status === "unlocked") slot.status = "locked";
          }
          return null;
        case "lock_vault_slot": {
          const target = state.slots.find((slot) => slot.slotId === args.slotId);
          if (target && target.status === "unlocked") target.status = "locked";
          return slotSummaries();
        }
        case "lock_all_vaults":
          for (const slot of state.slots) {
            if (slot.status === "unlocked") slot.status = "locked";
          }
          return slotSummaries();
        case "unlock_vault": {
          const targetSlot = activeSlot();
          return maybeDefer(cmd, () => {
            targetSlot.status = "unlocked";
            return null;
          });
        }
        case "unlock_with_biometrics": {
          const targetSlot = activeSlot();
          return maybeDefer(cmd, () => {
            targetSlot.status = "unlocked";
            return null;
          });
        }
        case "app_version":
          return "0.7.0";
        case "check_for_updates":
          return {
            current: "0.7.0",
            latest: "0.8.0",
            available: true,
            releaseUrl: "https://github.com/tksuns12/open-secret-manager/releases/tag/desktop-v0.8.0",
            publishedAt: "2026-12-20",
            verified2of2: true,
            artifactName: "Open-Secret-Manager-0.8.0-macos-arm64.dmg",
            artifactSha256: "27729bcac86ddb4f2b07b44a188024038e2ec34282f4facdd3b57fb1cb9f6bc4",
            artifactSize: 10634365,
            manifestKeyId: "5dd63d873a08b985",
            rekorLogIndex: 4359820615,
            verificationNote: null,
            installSource: "standalone",
            packageManagerCommand: null,
          };
        case "download_and_verify_update":
          return {
            version: "0.8.0",
            artifactName: "Open-Secret-Manager-0.8.0-macos-arm64.dmg",
            artifactSha256: "27729bcac86ddb4f2b07b44a188024038e2ec34282f4facdd3b57fb1cb9f6bc4",
            artifactSize: 10634365,
            filePath: "/tmp/verified-updates/Open-Secret-Manager-0.8.0-macos-arm64.dmg",
            manifestKeyId: "5dd63d873a08b985",
            rekorLogIndex: 4359820615,
            handoffKind: "open_dmg",
            installCommand: null,
          };
        case "lock_and_open_verified_update":
          return maybeDefer(cmd, () => {
            for (const slot of state.slots) {
              if (slot.status === "unlocked") slot.status = "locked";
            }
            if (state.failUpdateAfterLock) {
              throw { code: "update_check_failed", message: "could not open verified disk image" };
            }
            return null;
          });
        case "attachment_storage_bytes":
          return { usedBytes: 2048, maxBytes: 512 * 1024 * 1024, maxFileBytes: 10 * 1024 * 1024 };
        case "ssh_agent_status":
          return { enabled: false, running: false, socketPath: "/tmp/agent.sock", configSnippet: "", unlockedKeyCount: 0, error: null };
        case "import_ssh_key":
          return { status: "needsPassphrase", fileName: "id_ed25519_encrypted" };
        case "item_history":
          return [{ revision: "p-rev-1", deleted: false, current: true, first: true, merged: false, title: "Personal Bank", username: "me@personal.test", url: "https://bank.personal.test", changed: [], device: "local", thisDevice: true, savedAt: 1767225600 }];
        case "deleted_entries":
          return [{ id: "del-1", title: "Old Secret", kind: "login", username: "old@test", url: "https://old.test", last: "d-rev-1", heads: ["d-del-1"], device: "local", thisDevice: true, deletedAt: 1767225600 }];
        default:
          return null;
      }
    };

    globalThis.__TAURI__ = {
      core: { invoke },
      event: {
        listen: async (event, handler) => {
          (listeners[event] ??= []).push(handler);
          return () => {
            listeners[event] = (listeners[event] ?? []).filter((candidate) => candidate !== handler);
          };
        },
      },
    };
  });
}

async function openControlled(app) {
  const { page, errors } = await app.open();
  await installControlledBridge(page);
  await page.reload();
  await page.locator(".entry-row", { hasText: "Personal Bank" }).waitFor();
  return { page, errors };
}

describe("Issue #102 lock-cleanup and multi-vault async race regressions", () => {
  let app;
  before(async () => { app = await start(); });
  after(async () => { await app.stop(); });

  it("wipes recoveryKey, entries, shown, health, breachReport, cancels SSH import, and refreshes vaultSlots on verified update handoff", async () => {
    const { page, errors } = await openControlled(app);
    const switcher = page.locator(".vault-switcher");

    // Switch Work -> Personal so `reloadActiveWorkspace` loads Personal's unconfirmed plaintext recoveryKey.
    await switcher.locator(".vault-slot-row", { hasText: "Work" }).click();
    await page.locator(".entry-row", { hasText: "Work Secret" }).waitFor();
    await switcher.locator(".vault-slot-row", { hasText: "Personal" }).click();
    await page.locator(".entry-row", { hasText: "Personal Bank" }).waitFor();
    await page.locator(".recovery-card", { hasText: "OSM-RK1-SECRET-PERSONAL-DO-NOT-LEAK" }).waitFor();

    // Run breach check on Personal so breachReport is populated in React state.
    await page.locator(".nav-list").getByRole("button", { name: /Needs attention/ }).click();
    await page.getByTestId("breach-reminder").getByRole("button", { name: "Check…" }).click();
    await page.getByRole("dialog", { name: "Check for breached passwords" }).getByRole("button", { name: "Check now" }).click();
    await page.locator(".attention-note", { hasText: /Found in 4,821 known data breaches\./ }).waitFor();
    assert.equal(await page.getByRole("button", { name: "Lock all" }).isVisible(), true);

    // Open inline item editor so `editor` draft state is populated behind Settings too.
    await page.getByRole("button", { name: /Edit/ }).click();
    await page.getByText("EDIT ITEM").waitFor();

    // Open Settings -> Check for updates -> Download verified installer.
    await page.getByRole("button", { name: "Settings" }).click();
    await page.getByTestId("settings-breach-check").getByText(/1 breached/).waitFor();
    await page.getByRole("button", { name: "Check for updates" }).click();
    await page.getByRole("button", { name: "Download & verify installer" }).click();
    await page.getByRole("button", { name: "Lock vault & open installer" }).waitFor();

    // Defer `lock_and_open_verified_update` to prove sensitive UI state is wiped BEFORE IPC even returns.
    await page.evaluate(() => {
      globalThis.__osmTest.clearCalls();
      globalThis.__osmTest.armDefer("lock_and_open_verified_update");
    });

    await page.getByRole("button", { name: "Lock vault & open installer" }).click();
    await page.waitForFunction(() => globalThis.__osmTest.pendingCount("lock_and_open_verified_update") === 1);

    // Even while `lock_and_open_verified_update` is still pending, plaintext recoveryKey, breach report,
    // attachment storage, and pending SSH key import are already wiped.
    assert.equal(await page.locator(".recovery-card").count(), 0);
    assert.equal((await page.content()).includes("OSM-RK1-SECRET-PERSONAL-DO-NOT-LEAK"), false);
    await page.getByText("Unlock the vault to check for breached passwords.").waitFor();
    await page.getByText("Unlock the vault to view encrypted attachment storage.").waitFor();
    assert.ok(await page.evaluate(() => globalThis.__osmTest.callCount("cancel_ssh_key_import") >= 1));

    // Resolve `lock_and_open_verified_update` (without emitting backend `vault-locked`, simulating pre-#106 macOS/Linux).
    await page.evaluate(() => globalThis.__osmTest.resolveNext("lock_and_open_verified_update"));

    // Lock screen is shown, all entries/secrets are gone, and sidebar vaultSlots reflect locked status for all slots.
    await page.getByLabel("Vault password").waitFor();
    assert.deepEqual(await titles(page), []);
    assert.equal(await page.locator(".recovery-card").count(), 0);
    assert.equal((await page.content()).includes("OSM-RK1-SECRET-PERSONAL-DO-NOT-LEAK"), false);
    assert.equal((await page.content()).includes("Personal Bank"), false);
    assert.equal((await page.content()).includes("Personal routing notes"), false);
    assert.equal(await page.getByRole("button", { name: "Lock all" }).isVisible(), false);
    // All 4 vault slots now show Locked icons instead of stale item counts.
    assert.equal(await switcher.locator(".vault-slot-row .vault-slot-meta svg").count(), 4);

    // Re-opening Settings shows locked prompts and zero stale breach results.
    await page.getByRole("button", { name: "Settings" }).click();
    await page.getByText("Unlock the vault to check for breached passwords.").waitFor();
    assert.equal(await page.getByTestId("settings-breach-check").count(), 0);
    await page.getByRole("button", { name: "Close" }).click();

    // Unlocking afterwards proves stale `editor` and `breachReport` were cleared and never resurface.
    await page.getByLabel("Vault password").fill("personal-pass");
    await page.getByRole("button", { name: "Unlock", exact: true }).click();
    await page.locator(".entry-row", { hasText: "Personal Bank" }).waitFor();
    assert.equal(await page.getByText("EDIT ITEM").count(), 0);
    assert.equal(await page.locator(".attention-note", { hasText: /4,821/ }).count(), 0);

    assert.deepEqual(errors, []);
    await page.close();
  });

  it("keeps sensitive state wiped and updates badges if verified update fails after backend already locked", async () => {
    const { page, errors } = await openControlled(app);
    await page.getByRole("button", { name: "Settings" }).click();
    await page.getByRole("button", { name: "Check for updates" }).click();
    await page.getByRole("button", { name: "Download & verify installer" }).click();
    await page.getByRole("button", { name: "Lock vault & open installer" }).waitFor();

    await page.evaluate(() => { globalThis.__osmTest.state.failUpdateAfterLock = true; });
    await page.getByRole("button", { name: "Lock vault & open installer" }).click();

    // Settings stays visible with the error, while locked state & refreshed slot badges hold cleanly.
    await page.getByText("Could not open the verified installer").waitFor();
    await page.getByText("Unlock the vault to check for breached passwords.").waitFor();
    assert.equal(await page.getByRole("button", { name: "Lock all" }).isVisible(), false);
    assert.equal(await page.locator(".vault-switcher .vault-slot-row .vault-slot-meta svg").count(), 4);

    // Closing Settings lands on the locked screen with zero leaked entries.
    await page.getByRole("button", { name: "Close" }).click();
    await page.getByLabel("Vault password").waitFor();
    assert.deepEqual(await titles(page), []);
    assert.deepEqual(errors, []);
    await page.close();
  });

  it("discards stale reloadActiveWorkspace listEntries and pendingRecoveryKey after rapid slot switches", async () => {
    const { page, errors } = await openControlled(app);
    const switcher = page.locator(".vault-switcher");

    // Defer Work's list_entries and pending_recovery_key.
    await page.evaluate(() => {
      globalThis.__osmTest.armDefer("list_entries", "work-list");
      globalThis.__osmTest.armDefer("pending_recovery_key", "work-rk");
    });

    // Switch to Work (unlocked, slow list_entries) and before it resolves switch immediately to Finance (locked).
    await switcher.locator(".vault-slot-row", { hasText: "Work" }).click();
    await page.waitForFunction(() => globalThis.__osmTest.pendingCount("list_entries") === 1);

    await switcher.locator(".vault-slot-row", { hasText: "Finance" }).click();
    await page.getByLabel("Vault password").waitFor();

    // Now resolve Work's stale list_entries: must NOT overwrite Finance's locked UI or trigger recovery key display.
    await page.evaluate(() => globalThis.__osmTest.resolveNext("list_entries"));
    await page.waitForTimeout(50);
    assert.equal(await page.getByLabel("Vault password").isVisible(), true);
    assert.deepEqual(await titles(page), []);
    assert.equal((await page.content()).includes("Work Secret"), false);
    assert.equal((await page.content()).includes("OSM-RK1-STALE-WORK-KEY"), false);

    // Sub-case 2: switch to Work where list_entries finishes but pending_recovery_key is slow,
    // then switch to Personal before Work's pending_recovery_key resolves.
    await page.evaluate(() => {
      globalThis.__osmTest.state.slots[0].recoveryKey = null;
      globalThis.__osmTest.armDefer("pending_recovery_key", "work-rk-late");
    });
    await switcher.locator(".vault-slot-row", { hasText: "Work" }).click();
    await page.locator(".entry-row", { hasText: "Work Secret" }).waitFor();
    await page.waitForFunction(() => globalThis.__osmTest.pendingCount("pending_recovery_key") === 1);

    await switcher.locator(".vault-slot-row", { hasText: "Personal" }).click();
    await page.locator(".entry-row", { hasText: "Personal Bank" }).waitFor();

    // Late resolution of Work's recovery key must be discarded on Personal.
    await page.evaluate(() => globalThis.__osmTest.resolveNext("pending_recovery_key"));
    await page.waitForTimeout(50);
    assert.deepEqual(await titles(page), ["Personal Bank", "Personal Note"]);
    assert.equal(await page.locator(".recovery-card").count(), 0);
    assert.equal((await page.content()).includes("OSM-RK1-STALE-WORK-KEY"), false);

    assert.deepEqual(errors, []);
    await page.close();
  });

  it("discards stale unlock() and unlockWithBiometrics() completions after a mid-unlock slot switch", async () => {
    const { page, errors } = await openControlled(app);
    const switcher = page.locator(".vault-switcher");

    // Switch to Finance (locked) and arm a slow password unlock (Argon2id).
    await switcher.locator(".vault-slot-row", { hasText: "Finance" }).click();
    await page.getByLabel("Vault password").waitFor();
    await page.evaluate(() => globalThis.__osmTest.armDefer("unlock_vault"));

    await page.getByLabel("Vault password").fill("finance-passphrase");
    await page.getByRole("button", { name: "Unlock", exact: true }).click();
    await page.waitForFunction(() => globalThis.__osmTest.pendingCount("unlock_vault") === 1);

    // Mid-Argon2id, switch to ArchiveVault (still locked).
    await switcher.locator(".vault-slot-row", { hasText: "ArchiveVault" }).click();
    await page.getByLabel("Vault password").waitFor();

    // Resolve Finance's unlock_vault: ArchiveVault MUST remain locked and show zero entries/recovery keys.
    await page.evaluate(() => globalThis.__osmTest.resolveNext("unlock_vault"));
    await page.waitForTimeout(50);
    assert.equal(await page.getByLabel("Vault password").isVisible(), true);
    assert.deepEqual(await titles(page), []);
    assert.equal((await page.content()).includes("Finance Vault Item"), false);
    assert.equal((await page.content()).includes("OSM-RK1-FINANCE-KEY"), false);

    // Repeat with Touch ID (`unlock_with_biometrics`) on ArchiveVault, switching back to locked Personal mid-prompt.
    await page.evaluate(() => {
      globalThis.__osmTest.state.slots[0].status = "locked";
      globalThis.__osmTest.armDefer("unlock_with_biometrics");
    });
    await page.getByRole("button", { name: "Unlock with Touch ID" }).click();
    await page.waitForFunction(() => globalThis.__osmTest.pendingCount("unlock_with_biometrics") === 1);

    await switcher.locator(".vault-slot-row", { hasText: "Personal" }).click();
    await page.getByLabel("Vault password").waitFor();

    await page.evaluate(() => globalThis.__osmTest.resolveNext("unlock_with_biometrics"));
    await page.waitForTimeout(50);
    assert.equal(await page.getByLabel("Vault password").isVisible(), true);
    assert.deepEqual(await titles(page), []);
    assert.equal((await page.content()).includes("Archive Record"), false);

    assert.deepEqual(errors, []);
    await page.close();
  });

  it("discards stale runBreachCheck() results after a slot switch or vault lock", async () => {
    const { page, errors } = await openControlled(app);
    const switcher = page.locator(".vault-switcher");

    // Start a deferred HIBP check on Personal.
    await page.locator(".nav-list").getByRole("button", { name: /Needs attention/ }).click();
    await page.getByTestId("breach-reminder").getByRole("button", { name: "Check…" }).click();
    await page.evaluate(() => globalThis.__osmTest.armDefer("check_breached_passwords"));
    await page.getByRole("dialog", { name: "Check for breached passwords" }).getByRole("button", { name: "Check now" }).click();
    await page.waitForFunction(() => globalThis.__osmTest.pendingCount("check_breached_passwords") === 1);

    // Switch to Work while Personal's breach check is still in flight (modal backdrop is open while checking).
    const breachDialog = page.getByRole("dialog", { name: "Check for breached passwords" });
    await page.evaluate(() => { document.querySelectorAll(".vault-slot-row")[1].click(); });
    await breachDialog.waitFor({ state: "detached" });
    await page.locator(".nav-list").getByRole("button", { name: /All items/ }).click();
    await page.locator(".entry-row", { hasText: "Work Secret" }).waitFor();

    // Resolve Personal's stale HIBP check with an ID that even collides with Work's item ID.
    await page.evaluate(() => {
      globalThis.__osmTest.resolveNext("check_breached_passwords", {
        breached: [{ id: "work-1", count: 9999 }],
        checkedLogins: 1,
        truncated: false,
      });
    });
    await page.waitForTimeout(50);
    assert.equal(await page.locator(".attention-note", { hasText: /9,999/ }).count(), 0);
    assert.equal(await page.locator(".toast", { hasText: /breached/ }).count(), 0);

    // Work's breach button must NOT be stuck in "Checking…" and can start its own check.
    await page.locator(".nav-list").getByRole("button", { name: /Needs attention/ }).click();
    const checkBtn = page.getByTestId("breach-reminder").getByRole("button", { name: "Check…" });
    await checkBtn.waitFor();
    assert.equal(await checkBtn.isDisabled(), false);

    // Now start a deferred HIBP check on Work, lock the vault mid-check, then resolve the stale response.
    await checkBtn.click();
    await page.evaluate(() => globalThis.__osmTest.armDefer("check_breached_passwords"));
    await page.getByRole("dialog", { name: "Check for breached passwords" }).getByRole("button", { name: "Check now" }).click();
    await page.waitForFunction(() => globalThis.__osmTest.pendingCount("check_breached_passwords") === 1);

    await page.evaluate(() => globalThis.__osmTest.emit("vault-locked", "screen_locked"));
    await page.getByLabel("Vault password").waitFor();

    await page.evaluate(() => {
      globalThis.__osmTest.resolveNext("check_breached_passwords", {
        breached: [{ id: "work-1", count: 7777 }],
        checkedLogins: 1,
        truncated: false,
      });
    });
    await page.waitForTimeout(50);
    assert.equal(await page.getByLabel("Vault password").isVisible(), true);
    assert.equal(await page.locator(".toast", { hasText: /breached/ }).count(), 0);

    assert.deepEqual(errors, []);
    await page.close();
  });

  it("guards vault-changed against stale post-lock refreshes and handles IPC rejections cleanly", async () => {
    const { page, errors } = await openControlled(app);

    // Emit vault-changed while list_entries is deferred, then lock before list_entries resolves.
    await page.evaluate(() => {
      globalThis.__osmTest.armDefer("list_entries", "vault-changed-stale");
      globalThis.__osmTest.emit("vault-changed");
    });
    await page.waitForFunction(() => globalThis.__osmTest.pendingCount("list_entries") === 1);

    await page.evaluate(() => globalThis.__osmTest.emit("vault-locked", "screen_locked"));
    await page.getByLabel("Vault password").waitFor();
    assert.deepEqual(await titles(page), []);

    // Resolving the stale vault-changed list_entries must NOT repopulate entries while locked.
    await page.evaluate(() => globalThis.__osmTest.resolveNext("list_entries"));
    await page.waitForTimeout(50);
    assert.equal(await page.getByLabel("Vault password").isVisible(), true);
    assert.deepEqual(await titles(page), []);

    // Unlock Personal again, then trigger vault-changed whose list_entries rejects (e.g. locked mid-flight):
    // must NOT produce an unhandled promise rejection.
    await page.getByLabel("Vault password").fill("personal-pass");
    await page.getByRole("button", { name: "Unlock", exact: true }).click();
    await page.locator(".entry-row", { hasText: "Personal Bank" }).waitFor();

    await page.evaluate(() => {
      globalThis.__osmTest.armDefer("list_entries", "vault-changed-err");
      globalThis.__osmTest.emit("vault-changed");
    });
    await page.waitForFunction(() => globalThis.__osmTest.pendingCount("list_entries") === 1);
    await page.evaluate(() => globalThis.__osmTest.rejectNext("list_entries", { code: "locked", message: "vault is locked" }));
    await page.waitForTimeout(50);

    assert.deepEqual(errors, []);
    await page.close();
  });

  it("closes transient modals and cancels pending SSH key imports on slot switch and lock", async () => {
    const { page, errors } = await openControlled(app);
    const switcher = page.locator(".vault-switcher");

    // 1) Open SSH key modal into encrypted-key passphrase step, then switch slots -> closes modal & cancels import.
    await page.locator(".entry-row", { hasText: "Personal Note" }).click();
    await page.getByRole("button", { name: "Add SSH key" }).click();
    const sshDialog = page.getByRole("dialog", { name: "Add an SSH key" });
    await sshDialog.waitFor();
    await sshDialog.getByRole("button", { name: "Import OpenSSH key…" }).click();
    await sshDialog.getByTestId("ssh-passphrase-form").waitFor();

    await page.evaluate(() => globalThis.__osmTest.clearCalls());
    await page.evaluate(() => {
      // Simulate switching slot programmatically / via shortcut or sidebar while modal is open.
      document.querySelectorAll(".vault-slot-row")[1].click();
    });
    await sshDialog.waitFor({ state: "detached" });
    await page.locator(".entry-row", { hasText: "Work Secret" }).waitFor();
    assert.ok(await page.evaluate(() => globalThis.__osmTest.callCount("cancel_ssh_key_import") >= 1));

    // 2) Open Generator modal on Work, then switch to Personal -> Generator modal closes.
    await page.getByRole("button", { name: "Generator" }).click();
    const genDialog = page.getByRole("dialog", { name: "Password generator" });
    await genDialog.waitFor();
    await page.evaluate(() => { document.querySelectorAll(".vault-slot-row")[0].click(); });
    await genDialog.waitFor({ state: "detached" });
    await page.locator(".entry-row", { hasText: "Personal Bank" }).waitFor();

    // 3) Open Add vault modal on Personal, then lock via vault-locked event -> modal closes & cancel_ssh_key_import runs.
    await page.getByRole("button", { name: "Add vault" }).click();
    const addDialog = page.getByRole("dialog", { name: "Add vault" });
    await addDialog.waitFor();
    await page.evaluate(() => {
      globalThis.__osmTest.clearCalls();
      globalThis.__osmTest.emit("vault-locked", "screen_locked");
    });
    await addDialog.waitFor({ state: "detached" });
    await page.getByLabel("Vault password").waitFor();
    assert.ok(await page.evaluate(() => globalThis.__osmTest.callCount("cancel_ssh_key_import") >= 1));

    // 4) Unlock Personal, open Manage vault modal, then emit vault-locked -> Manage modal closes.
    await page.getByLabel("Vault password").fill("personal-pass");
    await page.getByRole("button", { name: "Unlock", exact: true }).click();
    await page.locator(".entry-row", { hasText: "Personal Bank" }).waitFor();
    await page.getByRole("button", { name: "Manage Personal" }).click();
    const manageDialog = page.getByRole("dialog", { name: "Manage vault" });
    await manageDialog.waitFor();
    await page.evaluate(() => globalThis.__osmTest.emit("vault-locked", "screen_locked"));
    await manageDialog.waitFor({ state: "detached" });

    assert.deepEqual(errors, []);
    await page.close();
  });
});
