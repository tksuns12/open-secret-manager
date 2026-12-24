// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// Printable Offline Emergency Recovery Kit modal, black-on-white @media print
// layout (independent of dark mode), EN/KO localization, and immediate DOM/memory
// wipe on close, confirm, vault lock, and vault slot switch (#97).

import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import { SMALLEST_SIZE, scrollsSideways, start } from "./harness.mjs";

async function unlockPreview(page, ko = false) {
  await page.getByTitle(ko ? "볼트 잠금" : "Lock vault").click();
  await page.getByLabel(ko ? "볼트 비밀번호" : "Vault password").fill("any password, in the preview");
  await page.getByRole("button", { name: ko ? /잠금 해제/ : /Unlock/ }).click();
}

describe("Printable Offline Emergency Recovery Kit (#97)", () => {
  let app;
  before(async () => { app = await start(); });
  after(async () => { await app.stop(); });

  it("renders memory-only QR sheet, enforces black-on-white @media print in dark mode, and invokes window.print()", async () => {
    const { page, errors } = await app.open("?recovery-key&theme=dark", SMALLEST_SIZE);
    await page.evaluate(() => {
      window.__printCalls = 0;
      window.print = () => { window.__printCalls += 1; };
    });

    // Pending recovery key appears on unlock.
    await unlockPreview(page);
    await page.getByRole("button", { name: "Print Emergency Recovery Kit…" }).click();
    const dialog = page.getByRole("dialog", { name: "Print Emergency Recovery Kit" });
    await dialog.waitFor();
    const sheet = dialog.getByTestId("recovery-kit-sheet");
    await sheet.waitFor();

    const text = await sheet.innerText();
    assert.match(text, /Emergency Recovery Kit/);
    assert.match(text, /Personal/);
    assert.match(text, /a7c3e91b40d28f61/);
    assert.match(text, /OSM-RK1-PREVIEW-SAMPLE-NOT-A-REAL-KEY/);
    assert.match(text, /offline recovery instructions/i);

    // Crisp SVG QR path rendered strictly from memory payload.
    const qrPath = await sheet.getByTestId("recovery-kit-qr").locator("path").getAttribute("d");
    assert.ok(qrPath && qrPath.length > 20, "QR SVG path must be populated");
    assert.equal(await scrollsSideways(page), false);

    // Emulate @media print while app is in dark mode -> sheet must be pure black on white and chrome hidden.
    await page.emulateMedia({ media: "print" });
    const printStyles = await page.evaluate(() => {
      const sheetEl = document.querySelector('[data-testid="recovery-kit-sheet"]');
      const sidebarEl = document.querySelector(".sidebar");
      const mainEl = document.querySelector(".content-pane");
      const noPrintEl = document.querySelector(".recovery-kit-wrap .no-print");
      return {
        theme: document.documentElement.dataset.theme,
        sheetBg: sheetEl ? getComputedStyle(sheetEl).backgroundColor : "",
        sheetFg: sheetEl ? getComputedStyle(sheetEl).color : "",
        sidebarDisplay: sidebarEl ? getComputedStyle(sidebarEl).display : "",
        mainDisplay: mainEl ? getComputedStyle(mainEl).display : "",
        noPrintDisplay: noPrintEl ? getComputedStyle(noPrintEl).display : "",
        overflowX: document.documentElement.scrollWidth > window.innerWidth,
      };
    });
    assert.equal(printStyles.theme, "dark");
    assert.equal(printStyles.sheetBg, "rgb(255, 255, 255)");
    assert.equal(printStyles.sheetFg, "rgb(0, 0, 0)");
    assert.equal(printStyles.sidebarDisplay, "none");
    assert.equal(printStyles.mainDisplay, "none");
    assert.equal(printStyles.noPrintDisplay, "none");
    assert.equal(printStyles.overflowX, false);

    // Return to screen media and trigger Print… (calls window.print directly, never writes a file).
    await page.emulateMedia({ media: "screen" });
    await dialog.getByRole("button", { name: "Print…" }).click();
    assert.equal(await page.evaluate(() => window.__printCalls), 1);

    // Closing the modal immediately wipes the recovery kit sheet & QR from DOM.
    await dialog.getByRole("button", { name: "Close" }).first().click();
    assert.equal(await page.getByTestId("recovery-kit-sheet").count(), 0);
    assert.equal(await page.getByTestId("recovery-kit-qr").count(), 0);

    // Re-open and confirm "I stored it" -> wipes both modal and overlay banner immediately.
    await page.getByRole("button", { name: "Print Emergency Recovery Kit…" }).click();
    await page.getByTestId("recovery-kit-sheet").waitFor();
    await page.getByRole("dialog", { name: "Print Emergency Recovery Kit" }).getByRole("button", { name: "I stored it" }).click();
    assert.equal(await page.getByTestId("recovery-kit-sheet").count(), 0);
    assert.equal(await page.locator(".recovery-overlay").count(), 0);
    assert.deepEqual(errors, []);
    await page.close();
  });

  it("immediately wipes recovery kit DOM on vault lock, slot switch, and renders Korean locale cleanly", async () => {
    // 1) Vault lock while modal is open (triggered via native vault-locked event) wipes DOM immediately.
    const seed = await app.open("", SMALLEST_SIZE);
    const originUrl = new URL("/", seed.page.url()).href;
    const page = seed.page;
    const lockErrors = [];
    page.on("pageerror", (error) => lockErrors.push(error));
    await page.addInitScript(() => {
      const listeners = {};
      window.__emitNative = (name, payload) => {
        for (const fn of listeners[name] ?? []) fn({ payload });
      };
      window.__TAURI__ = {
        core: {
          invoke: async (cmd) => {
            switch (cmd) {
              case "vault_status": return "unlocked";
              case "list_vault_slots": return [{ slotId: "default", name: "Personal", badgeColor: "cobalt", order: 0, status: "unlocked", active: true, itemCount: 1, sync: { state: "local", devices: 0, pending: 0, replaced: [] } }];
              case "list_entries": return [{ id: "1", title: "GitHub", kind: "login", username: "dev@example.com", url: "https://github.com", favorite: false }];
              case "get_entry": return { id: "1", title: "GitHub", kind: "login", username: "dev@example.com", url: "https://github.com", notes: "", favorite: false, hasPassword: true, hasTotp: false, fields: [], passkeys: [], attachments: [], tags: [], revision: "r1" };
              case "pending_recovery_key": return "OSM-RK1-LOCK-WIPE-TEST-KEY";
              case "recovery_kit_data": return {
                vaultName: "Personal",
                vaultIdPrefix: "1122334455667788",
                createdDate: "2026-12-24",
                recoveryKey: "OSM-RK1-LOCK-WIPE-TEST-KEY",
                qr: { side: 29, path: "M4 4h7v1h-7z" },
              };
              case "unlock_vault": return null;
              case "lock_vault": return null;
              case "vault_problem": return null;
              case "startup_problem": return null;
              case "sync_status": return { state: "local", devices: 0, pending: 0, replaced: [] };
              case "devices": return { setup: "none", members: [], epoch: 0, quorum: 1 };
              case "settings": return { autoLockMinutes: 5, copyTotpOnFill: true, checkUpdatesPeriodically: false, generator: { length: 20, lowercase: true, uppercase: true, digits: true, symbols: true, avoidLookAlike: true, passphrase: false, words: 5, separator: "-", capitalize: false, includeNumber: false } };
              case "password_health": return { weak: [], reused: [] };
              case "backup_age": return { days: 0, due: false, device: null };
              case "biometric_unlock_status": return { available: false, enabled: false, label: null };
              case "rows_changed": return false;
              case "rows_unchecked": return false;
              case "list_held": return [];
              case "fill_request": return null;
              case "ssh_sign_request": return null;
              case "lock_when_idle": return null;
              default: return null;
            }
          },
        },
        event: {
          listen: async (event, handler) => {
            (listeners[event] ??= []).push(handler);
            return () => {};
          },
        },
      };
    });
    await page.goto(originUrl, { waitUntil: "networkidle" });
    await unlockPreview(page);
    await page.getByRole("button", { name: "Print Emergency Recovery Kit…" }).click();
    await page.getByTestId("recovery-kit-sheet").waitFor();
    assert.match(await page.getByTestId("recovery-kit-key").innerText(), /OSM-RK1-LOCK-WIPE-TEST-KEY/);
    // Simulate OS away/idle lock while modal is open -> immediate wipe from DOM.
    await page.evaluate(() => window.__emitNative("vault-locked", "screen_locked"));
    await page.getByTestId("recovery-kit-sheet").waitFor({ state: "detached" });
    assert.equal(await page.getByTestId("recovery-kit-sheet").count(), 0);
    assert.equal(await page.locator(".recovery-overlay").count(), 0);
    assert.equal(await page.evaluate(() => document.body.innerText.includes("OSM-RK1-LOCK-WIPE-TEST-KEY")), false);
    assert.deepEqual(lockErrors, []);
    await page.close();

    // 2) Switching vault slots immediately wipes recovery overlay and prevents stale kit display.
    const multi = await app.open("?multi-vault&recovery-key", SMALLEST_SIZE);
    await unlockPreview(multi.page);
    await multi.page.getByRole("button", { name: "Print Emergency Recovery Kit…" }).click();
    await multi.page.getByTestId("recovery-kit-sheet").waitFor();
    await multi.page.getByRole("dialog", { name: "Print Emergency Recovery Kit" }).getByRole("button", { name: "Close" }).first().click();
    await multi.page.locator(".vault-switcher .vault-slot-row", { hasText: "Work" }).click();
    await multi.page.locator(".entry-row", { hasText: "Work GitHub" }).waitFor();
    assert.equal(await multi.page.getByTestId("recovery-kit-sheet").count(), 0);
    assert.equal(await multi.page.locator(".recovery-overlay").count(), 0);
    assert.deepEqual(multi.errors, []);
    await multi.page.close();

    // 3) Korean locale renders localized Emergency Recovery Kit cleanly with zero horizontal scroll.
    const ko = await app.open("?lang=ko&recovery-key", SMALLEST_SIZE);
    await unlockPreview(ko.page, true);
    await ko.page.getByRole("button", { name: "비상 복구 키트 인쇄…" }).click();
    const koDialog = ko.page.getByRole("dialog", { name: "비상 복구 키트 인쇄" });
    await koDialog.waitFor();
    const koText = await koDialog.getByTestId("recovery-kit-sheet").innerText();
    assert.match(koText, /비상 복구 키트/);
    assert.match(koText, /오프라인 복구 절차/);
    assert.match(koText, /OSM-RK1-PREVIEW-SAMPLE-NOT-A-REAL-KEY/);
    assert.equal(await scrollsSideways(ko.page), false);
    assert.deepEqual(ko.errors, []);
    await ko.page.close();
  });
});
