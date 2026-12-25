// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// Encrypted KeePass `.kdbx` v4.0 export UI: master password confirmation,
// KDBX password confirmation & mismatch check, optional keyfile staging/removal,
// outer cipher selection, error handling, skipped counts, and EN/KO layout (#83).

import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import { SMALLEST_SIZE, scrollsSideways, start } from "./harness.mjs";

const toast = (page) => page.locator(".toast");

describe("Encrypted KeePass (.kdbx) export (#83)", () => {
  let app;
  before(async () => { app = await start(); });
  after(async () => { await app.stop(); });

  it("validates master and KeePass passwords, supports optional keyfile and cipher choice, and reports omitted counts", async () => {
    const { page, errors } = await app.open("?attachments&ssh", SMALLEST_SIZE);
    await page.getByTitle("Export").click();

    const card = page.getByTestId("export-kdbx-card");
    await card.waitFor();
    assert.equal(await scrollsSideways(page), false, "Export dialog must not scroll sideways");

    const submit = card.getByRole("button", { name: "Export encrypted .kdbx" });
    assert.equal(await submit.isDisabled(), true);

    const currentPw = card.getByLabel("Current device password for KeePass export");
    const newPw = card.getByLabel("New KeePass database password");
    const confirmPw = card.getByLabel("Confirm KeePass database password");

    // Password mismatch shows an alert and does not export.
    await currentPw.fill("correct horse battery staple");
    await newPw.fill("archive-password-1");
    await confirmPw.fill("archive-password-2");
    await submit.click();
    await card.getByRole("alert").filter({ hasText: "The two KeePass passwords differ" }).waitFor();
    assert.equal(await card.getByTestId("export-kdbx-banner").count(), 0);

    // Wrong current device password is refused cleanly.
    await currentPw.fill("wrong");
    await confirmPw.fill("archive-password-1");
    await submit.click();
    await toast(page).filter({ hasText: "That is not this device's current password · nothing was exported" }).waitFor();
    assert.equal(await card.getByTestId("export-kdbx-banner").count(), 0);

    // Existing destination file is refused without overwrite.
    await currentPw.fill("exists");
    await submit.click();
    await toast(page).filter({ hasText: "A file of that name is already there" }).waitFor();

    // Optional keyfile selection and removal + AES-256-CBC selection + successful export.
    await card.getByRole("button", { name: "Choose key file…" }).click();
    await card.getByText("export.keyx").waitFor();
    await card.getByRole("button", { name: "Remove" }).click();
    assert.equal(await card.getByText("export.keyx").count(), 0);

    // Re-attach keyfile and export with AES-256-CBC.
    await card.getByRole("button", { name: "Choose key file…" }).click();
    await card.getByText("export.keyx").waitFor();
    await card.getByLabel("KeePass outer cipher").selectOption("aes256");
    await currentPw.fill("correct horse battery staple");
    await submit.click();

    const banner = card.getByTestId("export-kdbx-banner");
    await banner.waitFor();
    const bannerText = await banner.textContent();
    assert.match(bannerText, /Exported as encrypted KeePass \(\.kdbx\)/);
    assert.match(bannerText, /\(aes256\)\.kdbx/);
    assert.match(bannerText, /6 items: 4 logins, 1 secure note, 1 card/);
    assert.match(bannerText, /2 attachments/);
    assert.match(bannerText, /1 passkey omitted/);
    assert.match(bannerText, /1 SSH key omitted/);

    // Passwords and staged keyfile are cleared after successful export.
    assert.equal(await currentPw.inputValue(), "");
    assert.equal(await newPw.inputValue(), "");
    assert.equal(await confirmPw.inputValue(), "");
    assert.equal(await card.getByText("export.keyx").count(), 0);

    assert.deepEqual(errors, []);
    await page.close();
  });

  it("renders Korean localization cleanly at minimum desktop width without overflow", async () => {
    const { page, errors } = await app.open("?lang=ko", SMALLEST_SIZE);
    await page.getByTitle("내보내기").click();
    const card = page.getByTestId("export-kdbx-card");
    await card.waitFor();
    assert.match(await card.textContent(), /암호화된 KeePass \(\.kdbx\)/);
    assert.equal(await scrollsSideways(page), false, "Korean Export dialog must not scroll sideways");
    assert.deepEqual(errors, []);
    await page.close();
  });
});
