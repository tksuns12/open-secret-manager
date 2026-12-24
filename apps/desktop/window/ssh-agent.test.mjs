// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// Opt-in Desktop SSH Agent settings, SSH key generation/removal, and
// signing approval modal verification in the real WebKit window.

import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import { edges, SMALLEST_SIZE, scrollsSideways, start, titles } from "./harness.mjs";

describe("opt-in Desktop SSH Agent and SSH keys", () => {
  let app;
  before(async () => { app = await start(); });
  after(async () => { await app.stop(); });

  it("generates, copies, removes an SSH key, toggles SSH Agent in Settings, and approves signing requests", async () => {
    const { page, errors } = await app.open();
    await page.setViewportSize(SMALLEST_SIZE);
    await page.locator(".entry-row", { hasText: "Recovery codes" }).click();

    // Generate a fresh Ed25519 SSH key on a secure note.
    await page.getByRole("button", { name: "Add SSH key" }).click();
    const keyDialog = page.getByRole("dialog", { name: "Add an SSH key" });
    await keyDialog.waitFor();
    await keyDialog.getByPlaceholder("e.g. dev@workstation").fill("dev@laptop");
    await keyDialog.getByRole("button", { name: "Generate SSH key" }).click();
    const card = page.getByTestId("ssh-key-card");
    await card.waitFor();
    assert.match(await card.innerText(), /ssh-ed25519/);
    assert.match(await card.innerText(), /SHA256:/);
    assert.match(await card.innerText(), /dev@laptop/);
    assert.equal(await scrollsSideways(page), false);

    // Copy public key toast.
    await card.getByRole("button", { name: "Copy public key" }).click();
    await page.getByText("SSH public key copied").waitFor();

    // Git commit signing helper: validates principal strictly, copies/exports allowed_signers, copies Git config.
    await card.getByRole("button", { name: "Git commit signing" }).click();
    const gitPanel = card.getByTestId("ssh-git-panel");
    await gitPanel.waitFor();
    const principalInput = gitPanel.getByLabel("Git signing identity");
    assert.equal(await principalInput.inputValue(), "dev@laptop");
    await principalInput.fill("bad principal\"name");
    await gitPanel.getByRole("button", { name: "Copy allowed_signers" }).click();
    const principalAlert = gitPanel.getByRole("alert");
    await principalAlert.waitFor();
    assert.match(await principalAlert.innerText(), /whitespace|quotes/i);

    await principalInput.fill("dev@example.com");
    await gitPanel.getByRole("button", { name: "Copy allowed_signers" }).click();
    await page.getByText("allowed_signers line copied").waitFor();
    await gitPanel.getByRole("button", { name: "Save allowed_signers…" }).click();
    await page.getByText("Saved allowed_signers").waitFor();
    await gitPanel.getByRole("button", { name: "Copy Git signing config" }).click();
    await page.getByText("Git SSH signing setup copied").waitFor();
    assert.equal(await scrollsSideways(page), false);

    // Open Settings -> SSH Agent is OFF by default, toggle ON, snippet appears.
    await page.getByRole("button", { name: "Settings" }).click();
    const sshCard = page.getByTestId("settings-ssh-agent");
    await sshCard.waitFor();
    const checkbox = sshCard.getByRole("checkbox", { name: "Enable local SSH Agent" });
    assert.equal(await checkbox.isChecked(), false);
    await checkbox.check();
    await sshCard.getByText(/IdentityAgent/).waitFor();
    await sshCard.getByText("Running · 1 unlocked key").waitFor();
    assert.equal(await scrollsSideways(page), false);
    await sshCard.getByRole("button", { name: "Copy ~/.ssh/config snippet" }).click();
    await page.getByText("SSH config snippet copied").waitFor();
    await page.getByRole("button", { name: "Close" }).click();

    // Remove SSH key with inline confirmation.
    await card.getByRole("button", { name: "Remove SSH key" }).click();
    await card.getByRole("button", { name: "Remove SSH key" }).click();
    await page.getByText("SSH key removed").waitFor();
    assert.equal(await page.getByTestId("ssh-key-card").count(), 0);
    assert.deepEqual(errors, []);
    await page.close();

    // SSH Sign Approval modal (`?ssh&ssh-sign`) shows Git SSHSIG context, hash algorithm, vault badge, and approve/10-min/deny.
    const sign = await app.open("?ssh&ssh-sign");
    await sign.page.setViewportSize(SMALLEST_SIZE);
    const signDialog = sign.page.getByRole("dialog", { name: "Git commit / tag signature" });
    await signDialog.waitFor();
    const approval = signDialog.getByTestId("ssh-sign-approval");
    await approval.waitFor();
    const approvalText = await approval.innerText();
    assert.match(approvalText, /Personal/);
    assert.match(approvalText, /Recovery codes/);
    assert.match(approvalText, /SSHSIG · git/);
    assert.match(approvalText, /sha512/);
    assert.match(approvalText, /SHA256:/);
    assert.equal(await scrollsSideways(sign.page), false);
    await approval.getByRole("button", { name: "Approve & allow for 10 min" }).click();
    await sign.page.getByText("SSH signature approved · allowed for 10 minutes").waitFor();
    assert.equal(await sign.page.getByTestId("ssh-sign-approval").count(), 0);
    assert.deepEqual(sign.errors, []);
    await sign.page.close();

    // Korean locale Git SSHSIG modal + sha256 badge.
    const koSign = await app.open("?lang=ko&ssh&ssh-sign&ssh-sign-sha256");
    await koSign.page.setViewportSize(SMALLEST_SIZE);
    const koDialog = koSign.page.getByRole("dialog", { name: "Git 커밋·태그 서명" });
    await koDialog.waitFor();
    const koText = await koDialog.getByTestId("ssh-sign-approval").innerText();
    assert.match(koText, /SSHSIG · git/);
    assert.match(koText, /sha256/);
    assert.equal(await scrollsSideways(koSign.page), false);
    assert.deepEqual(koSign.errors, []);
    await koSign.page.close();
  });

  it("prompts for a passphrase on encrypted OpenSSH key import, handles retries, and imports on success", async () => {
    const { page, errors } = await app.open("?ssh-passphrase");
    await page.setViewportSize(SMALLEST_SIZE);
    await page.locator(".entry-row", { hasText: "Recovery codes" }).click();

    await page.getByRole("button", { name: "Add SSH key" }).click();
    const keyDialog = page.getByRole("dialog", { name: "Add an SSH key" });
    await keyDialog.waitFor();
    await keyDialog.getByPlaceholder("e.g. dev@workstation").fill("ops@prod");
    await keyDialog.getByRole("button", { name: "Import OpenSSH key…" }).click();

    const passphraseForm = keyDialog.getByTestId("ssh-passphrase-form");
    await passphraseForm.waitFor();
    assert.match(await passphraseForm.innerText(), /id_ed25519_encrypted/);
    assert.equal(await scrollsSideways(page), false);

    // Wrong passphrase shows inline error and allows retrying without re-picking the file.
    const input = passphraseForm.getByLabel("SSH key passphrase");
    await input.fill("wrong-pass");
    await passphraseForm.getByRole("button", { name: "Unlock & import" }).click();
    const alert = passphraseForm.getByRole("alert");
    await alert.waitFor();
    assert.match(await alert.innerText(), /invalid SSH key passphrase/i);
    assert.equal(await input.inputValue(), "");

    // Correct passphrase completes import and closes the modal.
    await input.fill("test-pass");
    await passphraseForm.getByRole("button", { name: "Unlock & import" }).click();
    await page.getByText("SSH key imported and saved").waitFor();
    const card = page.getByTestId("ssh-key-card");
    await card.waitFor();
    assert.match(await card.innerText(), /ops@prod/);
    assert.equal(await scrollsSideways(page), false);
    assert.deepEqual(errors, []);
    await page.close();
  });

  it("filters items with the SSH keys sidebar chip and preserves layout at 960×680", async () => {
    const { page, errors } = await app.open("?ssh", SMALLEST_SIZE);
    const nav = page.getByRole("navigation", { name: "Vault filters" });
    const sshFilter = nav.getByRole("button", { name: /SSH keys/ });
    assert.equal(await sshFilter.locator(".nav-count").textContent(), "1");

    await sshFilter.click();
    assert.equal(await sshFilter.getAttribute("aria-current"), "page");
    assert.deepEqual(await titles(page), ["Recovery codes"]);
    assert.equal(await scrollsSideways(page), false);
    assert.equal(await page.evaluate(() => document.documentElement.scrollHeight > window.innerHeight), false);
    const deviceCard = await edges(page.locator(".device-card"));
    assert.ok(deviceCard.top >= 0 && deviceCard.bottom <= SMALLEST_SIZE.height, `device card outside 960×680 (${deviceCard.top} to ${deviceCard.bottom})`);

    // Removing the only SSH key updates the count and shows the empty list state.
    await page.locator(".entry-row", { hasText: "Recovery codes" }).click();
    const card = page.getByTestId("ssh-key-card");
    await card.waitFor();
    await card.getByRole("button", { name: "Remove SSH key" }).click();
    await card.getByRole("button", { name: "Remove SSH key" }).click();
    await page.getByText("SSH key removed").waitFor();
    assert.equal(await sshFilter.locator(".nav-count").textContent(), "0");
    assert.deepEqual(await titles(page), []);
    await page.getByText("No matching items").waitFor();
    assert.deepEqual(errors, []);
    await page.close();

    // Korean locale renders the localized SSH keys sidebar filter cleanly.
    const ko = await app.open("?lang=ko&ssh", SMALLEST_SIZE);
    const koSshFilter = ko.page.getByRole("navigation", { name: "볼트 필터" }).getByRole("button", { name: /SSH 키/ });
    assert.equal(await koSshFilter.locator(".nav-count").textContent(), "1");
    await koSshFilter.click();
    assert.deepEqual(await titles(ko.page), ["Recovery codes"]);
    assert.equal(await scrollsSideways(ko.page), false);
    assert.deepEqual(ko.errors, []);
    await ko.page.close();
  });
});
