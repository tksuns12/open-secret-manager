// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// Desktop local keyfile two-factor unlock (ADR-0007 Track A) & Policy A UI tests (#82).

import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import { SMALLEST_SIZE, scrollsSideways, start } from "./harness.mjs";

describe("Local keyfile two-factor unlock & Policy A biometrics (#82)", () => {
  let app;
  before(async () => { app = await start(); });
  after(async () => { await app.stop(); });

  it("enables, enforces Policy A biometric block, rotates, removes, and unlocks with a keyfile in EN and KO", async () => {
    // 1. Start with Touch ID enabled; enabling keyfile 2FA turns Touch ID off (Policy A).
    const { page, errors } = await app.open("?biometric-enabled", SMALLEST_SIZE);
    await page.getByRole("button", { name: "Settings" }).click();

    const kfCard = page.getByTestId("settings-keyfile-2fa");
    await kfCard.waitFor();
    await page.getByRole("button", { name: "Disable Touch ID unlock" }).waitFor();

    // Generate keyfile & enable 2FA.
    await kfCard.getByRole("button", { name: "Generate key file…" }).click();
    await kfCard.getByText("Selected key file: Open Secret Manager.key").waitFor();
    await kfCard.getByLabel("Device password for keyfile setup").fill("device-passphrase-123");
    await kfCard.getByRole("button", { name: "Enable keyfile 2FA" }).click();
    await page.getByText("Local keyfile two-factor unlock enabled · keep a backup copy of the key file").waitFor();

    // Policy A: Touch ID is now blocked & hidden from biometric enable flow.
    await page.getByTestId("biometric-blocked-by-keyfile").waitFor();
    assert.equal(await page.getByRole("button", { name: "Disable Touch ID unlock" }).count(), 0);
    assert.equal(await scrollsSideways(page), false);

    // Rotate keyfile.
    await kfCard.getByRole("button", { name: "Rotate key file" }).click();
    await kfCard.getByRole("button", { name: "Choose current key file…" }).click();
    await kfCard.getByRole("button", { name: "Generate key file…" }).click();
    await kfCard.getByLabel("Device password for keyfile rotation").fill("device-passphrase-123");
    await kfCard.getByRole("button", { name: "Rotate key file" }).click();
    await page.getByText("Local keyfile rotated · old key file no longer unlocks this device").waitFor();

    // Remove keyfile -> Policy A block clears and Touch ID enable reappears.
    await kfCard.getByRole("button", { name: "Remove key file" }).click();
    await kfCard.getByRole("button", { name: "Choose current key file…" }).click();
    await kfCard.getByLabel("Device password to remove key file").fill("device-passphrase-123");
    await kfCard.getByRole("button", { name: "Remove keyfile protection" }).click();
    await page.getByText("Local keyfile two-factor unlock removed · this device now unlocks with its password").waitFor();
    assert.equal(await page.getByTestId("biometric-blocked-by-keyfile").count(), 0);
    await page.getByRole("button", { name: "Enable Touch ID unlock" }).waitFor();
    assert.deepEqual(errors, []);
    await page.close();

    // 2. Locked keyfile vault requires picking a keyfile and hides Touch ID button.
    const locked = await app.open("?keyfile&biometric-enabled", SMALLEST_SIZE);
    await locked.page.getByRole("button", { name: "Lock vault" }).click();
    const keyfileRow = locked.page.getByTestId("unlock-keyfile-row");
    await keyfileRow.waitFor();
    assert.equal(await locked.page.getByRole("button", { name: /Unlock with Touch ID/ }).count(), 0);

    // Attempting password-only unlock prompts to choose the keyfile.
    await locked.page.getByLabel("Vault password").fill("device-passphrase-123");
    await locked.page.getByRole("button", { name: "Unlock" }).click();
    await locked.page.getByText("Choose this device's key file before unlocking").waitFor();

    // Picking keyfile then unlocking succeeds.
    await keyfileRow.getByRole("button", { name: "Choose key file…" }).click();
    await keyfileRow.getByText("Key file: vault-usb.key").waitFor();
    await locked.page.getByRole("button", { name: "Unlock" }).click();
    await locked.page.getByText("Vault unlocked").waitFor();
    assert.equal(await scrollsSideways(locked.page), false);
    assert.deepEqual(locked.errors, []);
    await locked.page.close();

    // 3. Korean locale renders cleanly at 960×680 with zero horizontal overflow.
    const ko = await app.open("?lang=ko&biometric-enabled", SMALLEST_SIZE);
    await ko.page.getByRole("button", { name: "설정" }).click();
    const koCard = ko.page.getByTestId("settings-keyfile-2fa");
    await koCard.waitFor();
    await koCard.getByRole("button", { name: "키 파일 생성…" }).click();
    await koCard.getByLabel("키 파일 설정용 기기 비밀번호").fill("device-passphrase-123");
    await koCard.getByRole("button", { name: "키 파일 2단계 인증 켜기" }).click();
    await ko.page.getByTestId("biometric-blocked-by-keyfile").waitFor();
    assert.equal(await scrollsSideways(ko.page), false);
    assert.deepEqual(ko.errors, []);
    await ko.page.close();
  });
});
