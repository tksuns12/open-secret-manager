// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// Opt-in Desktop system tray / menu bar Settings UI (#85).

import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import { SMALLEST_SIZE, scrollsSideways, start } from "./harness.mjs";

describe("Opt-in system tray / menu bar mode (#85)", () => {
  let app;
  before(async () => { app = await start(); });
  after(async () => { await app.stop(); });

  it("starts OFF by default, toggles cleanly, degrades fail-safe when unavailable, and stays disabled while locked", async () => {
    const { page, errors } = await app.open("", SMALLEST_SIZE);

    await page.getByRole("button", { name: "Settings" }).click();
    const card = page.getByTestId("settings-tray-mode");
    await card.waitFor();

    const toggle = card.getByRole("checkbox", { name: "Keep in system tray / menu bar when closing window" });
    assert.equal(await toggle.isChecked(), false);
    assert.equal(await toggle.isDisabled(), false);

    // Enable tray mode -> becomes active with notice.
    await toggle.check();
    await page.getByText("System tray mode enabled").waitFor();
    assert.equal(await toggle.isChecked(), true);
    await card.getByText("Active in system tray / menu bar").waitFor();
    assert.equal(await scrollsSideways(page), false);

    // Disable tray mode -> turns off cleanly.
    await toggle.uncheck();
    await page.getByText("System tray mode disabled").waitFor();
    assert.equal(await toggle.isChecked(), false);

    // While locked, the toggle is disabled and shows the locked hint.
    await page.getByRole("button", { name: "Lock" }).click();
    await page.getByRole("button", { name: "Settings" }).click();
    const lockedCard = page.getByTestId("settings-tray-mode");
    await lockedCard.waitFor();
    assert.equal(await lockedCard.getByRole("checkbox", { name: "Keep in system tray / menu bar when closing window" }).isDisabled(), true);
    await lockedCard.getByText("Unlock the vault to change system tray mode.").waitFor();
    assert.deepEqual(errors, []);
    await page.close();

    // Unavailable desktop session (e.g. sandboxed Wayland without StatusNotifier)
    // degrades gracefully: stays OFF and surfaces the non-secret error message.
    const unavailable = await app.open("?tray-unavailable", SMALLEST_SIZE);
    await unavailable.page.getByRole("button", { name: "Settings" }).click();
    const unavailableCard = unavailable.page.getByTestId("settings-tray-mode");
    await unavailableCard.waitFor();
    const unavailableToggle = unavailableCard.getByRole("checkbox", { name: "Keep in system tray / menu bar when closing window" });
    await unavailableToggle.click();
    await unavailable.page.getByText("System tray is unavailable in this desktop session").waitFor();
    assert.equal(await unavailableToggle.isChecked(), false);
    await unavailableCard.getByRole("alert").waitFor();
    assert.equal(await scrollsSideways(unavailable.page), false);
    assert.deepEqual(unavailable.errors, []);
    await unavailable.page.close();

    // Korean locale renders cleanly at 960×680 with zero horizontal overflow.
    const ko = await app.open("?lang=ko", SMALLEST_SIZE);
    await ko.page.getByRole("button", { name: "설정" }).click();
    const koCard = ko.page.getByTestId("settings-tray-mode");
    await koCard.waitFor();
    const koToggle = koCard.getByRole("checkbox", { name: "창을 닫을 때 시스템 트레이 / 메뉴 막대에 유지" });
    await koToggle.check();
    await ko.page.getByText("시스템 트레이 모드가 켜졌습니다").waitFor();
    await koCard.getByText("시스템 트레이 / 메뉴 막대에서 활성 상태").waitFor();
    assert.equal(await scrollsSideways(ko.page), false);
    assert.deepEqual(ko.errors, []);
    await ko.page.close();
  });
});
