// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// Opt-in automatic local encrypted backup snapshots with rotation Settings UI (#95).

import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import { SMALLEST_SIZE, scrollsSideways, start } from "./harness.mjs";

describe("Opt-in automatic local encrypted backups (#95)", () => {
  let app;
  before(async () => { app = await start(); });
  after(async () => { await app.stop(); });

  it("starts OFF by default, configures folder/schedule/retention, runs a verified snapshot, and clears cleanly", async () => {
    const { page, errors } = await app.open("", SMALLEST_SIZE);

    await page.getByRole("button", { name: "Settings" }).click();
    const card = page.getByTestId("settings-auto-backup");
    await card.waitFor();

    // Default OFF and toggle disabled until a destination folder is chosen.
    const toggle = card.getByRole("checkbox", { name: "Enable automatic local backups" });
    assert.equal(await toggle.isChecked(), false);
    assert.equal(await toggle.isDisabled(), true);

    // Choose folder -> label shown, toggle enabled.
    await card.getByRole("button", { name: "Choose folder…" }).click();
    await page.getByText("Automatic backup folder selected").waitFor();
    await card.getByText("Destination folder: OSM-Backups").waitFor();
    assert.equal(await toggle.isDisabled(), false);

    // Enable, change schedule & retention count, and trigger immediate snapshot.
    await toggle.check();
    await page.getByText("Automatic local backups updated").waitFor();
    assert.equal(await toggle.isChecked(), true);

    await card.getByLabel("Backup schedule").selectOption("daily");
    const keep = card.getByLabel("Snapshots to keep (1–50)");
    await keep.fill("12");
    await keep.blur();
    assert.equal(await keep.inputValue(), "12");

    await card.getByRole("button", { name: "Back up now" }).click();
    await page.getByText("Automatic encrypted backup verified and saved").waitFor();
    await card.getByText(/osm-auto-a7c3e91b-/).waitFor();
    await card.getByText("1 managed snapshot in folder").waitFor();
    assert.equal(await scrollsSideways(page), false);

    // Clear folder disables auto-backup cleanly.
    await card.getByRole("button", { name: "Clear folder" }).click();
    await page.getByText("Automatic backup folder cleared").waitFor();
    assert.equal(await toggle.isChecked(), false);
    assert.equal(await toggle.isDisabled(), true);
    assert.deepEqual(errors, []);
    await page.close();

    // Korean locale renders cleanly at 960×680 with zero horizontal overflow.
    const ko = await app.open("?lang=ko", SMALLEST_SIZE);
    await ko.page.getByRole("button", { name: "설정" }).click();
    const koCard = ko.page.getByTestId("settings-auto-backup");
    await koCard.waitFor();
    await koCard.getByRole("button", { name: "폴더 선택…" }).click();
    await koCard.getByText("대상 폴더: OSM-Backups").waitFor();
    assert.equal(await scrollsSideways(ko.page), false);
    assert.deepEqual(ko.errors, []);
    await ko.page.close();
  });
});
