// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// Multiple URLs / origins per login item editor, detail view, and search (#81).

import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import { SMALLEST_SIZE, scrollsSideways, start } from "./harness.mjs";

describe("Multiple URLs / origins per login item (#81)", () => {
  let app;
  before(async () => { app = await start(); });
  after(async () => { await app.stop(); });

  it("adds, displays, searches, edits, and removes additional websites in EN and KO without overflow", async () => {
    const { page, errors } = await app.open("", SMALLEST_SIZE);

    // Create a login with primary + 2 additional websites.
    await page.getByRole("button", { name: "New item" }).click();
    await page.getByLabel("Title").fill("Corp Portal");
    await page.getByLabel("Username").fill("ada@corp.example");
    await page.getByLabel("Website").fill("https://app.corp.example");
    await page.getByRole("button", { name: "Add website" }).click();
    await page.getByLabel("Additional website 1").fill("https://sso.corp.example");
    await page.getByRole("button", { name: "Add website" }).click();
    await page.getByLabel("Additional website 2").fill("https://eu.corp.example:8443");
    assert.equal(await scrollsSideways(page), false);
    await page.getByRole("button", { name: "Create item" }).click();

    // Detail view displays primary and both additional websites.
    const card = page.locator(".record-card").first();
    await card.getByText("https://app.corp.example").waitFor();
    await card.getByText("Additional websites").waitFor();
    await card.getByText("https://sso.corp.example").waitFor();
    await card.getByText("https://eu.corp.example:8443").waitFor();

    // Search matches an additional website origin.
    const search = page.getByLabel("Search vault");
    await search.fill("eu.corp.example");
    await page.getByRole("button", { name: /Corp Portal/ }).waitFor();
    assert.equal(await page.getByRole("button", { name: /Proton Mail/ }).count(), 0);
    await search.fill("");

    // Edit item and remove one additional website.
    await page.getByRole("button", { name: "Edit" }).click();
    await page.getByRole("button", { name: "Remove website 1" }).click();
    await page.getByRole("button", { name: "Save changes" }).click();
    await card.getByText("https://eu.corp.example:8443").waitFor();
    assert.equal(await card.getByText("https://sso.corp.example").count(), 0);
    assert.equal(await scrollsSideways(page), false);
    assert.deepEqual(errors, []);
    await page.close();

    // Korean locale renders labels cleanly at 960×680 with zero overflow.
    const ko = await app.open("?lang=ko", SMALLEST_SIZE);
    await ko.page.getByRole("button", { name: "새 항목" }).click();
    await ko.page.getByRole("button", { name: "웹사이트 추가" }).click();
    await ko.page.getByLabel("추가 웹사이트 1").fill("https://sso.corp.kr");
    assert.equal(await scrollsSideways(ko.page), false);
    assert.deepEqual(ko.errors, []);
    await ko.page.close();
  });
});
