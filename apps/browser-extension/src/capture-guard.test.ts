// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { readFileSync } from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  CaptureDeduper,
  clearStaleSaveBadgeForTab,
  clearStaleSaveBadges,
  constantTimeEqual,
  fallbackHmacSha256,
  findSubmitControl,
  isSubmitControl,
  RecentlyFilledCache,
  SUBMIT_CONTROL_SELECTOR,
  type SaveBadgeHooks,
  type SubmitControlLike,
} from "./capture-guard.ts";

const here = path.dirname(fileURLToPath(import.meta.url));
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

type MockElement = SubmitControlLike & {
  parentElement: MockElement | null;
  closest(selector: string): MockElement | null;
};

function matchesSingleSelector(el: MockElement, selector: string): boolean {
  const trimmed = selector.trim();
  const tag = el.tagName.toLowerCase();
  const typeAttr = el.getAttribute("type");
  if (trimmed === "button:not([type])") {
    return tag === "button" && typeAttr === null;
  }
  const attrMatch = /^([a-z]+)\[type=["']([^"']+)["'](?:\s+i)?\]$/i.exec(trimmed);
  if (attrMatch) {
    const [, expectedTag, expectedType] = attrMatch;
    return tag === expectedTag.toLowerCase()
      && typeAttr !== null
      && typeAttr.toLowerCase() === expectedType.toLowerCase();
  }
  return false;
}

function makeElement(
  tagName: string,
  attrs: Record<string, string | undefined> = {},
  opts: { disabled?: boolean; form?: HTMLFormElement | null; parent?: MockElement | null } = {},
): MockElement {
  const normalizedTag = tagName.toUpperCase();
  const typeAttr = attrs.type;
  const computedType = normalizedTag === "BUTTON"
    ? (typeAttr === undefined || typeAttr === "" ? "submit" : typeAttr.toLowerCase())
    : normalizedTag === "INPUT"
      ? (typeAttr ?? "text").toLowerCase()
      : undefined;

  const el: MockElement = {
    tagName: normalizedTag,
    type: computedType,
    disabled: opts.disabled ?? false,
    form: opts.form ?? null,
    parentElement: opts.parent ?? null,
    getAttribute(name: string): string | null {
      const val = attrs[name.toLowerCase()];
      return val === undefined ? null : val;
    },
    closest(selectorList: string): MockElement | null {
      const parts = selectorList.split(",");
      let current: MockElement | null = el;
      while (current) {
        if (parts.some((part) => matchesSingleSelector(current!, part))) {
          return current;
        }
        current = current.parentElement;
      }
      return null;
    },
  };
  return el;
}

test("fallbackHmacSha256 matches RFC 4231 / Node crypto HMAC-SHA-256 exactly", () => {
  const key = new TextEncoder().encode("ephemeral-test-key-32-bytes-long!");
  const message = new TextEncoder().encode("https://example.test\0alice@example.test\0SuperSecret!2026");
  const expected = createHmac("sha256", key).update(message).digest("hex");
  const actual = Buffer.from(fallbackHmacSha256(key, message)).toString("hex");
  assert.equal(actual, expected);

  // Also test key longer than 64-byte SHA-256 block size (RFC 4231 Test Case 6 shape).
  const longKey = new Uint8Array(131).fill(0xaa);
  const longExpected = createHmac("sha256", longKey).update(message).digest("hex");
  const longActual = Buffer.from(fallbackHmacSha256(longKey, message)).toString("hex");
  assert.equal(longActual, longExpected);

  assert.equal(constantTimeEqual(actual, expected), true);
  assert.equal(constantTimeEqual(actual, `${actual.slice(0, -1)}${actual.endsWith("0") ? "1" : "0"}`), false);
  assert.equal(constantTimeEqual("abc", "abcd"), false);
});

test("RecentlyFilledCache stores only non-extractable HMAC digests (zero plaintext), matches/rejects accurately, and evicts on TTL", async () => {
  let generateKeyCalls = 0;
  let capturedExtractable: boolean | null = null;
  let capturedUsages: readonly KeyUsage[] = [];
  const realSubtle = globalThis.crypto.subtle;

  const spiedSubtle = {
    async generateKey(
      algorithm: HmacKeyGenParams,
      extractable: boolean,
      keyUsages: readonly KeyUsage[],
    ) {
      generateKeyCalls += 1;
      capturedExtractable = extractable;
      capturedUsages = keyUsages;
      return realSubtle.generateKey(algorithm, extractable, keyUsages);
    },
    sign: realSubtle.sign.bind(realSubtle),
  } as unknown as SubtleCrypto;

  const cache = new RecentlyFilledCache({ ttlMs: 80, subtle: spiedSubtle });
  try {
    // Lazy key generation: zero calls before first record.
    assert.equal(generateKeyCalls, 0);

    const secretPassword = "My-Ultra-Secret-Password-99!";
    const username = "alice@bank.example";
    const origin = "https://bank.example";
    const url = "https://bank.example/login?next=/home";

    await cache.record(10, origin, username, secretPassword, url);
    assert.equal(generateKeyCalls, 1);
    assert.equal(capturedExtractable, false);
    assert.deepEqual([...capturedUsages], ["sign"]);

    // Stored snapshot holds only 64-char hex digests — zero plaintext credentials or URLs.
    const snapshot = cache.peek(10);
    assert.ok(snapshot);
    assert.match(snapshot.fullDigest, /^[0-9a-f]{64}$/);
    assert.match(snapshot.passwordOnlyDigest, /^[0-9a-f]{64}$/);
    assert.ok(snapshot.urlDigest && /^[0-9a-f]{64}$/.test(snapshot.urlDigest));
    const serialized = JSON.stringify(snapshot);
    assert.equal(serialized.includes(secretPassword), false);
    assert.equal(serialized.includes(username), false);
    assert.equal(serialized.includes(origin), false);
    assert.equal(serialized.includes("/login"), false);

    // Identical credentials (and password-only capture) match within TTL.
    assert.equal(await cache.matches(10, origin, username, secretPassword), true);
    assert.equal(await cache.matches(10, origin, ` ${username} `, secretPassword), true);
    assert.equal(await cache.matches(10, origin, "", secretPassword), true);

    // Mismatched password, username, origin, or tab are rejected.
    assert.equal(await cache.matches(10, origin, username, "wrong-password"), false);
    assert.equal(await cache.matches(10, origin, "bob@bank.example", secretPassword), false);
    assert.equal(await cache.matches(10, "https://other.example", username, secretPassword), false);
    assert.equal(await cache.matches(99, origin, username, secretPassword), false);

    // Key is reused across records/matches without regenerating.
    assert.equal(generateKeyCalls, 1);

    // Wait for automatic setTimeout eviction after TTL.
    await sleep(120);
    assert.equal(cache.size, 0);
    assert.equal(cache.has(10), false);
    assert.equal(cache.peek(10), undefined);
    assert.equal(await cache.matches(10, origin, username, secretPassword), false);
  } finally {
    cache.clearAll();
  }
});

test("RecentlyFilledCache cancels prior timer on overwrite and evicts on navigation / tab removal without racing matches", async () => {
  const cache = new RecentlyFilledCache({ ttlMs: 120 });
  try {
    // Overwrite before initial TTL expires cancels the first timer.
    await cache.record(7, "https://app.example", "alice", "FirstPass!1", "https://app.example/login");
    await sleep(60);
    await cache.record(7, "https://app.example", "alice", "SecondPass!2", "https://app.example/login");
    await sleep(80); // Past the first timer (140ms > 120ms), still inside the second timer (80ms < 120ms).
    assert.equal(await cache.matches(7, "https://app.example", "alice", "FirstPass!1"), false);
    assert.equal(await cache.matches(7, "https://app.example", "alice", "SecondPass!2"), true);

    // Same-URL status=loading (e.g., POST /login reload) preserves entry while different URL or changeInfo.url evicts.
    assert.equal(await cache.onTabUpdated(7, { status: "complete" }, "https://app.example/login"), false);
    assert.equal(await cache.onTabUpdated(7, { status: "loading" }, "https://app.example/login"), false);
    assert.equal(cache.has(7), true);

    // Synchronous snapshot in matches() survives an immediate navigation eviction fired right after matches() starts.
    const inFlightMatch = cache.matches(7, "https://app.example", "alice", "SecondPass!2");
    const evictedOnUrl = await cache.onTabUpdated(7, { url: "https://app.example/dashboard" });
    assert.equal(evictedOnUrl, true);
    assert.equal(await inFlightMatch, true);
    assert.equal(cache.has(7), false);

    // Status=loading to a different URL (without changeInfo.url) evicts.
    await cache.record(8, "https://app.example", "alice", "Pass!3", "https://app.example/login");
    assert.equal(await cache.onTabUpdated(8, { status: "loading" }, "https://app.example/settings"), true);
    assert.equal(cache.has(8), false);

    // Status=loading with unknown/non-https URL (tab.url omitted) evicts.
    await cache.record(9, "https://app.example", "alice", "Pass!4", "https://app.example/login");
    assert.equal(await cache.onTabUpdated(9, { status: "loading" }, undefined), true);
    assert.equal(cache.has(9), false);

    // Explicit clear (tabs.onRemoved / tabs.onReplaced) evicts immediately.
    await cache.record(11, "https://app.example", "alice", "Pass!5", "https://app.example/login");
    cache.clear(11);
    assert.equal(cache.has(11), false);
    assert.equal(cache.size, 0);
  } finally {
    cache.clearAll();
  }
});

test("CaptureDeduper holds only keyed HMAC digest (never plaintext), deduplicates concurrent triggers, and clears on TTL / pagehide", async () => {
  const secret = "S3cr3t-Pass-Value!";
  const user = "carol@example.org";

  // Primary WebCrypto SubtleCrypto path
  const deduper = new CaptureDeduper({ ttlMs: 80 });
  try {
    // Concurrent click + submit firing back-to-back only captures once.
    const [first, second] = await Promise.all([
      deduper.shouldCapture(user, secret),
      deduper.shouldCapture(user, secret),
    ]);
    assert.equal(first, true);
    assert.equal(second, false);

    // Stored signature is a 64-char hex HMAC digest with zero plaintext.
    const sig = deduper.peekSignature();
    assert.match(sig, /^[0-9a-f]{64}$/);
    assert.equal(sig.includes(secret), false);
    assert.equal(sig.includes(user), false);

    // Immediate duplicate suppressed; different credential allowed.
    assert.equal(await deduper.shouldCapture(user, secret), false);
    assert.equal(await deduper.shouldCapture(user, "Updated-Pass-2!"), true);

    // pagehide / beforeunload (`clear()`) wipes digest immediately and allows fresh capture if unload is cancelled.
    deduper.clear();
    assert.equal(deduper.peekSignature(), "");
    assert.equal(await deduper.shouldCapture(user, "Updated-Pass-2!"), true);

    // TTL timer clears digest automatically.
    await sleep(120);
    assert.equal(deduper.peekSignature(), "");
    assert.equal(await deduper.shouldCapture(user, "Updated-Pass-2!"), true);
  } finally {
    deduper.clear();
  }

  // Fallback path when crypto.subtle is unavailable still stores only a keyed 64-char hex digest.
  const fallbackDeduper = new CaptureDeduper({ ttlMs: 80, subtle: null });
  try {
    assert.equal(await fallbackDeduper.shouldCapture(user, secret), true);
    const sig = fallbackDeduper.peekSignature();
    assert.match(sig, /^[0-9a-f]{64}$/);
    assert.equal(sig.includes(secret), false);
    assert.equal(sig.includes(user), false);
    assert.equal(await fallbackDeduper.shouldCapture(user, secret), false);
    fallbackDeduper.clear();
    assert.equal(fallbackDeduper.peekSignature(), "");
  } finally {
    fallbackDeduper.clear();
  }
});

test("passkey-bridge submit-control matcher accepts only submit controls and ignores button[type=button] / button[type=reset]", () => {
  const form = {} as HTMLFormElement;

  const defaultButton = makeElement("button", {}, { form });
  const explicitSubmitBtn = makeElement("button", { type: "submit" }, { form });
  const uppercaseSubmitBtn = makeElement("button", { type: "SUBMIT" }, { form });
  const submitInput = makeElement("input", { type: "submit" }, { form });
  const iconInsideSubmit = makeElement("svg", {}, { parent: explicitSubmitBtn });

  const eyeToggleBtn = makeElement("button", { type: "button" }, { form });
  const iconInsideEyeToggle = makeElement("svg", {}, { parent: eyeToggleBtn });
  const resetBtn = makeElement("button", { type: "reset" }, { form });
  const inputButton = makeElement("input", { type: "button" }, { form });
  const inputReset = makeElement("input", { type: "reset" }, { form });
  const disabledSubmitBtn = makeElement("button", { type: "submit" }, { form, disabled: true });
  const plainDiv = makeElement("div", {});

  // Allowed submit controls
  assert.equal(isSubmitControl(defaultButton), true);
  assert.equal(isSubmitControl(explicitSubmitBtn), true);
  assert.equal(isSubmitControl(uppercaseSubmitBtn), true);
  assert.equal(isSubmitControl(submitInput), true);

  assert.equal(findSubmitControl(defaultButton as unknown as EventTarget), defaultButton as unknown);
  assert.equal(findSubmitControl(explicitSubmitBtn as unknown as EventTarget), explicitSubmitBtn as unknown);
  assert.equal(findSubmitControl(uppercaseSubmitBtn as unknown as EventTarget), uppercaseSubmitBtn as unknown);
  assert.equal(findSubmitControl(submitInput as unknown as EventTarget), submitInput as unknown);
  assert.equal(findSubmitControl(iconInsideSubmit as unknown as EventTarget), explicitSubmitBtn as unknown);

  // Ignored non-submit and disabled controls
  assert.equal(isSubmitControl(eyeToggleBtn), false);
  assert.equal(isSubmitControl(resetBtn), false);
  assert.equal(isSubmitControl(inputButton), false);
  assert.equal(isSubmitControl(inputReset), false);
  assert.equal(isSubmitControl(disabledSubmitBtn), false);
  assert.equal(isSubmitControl(plainDiv), false);

  assert.equal(findSubmitControl(eyeToggleBtn as unknown as EventTarget), null);
  assert.equal(findSubmitControl(iconInsideEyeToggle as unknown as EventTarget), null);
  assert.equal(findSubmitControl(resetBtn as unknown as EventTarget), null);
  assert.equal(findSubmitControl(inputButton as unknown as EventTarget), null);
  assert.equal(findSubmitControl(inputReset as unknown as EventTarget), null);
  assert.equal(findSubmitControl(disabledSubmitBtn as unknown as EventTarget), null);
  assert.equal(findSubmitControl(plainDiv as unknown as EventTarget), null);
  assert.equal(findSubmitControl(null), null);

  assert.equal(SUBMIT_CONTROL_SELECTOR.includes("button:not([type])"), true);
  assert.equal(SUBMIT_CONTROL_SELECTOR.includes('button[type="submit"'), true);
  assert.equal(SUBMIT_CONTROL_SELECTOR.includes('input[type="submit"'), true);
  assert.equal(SUBMIT_CONTROL_SELECTOR.includes('input[type="button"'), false);
});

test("stale '+' save-offer badges are cleared on SW startup and tab navigation/activation without touching active saves or other badges", async () => {
  const badges = new Map<number, string>([
    [1, "+"], // stale after SW restart (no pending save)
    [2, "+"], // active pending save in memory
    [3, "✓"], // filled badge (must not be touched)
    [4, "!"], // problem badge (must not be touched)
    [5, ""],  // empty badge
    [6, "+"], // stale '+' on a tab that concurrently starts a waiting request
    [7, "+"], // stale '+' that receives a fresh pending save during getBadgeText
  ]);
  const pendingSaves = new Set<number>([2]);
  const activeNonSave = new Set<number>([6]);
  const clearedCalls: number[] = [];

  const hooks: SaveBadgeHooks = {
    async getBadgeText(tabId) {
      if (tabId === 7) {
        // Simulate a concurrent capture_login arriving while getBadgeText is awaiting.
        pendingSaves.add(7);
      }
      if (tabId === 404) {
        throw new Error("No tab with id: 404");
      }
      return badges.get(tabId) ?? "";
    },
    clearBadge(tabId) {
      clearedCalls.push(tabId);
      badges.set(tabId, "");
    },
    hasPendingSave: (tabId) => pendingSaves.has(tabId),
    hasActiveNonSaveStatus: (tabId) => activeNonSave.has(tabId),
    queryTabIds: async () => [1, 2, 3, 4, 5, 6, 7, 404],
  };

  const cleared = await clearStaleSaveBadges(hooks);
  assert.deepEqual(cleared, [1]);
  assert.deepEqual(clearedCalls, [1]);
  assert.equal(badges.get(1), "");
  assert.equal(badges.get(2), "+");
  assert.equal(badges.get(3), "✓");
  assert.equal(badges.get(4), "!");
  assert.equal(badges.get(6), "+");
  assert.equal(badges.get(7), "+");

  // Single-tab reconciliation (e.g., tabs.onUpdated / tabs.onActivated) clears once pending save disappears.
  pendingSaves.delete(2);
  assert.equal(await clearStaleSaveBadgeForTab(2, hooks), true);
  assert.equal(badges.get(2), "");
  // Calling again after already cleared is a no-op.
  assert.equal(await clearStaleSaveBadgeForTab(2, hooks), false);
  // Closed tab error is handled gracefully.
  assert.equal(await clearStaleSaveBadgeForTab(404, hooks), false);
});

test("extension scripts and manifests preserve security and permission invariants for issue #104", () => {
  const stripComments = (src: string) => src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "");
  const bgSrc = stripComments(readFileSync(path.resolve(here, "./background.ts"), "utf8"));
  const bridgeSrc = stripComments(readFileSync(path.resolve(here, "./passkey-bridge.ts"), "utf8"));

  // background.ts uses RecentlyFilledCache (never stores plaintext password/username in recentlyFilled)
  assert.match(bgSrc, /new RecentlyFilledCache/);
  assert.doesNotMatch(bgSrc, /recentlyFilled\.set\(/);
  assert.match(bgSrc, /chrome\.tabs\.onActivated\.addListener/);
  assert.match(bgSrc, /clearStaleSaveBadges\(/);
  assert.match(bgSrc, /clearStaleSaveBadgeForTab\(/);

  // passkey-bridge.ts uses CaptureDeduper + findSubmitControl + pagehide/beforeunload cleanup
  assert.match(bridgeSrc, /new CaptureDeduper/);
  assert.match(bridgeSrc, /findSubmitControl\(/);
  assert.doesNotMatch(bridgeSrc, /lastCaptureSig/);
  assert.doesNotMatch(bridgeSrc, /closest\(["']button,/);
  assert.match(bridgeSrc, /addEventListener\(["']beforeunload["']/);
  assert.match(bridgeSrc, /addEventListener\(["']pagehide["']/);

  // Neither manifest expands permissions (no "alarms" or "tabs" added).
  for (const manifestFile of ["../manifest.chromium.json", "../manifest.firefox.json"]) {
    const manifest = JSON.parse(readFileSync(path.resolve(here, manifestFile), "utf8")) as { permissions: string[] };
    assert.deepEqual(manifest.permissions, ["activeTab", "scripting", "nativeMessaging", "storage"]);
  }
});
