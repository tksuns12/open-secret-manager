// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// Security-hygiene helpers for credential-capture suppression, submit-control
// filtering, and MV3 stale save-badge reconciliation. Nothing here touches
// persistent storage or WASM, and all browser APIs are injected so the exact
// production logic is unit-testable on its own.

/** CSS selector restricting click-capture strictly to HTML submit controls. */
export const SUBMIT_CONTROL_SELECTOR = 'button:not([type]), button[type="submit" i], input[type="submit" i]';

/** Action badge text used for pending save-login offers. */
export const SAVE_BADGE_TEXT = "+";

/** Default suppression window after autofill (30 seconds). */
export const DEFAULT_RECENT_FILL_TTL_MS = 30_000;

/** Default dedup window for rapid capture triggers on the same page (2.5 seconds). */
export const DEFAULT_CAPTURE_DEDUP_TTL_MS = 2_500;

const encoder = new TextEncoder();

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

/** Constant-time string equality check for equal-format hex digests. */
export function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

// Minimal FIPS 180-4 SHA-256 + RFC 2104 HMAC-SHA-256 fallback used ONLY when
// `crypto.subtle` is unavailable (e.g., insecure context or mocked test runtime).
const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function rotr(value: number, bits: number): number {
  return (value >>> bits) | (value << (32 - bits));
}

function sha256(message: Uint8Array): Uint8Array {
  const len = message.length;
  const paddedLen = Math.ceil((len + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(message);
  padded[len] = 0x80;
  const view = new DataView(padded.buffer);
  const bitLenHi = Math.floor(len / 0x20000000);
  const bitLenLo = (len << 3) >>> 0;
  view.setUint32(paddedLen - 8, bitLenHi, false);
  view.setUint32(paddedLen - 4, bitLenLo, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);
  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i += 1) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;
    for (let i = 0; i < 64; i += 1) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;
      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }
    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const outView = new DataView(out.buffer);
  outView.setUint32(0, h0, false);
  outView.setUint32(4, h1, false);
  outView.setUint32(8, h2, false);
  outView.setUint32(12, h3, false);
  outView.setUint32(16, h4, false);
  outView.setUint32(20, h5, false);
  outView.setUint32(24, h6, false);
  outView.setUint32(28, h7, false);
  return out;
}

/** Pure-TS HMAC-SHA-256 used only as a non-plaintext fallback if SubtleCrypto is absent. */
export function fallbackHmacSha256(key: Uint8Array, message: Uint8Array): Uint8Array {
  const blockSize = 64;
  const keyBlock = new Uint8Array(blockSize);
  keyBlock.set(key.length > blockSize ? sha256(key) : key);
  const inner = new Uint8Array(blockSize + message.length);
  const outer = new Uint8Array(blockSize + 32);
  for (let i = 0; i < blockSize; i += 1) {
    inner[i] = keyBlock[i] ^ 0x36;
    outer[i] = keyBlock[i] ^ 0x5c;
  }
  inner.set(message, blockSize);
  outer.set(sha256(inner), blockSize);
  return sha256(outer);
}

export type EphemeralSignerOptions = {
  subtle?: SubtleCrypto | null;
  getRandomValues?: (bytes: Uint8Array<ArrayBuffer>) => Uint8Array<ArrayBuffer>;
};

export type EphemeralSigner = {
  sign: (payload: string) => Promise<string>;
  warmUp: () => void;
};

/**
 * Creates a lazily-initialized per-session HMAC-SHA-256 signer backed by a
 * non-extractable WebCrypto `CryptoKey` (zero persistent storage), with a
 * keyed pure-TS HMAC-SHA-256 fallback if `crypto.subtle` is unavailable.
 */
export function createEphemeralHmacSigner(options: EphemeralSignerOptions = {}): EphemeralSigner {
  const subtle = options.subtle !== undefined ? options.subtle : (globalThis.crypto?.subtle ?? null);
  const getRandomValues = options.getRandomValues
    ?? (globalThis.crypto?.getRandomValues
      ? (buf: Uint8Array<ArrayBuffer>) => globalThis.crypto.getRandomValues(buf)
      : undefined);

  let keyPromise: Promise<CryptoKey> | null = null;
  let fallbackKey: Uint8Array | null = null;

  const ensureSubtleKey = (): Promise<CryptoKey> => {
    if (!keyPromise && subtle) {
      keyPromise = subtle.generateKey(
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["sign"],
      ).catch((err) => {
        keyPromise = null;
        throw err;
      });
    }
    return keyPromise!;
  };

  const ensureFallbackKey = (): Uint8Array => {
    if (!fallbackKey) {
      const bytes = new Uint8Array(32);
      if (getRandomValues) {
        getRandomValues(bytes);
      } else {
        for (let i = 0; i < bytes.length; i += 1) {
          bytes[i] = Math.floor(Math.random() * 256);
        }
      }
      fallbackKey = bytes;
    }
    return fallbackKey;
  };

  const warmUp = () => {
    if (subtle) {
      void ensureSubtleKey().catch(() => {});
    } else {
      ensureFallbackKey();
    }
  };

  const sign = async (payload: string): Promise<string> => {
    const data = encoder.encode(payload);
    if (subtle) {
      const key = await ensureSubtleKey();
      const mac = await subtle.sign("HMAC", key, data);
      return bytesToHex(new Uint8Array(mac));
    }
    return bytesToHex(fallbackHmacSha256(ensureFallbackKey(), data));
  };

  return { sign, warmUp };
}

export type RecentlyFilledSnapshot = {
  readonly fullDigest: string;
  readonly passwordOnlyDigest: string;
  readonly urlDigest: string | null;
  readonly until: number;
};

type RecentlyFilledEntry = RecentlyFilledSnapshot & {
  readonly timer: ReturnType<typeof setTimeout>;
};

export type RecentlyFilledCacheOptions = EphemeralSignerOptions & {
  ttlMs?: number;
  now?: () => number;
};

/**
 * Volatile per-tab suppression cache for logins OSM itself just autofilled.
 * Stores ONLY ephemeral per-session HMAC-SHA-256 digests (never plaintext
 * passwords, usernames, origins, or URLs) and guarantees automatic eviction on
 * TTL expiry, navigation/URL change, tab close, or tab replacement.
 */
export class RecentlyFilledCache {
  private readonly ttlMs: number;
  private readonly now: () => number;
  private readonly signer: EphemeralSigner;
  private readonly entries = new Map<number, RecentlyFilledEntry>();
  private readonly generations = new Map<number, number>();
  private readonly inFlightCount = new Map<number, number>();

  constructor(options: RecentlyFilledCacheOptions = {}) {
    this.ttlMs = options.ttlMs ?? DEFAULT_RECENT_FILL_TTL_MS;
    this.now = options.now ?? (() => Date.now());
    this.signer = createEphemeralHmacSigner(options);
  }

  private bumpGeneration(tabId: number): number {
    const next = (this.generations.get(tabId) ?? 0) + 1;
    this.generations.set(tabId, next);
    return next;
  }

  private removeEntry(tabId: number): void {
    const existing = this.entries.get(tabId);
    if (!existing) return;
    clearTimeout(existing.timer);
    this.entries.delete(tabId);
  }

  async record(
    tabId: number,
    origin: string,
    username: string,
    password: string,
    url?: string | null,
  ): Promise<void> {
    const gen = this.bumpGeneration(tabId);
    this.removeEntry(tabId);
    this.inFlightCount.set(tabId, (this.inFlightCount.get(tabId) ?? 0) + 1);

    try {
      const normUser = username.trim();
      const [fullDigest, passwordOnlyDigest, urlDigest] = await Promise.all([
        this.signer.sign(`${origin}\0${normUser}\0${password}`),
        normUser === ""
          ? Promise.resolve<string | null>(null)
          : this.signer.sign(`${origin}\0\0${password}`),
        url ? this.signer.sign(`url\0${url}`) : Promise.resolve<string | null>(null),
      ]);

      if (this.generations.get(tabId) !== gen) return;

      const until = this.now() + this.ttlMs;
      const timer = setTimeout(() => {
        const current = this.entries.get(tabId);
        if (current && current.timer === timer) {
          this.entries.delete(tabId);
          if (!this.inFlightCount.has(tabId)) {
            this.generations.delete(tabId);
          }
        }
      }, this.ttlMs);

      this.entries.set(tabId, {
        fullDigest,
        passwordOnlyDigest: passwordOnlyDigest ?? fullDigest,
        urlDigest,
        until,
        timer,
      });
    } finally {
      const remaining = (this.inFlightCount.get(tabId) ?? 1) - 1;
      if (remaining <= 0) {
        this.inFlightCount.delete(tabId);
        if (!this.entries.has(tabId)) {
          this.generations.delete(tabId);
        }
      } else {
        this.inFlightCount.set(tabId, remaining);
      }
    }
  }

  /**
   * Checks whether `(origin, username, password)` matches the tab's recently
   * autofilled login. Snapshots the stored digest synchronously before awaiting
   * WebCrypto so a subsequent form-submit navigation cannot race this check.
   */
  async matches(tabId: number, origin: string, username: string, password: string): Promise<boolean> {
    const entry = this.entries.get(tabId);
    if (!entry) return false;
    if (this.now() >= entry.until) {
      this.clear(tabId);
      return false;
    }
    const normUser = username.trim();
    const candidate = await this.signer.sign(`${origin}\0${normUser}\0${password}`);
    const expected = normUser === "" ? entry.passwordOnlyDigest : entry.fullDigest;
    return constantTimeEqual(candidate, expected);
  }

  /** Evicts a tab's cached digest on URL navigation or reload to a different/unknown URL. */
  async onTabUpdated(
    tabId: number,
    changeInfo: { url?: string; status?: string },
    tabUrl?: string,
  ): Promise<boolean> {
    if (changeInfo.url !== undefined) {
      const had = this.entries.has(tabId);
      this.clear(tabId);
      return had;
    }
    if (changeInfo.status !== "loading") return false;
    const entry = this.entries.get(tabId);
    if (!entry) return false;
    if (!tabUrl || entry.urlDigest === null) {
      this.clear(tabId);
      return true;
    }
    const gen = this.generations.get(tabId);
    const nextUrlDigest = await this.signer.sign(`url\0${tabUrl}`);
    if (this.generations.get(tabId) !== gen) return false;
    if (!constantTimeEqual(nextUrlDigest, entry.urlDigest)) {
      this.clear(tabId);
      return true;
    }
    return false;
  }

  clear(tabId: number): void {
    this.removeEntry(tabId);
    if (this.inFlightCount.has(tabId)) {
      this.bumpGeneration(tabId);
    } else {
      this.generations.delete(tabId);
    }
  }

  clearAll(): void {
    for (const tabId of [...this.entries.keys()]) {
      this.clear(tabId);
    }
  }

  has(tabId: number): boolean {
    const entry = this.entries.get(tabId);
    if (!entry) return false;
    if (this.now() >= entry.until) {
      this.clear(tabId);
      return false;
    }
    return true;
  }

  get size(): number {
    return this.entries.size;
  }

  peek(tabId: number): RecentlyFilledSnapshot | undefined {
    const entry = this.entries.get(tabId);
    if (!entry) return undefined;
    return {
      fullDigest: entry.fullDigest,
      passwordOnlyDigest: entry.passwordOnlyDigest,
      urlDigest: entry.urlDigest,
      until: entry.until,
    };
  }
}

export type CaptureDeduperOptions = EphemeralSignerOptions & {
  ttlMs?: number;
  now?: () => number;
};

/**
 * Per-page ephemeral keyed-digest deduplicator for content-script login capture.
 * Replaces raw plaintext `lastCaptureSig` with an HMAC-SHA-256 digest that is
 * automatically wiped via timer after the dedup window and on unload/pagehide.
 */
export class CaptureDeduper {
  private readonly ttlMs: number;
  private readonly now: () => number;
  private readonly signer: EphemeralSigner;
  private lastSig = "";
  private lastAt = 0;
  private clearTimer: ReturnType<typeof setTimeout> | null = null;
  private generation = 0;

  constructor(options: CaptureDeduperOptions = {}) {
    this.ttlMs = options.ttlMs ?? DEFAULT_CAPTURE_DEDUP_TTL_MS;
    this.now = options.now ?? (() => Date.now());
    this.signer = createEphemeralHmacSigner(options);
  }

  warmUp(): void {
    this.signer.warmUp();
  }

  async shouldCapture(username: string, password: string): Promise<boolean> {
    const gen = this.generation;
    const digest = await this.signer.sign(`${username.length}:${password.length}:${username}\0${password}`);
    if (this.generation !== gen) return false;

    const now = this.now();
    if (this.lastSig !== "" && constantTimeEqual(digest, this.lastSig) && now - this.lastAt < this.ttlMs) {
      return false;
    }

    this.lastSig = digest;
    this.lastAt = now;
    if (this.clearTimer !== null) {
      clearTimeout(this.clearTimer);
    }
    const timer = setTimeout(() => {
      if (this.clearTimer === timer) {
        this.lastSig = "";
        this.lastAt = 0;
        this.clearTimer = null;
      }
    }, this.ttlMs);
    this.clearTimer = timer;
    return true;
  }

  clear(): void {
    this.generation += 1;
    this.lastSig = "";
    this.lastAt = 0;
    if (this.clearTimer !== null) {
      clearTimeout(this.clearTimer);
      this.clearTimer = null;
    }
  }

  peekSignature(): string {
    return this.lastSig;
  }
}

export type SubmitControlLike = {
  tagName: string;
  type?: string;
  disabled?: boolean;
  form?: HTMLFormElement | null;
  getAttribute(name: string): string | null;
};

/**
 * Returns true only for submit controls: `<button>` without a `type` attribute
 * (HTML default is submit), `<button type="submit">`, or `<input type="submit">`.
 * Rejects `<button type="button">`, `<button type="reset">`, `<input type="button">`,
 * `<input type="reset">`, and disabled controls.
 */
export function isSubmitControl(element: SubmitControlLike | null | undefined): element is SubmitControlLike {
  if (!element || element.disabled) return false;
  const tag = element.tagName.toUpperCase();
  const typeAttr = element.getAttribute("type");
  if (tag === "BUTTON") {
    if (typeAttr === null) {
      return (element.type ?? "submit").toLowerCase() === "submit";
    }
    return typeAttr.toLowerCase() === "submit";
  }
  if (tag === "INPUT") {
    return typeAttr !== null && typeAttr.toLowerCase() === "submit";
  }
  return false;
}

/**
 * Finds the nearest enclosing submit control for a click event target, ignoring
 * non-submit buttons (such as show/hide password toggles, cancel, or clear).
 */
export function findSubmitControl(target: EventTarget | null): (HTMLButtonElement | HTMLInputElement) | null {
  if (!target || typeof (target as Element).closest !== "function") return null;
  const matched = (target as Element).closest(SUBMIT_CONTROL_SELECTOR);
  if (!matched || !isSubmitControl(matched as unknown as SubmitControlLike)) return null;
  return matched as HTMLButtonElement | HTMLInputElement;
}

export type SaveBadgeHooks = {
  getBadgeText: (tabId: number) => Promise<string>;
  clearBadge: (tabId: number) => void | Promise<void>;
  hasPendingSave: (tabId: number) => boolean;
  hasActiveNonSaveStatus?: (tabId: number) => boolean;
  queryTabIds?: () => Promise<number[]>;
};

/**
 * Clears a stale `+` save-offer badge on one tab when no in-memory pending save
 * exists (for example after an MV3 service worker restart dropped volatile state).
 */
export async function clearStaleSaveBadgeForTab(tabId: number, hooks: SaveBadgeHooks): Promise<boolean> {
  if (hooks.hasPendingSave(tabId) || hooks.hasActiveNonSaveStatus?.(tabId)) {
    return false;
  }
  let badge = "";
  try {
    badge = await hooks.getBadgeText(tabId);
  } catch {
    return false;
  }
  if (badge !== SAVE_BADGE_TEXT) return false;
  if (hooks.hasPendingSave(tabId) || hooks.hasActiveNonSaveStatus?.(tabId)) {
    return false;
  }
  await hooks.clearBadge(tabId);
  return true;
}

/**
 * Sweeps all open tabs on service-worker startup/wake and clears any stale `+`
 * save-offer badges that have no corresponding in-memory pending save.
 */
export async function clearStaleSaveBadges(hooks: SaveBadgeHooks): Promise<number[]> {
  if (!hooks.queryTabIds) return [];
  let tabIds: number[];
  try {
    tabIds = await hooks.queryTabIds();
  } catch {
    return [];
  }
  const cleared: number[] = [];
  await Promise.all(tabIds.map(async (tabId) => {
    if (await clearStaleSaveBadgeForTab(tabId, hooks)) {
      cleared.push(tabId);
    }
  }));
  return cleared;
}
