// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// Strictly local (`chrome.storage.local`) storage helpers for Track 2
// opt-in standalone vault mode (ADR 0002).
//
// Invariants:
// - NEVER touches `chrome.storage.sync`.
// - `osmStandaloneConfig` stores only non-secret Tier 2 consent, mode, and
//   auto-lock settings.
// - `osmStandaloneVault` stores ONLY the encrypted `OSM-SV1` snapshot bytes
//   (ChaCha20-Poly1305 authenticated, zero plaintext fields, encrypted network
//   state sealed inside under `root_key`).

export const STANDALONE_CONFIG_KEY = "osmStandaloneConfig";
export const STANDALONE_VAULT_KEY = "osmStandaloneVault";
export const STANDALONE_STORAGE_LOCK = "osm-standalone-vault-storage";

export const DEFAULT_IDLE_LOCK_MINUTES = 5;
export const ALLOWED_IDLE_LOCK_MINUTES = [1, 5, 15] as const;

export type StandaloneConfig = {
  version: 1;
  /** Explicit Tier 2 opt-in consent acknowledged by the owner in Options. */
  enabled: boolean;
  /** Whether Tier 2 standalone vault is currently the active browser mode. */
  active: boolean;
  consentedAtMs: number | null;
  idleLockMinutes: number;
};

export type StoredStandaloneSnapshot = {
  version: 1;
  snapshotB64: string;
  updatedAtMs: number;
  /** Monotonic generation counter incremented on every save (0 for legacy snapshots). */
  generation?: number;
  /** Opaque per-page identifier of the context that wrote this snapshot. */
  writerId?: string;
};

export type StoredSnapshotMeta = {
  hasVault: boolean;
  updatedAtMs: number | null;
  generation: number | null;
  writerId: string | null;
};

export type LoadedStandaloneSnapshot = {
  bytes: Uint8Array;
  generation: number;
  updatedAtMs: number | null;
  writerId: string | null;
};

export type SaveStandaloneSnapshotOptions = {
  /**
   * Optimistic concurrency guard:
   * - `number`: require storage to currently hold this exact generation; throw
   *   `StandaloneSnapshotConflictError("wiped" | "stale")` otherwise.
   * - `null`: require storage to currently hold NO snapshot; throw
   *   `StandaloneSnapshotConflictError("stale")` if another context created one.
   * - `undefined`: unconditional write (advances generation monotonically).
   */
  expectedGeneration?: number | null;
  writerId?: string;
  /** Web Locks API lock name (`null` disables locking; defaults to `STANDALONE_STORAGE_LOCK`). */
  lockName?: string | null;
};

export class StandaloneSnapshotConflictError extends Error {
  readonly reason: "wiped" | "stale";
  readonly expectedGeneration: number | null;
  readonly actualGeneration: number | null;

  constructor(
    reason: "wiped" | "stale",
    expectedGeneration: number | null,
    actualGeneration: number | null,
  ) {
    super(
      reason === "wiped"
        ? "Standalone vault was wiped before this write could commit."
        : "Standalone vault was modified in another extension window.",
    );
    this.name = "StandaloneSnapshotConflictError";
    this.reason = reason;
    this.expectedGeneration = expectedGeneration;
    this.actualGeneration = actualGeneration;
  }
}

export function createStandaloneWriterId(): string {
  if (typeof globalThis.crypto?.randomUUID === "function") {
    return globalThis.crypto.randomUUID();
  }
  return `writer-${Date.now()}-${Math.random().toString(36).slice(2)}`;
}

async function withStandaloneStorageLock<T>(
  lockName: string | null | undefined,
  fn: () => Promise<T>,
): Promise<T> {
  if (lockName === null) return fn();
  const locks = (globalThis as { navigator?: { locks?: { request?: <R>(name: string, cb: () => Promise<R>) => Promise<R> } } }).navigator?.locks;
  if (locks && typeof locks.request === "function") {
    return locks.request(lockName ?? STANDALONE_STORAGE_LOCK, fn);
  }
  return fn();
}

export type StandaloneStatusSnapshot = {
  wasmVaultAvailable: boolean;
  enabled: boolean;
  active: boolean;
  hasVault: boolean;
  consentedAtMs: number | null;
  updatedAtMs: number | null;
  idleLockMinutes: number;
};

export interface LocalStorageArea {
  get(keys: string | string[]): Promise<Record<string, unknown>>;
  set(items: Record<string, unknown>): Promise<void>;
  remove(keys: string | string[]): Promise<void>;
}

export function defaultStandaloneConfig(): StandaloneConfig {
  return {
    version: 1,
    enabled: false,
    active: false,
    consentedAtMs: null,
    idleLockMinutes: DEFAULT_IDLE_LOCK_MINUTES,
  };
}

export function clampIdleLockMinutes(raw: unknown): number {
  if (typeof raw === "number" && (ALLOWED_IDLE_LOCK_MINUTES as readonly number[]).includes(raw)) {
    return raw;
  }
  return DEFAULT_IDLE_LOCK_MINUTES;
}

export function parseStandaloneConfig(raw: unknown): StandaloneConfig {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    return defaultStandaloneConfig();
  }
  const rec = raw as Record<string, unknown>;
  if (rec.version !== 1) return defaultStandaloneConfig();
  const enabled = rec.enabled === true;
  const active = enabled && rec.active === true;
  const consentedAtMs = enabled && typeof rec.consentedAtMs === "number" && Number.isFinite(rec.consentedAtMs)
    ? rec.consentedAtMs
    : null;
  return {
    version: 1,
    enabled,
    active,
    consentedAtMs,
    idleLockMinutes: clampIdleLockMinutes(rec.idleLockMinutes),
  };
}

/** Chunk-safe Uint8Array -> standard Base64 encoding (handles multi-MB snapshots). */
export function encodeBytesBase64(bytes: Uint8Array): string {
  const CHUNK = 0x8000;
  let binary = "";
  for (let i = 0; i < bytes.length; i += CHUNK) {
    const slice = bytes.subarray(i, Math.min(i + CHUNK, bytes.length));
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary);
}

/** Standard Base64 -> Uint8Array decoding; returns null on malformed input. */
export function decodeBytesBase64(b64: string): Uint8Array | null {
  if (typeof b64 !== "string" || b64.length === 0) return null;
  try {
    const binary = atob(b64);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      out[i] = binary.charCodeAt(i);
    }
    return out;
  } catch {
    return null;
  }
}

export function parseStoredSnapshotMeta(raw: unknown): StoredSnapshotMeta {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    return { hasVault: false, updatedAtMs: null, generation: null, writerId: null };
  }
  const rec = raw as Record<string, unknown>;
  if (rec.version !== 1 || typeof rec.snapshotB64 !== "string" || rec.snapshotB64.length === 0) {
    return { hasVault: false, updatedAtMs: null, generation: null, writerId: null };
  }
  const updatedAtMs = typeof rec.updatedAtMs === "number" && Number.isFinite(rec.updatedAtMs)
    ? rec.updatedAtMs
    : null;
  const generation = typeof rec.generation === "number" && Number.isSafeInteger(rec.generation) && rec.generation >= 0
    ? rec.generation
    : 0;
  const writerId = typeof rec.writerId === "string" && rec.writerId.length > 0
    ? rec.writerId
    : null;
  return { hasVault: true, updatedAtMs, generation, writerId };
}

export function toStandaloneStatusSnapshot(
  config: StandaloneConfig,
  meta: { hasVault: boolean; updatedAtMs: number | null },
  wasmVaultAvailable: boolean,
): StandaloneStatusSnapshot {
  return {
    wasmVaultAvailable,
    enabled: config.enabled,
    active: config.enabled && config.active,
    hasVault: meta.hasVault,
    consentedAtMs: config.consentedAtMs,
    updatedAtMs: meta.updatedAtMs,
    idleLockMinutes: config.idleLockMinutes,
  };
}

function defaultLocalArea(): LocalStorageArea {
  return chrome.storage.local as unknown as LocalStorageArea;
}

export async function loadStandaloneConfig(
  storage: LocalStorageArea = defaultLocalArea(),
): Promise<StandaloneConfig> {
  try {
    const stored = await storage.get(STANDALONE_CONFIG_KEY);
    return parseStandaloneConfig(stored?.[STANDALONE_CONFIG_KEY]);
  } catch {
    return defaultStandaloneConfig();
  }
}

export async function saveStandaloneConfig(
  config: StandaloneConfig,
  storage: LocalStorageArea = defaultLocalArea(),
): Promise<void> {
  await storage.set({ [STANDALONE_CONFIG_KEY]: parseStandaloneConfig(config) });
}

export async function loadStandaloneSnapshotMeta(
  storage: LocalStorageArea = defaultLocalArea(),
): Promise<StoredSnapshotMeta> {
  try {
    const stored = await storage.get(STANDALONE_VAULT_KEY);
    return parseStoredSnapshotMeta(stored?.[STANDALONE_VAULT_KEY]);
  } catch {
    return { hasVault: false, updatedAtMs: null, generation: null, writerId: null };
  }
}

export async function loadStandaloneSnapshot(
  storage: LocalStorageArea = defaultLocalArea(),
): Promise<LoadedStandaloneSnapshot | null> {
  try {
    const stored = await storage.get(STANDALONE_VAULT_KEY);
    const raw = stored?.[STANDALONE_VAULT_KEY];
    const meta = parseStoredSnapshotMeta(raw);
    if (!meta.hasVault || meta.generation === null) return null;
    const rec = raw as StoredStandaloneSnapshot;
    const bytes = decodeBytesBase64(rec.snapshotB64);
    if (!bytes) return null;
    return {
      bytes,
      generation: meta.generation,
      updatedAtMs: meta.updatedAtMs,
      writerId: meta.writerId,
    };
  } catch {
    return null;
  }
}

export async function loadStandaloneSnapshotBytes(
  storage: LocalStorageArea = defaultLocalArea(),
): Promise<Uint8Array | null> {
  const loaded = await loadStandaloneSnapshot(storage);
  return loaded ? loaded.bytes : null;
}

export async function saveStandaloneSnapshotBytes(
  bytes: Uint8Array,
  storage: LocalStorageArea = defaultLocalArea(),
  nowMs: () => number = () => Date.now(),
  options?: SaveStandaloneSnapshotOptions,
): Promise<number> {
  return withStandaloneStorageLock(options?.lockName, async () => {
    const stored = await storage.get(STANDALONE_VAULT_KEY);
    const current = parseStoredSnapshotMeta(stored?.[STANDALONE_VAULT_KEY]);
    const currentGen = current.hasVault ? current.generation : null;
    if (options?.expectedGeneration !== undefined) {
      if (options.expectedGeneration !== null && currentGen === null) {
        throw new StandaloneSnapshotConflictError("wiped", options.expectedGeneration, null);
      }
      if (currentGen !== options.expectedGeneration) {
        throw new StandaloneSnapshotConflictError("stale", options.expectedGeneration, currentGen);
      }
    }
    const nextGeneration = currentGen === null ? 1 : currentGen + 1;
    const payload: StoredStandaloneSnapshot = {
      version: 1,
      snapshotB64: encodeBytesBase64(bytes),
      updatedAtMs: nowMs(),
      generation: nextGeneration,
      ...(options?.writerId ? { writerId: options.writerId } : {}),
    };
    await storage.set({ [STANDALONE_VAULT_KEY]: payload });
    return nextGeneration;
  });
}

export async function wipeStandaloneVault(
  storage: LocalStorageArea = defaultLocalArea(),
  lockName?: string | null,
): Promise<void> {
  await withStandaloneStorageLock(lockName, async () => {
    await storage.remove(STANDALONE_VAULT_KEY);
  });
}
