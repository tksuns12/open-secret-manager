// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const buildScript = path.resolve(here, "../build.mjs");

// Minimal dynamic import typing for sibling build.mjs helper exports.
const buildMod = (await import(pathToFileURL(buildScript).href)) as {
  DEFAULT_MAX_WASM_BRIDGE_BYTES: number;
  DEFAULT_MAX_WASM_VAULT_BYTES: number;
  parseBudget: (envName: string, fallback: number, env?: Record<string, string | undefined>) => number;
  checkWasmSizeBudget: (label: string, binPath: string, maxBytes: number) => number;
};

test("WASM size budget helpers enforce positive bounds, non-empty binaries, and ceiling checks", (t) => {
  const dir = mkdtempSync(path.join(tmpdir(), "osm-wasm-budget-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  assert.equal(buildMod.DEFAULT_MAX_WASM_BRIDGE_BYTES, 800_000);
  assert.equal(buildMod.DEFAULT_MAX_WASM_VAULT_BYTES, 2_700_000);
  assert.equal(buildMod.parseBudget("OSM_MAX_WASM_VAULT_BYTES", 1234, {}), 1234);
  assert.equal(
    buildMod.parseBudget("OSM_MAX_WASM_VAULT_BYTES", 1234, { OSM_MAX_WASM_VAULT_BYTES: "2400000" }),
    2_400_000,
  );
  assert.throws(
    () => buildMod.parseBudget("OSM_MAX_WASM_VAULT_BYTES", 1234, { OSM_MAX_WASM_VAULT_BYTES: "0" }),
    /positive integer/,
  );
  assert.throws(
    () => buildMod.parseBudget("OSM_MAX_WASM_VAULT_BYTES", 1234, { OSM_MAX_WASM_VAULT_BYTES: "abc" }),
    /positive integer/,
  );

  const emptyPath = path.join(dir, "empty.wasm");
  writeFileSync(emptyPath, new Uint8Array(0));
  assert.throws(() => buildMod.checkWasmSizeBudget("empty.wasm", emptyPath, 1024), /empty/);

  const okPath = path.join(dir, "ok.wasm");
  writeFileSync(okPath, new Uint8Array(512));
  assert.equal(buildMod.checkWasmSizeBudget("ok.wasm", okPath, 512), 512);
  assert.throws(
    () => buildMod.checkWasmSizeBudget("ok.wasm", okPath, 511),
    /exceeds WASM size budget: 512 bytes > 511 bytes/,
  );
});

test("build.mjs fails closed before bundling when a WASM module exceeds its size budget", (t) => {
  const dir = mkdtempSync(path.join(tmpdir(), "osm-wasm-budget-cli-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  writeFileSync(path.join(dir, "osm_wasm_vault.js"), "export default async function() {}\n", "utf8");
  writeFileSync(path.join(dir, "osm_wasm_vault_bg.wasm"), new Uint8Array(2048));

  const res = spawnSync(process.execPath, [buildScript], {
    cwd: path.resolve(here, ".."),
    encoding: "utf8",
    env: {
      ...process.env,
      OSM_WASM_PKG_DIR: path.join(dir, "absent-bridge"),
      OSM_WASM_VAULT_PKG_DIR: dir,
      OSM_REQUIRE_WASM: "0",
      OSM_REQUIRE_WASM_VAULT: "1",
      OSM_MAX_WASM_VAULT_BYTES: "1024",
    },
  });
  assert.notEqual(res.status, 0);
  assert.match(res.stderr, /osm_wasm_vault_bg\.wasm exceeds WASM size budget: 2048 bytes > 1024 bytes/);
});
