// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// Builds the extension for each browser into dist/<browser>: its scripts,
// bundled from the one source, the options/popup/vault pages, that browser's
// manifest, and the icons.
//
// - When `target/wasm-pkg-web` (from `osm-wasm-bridge`) is present, bundles its
//   JS glue into background.js and copies `osm_wasm_bridge_bg.wasm` for Track 1
//   remote-device relay transport.
// - When `target/wasm-vault-pkg-web` (from `osm-wasm-vault`) is present, bundles
//   its JS glue ONLY into `popup.js` and `vault.js` (NEVER `background.js`) and
//   copies `osm_wasm_vault_bg.wasm` for opt-in Track 2 standalone vault mode.
import { build } from "esbuild";
import { existsSync, realpathSync, statSync } from "node:fs";
import { copyFile, cp, mkdir, rm } from "node:fs/promises";
import path from "node:path";
import { pathToFileURL } from "node:url";

const here = new URL(".", import.meta.url);
const herePath = decodeURIComponent(here.pathname);

// Uncompressed WASM size regression budgets (bytes). Default ceilings allow
// both `wasm-opt -Oz` builds (~665 KB / ~2.21 MB) and reviewer builds without
// `wasm-opt` (~735 KB / ~2.55 MB), while catching unstripped name sections or
// codegen bloat regressions (previously ~3.53 MB with the `psl` crate).
export const DEFAULT_MAX_WASM_BRIDGE_BYTES = 800_000;
export const DEFAULT_MAX_WASM_VAULT_BYTES = 2_700_000;

export function parseBudget(envName, fallback, env = process.env) {
  const raw = env[envName];
  if (raw === undefined || raw === "") return fallback;
  const parsed = Number(raw);
  if (!Number.isInteger(parsed) || parsed <= 0) {
    throw new Error(`${envName} must be a positive integer byte count (got ${JSON.stringify(raw)})`);
  }
  return parsed;
}

export function checkWasmSizeBudget(label, binPath, maxBytes) {
  const bytes = statSync(binPath).size;
  if (bytes <= 0) {
    throw new Error(`${label} is empty (${binPath})`);
  }
  if (bytes > maxBytes) {
    throw new Error(
      `${label} exceeds WASM size budget: ${bytes} bytes > ${maxBytes} bytes (${binPath})`,
    );
  }
  return bytes;
}

export async function runBuild(env = process.env) {
  const maxWasmBridgeBytes = parseBudget("OSM_MAX_WASM_BRIDGE_BYTES", DEFAULT_MAX_WASM_BRIDGE_BYTES, env);
  const maxWasmVaultBytes = parseBudget("OSM_MAX_WASM_VAULT_BYTES", DEFAULT_MAX_WASM_VAULT_BYTES, env);

  const wasmPkgDir = env.OSM_WASM_PKG_DIR
    ? path.resolve(env.OSM_WASM_PKG_DIR)
    : path.resolve(herePath, "../../target/wasm-pkg-web");
  const wasmJsPath = path.join(wasmPkgDir, "osm_wasm_bridge.js");
  const wasmBinPath = path.join(wasmPkgDir, "osm_wasm_bridge_bg.wasm");
  const hasWasmBridge = existsSync(wasmJsPath) && existsSync(wasmBinPath);

  if (!hasWasmBridge && env.OSM_REQUIRE_WASM === "1") {
    throw new Error(`OSM_REQUIRE_WASM=1 set, but missing WASM bridge artifacts in ${wasmPkgDir}`);
  }

  const wasmVaultPkgDir = env.OSM_WASM_VAULT_PKG_DIR
    ? path.resolve(env.OSM_WASM_VAULT_PKG_DIR)
    : path.resolve(herePath, "../../target/wasm-vault-pkg-web");
  const wasmVaultJsPath = path.join(wasmVaultPkgDir, "osm_wasm_vault.js");
  const wasmVaultBinPath = path.join(wasmVaultPkgDir, "osm_wasm_vault_bg.wasm");
  const hasWasmVault = existsSync(wasmVaultJsPath) && existsSync(wasmVaultBinPath);

  if (!hasWasmVault && env.OSM_REQUIRE_WASM_VAULT === "1") {
    throw new Error(`OSM_REQUIRE_WASM_VAULT=1 set, but missing WASM vault artifacts in ${wasmVaultPkgDir}`);
  }

  const sizeReport = [];
  if (hasWasmBridge) {
    const bytes = checkWasmSizeBudget("osm_wasm_bridge_bg.wasm", wasmBinPath, maxWasmBridgeBytes);
    sizeReport.push(`osm_wasm_bridge_bg.wasm ${bytes}/${maxWasmBridgeBytes} bytes`);
  }
  if (hasWasmVault) {
    const bytes = checkWasmSizeBudget("osm_wasm_vault_bg.wasm", wasmVaultBinPath, maxWasmVaultBytes);
    sizeReport.push(`osm_wasm_vault_bg.wasm ${bytes}/${maxWasmVaultBytes} bytes`);
  }
  if (sizeReport.length > 0) {
    console.log(`WASM size budget OK: ${sizeReport.join(", ")}`);
  }

  const wasmBridgePlugin = {
    name: "osm-wasm-bridge",
    setup(pluginBuild) {
      if (!hasWasmBridge) return;
      pluginBuild.onResolve({ filter: /wasm-bridge-impl(?:\.ts)?$/ }, () => ({
        path: "osm-wasm-bridge-virtual",
        namespace: "osm-wasm",
      }));
      pluginBuild.onLoad({ filter: /.*/, namespace: "osm-wasm" }, () => ({
        contents: [
          `export { default } from ${JSON.stringify(wasmJsPath)};`,
          `export * from ${JSON.stringify(wasmJsPath)};`,
          `export const WASM_BRIDGE_AVAILABLE = true;`,
        ].join("\n"),
        resolveDir: wasmPkgDir,
        loader: "js",
      }));
    },
  };

  const wasmVaultPlugin = {
    name: "osm-wasm-vault",
    setup(pluginBuild) {
      if (!hasWasmVault) return;
      pluginBuild.onResolve({ filter: /wasm-vault-avail(?:\.ts)?$/ }, () => ({
        path: "osm-wasm-vault-avail-virtual",
        namespace: "osm-wasm-vault-avail",
      }));
      pluginBuild.onLoad({ filter: /.*/, namespace: "osm-wasm-vault-avail" }, () => ({
        contents: `export const WASM_VAULT_AVAILABLE = true;\n`,
        loader: "js",
      }));
      pluginBuild.onResolve({ filter: /wasm-vault-impl(?:\.ts)?$/ }, () => ({
        path: "osm-wasm-vault-virtual",
        namespace: "osm-wasm-vault",
      }));
      pluginBuild.onLoad({ filter: /.*/, namespace: "osm-wasm-vault" }, () => ({
        contents: [
          `export { default } from ${JSON.stringify(wasmVaultJsPath)};`,
          `export * from ${JSON.stringify(wasmVaultJsPath)};`,
          `export const WASM_VAULT_AVAILABLE = true;`,
        ].join("\n"),
        resolveDir: wasmVaultPkgDir,
        loader: "js",
      }));
    },
  };

  for (const browser of ["chromium", "firefox"]) {
    const out = new URL(`dist/${browser}/`, here);
    await rm(out, { recursive: true, force: true });
    await mkdir(out, { recursive: true });
    await build({
      absWorkingDir: herePath,
      entryPoints: [
        "src/background.ts",
        "src/content.ts",
        "src/options.ts",
        "src/popup.ts",
        "src/vault.ts",
        "src/passkey-page.ts",
        "src/passkey-bridge.ts",
      ],
      outdir: `dist/${browser}`,
      bundle: true,
      // Plain scripts: a page script cannot be a module, and neither browser
      // needs the background to be one.
      format: "iife",
      target: "es2022",
      legalComments: "none",
      logLevel: "warning",
      define: { "import.meta.url": '""' },
      plugins: [wasmBridgePlugin, wasmVaultPlugin],
    });
    if (hasWasmBridge) {
      await copyFile(wasmBinPath, new URL("osm_wasm_bridge_bg.wasm", out));
    }
    if (hasWasmVault) {
      await copyFile(wasmVaultBinPath, new URL("osm_wasm_vault_bg.wasm", out));
    }
    await copyFile(new URL(`manifest.${browser}.json`, here), new URL("manifest.json", out));
    await copyFile(new URL("osm-theme.css", here), new URL("osm-theme.css", out));
    await copyFile(new URL("options.html", here), new URL("options.html", out));
    await copyFile(new URL("popup.html", here), new URL("popup.html", out));
    await copyFile(new URL("vault.html", here), new URL("vault.html", out));
    await cp(new URL("icons/", here), new URL("icons/", out), { recursive: true });
    await cp(new URL("_locales/", here), new URL("_locales/", out), { recursive: true });
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href) {
  await runBuild();
}
