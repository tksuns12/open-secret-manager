// Builds the extension for each browser into dist/<browser>: its scripts,
// bundled from the one source, the options page, that browser's manifest,
// and the icons. When `target/wasm-pkg-web` (from `osm-wasm-bridge`) is
// present, bundles its JS glue into background.js and copies the `.wasm`
// binary for Track 1 remote-device relay transport.
import { build } from "esbuild";
import { existsSync } from "node:fs";
import { copyFile, cp, mkdir, rm } from "node:fs/promises";
import path from "node:path";

const here = new URL(".", import.meta.url);
const herePath = decodeURIComponent(here.pathname);
const wasmPkgDir = process.env.OSM_WASM_PKG_DIR
  ? path.resolve(process.env.OSM_WASM_PKG_DIR)
  : path.resolve(herePath, "../../target/wasm-pkg-web");
const wasmJsPath = path.join(wasmPkgDir, "osm_wasm_bridge.js");
const wasmBinPath = path.join(wasmPkgDir, "osm_wasm_bridge_bg.wasm");
const hasWasmBridge = existsSync(wasmJsPath) && existsSync(wasmBinPath);

if (!hasWasmBridge && process.env.OSM_REQUIRE_WASM === "1") {
  throw new Error(`OSM_REQUIRE_WASM=1 set, but missing WASM bridge artifacts in ${wasmPkgDir}`);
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

for (const browser of ["chromium", "firefox"]) {
  const out = new URL(`dist/${browser}/`, here);
  await rm(out, { recursive: true, force: true });
  await mkdir(out, { recursive: true });
  await build({
    absWorkingDir: herePath,
    entryPoints: ["src/background.ts", "src/content.ts", "src/options.ts", "src/popup.ts", "src/passkey-page.ts", "src/passkey-bridge.ts"],
    outdir: `dist/${browser}`,
    bundle: true,
    // Plain scripts: a page script cannot be a module, and neither browser
    // needs the background to be one.
    format: "iife",
    target: "es2022",
    legalComments: "none",
    logLevel: "warning",
    define: { "import.meta.url": '""' },
    plugins: [wasmBridgePlugin],
  });
  if (hasWasmBridge) {
    await copyFile(wasmBinPath, new URL("osm_wasm_bridge_bg.wasm", out));
  }
  await copyFile(new URL(`manifest.${browser}.json`, here), new URL("manifest.json", out));
  await copyFile(new URL("options.html", here), new URL("options.html", out));
  await copyFile(new URL("popup.html", here), new URL("popup.html", out));
  await cp(new URL("icons/", here), new URL("icons/", out), { recursive: true });
  await cp(new URL("_locales/", here), new URL("_locales/", out), { recursive: true });
}
