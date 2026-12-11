import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const popupHtml = readFileSync(path.resolve(here, "../popup.html"), "utf8");
const optionsHtml = readFileSync(path.resolve(here, "../options.html"), "utf8");
const vaultHtml = readFileSync(path.resolve(here, "../vault.html"), "utf8");

type RGB = [number, number, number];
type RGBA = [number, number, number, number];

function parseColor(value: string): RGBA {
  const trimmed = value.trim();
  const hex = trimmed.match(/^#([0-9a-f]{3}|[0-9a-f]{6})$/i);
  if (hex) {
    const raw = hex[1];
    const full = raw.length === 3 ? raw.split("").map((c) => c + c).join("") : raw;
    return [
      Number.parseInt(full.slice(0, 2), 16),
      Number.parseInt(full.slice(2, 4), 16),
      Number.parseInt(full.slice(4, 6), 16),
      1,
    ];
  }
  const rgba = trimmed.match(/^rgba?\(\s*([\d.]+)\s*,\s*([\d.]+)\s*,\s*([\d.]+)(?:\s*,\s*([\d.]+))?\s*\)$/i);
  if (rgba) {
    return [
      Number(rgba[1]),
      Number(rgba[2]),
      Number(rgba[3]),
      rgba[4] === undefined ? 1 : Number(rgba[4]),
    ];
  }
  throw new Error(`Unsupported color syntax: ${value}`);
}

function composite(fg: RGBA, bg: RGB): RGB {
  const a = fg[3];
  return [
    fg[0] * a + bg[0] * (1 - a),
    fg[1] * a + bg[1] * (1 - a),
    fg[2] * a + bg[2] * (1 - a),
  ];
}

function channelLuminance(c: number): number {
  const s = c / 255;
  return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
}

function luminance([r, g, b]: RGB): number {
  return 0.2126 * channelLuminance(r) + 0.7152 * channelLuminance(g) + 0.0722 * channelLuminance(b);
}

function contrastRatio(a: RGB, b: RGB): number {
  const la = luminance(a);
  const lb = luminance(b);
  const lighter = Math.max(la, lb);
  const darker = Math.min(la, lb);
  return (lighter + 0.05) / (darker + 0.05);
}

function extractVars(cssBlock: string): Record<string, string> {
  const vars: Record<string, string> = {};
  for (const match of cssBlock.matchAll(/(--[a-z0-9-]+)\s*:\s*([^;]+);/gi)) {
    vars[match[1]] = match[2].trim();
  }
  return vars;
}

function extractThemeBlocks(html: string): { light: Record<string, string>; dark: Record<string, string> } {
  const darkMatch = html.match(/@media\s*\(\s*prefers-color-scheme:\s*dark\s*\)\s*\{[\s\S]*?:root\s*\{([\s\S]*?)\}/);
  assert.ok(darkMatch, "expected dark-mode :root variables block");
  const withoutDark = html.replace(darkMatch[0], "");
  const lightMatch = withoutDark.match(/:root\s*\{([\s\S]*?)\}/);
  assert.ok(lightMatch, "expected light-mode :root variables block");
  return {
    light: extractVars(lightMatch[1]),
    dark: extractVars(darkMatch[1]),
  };
}

test("popup.html exposes landmarks, live regions, focus rings, and reduced-motion styles", () => {
  assert.match(popupHtml, /<html\s+lang="en">/);
  assert.match(popupHtml, /<header>[\s\S]*?<h1\b[^>]*>[\s\S]*?<\/header>/);
  assert.match(popupHtml, /<main>[\s\S]*?<\/main>/);
  assert.match(popupHtml, /id="badge"[^>]*aria-live="polite"/);
  assert.match(popupHtml, /id="message"[^>]*role="status"[^>]*aria-live="polite"[^>]*aria-atomic="true"/);
  assert.match(popupHtml, /:focus-visible/);
  assert.match(popupHtml, /prefers-reduced-motion:\s*reduce/);
  assert.doesNotMatch(popupHtml, /GrayText/);
});

test("options.html exposes main landmark, aria-describedby linkage, live status, and focus styles", () => {
  assert.match(optionsHtml, /<html\s+lang="en">/);
  assert.match(optionsHtml, /<main>[\s\S]*?<h1\b[^>]*>[\s\S]*?<\/main>/);
  const describedBy = optionsHtml.match(/id="all-sites"[^>]*aria-describedby="([^"]+)"/);
  assert.ok(describedBy, "expected #all-sites to declare aria-describedby");
  for (const refId of describedBy[1].trim().split(/\s+/)) {
    assert.match(optionsHtml, new RegExp(`id="${refId}"`), `missing referenced description #${refId}`);
  }
  assert.match(optionsHtml, /id="state"[^>]*role="status"[^>]*aria-live="polite"[^>]*aria-atomic="true"/);
  assert.match(optionsHtml, /:focus-visible/);
  assert.match(optionsHtml, /prefers-reduced-motion:\s*reduce/);
  assert.doesNotMatch(optionsHtml, /GrayText/);
});

test("popup.html and options.html color tokens meet WCAG 2.1 AA (>= 4.5:1) in light and dark schemes", () => {
  const popupThemes = extractThemeBlocks(popupHtml);
  const surfaces: Array<{ mode: "light" | "dark"; base: RGB }> = [
    { mode: "light", base: [255, 255, 255] },
    { mode: "dark", base: [30, 30, 30] },
    { mode: "dark", base: [43, 42, 51] },
  ];

  for (const { mode, base } of surfaces) {
    const vars = popupThemes[mode];
    const pairs: Array<[string, string, string | null]> = [
      ["badge", vars["--badge-fg"], vars["--badge-bg"]],
      ["problem", vars["--problem-fg"], vars["--problem-bg"]],
      ["filled", vars["--filled-fg"], vars["--filled-bg"]],
      ["muted", vars["--muted-fg"], null],
      ["primary button", vars["--primary-fg"], vars["--primary-bg"]],
    ];
    for (const [label, fgRaw, bgRaw] of pairs) {
      const bg = bgRaw ? composite(parseColor(bgRaw), base) : base;
      const fg = composite(parseColor(fgRaw), bg);
      const ratio = contrastRatio(fg, bg);
      assert.ok(
        ratio >= 4.5,
        `popup.html ${mode} ${label} contrast ${ratio.toFixed(2)}:1 is below WCAG AA 4.5:1 (base ${base.join(",")})`,
      );
    }
  }

  const optionsThemes = extractThemeBlocks(optionsHtml);
  for (const { mode, base } of surfaces) {
    const vars = optionsThemes[mode];
    const pairs: Array<[string, string, string | null]> = [
      ["muted", vars["--muted-fg"], null],
      ["primary button", vars["--primary-fg"], vars["--primary-bg"]],
      ["badge / sas", vars["--badge-fg"], vars["--badge-bg"]],
      ["paired", vars["--filled-fg"], vars["--filled-bg"]],
      ["problem", vars["--problem-fg"], vars["--problem-bg"]],
    ];
    for (const [label, fgRaw, bgRaw] of pairs) {
      const bg = bgRaw ? composite(parseColor(bgRaw), base) : base;
      const fg = composite(parseColor(fgRaw), bg);
      const ratio = contrastRatio(fg, bg);
      assert.ok(
        ratio >= 4.5,
        `options.html ${mode} ${label} contrast ${ratio.toFixed(2)}:1 is below WCAG AA 4.5:1 (base ${base.join(",")})`,
      );
    }
  }

  const vaultThemes = extractThemeBlocks(vaultHtml);
  for (const { mode, base } of surfaces) {
    const vars = vaultThemes[mode];
    const pairs: Array<[string, string, string | null]> = [
      ["muted", vars["--muted-fg"], null],
      ["primary button", vars["--primary-fg"], vars["--primary-bg"]],
      ["badge / notice", vars["--badge-fg"], vars["--badge-bg"]],
      ["ok / filled", vars["--filled-fg"], vars["--filled-bg"]],
      ["problem / warn", vars["--problem-fg"], vars["--problem-bg"]],
    ];
    for (const [label, fgRaw, bgRaw] of pairs) {
      const bg = bgRaw ? composite(parseColor(bgRaw), base) : base;
      const fg = composite(parseColor(fgRaw), bg);
      const ratio = contrastRatio(fg, bg);
      assert.ok(
        ratio >= 4.5,
        `vault.html ${mode} ${label} contrast ${ratio.toFixed(2)}:1 is below WCAG AA 4.5:1 (base ${base.join(",")})`,
      );
    }
  }
});

test("vault.html exposes landmarks, tablist semantics, live status, focus rings, and reduced-motion styles", () => {
  assert.match(vaultHtml, /<html\s+lang="en">/);
  assert.match(vaultHtml, /<header>[\s\S]*?<h1\b[^>]*>[\s\S]*?<\/header>/);
  assert.match(vaultHtml, /<main>[\s\S]*?<\/main>/);
  assert.match(vaultHtml, /id="vault-status"[^>]*role="status"[^>]*aria-live="polite"[^>]*aria-atomic="true"/);
  assert.match(vaultHtml, /role="tablist"/);
  assert.match(vaultHtml, /role="tabpanel"/);
  assert.match(vaultHtml, /:focus-visible/);
  assert.match(vaultHtml, /prefers-reduced-motion:\s*reduce/);
  assert.doesNotMatch(vaultHtml, /GrayText/);
});
