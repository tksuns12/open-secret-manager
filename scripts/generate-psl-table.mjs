#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// Compiles a Mozilla Public Suffix List file (`public_suffix_list.dat` or
// `rules.txt`, MPL-2.0) into the compact raw-DEFLATE rule table embedded by
// `crates/vault-core/src/psl_table.rs`.
//
// Format of the uncompressed UTF-8 payload (3 sections separated by `\n\n`):
//   1. Exact rules, reversed by `.` label and sorted lexicographically by UTF-8 bytes
//   2. Wildcard parent rules (`*.<parent>` stored as reversed `<parent>`), sorted
//   3. Exception rules (`!<rule>` stored as reversed `<rule>`), sorted
// Non-ASCII rules are stored in both UTF-8 and IDNA ASCII (`xn--`) forms.
//
// Usage:
//   node scripts/generate-psl-table.mjs <input-rules.txt> [output-path]

import { readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { domainToASCII, fileURLToPath } from "node:url";
import { deflateRawSync } from "node:zlib";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const inputPath = process.argv[2];
const outputPath = process.argv[3]
  ? path.resolve(process.argv[3])
  : path.join(root, "crates/vault-core/src/psl_data.deflate");

if (!inputPath) {
  console.error("Usage: node scripts/generate-psl-table.mjs <input-rules.txt> [output-path]");
  process.exit(2);
}

const isAscii = (s) => /^[\x00-\x7f]*$/.test(s);
const reverseLabels = (domain) => domain.split(".").reverse().join(".");
const compareUtf8Bytes = (a, b) => Buffer.compare(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));

function addRuleForms(target, domain) {
  const normalized = domain.trim().toLowerCase();
  if (!normalized) return;
  target.add(reverseLabels(normalized));
  if (!isAscii(normalized)) {
    const ascii = domainToASCII(normalized);
    if (!ascii) {
      throw new Error(`Failed to convert IDN PSL rule to ASCII punycode: ${domain}`);
    }
    target.add(reverseLabels(ascii));
  }
}

const exact = new Set();
const wildcards = new Set();
const exceptions = new Set();

const rawText = readFileSync(path.resolve(inputPath), "utf8");
for (const rawLine of rawText.split(/\r?\n/)) {
  const line = rawLine.trim();
  if (!line || line.startsWith("//")) continue;
  const rule = line.split(/\s+/)[0];
  if (rule.startsWith("!")) {
    addRuleForms(exceptions, rule.slice(1));
  } else if (rule.startsWith("*.")) {
    if (rule.slice(2).includes("*")) {
      throw new Error(`Unsupported multi-wildcard PSL rule: ${rule}`);
    }
    addRuleForms(wildcards, rule.slice(2));
  } else {
    if (rule.includes("*")) {
      throw new Error(`Unsupported mid-label wildcard PSL rule: ${rule}`);
    }
    addRuleForms(exact, rule);
  }
}

const exactSorted = [...exact].sort(compareUtf8Bytes);
const wildcardsSorted = [...wildcards].sort(compareUtf8Bytes);
const exceptionsSorted = [...exceptions].sort(compareUtf8Bytes);

const payload = Buffer.from(
  `${exactSorted.join("\n")}\n\n${wildcardsSorted.join("\n")}\n\n${exceptionsSorted.join("\n")}\n`,
  "utf8",
);
const compressed = deflateRawSync(payload, { level: 9 });
writeFileSync(outputPath, compressed);

console.log(
  `Wrote ${path.relative(root, outputPath)}: ${compressed.length} bytes compressed ` +
    `(${payload.length} bytes raw; exact=${exactSorted.length}, wildcards=${wildcardsSorted.length}, exceptions=${exceptionsSorted.length}).`,
);
