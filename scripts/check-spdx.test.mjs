// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// Tests scripts/check-spdx.mjs on throwaway trees: each test copies the
// script into a temporary directory's scripts/ folder, where it takes that
// directory for the repository root, so no tracked file is ever touched.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  chmodSync,
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const script = path.join(path.dirname(fileURLToPath(import.meta.url)), "check-spdx.mjs");
const LICENSE = "SPDX-License-Identifier: GPL-3.0-only";
const COPYRIGHT = "SPDX-FileCopyrightText: 2026 Open Secret Manager contributors";

function tree(t, files) {
  const root = mkdtempSync(path.join(tmpdir(), "osm-check-spdx-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  mkdirSync(path.join(root, "scripts"));
  copyFileSync(script, path.join(root, "scripts", "check-spdx.mjs"));
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(root, rel);
    mkdirSync(path.dirname(full), { recursive: true });
    writeFileSync(full, content, "utf8");
  }
  return root;
}

function check(root, ...args) {
  const result = spawnSync(process.execPath, [path.join(root, "scripts", "check-spdx.mjs"), ...args], {
    cwd: root,
    encoding: "utf8",
  });
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}

function read(root, rel) {
  return readFileSync(path.join(root, rel), "utf8");
}

test("passes when every source file carries the copyright and license headers", (t) => {
  const root = tree(t, {
    "crates/core/src/lib.rs": `// ${COPYRIGHT}\n// ${LICENSE}\npub fn f() {}\n`,
    "apps/desktop/src/App.tsx": `// ${COPYRIGHT}\n// ${LICENSE}\nexport {};\n`,
    "apps/desktop/src/bridge.ts": `// ${LICENSE}\nexport {};\n`,
    "apps/mobile/android/Main.kt": `// ${COPYRIGHT}\n// ${LICENSE}\nfun main() {}\n`,
    "apps/mobile/ios/App.swift": `// ${COPYRIGHT}\n// ${LICENSE}\nimport Foundation\n`,
    "scripts/run.sh": `#!/bin/sh\n# ${COPYRIGHT}\n# ${LICENSE}\necho ok\n`,
  });
  const { status, stdout } = check(root);
  assert.equal(status, 0);
  // The six files above plus the copied script itself.
  assert.match(stdout, /SPDX license headers verified across 7 source files\./);
});

test("accepts the license header anywhere in the first five lines, and only there", (t) => {
  const within = tree(t, {
    "src/a.rs": `// one\n// two\n// three\n// four\n// ${LICENSE}\n`,
  });
  assert.equal(check(within).status, 0);

  const beyond = tree(t, {
    "src/a.rs": `// one\n// two\n// three\n// four\n// five\n// ${LICENSE}\n`,
  });
  const { status, stderr } = check(beyond);
  assert.equal(status, 1);
  assert.match(stderr, /src[\\/]a\.rs/);
});

test("fails with a non-zero exit code and names files missing the license header", (t) => {
  const root = tree(t, {
    "crates/core/src/ok.rs": `// ${LICENSE}\n`,
    "crates/core/src/bare.rs": "pub fn f() {}\n",
    "crates/core/src/copyright-only.rs": `// ${COPYRIGHT}\npub fn g() {}\n`,
    "scripts/tool.sh": "#!/bin/sh\necho hi\n",
  });
  const before = {
    bare: read(root, "crates/core/src/bare.rs"),
    sh: read(root, "scripts/tool.sh"),
  };
  const { status, stdout, stderr } = check(root);
  assert.equal(status, 1);
  assert.equal(stdout, "");
  assert.match(stderr, /Missing 'SPDX-License-Identifier: GPL-3\.0-only' in 3 file\(s\):/);
  const listed = stderr
    .split(/\r?\n/)
    .filter((line) => line.startsWith("  "))
    .map((line) => line.trim().split(path.sep).join("/"));
  assert.deepEqual(listed, [
    "crates/core/src/bare.rs",
    "crates/core/src/copyright-only.rs",
    "scripts/tool.sh",
  ]);
  assert.match(stderr, /Run 'node scripts\/check-spdx\.mjs --fix' to add them\./);
  // Without --fix nothing is written.
  assert.equal(read(root, "crates/core/src/bare.rs"), before.bare);
  assert.equal(read(root, "scripts/tool.sh"), before.sh);
});

test("--fix inserts the header after a #! line and keeps the script executable", (t) => {
  const root = tree(t, {
    "scripts/hello.sh": "#!/bin/sh\necho hello\n",
    "scripts/tool.mjs": "#!/usr/bin/env node\nconsole.log('tool');\n",
  });
  const sh = path.join(root, "scripts", "hello.sh");
  chmodSync(sh, 0o755);
  const mode = statSync(sh).mode & 0o777;

  const fixed = check(root, "--fix");
  assert.equal(fixed.status, 0);
  assert.match(fixed.stdout, /Added SPDX header to 2 files \(3 checked\)\./);

  assert.equal(read(root, "scripts/hello.sh"), `#!/bin/sh\n# ${LICENSE}\necho hello\n`);
  assert.equal(
    read(root, "scripts/tool.mjs"),
    `#!/usr/bin/env node\n// ${LICENSE}\nconsole.log('tool');\n`,
  );
  assert.equal(statSync(sh).mode & 0o777, mode);
  if (process.platform !== "win32") {
    const run = spawnSync(sh, { encoding: "utf8" });
    assert.equal(run.status, 0);
    assert.equal(run.stdout, "hello\n");
  }
  const tool = spawnSync(process.execPath, [path.join(root, "scripts", "tool.mjs")], { encoding: "utf8" });
  assert.equal(tool.status, 0);
  assert.equal(tool.stdout, "tool\n");

  assert.equal(check(root).status, 0);
});

test("--fix prepends the header with the right comment syntax and line endings", (t) => {
  const root = tree(t, {
    "crates/core/src/lib.rs": "pub fn f() {}\n",
    "scripts/plain.sh": "echo plain\n",
    "apps/win/Main.kt": "fun main() {}\r\nval x = 1\r\n",
    "scripts/crlf.sh": "#!/bin/sh\r\necho crlf\r\n",
    "apps/desktop/src/done.ts": `// ${LICENSE}\nexport {};\n`,
  });
  const fixed = check(root, "--fix");
  assert.equal(fixed.status, 0);
  assert.match(fixed.stdout, /Added SPDX header to 4 files \(6 checked\)\./);

  assert.equal(read(root, "crates/core/src/lib.rs"), `// ${LICENSE}\npub fn f() {}\n`);
  assert.equal(read(root, "scripts/plain.sh"), `# ${LICENSE}\necho plain\n`);
  assert.equal(read(root, "apps/win/Main.kt"), `// ${LICENSE}\r\nfun main() {}\r\nval x = 1\r\n`);
  assert.equal(read(root, "scripts/crlf.sh"), `#!/bin/sh\r\n# ${LICENSE}\r\necho crlf\r\n`);
  // Files that already comply are left byte for byte as they were.
  assert.equal(read(root, "apps/desktop/src/done.ts"), `// ${LICENSE}\nexport {};\n`);

  const again = check(root, "--fix");
  assert.match(again.stdout, /Added SPDX header to 0 files \(6 checked\)\./);
  assert.equal(check(root).status, 0);
});

test("skips generated bindings, build and corpus directories, and other file types", (t) => {
  const root = tree(t, {
    "apps/mobile/android/vault/osm_mobile.kt": "// generated by uniffi\n",
    "apps/mobile/ios/Generated/OSMVault.swift": "// generated by uniffi\n",
    "apps/mobile/ios/Sources/OSMVault.swift": "// generated by uniffi\n",
    "target/debug/build/out.rs": "fn generated() {}\n",
    "apps/desktop/node_modules/pkg/index.ts": "export {};\n",
    "fuzz/corpus/import/seed.sh": "not a script\n",
    "apps/browser-extension/dist/chromium/background.mjs": "bundle();\n",
    "README.md": "# no header needed\n",
    "package.json": "{}\n",
    "crates/core/src/lib.rs": `// ${LICENSE}\n`,
  });
  const { status, stdout } = check(root);
  assert.equal(status, 0);
  // Only crates/core/src/lib.rs and the copied script are checked.
  assert.match(stdout, /verified across 2 source files\./);

  const fixed = check(root, "--fix");
  assert.match(fixed.stdout, /Added SPDX header to 0 files \(2 checked\)\./);
  assert.equal(read(root, "apps/mobile/android/vault/osm_mobile.kt"), "// generated by uniffi\n");
  assert.equal(read(root, "apps/mobile/ios/Sources/OSMVault.swift"), "// generated by uniffi\n");
  assert.equal(read(root, "target/debug/build/out.rs"), "fn generated() {}\n");
  assert.equal(read(root, "fuzz/corpus/import/seed.sh"), "not a script\n");
});

test("skips directories by name only, not source files that share the name", (t) => {
  // `target` is skipped as a directory name only; a source file called
  // target.rs is still checked.
  const root = tree(t, {
    "crates/core/src/target.rs": "pub fn f() {}\n",
  });
  const { status, stderr } = check(root);
  assert.equal(status, 1);
  assert.match(stderr, /target\.rs/);
});
