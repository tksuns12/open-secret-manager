// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// Tests scripts/verify-vectors.mjs: verifies all committed frozen crypto
// vector fixtures pass without linking any Rust crate, and confirms that
// flipping a single byte in each authenticated/signed artifact causes
// verification to fail closed.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  loadDefaultFixtures,
  verifyAllFixtures,
  verifyAttachmentVectors,
  verifyCoreVectors,
  verifyFormat8Vectors,
  verifyKeyfileVectors,
  verifyMembershipVectors,
  verifySyncVectors,
} from "./verify-vectors.mjs";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const SCRIPT = path.join(REPO_ROOT, "scripts", "verify-vectors.mjs");

function clone(value) {
  return structuredClone(value);
}

/** Flips the lowest bit of the first byte in a lowercase hex string. */
function flipFirstHexByte(hexStr) {
  const first = parseInt(hexStr.slice(0, 2), 16) ^ 0x01;
  return first.toString(16).padStart(2, "0") + hexStr.slice(2);
}

/** Flips the lowest bit of the last byte in a lowercase hex string. */
function flipLastHexByte(hexStr) {
  const last = parseInt(hexStr.slice(-2), 16) ^ 0x01;
  return hexStr.slice(0, -2) + last.toString(16).padStart(2, "0");
}

test("verifies all committed frozen cryptographic fixtures with zero Rust crates", () => {
  const summary = verifyAllFixtures(REPO_ROOT);
  const total = Object.values(summary).reduce((a, b) => a + b, 0);
  assert.ok(total >= 180, `expected >= 180 assertions, got ${total}`);
});

test("CLI runs standalone and exits 0 with a summary", () => {
  const res = spawnSync(process.execPath, [SCRIPT], { cwd: REPO_ROOT, encoding: "utf8" });
  assert.equal(res.status, 0, res.stderr);
  assert.match(res.stdout, /vault-core\/vectors\.json/);
  assert.match(res.stdout, /Independent vector verification passed/);
});

test("rejects single-byte flips in vault-core/vectors.json", () => {
  const base = loadDefaultFixtures(REPO_ROOT).core;

  // Wrapped root key ciphertext/tag tamper
  const badWrap = clone(base);
  badWrap.keys.root_key_wrapped_by_recovery_key = flipLastHexByte(badWrap.keys.root_key_wrapped_by_recovery_key);
  assert.throws(() => verifyCoreVectors(badWrap));

  // AAD tamper
  const badAad = clone(base);
  badAad.keys.epoch_key_aad = flipLastHexByte(badAad.keys.epoch_key_aad);
  assert.throws(() => verifyCoreVectors(badAad));

  // Revision ciphertext tamper
  const badCt = clone(base);
  badCt.revisions.edit_with_two_parents.ciphertext = flipFirstHexByte(badCt.revisions.edit_with_two_parents.ciphertext);
  assert.throws(() => verifyCoreVectors(badCt));

  // Ed25519 revision signature tamper
  const badSig = clone(base);
  badSig.revisions.edit_with_two_parents.signature = flipLastHexByte(badSig.revisions.edit_with_two_parents.signature);
  assert.throws(() => verifyCoreVectors(badSig));

  // Revision ID tamper
  const badRevId = clone(base);
  badRevId.revisions.deletion.revision_id = flipFirstHexByte(badRevId.revisions.deletion.revision_id);
  assert.throws(() => verifyCoreVectors(badRevId));

  // Pairing signature tamper
  const badPairSig = clone(base);
  badPairSig.signatures.pairing_signature = flipFirstHexByte(badPairSig.signatures.pairing_signature);
  assert.throws(() => verifyCoreVectors(badPairSig));

  // Item plaintext field tamper
  const badPlaintext = clone(base);
  badPlaintext.revisions.item_plaintext = badPlaintext.revisions.item_plaintext.replace("account 42", "account 43");
  assert.throws(() => verifyCoreVectors(badPlaintext));
});

test("rejects single-byte flips in vault-core/vectors-8.json", () => {
  const base = loadDefaultFixtures(REPO_ROOT).format8;

  const badSeedWrap = clone(base);
  badSeedWrap.keys.signing_seed_wrapped_by_root_key = flipLastHexByte(badSeedWrap.keys.signing_seed_wrapped_by_root_key);
  assert.throws(() => verifyFormat8Vectors(badSeedWrap));

  const badSeal = clone(base);
  badSeal.row_seal.row_seal = flipLastHexByte(badSeal.row_seal.row_seal);
  assert.throws(() => verifyFormat8Vectors(badSeal));

  const missingRow = clone(base);
  missingRow.inputs.row_sets.revisions.pop();
  assert.throws(() => verifyFormat8Vectors(missingRow));
});

test("rejects single-byte flips in vault-core/vectors-attachments.json", () => {
  const base = loadDefaultFixtures(REPO_ROOT).attachments;

  const badBlob = clone(base);
  badBlob.sample_blob.osmblob_hex = flipLastHexByte(badBlob.sample_blob.osmblob_hex);
  assert.throws(() => verifyAttachmentVectors(badBlob));

  const badDigest = clone(base);
  badDigest.empty_blob.ciphertext_sha256 = flipFirstHexByte(badDigest.empty_blob.ciphertext_sha256);
  assert.throws(() => verifyAttachmentVectors(badDigest));
});

test("rejects single-byte flips in vault-core/vectors-keyfile.json", () => {
  const base = loadDefaultFixtures(REPO_ROOT).keyfile;

  const badKey = clone(base);
  badKey.outputs.wrapping_key = flipFirstHexByte(badKey.outputs.wrapping_key);
  assert.throws(() => verifyKeyfileVectors(badKey));

  const badWrap = clone(base);
  badWrap.outputs.root_key_wrapped_by_password_and_keyfile = flipLastHexByte(
    badWrap.outputs.root_key_wrapped_by_password_and_keyfile,
  );
  assert.throws(() => verifyKeyfileVectors(badWrap));
});

test("rejects single-byte flips in vault-membership control-plane vectors", () => {
  const fx = loadDefaultFixtures(REPO_ROOT);

  const badBase = clone(fx.membership);
  badBase.requests.remove.signature = flipLastHexByte(badBase.requests.remove.signature);
  assert.throws(() => verifyMembershipVectors(badBase, fx.membershipWithoutVote, fx.membershipPq));

  const badWithoutVote = clone(fx.membershipWithoutVote);
  badWithoutVote.enroll_without_vote.signed_message = flipLastHexByte(badWithoutVote.enroll_without_vote.signed_message);
  assert.throws(() => verifyMembershipVectors(fx.membership, badWithoutVote, fx.membershipPq));

  const badPq = clone(fx.membershipPq);
  badPq.rotate_key.signature = flipFirstHexByte(badPq.rotate_key.signature);
  assert.throws(() => verifyMembershipVectors(fx.membership, fx.membershipWithoutVote, badPq));
});

test("rejects single-byte flips in vault-sync OSK1 HPKE and OSK2 vectors", () => {
  const fx = loadDefaultFixtures(REPO_ROOT);

  const badEnv = fx.syncOsk1.replace(
    /^(envelope\s*=\s*)([0-9a-f]+)$/m,
    (_m, prefix, val) => prefix + flipLastHexByte(val),
  );
  assert.throws(() => verifySyncVectors(badEnv, fx.syncOsk2));

  const badTokenHash = fx.syncOsk1.replace(
    /^(invitation_token_stored_as\s*=\s*)([0-9a-f]+)$/m,
    (_m, prefix, val) => prefix + flipFirstHexByte(val),
  );
  assert.throws(() => verifySyncVectors(badTokenHash, fx.syncOsk2));

  const badPqDigest = fx.syncOsk2.replace(
    /^(recipient_pq_public_key_digest\s*=\s*)([0-9a-f]+)$/m,
    (_m, prefix, val) => prefix + flipFirstHexByte(val),
  );
  assert.throws(() => verifySyncVectors(fx.syncOsk1, badPqDigest));
});
