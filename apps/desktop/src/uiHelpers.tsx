// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
import { LockKeyhole } from "lucide-react";
import { getActiveLocale, tStatic, useI18n } from "./i18n";
import type { MessageKey } from "./locales/ko";
import type { EntryKind, InviteQr, SyncStatus, VaultEntry } from "./types";

export const MAX_VAULT_SLOTS = 8;
export const IS_MAC = typeof navigator !== "undefined" && /Mac|iPhone|iPad|iPod/i.test(navigator.platform || navigator.userAgent);
export const MOD_LABEL = IS_MAC ? "⌘" : "Ctrl";

/** How long without input in the window locks the vault, as the owner may set it. */
export const AUTO_LOCK_CHOICES = [1, 5, 15, 60, 240];

/** An invitation waiting for the other device, for one that votes or not. */
export type InviteState = { code: string; votes: boolean; away?: boolean; qr: InviteQr; sas?: string };

/** The keystore is there but did not give this device its network key. */
export const KEYSTORE_UNAVAILABLE: MessageKey = "This computer's keystore (the Keychain on macOS, the keyring on Linux) did not answer, so this device has no network key and cannot pair or sync with your other devices. Your vault works here as before. Allow Open Secret Manager in the keystore, or unlock the keyring, then lock and unlock the vault to try again.";
/** The keystore answered that this device's network key is gone. */
export const KEYSTORE_LOST: MessageKey = "This computer's keystore no longer holds this device's network key, so it cannot sync with your other devices. Remove this device from the vault on another device, then join again.";
/** The same as a command's answer, with or without a vault on this device. */
export const KEYSTORE_REFUSED: MessageKey = "This computer's keystore (the Keychain on macOS, the keyring on Linux) did not answer, so this device has no network key and cannot pair or sync · allow Open Secret Manager in the keystore, or unlock the keyring, and try again";

export function VaultBadge({ name, color }: { name: string; color?: string }) {
  return (
    <span className={`vault-badge vault-color-${color || "cobalt"}`}>
      <span className="vault-badge-dot" aria-hidden="true" />
      {name}
    </span>
  );
}

export function LockedVaultHint({ count }: { count?: number }) {
  const { t } = useI18n();
  if (!count || count <= 0) return null;
  return (
    <p className="locked-vault-hint" role="status">
      <LockKeyhole size={13} aria-hidden="true" />
      {count === 1 ? t("1 locked vault not searched") : t("{count} locked vaults not searched", { count })}
    </p>
  );
}

export function minutesText(minutes: number): string {
  return minutes === 1 ? tStatic("a minute") : minutes === 60 ? tStatic("an hour") : minutes % 60 === 0 ? tStatic("{hours} hours", { hours: minutes / 60 }) : tStatic("{minutes} minutes", { minutes });
}

/** What an item of a kind is called where it has no username to show. */
export function kindLabel(kind: EntryKind): string {
  return kind === "secure_note" ? tStatic("Secure note") : kind === "identity" ? tStatic("Identity") : kind === "card" ? tStatic("Card") : tStatic("Login");
}

/** Human-readable binary file size for attachment metadata. */
export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(bytes < 10 * 1024 ? 1 : 0)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(bytes < 10 * 1024 * 1024 ? 1 : 0)} MiB`;
}

/** The line under an item's title in the list: a card's brand and the last four digits of its number, or else the username, passkeys, and file attachments. */
export function subtitle(entry: VaultEntry): string {
  const files = !entry.attachments ? "" : entry.attachments === 1 ? tStatic("{count} file", { count: 1 }) : tStatic("{count} files", { count: entry.attachments });
  if (entry.kind === "card") {
    const base = [entry.brand || tStatic("Card"), entry.cardEnding ? `•••• ${entry.cardEnding}` : ""].filter(Boolean).join(" ");
    return [base, files].filter(Boolean).join(" · ");
  }
  const passkeys = !entry.passkeys ? "" : entry.passkeys === 1 ? tStatic("passkey") : tStatic("{count} passkeys", { count: entry.passkeys });
  const ssh = entry.hasSshKey ? tStatic("SSH key") : "";
  return [entry.username || kindLabel(entry.kind), passkeys, ssh, files].filter(Boolean).join(" · ");
}

/** The first eight hex digits are enough to tell a handful of devices apart. */
export function shortDevice(id: string): string {
  return id.slice(0, 8);
}

export function syncDetail(status: SyncStatus): string {
  if (status.state === "removed") return tStatic("This device was removed from the vault");
  if (status.replaced.length > 0 && status.state !== "syncing") return tStatic("Device {device} answers as a different device", { device: shortDevice(status.replaced[0]) });
  if (status.state === "local") return tStatic("Only device");
  if (status.state === "error") return status.message ?? tStatic("Sync failed");
  if (status.state === "syncing") return tStatic("Syncing with your devices");
  if (status.lastSyncedAt) return tStatic("Last synced {time}", { time: new Date(status.lastSyncedAt * 1000).toLocaleTimeString(getActiveLocale() === "ko" ? "ko-KR" : undefined) });
  return tStatic("Not synced yet");
}

/** A time a device recorded, in seconds since 1970, as this computer writes dates. */
export function savedTime(seconds: number): string {
  return new Date(seconds * 1000).toLocaleString(getActiveLocale() === "ko" ? "ko-KR" : undefined, { dateStyle: "medium", timeStyle: "short" });
}

export function deviceName(thisDevice: boolean, device: string): string {
  return thisDevice ? tStatic("This device") : tStatic("Device {device}", { device });
}

export function commandMessage(error: unknown, fallback: string): string {
  const code = (error as { code?: string } | null)?.code;
  if (code === "keystore_unavailable") return tStatic(KEYSTORE_REFUSED);
  if (code === "keystore_lost") return tStatic(KEYSTORE_LOST);
  if (code === "control_missing") return tStatic("This device does not hold the vault's record of its devices · start over from this device's copy (Devices)");
  if (code === "conflict") return tStatic("This item changed since you opened it · reopen to edit");
  if (code === "unresolved") return tStatic("This item has conflicting versions · review them first");
  if (code === "missing_parent") return tStatic("That change builds on one this device has not received yet · sync first");
  if (code === "not_confirmed") return tStatic("The pairing was declined");
  if (code === "pin_mismatch") return tStatic("That device is not the one in the invitation");
  if (code === "invitation_expired") return tStatic("The invitation has expired · create a new one");
  if (code === "invalid_invitation") return tStatic("That is not a valid invitation");
  if (code === "no_relay") return tStatic("This computer is not connected to a relay · set one up first (Devices, “On different networks?”)");
  if (code === "invalid_relay_code") return tStatic("That is not a relay code · copy the whole code the relay printed");
  if (code === "quorum_unavailable") return tStatic("Not enough of your devices are reachable · most of them must be online to add or remove one · nothing was changed");
  if (code === "invalid_credentials") return tStatic("That password was rejected · nothing was changed");
  if (code === "no_archive") return tStatic("{fallback} · it is no longer there or no longer open", { fallback });
  if (code === "only_device") return tStatic("This is the vault's only device · there is no other vault to join");
  if (code === "joining") return tStatic("Finish or cancel joining first");
  if (code === "not_removed") return tStatic("Only a device that was removed from its vault can be reset");
  if (code === "removed") return tStatic("This device was removed from the vault");
  if (code === "change_in_progress") return tStatic("Another device is still being added or removed · finish or cancel that first");
  if (code === "enrollment_refused") return tStatic("Your other devices did not accept this device");
  if (code === "enrollment_timeout") return tStatic("This device was not enrolled in time · cancel it on the inviting device and try again");
  if (code === "vault_mismatch") return tStatic("That invitation is for a different vault");
  if (code === "vault_exists" || code === "already_managed") return tStatic("This device already belongs to a vault's devices");
  if (code === "rejected") return `${fallback} · ${(error as { message?: string }).message ?? tStatic("your devices refused it")}`;
  if (code === "invalid_recovery_key") return tStatic("That is not this vault's recovery key");
  if (code === "keyfile_required") return tStatic("Choose this device's key file to continue");
  if (code === "invalid_keyfile") return tStatic("That key file could not be used · {reason}", { reason: (error as { message?: string }).message ?? tStatic("it could not be read") });
  if (code === "keyfile_blocks_biometric") return tStatic("Biometric unlock is unavailable while local keyfile two-factor unlock is enabled");
  if (code === "upgrade_requires_password") return tStatic("Unlock with your password once to upgrade this vault");
  if (code === "network" || code === "timeout") return `${fallback} · ${(error as { message?: string }).message ?? tStatic("network error")}`;
  if (code === "invalid_item") return (error as { message?: string }).message ?? fallback;
  if (code === "locked") return tStatic("Unlock the vault first");
  if (code === "invalid_import") return tStatic("That is not such an export · {reason}", { reason: (error as { message?: string }).message ?? tStatic("it could not be read") });
  if (code === "no_import") return tStatic("Choose an export first");
  if (code === "no_password") return tStatic("This item has no password");
  if (code === "clipboard") return tStatic("The clipboard is not available · nothing was copied");
  if (code === "invalid_setting") return tStatic("That is not one of the choices");
  if (code === "too_soon") return tStatic("Wait a moment before approving this request");
  if (code === "rows_changed") return tStatic("Confirm the file change warning before starting over");
  if (
    code === "biometric_cancelled" ||
    code === "biometric_locked_out" ||
    code === "biometric_unavailable" ||
    code === "biometric_disabled" ||
    code === "biometric_invalidated" ||
    code === "biometric_keystore_unavailable" ||
    code === "biometric_failed"
  ) {
    return (error as { message?: string }).message ?? fallback;
  }
  return fallback;
}
