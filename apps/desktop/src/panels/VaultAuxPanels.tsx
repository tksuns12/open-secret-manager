// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
import { useEffect, useMemo, useState, type KeyboardEvent as ReactKeyboardEvent } from "react";
import { Archive, CircleAlert, Search } from "lucide-react";
import { bridge } from "../bridge";
import { tStatic, useI18n } from "../i18n";
import type { MessageKey } from "../locales/ko";
import { commandMessage, deviceName, formatBytes, kindLabel, MAX_VAULT_SLOTS, MOD_LABEL, savedTime, subtitle } from "../uiHelpers";
import type { ArchivedItem, ArchiveInfo, ConflictDiffSummary, DeletedEntry, EntryKind, HeldChange, HistoryEntry, VaultEntry, VaultSlotSummary } from "../types";

/** How an archived item relates to the vault here now. */
function relationLabel(item: ArchivedItem): string {
  switch (item.relation) {
    case "same": return tStatic("Already in your vault");
    case "differs": return tStatic("Differs from your vault in {fields}", { fields: item.changed.join(", ") });
    case "absent": return tStatic("Not in your vault");
    default: return "";
  }
}

/** Copies of a vault that were put away on this device: when it was removed,
 * when it left a vault that was replaced, or when it started over. One can
 * be opened with the password it had, an item copied into the vault here,
 * and the copy deleted. */
export function ArchivesPanel({ canCopy, onCopied, onNotice }: { canCopy: boolean; onCopied: () => void; onNotice: (text: string) => void }) {
  const { locale, t } = useI18n();
  const [archives, setArchives] = useState<ArchiveInfo[] | null>(null);
  const [unlocking, setUnlocking] = useState<string | null>(null);
  const [password, setPassword] = useState("");
  const [working, setWorking] = useState(false);
  const [opened, setOpened] = useState<{ archive: ArchiveInfo; items: ArchivedItem[] } | null>(null);
  const [deleting, setDeleting] = useState<string | null>(null);

  const load = () => { void bridge.listArchives().then(setArchives).catch(() => setArchives([])); };
  useEffect(load, []);
  const when = (archive: ArchiveInfo) => new Date(archive.archivedAt * 1000).toLocaleString(locale === "ko" ? "ko-KR" : undefined);

  async function open(archive: ArchiveInfo) {
    setWorking(true);
    try {
      setOpened({ archive, items: await bridge.openArchive(archive.name, password) });
      setPassword("");
      setUnlocking(null);
    } catch (error) {
      onNotice((error as { code?: string } | null)?.code === "invalid_credentials" ? t("That is not the password this copy had") : commandMessage(error, t("That copy could not be opened")));
    }
    setWorking(false);
  }

  async function copy(item: ArchivedItem) {
    if (!opened) return;
    try {
      setOpened({ archive: opened.archive, items: await bridge.copyFromArchive(item.id) });
      onCopied();
      onNotice(item.relation === "differs" ? t("Copied as “{title} (archived copy)”", { title: item.title }) : t("{title} copied into your vault", { title: item.title }));
    } catch (error) {
      onNotice(commandMessage(error, t("That item could not be copied")));
    }
  }

  async function close() {
    await bridge.closeArchive().catch(() => {});
    setOpened(null);
  }

  async function remove(archive: ArchiveInfo) {
    try {
      await bridge.deleteArchive(archive.name);
      setDeleting(null);
      load();
      onNotice(t("That copy was deleted"));
    } catch (error) {
      onNotice(commandMessage(error, t("That copy could not be deleted")));
    }
  }

  if (opened) {
    return <div className="device-panel">
      <p className="review-hint">{t("The copy put away on {when}. ", { when: when(opened.archive) })}{canCopy ? t("Copying an item adds it to your vault as a new item; nothing here is changed.") : t("Unlock, join, or create a vault to copy items into it.")}{t(" Passwords are not shown here.")}</p>
      {opened.items.length === 0 && <p className="review-hint">{t("This copy holds no items.")}</p>}
      {opened.items.map((item) => <div key={item.id} className="peer-row">
        <div className={`entry-logo logo-${item.kind}`}>{item.kind === "secure_note" ? "▤" : item.title.slice(0, 1)}</div>
        <div><strong>{item.title}</strong><span>{[item.username || item.url, relationLabel(item), item.conflict ? t("had conflicting versions") : ""].filter(Boolean).join(" · ") || "—"}</span></div>
        {canCopy && item.relation !== "same" && <button className="secondary" onClick={() => void copy(item)}>{t("Copy into vault")}</button>}
      </div>)}
      <div className="form-actions"><button className="secondary" onClick={() => void close()}>{t("Back")}</button></div>
    </div>;
  }
  if (archives === null) return <div className="device-panel"><p className="review-hint">{t("Looking…")}</p></div>;
  return <div className="device-panel">
    <p className="review-hint">{archives.length === 0 ? t("No copy of a vault has been put away on this device.") : t("A copy is put away when this device is removed from its vault, leaves a vault that was replaced, or starts over as a new vault. It may hold changes that never reached another device. Open one with the password it had.")}</p>
    {archives.map((archive) => <div key={archive.name} className="peer-row archive-row">
      <div className="device-icon"><Archive size={18} /></div>
      <div><strong>{t("Put away {when}", { when: when(archive) })}</strong><span>{archive.path}</span></div>
      {deleting === archive.name
        ? <div className="form-actions"><button className="secondary" onClick={() => setDeleting(null)}>{t("Keep")}</button><button className="generate-button" onClick={() => void remove(archive)}>{t("Delete for good")}</button></div>
        : unlocking === archive.name
          ? null
          : <div className="form-actions">{archive.hasVault && <button className="secondary" onClick={() => { setUnlocking(archive.name); setPassword(""); setDeleting(null); }}>{t("Open…")}</button>}<button className="secondary" onClick={() => { setDeleting(archive.name); setUnlocking(null); }}>{t("Delete…")}</button></div>}
      {unlocking === archive.name && <div className="unlock-form archive-unlock"><input aria-label={t("Password of that copy")} type="password" autoFocus placeholder={t("The password this copy had")} value={password} disabled={working} onChange={(event) => setPassword(event.target.value)} onKeyDown={(event) => { if (event.key === "Enter" && password) void open(archive); }} /><button disabled={working || !password} onClick={() => void open(archive)}>{working ? t("Opening…") : t("Open")}</button><button className="archive-cancel" disabled={working} onClick={() => setUnlocking(null)}>{t("Cancel")}</button></div>}
    </div>)}
    {deleting && <p className="review-hint">{t("Deleting removes the folder and everything in it from this computer. If the copy holds anything that is not in your vault, open it and copy that first. This cannot be undone.")}</p>}
  </div>;
}

/** What a held change would do, in the owner's terms. */
function heldHeading(change: HeldChange): string {
  switch (change.change) {
    case "new": return tStatic("New item · {title}", { title: change.title });
    case "delete": return change.title ? tStatic("Deletes {title}", { title: change.title }) : tStatic("Deletes an item that is already gone here");
    case "restore": return tStatic("Brings back {title}, which is deleted here", { title: change.title });
    default: return tStatic("Changes {title}", { title: change.title });
  }
}

/** Changes written by a device outside the vault's devices, for the owner
 * to keep or reject. No secret is shown: a changed password is only named. */
export function HeldPanel({ held, otherDevices, onDecide }: { held: HeldChange[]; otherDevices: boolean; onDecide: (change: HeldChange, keep: boolean) => void }) {
  const { t } = useI18n();
  return <>
    <p className="review-hint">{t("These changes were written by a device that is not one of this vault's devices, usually one you removed. They are not part of your vault until you decide. Passwords are not shown here; a changed one is only named.")}</p>
    <div className="version-list">{held.map((change) => {
      const deletion = change.change === "delete";
      return <div key={change.revision} className="version-card">
        <div className="version-meta"><strong>{heldHeading(change)}</strong><code>{change.revision.slice(0, 10)}</code></div>
        <span className="held-author">{change.removedDevice ? t("From device {device}, which was removed from this vault.{extra}", { device: change.device, extra: otherDevices ? t(" Your decision reaches your other devices at the next sync.") : "" }) : t("From device {device}, which this device does not know. If you have just added a device, sync first: its changes are accepted on their own once this device knows it.", { device: change.device })}</span>
        {!deletion && <dl><dt>{t("Title")}</dt><dd>{change.title}</dd><dt>{t("Username")}</dt><dd>{change.username || "—"}</dd><dt>{t("Website")}</dt><dd>{change.url || "—"}</dd>{change.change === "edit" && <><dt>{t("Differs in")}</dt><dd>{change.changed.join(", ") || t("nothing you would see")}</dd></>}</dl>}
        {deletion
          // Deleting on the word of a device outside the vault is not the emphasized answer.
          ? <div className="form-actions"><button className="secondary" onClick={() => onDecide(change, true)}>{t("Delete the item")}</button><button className="generate-button" onClick={() => onDecide(change, false)}>{t("Keep the item")}</button></div>
          : <div className="form-actions"><button className="secondary" onClick={() => onDecide(change, false)}>{t("Reject")}</button><button className="generate-button" onClick={() => onDecide(change, true)}>{t("Keep this change")}</button></div>}
      </div>;
    })}</div>
  </>;
}

/** An item's versions, newest first; one that is not current can be brought back. */
export function HistoryPanel({ versions, onRestore }: { versions: HistoryEntry[]; onRestore: (revision: string) => void }) {
  const { t } = useI18n();
  const [confirming, setConfirming] = useState<string | null>(null);
  const said = (version: HistoryEntry) => version.deleted ? t("Deleted the item") : version.first ? t("Made the item") : version.merged ? t("Settled a conflict between versions") : version.changed.length > 0 ? t("Changed {fields}", { fields: version.changed.join(", ") }) : t("Saved without a change");
  return <>
    <p className="review-hint">{t("Newest first. Restoring a version makes it the newest; the others stay here. Each time is by the clock of the device that saved the version; versions saved before times were kept have none.")}</p>
    <div className="version-list">{versions.map((version) => <div key={version.revision} className="version-card">
      <div className="version-meta"><strong>{deviceName(version.thisDevice, version.device)}{version.current ? t(" · current") : ""}</strong><code>{version.revision.slice(0, 10)}</code></div>
      <span className="history-time">{version.savedAt === null ? t("Time not recorded") : savedTime(version.savedAt)}</span>
      <span className={version.deleted ? "version-deleted" : "history-change"}>{said(version)}</span>
      {!version.deleted && <dl><dt>{t("Title")}</dt><dd>{version.title}</dd><dt>{t("Username")}</dt><dd>{version.username || "—"}</dd><dt>{t("Website")}</dt><dd>{version.url || "—"}</dd></dl>}
      {!version.current && !version.deleted && (confirming === version.revision
        ? <div className="form-actions"><button className="generate-button" onClick={() => onRestore(version.revision)}>{t("Restore this version")}</button><button className="secondary" onClick={() => setConfirming(null)}>{t("Keep the current")}</button></div>
        : <button className="secondary" onClick={() => setConfirming(version.revision)}>{t("Restore this version…")}</button>)}
    </div>)}</div>
  </>;
}

/** The items deleted on any device, which can be brought back or dismissed from Recently deleted. */
export function DeletedPanel({ items, onRestore, onDismiss, onEmpty }: { items: DeletedEntry[]; onRestore: (item: DeletedEntry) => void; onDismiss: (item: DeletedEntry) => void; onEmpty: () => void }) {
  const { t } = useI18n();
  const [confirmingId, setConfirmingId] = useState<string | null>(null);
  const [confirmingEmpty, setConfirmingEmpty] = useState(false);
  if (items.length === 0) return <p className="review-hint">{t("Nothing has been deleted.")}</p>;
  return <>
    <p className="review-hint">{t("Deleted on any of your devices, most recently first. Restoring one brings it back on all of them, as it was before it was deleted.")}</p>
    {confirmingEmpty
      ? <div className="delete-confirm"><span>{items.length === 1 ? t("Remove all {count} item from Recently deleted on all your devices? Signed history remains encrypted in the vault log and backups for sync integrity.", { count: items.length }) : t("Remove all {count} items from Recently deleted on all your devices? Signed history remains encrypted in the vault log and backups for sync integrity.", { count: items.length })}</span><div className="form-actions"><button type="button" className="secondary" onClick={() => setConfirmingEmpty(false)}>{t("Keep")}</button><button type="button" className="generate-button" onClick={() => { setConfirmingEmpty(false); setConfirmingId(null); onEmpty(); }}>{t("Empty trash")}</button></div></div>
      : <div className="form-actions"><button type="button" className="secondary" onClick={() => { setConfirmingId(null); setConfirmingEmpty(true); }}>{t("Empty trash…")}</button></div>}
    <div className="version-list">{items.map((item) => <div key={item.id} className="version-card">
      <div className="version-meta"><strong>{item.title}</strong><code>{kindLabel(item.kind)}</code></div>
      <span className="history-change">{[item.username, item.url].filter(Boolean).join(" · ") || "—"}</span>
      <span className="version-deleted">{t("Deleted on {where}", { where: item.thisDevice ? t("this device") : t("device {device}", { device: item.device }) })}{item.deletedAt === null ? "" : ` · ${savedTime(item.deletedAt)}`}</span>
      {confirmingId === item.id
        ? <div className="delete-confirm"><span>{t("Remove {title} from Recently deleted on all your devices? Signed history remains encrypted in the vault log and backups for sync integrity.", { title: item.title })}</span><div className="form-actions"><button type="button" className="secondary" onClick={() => setConfirmingId(null)}>{t("Keep")}</button><button type="button" className="generate-button" onClick={() => { setConfirmingId(null); onDismiss(item); }}>{t("Remove")}</button></div></div>
        : <div className="form-actions"><button type="button" className="generate-button" onClick={() => onRestore(item)}>{t("Restore")}</button><button type="button" className="secondary" onClick={() => { setConfirmingEmpty(false); setConfirmingId(item.id); }}>{t("Remove…")}</button></div>}
    </div>)}</div>
  </>;
}

type PaletteCommand = {
  id: string;
  section: "items" | "vaults" | "actions";
  title: string;
  subtitle?: string;
  shortcut?: string;
  vaultColor?: string;
  kind?: EntryKind;
  run: () => void;
};

/** Zero-plaintext keyboard command palette over live item metadata, vault slots, and UI actions. */
export function CommandPalettePanel({
  entries,
  slots,
  activeSlotId,
  unlockedSlotCount,
  canCopyPassword,
  canCopyTotp,
  devicesUnavailable,
  onClose,
  onSelectEntry,
  onSelectSlot,
  onNewItem,
  onCopyPassword,
  onCopyTotp,
  onOpenGenerator,
  onOpenSettings,
  onOpenDevices,
  onLock,
  onLockAll,
  onOpenShortcuts,
}: {
  entries: VaultEntry[];
  slots: VaultSlotSummary[];
  activeSlotId: string | null;
  unlockedSlotCount: number;
  canCopyPassword: boolean;
  canCopyTotp: boolean;
  devicesUnavailable: boolean;
  onClose: () => void;
  onSelectEntry: (id: string) => void;
  onSelectSlot: (slotId: string) => void;
  onNewItem: () => void;
  onCopyPassword: () => void;
  onCopyTotp: () => void;
  onOpenGenerator: () => void;
  onOpenSettings: () => void;
  onOpenDevices: () => void;
  onLock: () => void;
  onLockAll: () => void;
  onOpenShortcuts: () => void;
}) {
  const { t } = useI18n();
  const [search, setSearch] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);
  const needle = search.trim().toLowerCase();

  const commands = useMemo<PaletteCommand[]>(() => {
    const list: PaletteCommand[] = [];
    const matchedEntries = entries.filter((entry) => {
      if (!needle) return true;
      const haystack = `${entry.title} ${entry.username ?? ""} ${entry.url ?? ""} ${(entry.extraUrls ?? []).join(" ")} ${entry.brand ?? ""} ${(entry.tags ?? []).join(" ")}`.toLowerCase();
      return haystack.includes(needle);
    }).slice(0, needle ? 8 : 5);
    for (const entry of matchedEntries) {
      list.push({
        id: `entry:${entry.id}`,
        section: "items",
        title: entry.title,
        subtitle: subtitle(entry),
        kind: entry.kind,
        run: () => {
          onSelectEntry(entry.id);
          onClose();
        },
      });
    }

    if (slots.length > 1) {
      slots.forEach((slot, idx) => {
        if (slot.slotId === activeSlotId) return;
        const statusText = slot.status === "unlocked" ? t("Unlocked") : slot.status === "locked" ? t("Locked") : t("Setup");
        if (needle && !`${slot.name} ${statusText} vault`.toLowerCase().includes(needle)) return;
        list.push({
          id: `slot:${slot.slotId}`,
          section: "vaults",
          title: slot.name,
          subtitle: statusText,
          vaultColor: slot.badgeColor,
          shortcut: idx < MAX_VAULT_SLOTS ? `${MOD_LABEL} ${idx + 1}` : undefined,
          run: () => {
            onClose();
            onSelectSlot(slot.slotId);
          },
        });
      });
    }

    const actions: { id: string; key: MessageKey; keywords: string; shortcut?: string; run: () => void }[] = [
      { id: "act:new", key: "New item", keywords: "create add new login note card", shortcut: `${MOD_LABEL} N`, run: () => { onClose(); onNewItem(); } },
      ...(canCopyPassword ? [{ id: "act:copy-pw", key: "Copy password" as MessageKey, keywords: "copy password secret", shortcut: `${MOD_LABEL} ⇧ C`, run: () => { onClose(); onCopyPassword(); } }] : []),
      ...(canCopyTotp ? [{ id: "act:copy-totp", key: "Copy one-time code" as MessageKey, keywords: "copy totp 2fa otp code", shortcut: `${MOD_LABEL} ⇧ T`, run: () => { onClose(); onCopyTotp(); } }] : []),
      { id: "act:gen", key: "Password generator", keywords: "generate password passphrase", run: () => { onClose(); onOpenGenerator(); } },
      { id: "act:settings", key: "Settings", keywords: "settings preferences theme language storage", run: () => { onClose(); onOpenSettings(); } },
      ...(!devicesUnavailable ? [{ id: "act:devices", key: "Devices and sync" as MessageKey, keywords: "devices sync relay pairing", run: () => { onClose(); onOpenDevices(); } }] : []),
      { id: "act:lock", key: "Lock vault", keywords: "lock vault security", shortcut: `${MOD_LABEL} L`, run: () => { onClose(); onLock(); } },
      ...(unlockedSlotCount > 1 ? [{ id: "act:lock-all", key: "Lock all vaults" as MessageKey, keywords: "lock all vaults", shortcut: `${MOD_LABEL} ⇧ L`, run: () => { onClose(); onLockAll(); } }] : []),
      { id: "act:shortcuts", key: "Keyboard shortcuts", keywords: "keyboard shortcuts hotkeys help ?", shortcut: "?", run: () => { onClose(); onOpenShortcuts(); } },
    ];

    for (const action of actions) {
      const label = t(action.key);
      if (needle && !`${label} ${action.key} ${action.keywords}`.toLowerCase().includes(needle)) continue;
      list.push({
        id: action.id,
        section: "actions",
        title: label,
        shortcut: action.shortcut,
        run: action.run,
      });
    }
    return list;
  }, [entries, slots, activeSlotId, unlockedSlotCount, canCopyPassword, canCopyTotp, devicesUnavailable, needle, t, onClose, onSelectEntry, onSelectSlot, onNewItem, onCopyPassword, onCopyTotp, onOpenGenerator, onOpenSettings, onOpenDevices, onLock, onLockAll, onOpenShortcuts]);

  useEffect(() => {
    setActiveIndex(0);
  }, [needle]);

  const clampedIndex = commands.length > 0 ? Math.min(activeIndex, commands.length - 1) : -1;

  function onInputKeyDown(event: ReactKeyboardEvent<HTMLInputElement>) {
    if (event.key === "ArrowDown" && commands.length > 0) {
      event.preventDefault();
      setActiveIndex((current) => (current + 1) % commands.length);
    } else if (event.key === "ArrowUp" && commands.length > 0) {
      event.preventDefault();
      setActiveIndex((current) => (current - 1 + commands.length) % commands.length);
    } else if (event.key === "Enter" && clampedIndex >= 0) {
      event.preventDefault();
      commands[clampedIndex]?.run();
    }
  }

  let lastSection: PaletteCommand["section"] | null = null;
  return (
    <div className="palette-panel">
      <div className="palette-search">
        <Search size={16} aria-hidden="true" />
        <input
          type="text"
          autoFocus
          aria-label={t("Search items, vaults, or actions")}
          placeholder={t("Jump to an item, vault, or action…")}
          value={search}
          onChange={(event) => setSearch(event.target.value)}
          onKeyDown={onInputKeyDown}
        />
      </div>
      <div className="palette-list" role="region" aria-label={t("Quick search and commands")}>
        {commands.length === 0 ? (
          <p className="palette-empty">{t("No matching items or actions")}</p>
        ) : (
          commands.map((command, index) => {
            const showHeading = command.section !== lastSection;
            lastSection = command.section;
            const sectionLabel = command.section === "items" ? t("Items") : command.section === "vaults" ? t("Vaults") : t("Actions");
            return (
              <div key={command.id}>
                {showHeading && <p className="palette-section-title">{sectionLabel}</p>}
                <button
                  type="button"
                  className={`palette-row ${index === clampedIndex ? "active" : ""}`}
                  onMouseEnter={() => setActiveIndex(index)}
                  onClick={() => command.run()}
                >
                  {command.vaultColor ? (
                    <span className={`vault-dot vault-color-${command.vaultColor}`} aria-hidden="true" />
                  ) : command.kind ? (
                    <span className={`entry-logo logo-${command.kind}`} aria-hidden="true">{command.kind === "secure_note" ? "▤" : command.title.slice(0, 1)}</span>
                  ) : null}
                  <span className="palette-row-copy">
                    <strong>{command.title}</strong>
                    {command.subtitle && <span>{command.subtitle}</span>}
                  </span>
                  {command.shortcut && <kbd className="shortcut-kbd" aria-hidden="true">{command.shortcut}</kbd>}
                </button>
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}

/** Reference sheet of all desktop keyboard shortcuts. */
export function KeyboardShortcutsPanel() {
  const { t } = useI18n();
  const groups: { title: MessageKey; rows: { label: MessageKey; keys: string[] }[] }[] = [
    {
      title: "Navigation & search",
      rows: [
        { label: "Quick search and commands", keys: [MOD_LABEL, "K"] },
        { label: "Focus item search", keys: ["/"] },
        { label: "Move through item list", keys: ["↑", "↓"] },
        { label: "Show keyboard shortcuts", keys: ["?"] },
        { label: "Close dialog or panel", keys: ["Esc"] },
      ],
    },
    {
      title: "Items & clipboard",
      rows: [
        { label: "New item", keys: [MOD_LABEL, "N"] },
        { label: "Copy selected password (clears in 30 seconds)", keys: [MOD_LABEL, "⇧", "C"] },
        { label: "Copy selected one-time code (clears in 30 seconds)", keys: [MOD_LABEL, "⇧", "T"] },
      ],
    },
    {
      title: "Security & vaults",
      rows: [
        { label: "Lock current vault", keys: [MOD_LABEL, "L"] },
        { label: "Lock all vaults", keys: [MOD_LABEL, "⇧", "L"] },
        { label: "Switch vault workspace", keys: [MOD_LABEL, "1–8"] },
      ],
    },
  ];

  return (
    <div className="shortcuts-panel">
      {groups.map((group) => (
        <section key={group.title} className="shortcuts-group">
          <h3>{t(group.title)}</h3>
          <div className="shortcuts-list">
            {group.rows.map((row) => (
              <div key={row.label} className="shortcut-row">
                <span>{t(row.label)}</span>
                <span className="shortcut-keys" aria-hidden="true">
                  {row.keys.map((key) => <kbd key={key} className="shortcut-kbd">{key}</kbd>)}
                </span>
              </div>
            ))}
          </div>
        </section>
      ))}
    </div>
  );
}

/** Side-by-side field-level conflict comparison (#84). Non-secret metadata is
 * compared directly with highlighted differences; secret fields are compared in
 * constant time inside Rust and surfaced strictly as boolean changed badges. */
export function ConflictReviewPanel({
  diff,
  onKeep,
}: {
  diff: ConflictDiffSummary;
  onKeep: (revision: string) => void;
}) {
  const { t } = useI18n();
  const changed = new Set(diff.changedMetadataFields);
  const secretLabels: MessageKey[] = [];
  if (diff.secretChanges.password) secretLabels.push("Password changed");
  if (diff.secretChanges.totp) secretLabels.push("One-time code changed");
  if (diff.secretChanges.cardNumber) secretLabels.push("Card number changed");
  if (diff.secretChanges.cardSecurityCode) secretLabels.push("Card security code changed");
  if (diff.secretChanges.identitySsn) secretLabels.push("Social security number changed");
  if (diff.secretChanges.identityPassport) secretLabels.push("Passport number changed");
  if (diff.secretChanges.identityLicense) secretLabels.push("License number changed");
  if (diff.secretChanges.customFields) secretLabels.push("Custom field values changed");
  if (diff.secretChanges.sshKey) secretLabels.push("SSH key changed");
  if (diff.secretChanges.passkeys) secretLabels.push("Passkeys differ");

  const hasAnyExtraUrls = diff.versions.some((v) => v.extraUrls.length > 0);
  const hasAnyTags = diff.versions.some((v) => v.tags.length > 0);
  const hasAnyNotes = diff.versions.some((v) => v.notes.trim().length > 0);
  const hasAnyCard = diff.versions.some((v) => Boolean(v.cardMeta));
  const hasAnyIdentity = diff.versions.some((v) => Boolean(v.identityMeta));
  const hasAnyCustomNames = diff.versions.some((v) => v.customFieldNames.length > 0);
  const hasAnyAttachments = diff.versions.some((v) => v.attachments.length > 0);

  return <>
    <p className="review-hint">
      {t("These versions were changed independently. Keep one; it replaces all of them.")}
      {(diff.secretChanges.passkeys || diff.versions.some((v) => v.differs.includes("passkeys")))
        && t(" The passkeys of every version are kept, whichever you keep; remove one afterwards if you mean to.")}
    </p>
    {secretLabels.length > 0 && (
      <div className="conflict-banner conflict-secret-strip" data-testid="conflict-secret-changes">
        <CircleAlert size={16} aria-hidden="true" />
        <div>
          <strong>{t("Secret fields differ (compared in native memory — values are never shown here):")}</strong>
          <div className="conflict-secret-badges">
            {secretLabels.map((label) => <span key={label} className="diff-chip">{t(label)}</span>)}
          </div>
        </div>
      </div>
    )}
    <div className="version-list conflict-compare-grid" data-testid="conflict-compare-grid">
      {diff.versions.map((version) => (
        <div key={version.revision} className="version-card">
          <div className="version-meta">
            <strong>{version.thisDevice ? t("This device") : t("Device {device}", { device: version.device })}</strong>
            <code>{version.revision.slice(0, 10)}</code>
          </div>
          <span className="history-time">{version.savedAt === null ? t("Time not recorded") : savedTime(version.savedAt)}</span>
          {version.deleted
            ? <span className="version-deleted">{t("Deleted this item")}</span>
            : <dl className="conflict-dl">
              <dt>{t("Title")}</dt>
              <dd data-diff={changed.has("title") ? "true" : undefined}>{version.title || "—"}</dd>
              <dt>{t("Username")}</dt>
              <dd data-diff={changed.has("username") ? "true" : undefined}>{version.username || "—"}</dd>
              <dt>{t("Website")}</dt>
              <dd data-diff={changed.has("url") ? "true" : undefined}>{version.url || "—"}</dd>
              {hasAnyExtraUrls && <>
                <dt>{t("Additional websites")}</dt>
                <dd data-diff={changed.has("extraUrls") ? "true" : undefined}>
                  {version.extraUrls.length > 0 ? version.extraUrls.join(", ") : "—"}
                </dd>
              </>}
              {hasAnyTags && <>
                <dt>{t("Tags")}</dt>
                <dd data-diff={changed.has("tags") ? "true" : undefined}>
                  {version.tags.length > 0 ? version.tags.join(", ") : "—"}
                </dd>
              </>}
              {hasAnyNotes && <>
                <dt>{t("Notes")}</dt>
                <dd className="conflict-notes-cell" data-diff={changed.has("notes") ? "true" : undefined}>
                  {version.notes || "—"}
                </dd>
              </>}
              {hasAnyCard && <>
                <dt>{t("Card")}</dt>
                <dd data-diff={changed.has("cardMeta") ? "true" : undefined}>
                  {version.cardMeta
                    ? [
                      version.cardMeta.brand,
                      version.cardMeta.numberEnding ? `•••• ${version.cardMeta.numberEnding}` : "",
                      version.cardMeta.cardholder,
                      version.cardMeta.expiryMonth && version.cardMeta.expiryYear
                        ? `${version.cardMeta.expiryMonth}/${version.cardMeta.expiryYear}`
                        : "",
                    ].filter(Boolean).join(" · ") || "—"
                    : "—"}
                </dd>
              </>}
              {hasAnyIdentity && <>
                <dt>{t("Identity")}</dt>
                <dd data-diff={changed.has("identityMeta") ? "true" : undefined}>
                  {version.identityMeta
                    ? [
                      `${version.identityMeta.firstName} ${version.identityMeta.lastName}`.trim(),
                      version.identityMeta.company,
                      version.identityMeta.email,
                      version.identityMeta.phone,
                    ].filter(Boolean).join(" · ") || "—"
                    : "—"}
                </dd>
              </>}
              {hasAnyCustomNames && <>
                <dt>{t("Custom fields")}</dt>
                <dd>{version.customFieldNames.length > 0 ? version.customFieldNames.join(", ") : "—"}</dd>
              </>}
              {hasAnyAttachments && <>
                <dt>{t("Attachments")}</dt>
                <dd data-diff={changed.has("attachments") ? "true" : undefined}>
                  {version.attachments.length > 0
                    ? version.attachments.map((attachment) => `${attachment.filename} (${formatBytes(attachment.plaintextSize)})`).join(", ")
                    : t("None")}
                </dd>
              </>}
              {version.differs.length > 0 && <>
                <dt>{t("Differs in")}</dt>
                <dd>{version.differs.join(", ")}</dd>
              </>}
            </dl>}
          <button type="button" className="generate-button" onClick={() => onKeep(version.revision)}>
            {version.deleted ? t("Keep deletion") : t("Keep this version")}
          </button>
        </div>
      ))}
    </div>
  </>;
}
