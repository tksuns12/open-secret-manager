// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
import { lazy, Suspense, useEffect, useMemo, useRef, useState, type KeyboardEvent as ReactKeyboardEvent } from "react";
import { Archive, ArrowDownToLine, ArrowRightLeft, ArrowUpFromLine, ChevronRight, HardDriveDownload, CircleAlert, Clock3, Copy, Eraser, Eye, EyeOff, Fingerprint, Globe, KeyRound, LockKeyhole, Moon, MoreHorizontal, Paperclip, Plus, Search, Settings as SettingsIcon, ShieldCheck, SlidersHorizontal, Sparkles, Sun, Terminal, Trash2, UnlockKeyhole, Wifi, X } from "lucide-react";
import { bridge, hasNativeBridge, previewHasBackup, previewHasDevices } from "./bridge";
import { BrandMark } from "./BrandMark";
import { cardBrand, cardDigits, passesCardCheck } from "./card";
import { getActiveLocale, tStatic, useI18n } from "./i18n";
import { ModalDialog } from "./ModalDialog";
import { useTheme } from "./theme";
import { commandMessage, formatBytes, kindLabel, LockedVaultHint, MAX_VAULT_SLOTS, minutesText, subtitle, syncDetail, VaultBadge, type InviteState } from "./uiHelpers";
import { InlineEditorPanel, WorkspacePanel } from "./WorkspacePanel";
import type { MessageKey } from "./locales/ko";
import type { AttachmentSummary, BackupAge, BiometricUnlockStatus, BreachCheckResult, CardFieldName, ConflictDiffSummary, DeletedEntry, DevicesInfo, EntryDetail, EntryInput, EntryKind, FillAsked, FillCardChoice, FillIdentityChoice, FillLogin, GeneratorChoice, HeldChange, HistoryEntry, IdentityFieldName, KeyfileStatus, PasskeyAsked, PasskeyChoice, PasskeySummary, PasswordHealth, PendingAttachment, RecoveryKitData, Restored, SshKeyAlgorithm, SshKeySummary, SshSignAsked, SyncState, SyncStatus, TotpCode, UpdateCheck, VaultBadgeColor, VaultEntry, VaultSlotSummary, WeakReason } from "./types";

const SettingsPanel = lazy(() => import("./panels/SettingsPanel"));
const DevicesPanel = lazy(() => import("./panels/DevicesPanel").then((m) => ({ default: m.DevicesPanel })));
const RecoveryPrompt = lazy(() => import("./panels/DevicesPanel").then((m) => ({ default: m.RecoveryPrompt })));
const BrowserPanel = lazy(() => import("./panels/DevicesPanel").then((m) => ({ default: m.BrowserPanel })));
const JoinPanel = lazy(() => import("./panels/DevicesPanel").then((m) => ({ default: m.JoinPanel })));
const ImportPanel = lazy(() => import("./panels/TransferPanels").then((m) => ({ default: m.ImportPanel })));
const ExportPanel = lazy(() => import("./panels/TransferPanels").then((m) => ({ default: m.ExportPanel })));
const BackupPanel = lazy(() => import("./panels/TransferPanels").then((m) => ({ default: m.BackupPanel })));
const RestorePanel = lazy(() => import("./panels/TransferPanels").then((m) => ({ default: m.RestorePanel })));
const ResetPasswordPanel = lazy(() => import("./panels/TransferPanels").then((m) => ({ default: m.ResetPasswordPanel })));
const RecoveryKitPanel = lazy(() => import("./panels/TransferPanels").then((m) => ({ default: m.RecoveryKitPanel })));
const ArchivesPanel = lazy(() => import("./panels/VaultAuxPanels").then((m) => ({ default: m.ArchivesPanel })));
const HeldPanel = lazy(() => import("./panels/VaultAuxPanels").then((m) => ({ default: m.HeldPanel })));
const HistoryPanel = lazy(() => import("./panels/VaultAuxPanels").then((m) => ({ default: m.HistoryPanel })));
const DeletedPanel = lazy(() => import("./panels/VaultAuxPanels").then((m) => ({ default: m.DeletedPanel })));
const CommandPalettePanel = lazy(() => import("./panels/VaultAuxPanels").then((m) => ({ default: m.CommandPalettePanel })));
const KeyboardShortcutsPanel = lazy(() => import("./panels/VaultAuxPanels").then((m) => ({ default: m.KeyboardShortcutsPanel })));
const ConflictReviewPanel = lazy(() => import("./panels/VaultAuxPanels").then((m) => ({ default: m.ConflictReviewPanel })));

const PANEL_FALLBACK = <div className="device-panel" aria-busy="true" />;

const VAULT_COLORS: readonly VaultBadgeColor[] = ["cobalt", "amber", "emerald", "rose", "violet", "teal", "coral", "slate"];

function isTypingTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  return target.tagName === "INPUT" || target.tagName === "TEXTAREA" || target.tagName === "SELECT" || target.isContentEditable;
}

const filters = ["All items", "Favorites", "Logins", "Cards", "Secure notes", "SSH keys", "Needs attention"] as const;
/** The sign before each filter in the sidebar. */
const FILTER_ICONS = { "All items": "⌂", Favorites: "★", Logins: "↗", Cards: "▭", "Secure notes": "▤", "SSH keys": <Terminal size={14} aria-hidden="true" />, "Needs attention": "!" } as const;
/** Why the system said the owner's session went away from the app. */
const AWAY: Record<string, MessageKey> = {
  sleep: "the computer went to sleep",
  screens_sleep: "the displays went to sleep",
  screen_locked: "the screen locked",
  screen_saver: "the screen saver started",
  switched_out: "another user took the screen",
};
type Filter = (typeof filters)[number];
/** What a weak password is told as. */
const WEAK_TEXT: Record<WeakReason, MessageKey> = {
  too_short: "is short",
  one_kind: "uses one kind of character",
  common: "is a common one",
  holds_own_name: "holds this item's own name",
};
/** What each login needing attention is told, by id: breach findings (opt-in), weak reasons, and reuse. Made from what the shell says, which names no password. */
function attentionOf(health: PasswordHealth | null, breach: BreachCheckResult | null): Map<string, string[]> {
  const told = new Map<string, string[]>();
  const locale = getActiveLocale() === "ko" ? "ko-KR" : undefined;
  for (const hit of breach?.breached ?? []) {
    const line = hit.count === 1
      ? tStatic("Found in 1 known data breach.")
      : tStatic("Found in {count} known data breaches.", { count: hit.count.toLocaleString(locale) });
    told.set(hit.id, [...(told.get(hit.id) ?? []), line]);
  }
  if (!health) return told;
  const joiner = getActiveLocale() === "ko" ? ", " : " and ";
  for (const weak of health.weak) {
    const line = tStatic("The password {reasons}.", { reasons: weak.reasons.map((reason) => tStatic(WEAK_TEXT[reason])).join(joiner) });
    told.set(weak.id, [...(told.get(weak.id) ?? []), line]);
  }
  for (const group of health.reused) for (const id of group) told.set(id, [...(told.get(id) ?? []), tStatic("The password is also used by another login.")]);
  return told;
}
function inFilter(entry: VaultEntry, filter: Filter, attention: ReadonlyMap<string, string[]>): boolean {
  switch (filter) {
    case "All items": return true;
    case "Favorites": return Boolean(entry.favorite);
    case "Logins": return entry.kind === "login";
    case "Cards": return entry.kind === "card";
    case "Secure notes": return entry.kind === "secure_note";
    case "SSH keys": return Boolean(entry.hasSshKey);
    case "Needs attention": return attention.has(entry.id);
  }
}
type EditorState = { mode: "create" } | { mode: "edit"; detail: EntryDetail };
type WorkspaceView = "settings" | "devices" | "deleted" | "backup" | "archives" | "browser" | "import" | "export";
type ReviewState = { id: string; title: string; diff: ConflictDiffSummary };

/** Topbar wording and colour for each sync state. */
function syncLabel(status: SyncStatus): { tone: SyncState; text: string } {
  if (status.replaced.length > 0 && status.state !== "syncing") return { tone: "offline", text: tStatic("A device changed · see Devices") };
  switch (status.state) {
    case "synced": return { tone: "connected", text: tStatic("Synced") };
    case "idle": return { tone: "connected", text: tStatic("Devices linked") };
    case "syncing": return { tone: "received", text: tStatic("Syncing…") };
    case "received": return { tone: "received", text: tStatic("Received · unlock to apply") };
    case "error": return { tone: "offline", text: tStatic("Sync failed") };
    case "removed": return { tone: "offline", text: tStatic("Removed from vault") };
    default: return { tone: "offline", text: tStatic("Local only") };
  }
}

/** How often, at most, input in the window in view starts the native idle backstop again. */
const ACTIVITY_REPORTED_EVERY_MS = 10_000;

function App() {
  const { locale, preference, setPreference, t } = useI18n();
  const { theme, preference: themePreference, setPreference: setThemePreference, toggleTheme } = useTheme();
  const [entries, setEntries] = useState<VaultEntry[]>([]);
  const [locked, setLocked] = useState(false);
  const [vaultStatus, setVaultStatus] = useState<"missing" | "locked" | "unlocked">("unlocked");
  const [unlockPassword, setUnlockPassword] = useState("");
  const [recoveryKey, setRecoveryKey] = useState<string | null>(null);
  const [recoveryKit, setRecoveryKit] = useState<RecoveryKitData | null>(null);
  // Whether the last unlock found records taken out of the vault's file.
  const [rowsChanged, setRowsChanged] = useState(false);
  // The keystore did not answer at this unlock, so the file could not be checked against an earlier copy.
  const [rowsUnchecked, setRowsUnchecked] = useState(false);
  const [backupAge, setBackupAge] = useState<BackupAge | null>(null);
  const [previewMode] = useState(() => !hasNativeBridge());
  // The preview has devices to show only when its address asks.
  const devicesUnavailable = previewMode && !previewHasDevices();
  const [selected, setSelected] = useState("1");
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<Filter>("All items");
  const [selectedTag, setSelectedTag] = useState<string | null>(null);
  const [health, setHealth] = useState<PasswordHealth | null>(null);
  const [breachReport, setBreachReport] = useState<BreachCheckResult | null>(null);
  const [breachChecking, setBreachChecking] = useState(false);
  const [breachConfirmOpen, setBreachConfirmOpen] = useState(false);
  const [sync, setSync] = useState<SyncStatus>({ state: "local", devices: 0, pending: 0, replaced: [] });
  const [devices, setDevices] = useState<DevicesInfo>({ setup: "none", members: [], epoch: 0, quorum: 0 });
  const [activeView, setActiveView] = useState<WorkspaceView | null>(null);
  const [invite, setInvite] = useState<InviteState | null>(null);
  const [joining, setJoining] = useState(false);
  // The empty-vault screen restores a backup; the lock screen sets a new
  // password with the recovery key.
  const [restoring, setRestoring] = useState(false);
  const [resetting, setResetting] = useState(false);
  // Why the vault file here cannot be opened, when one is here and cannot.
  const [vaultProblem, setVaultProblem] = useState<string | null>(null);
  const [recoveryOn, setRecoveryOn] = useState(true);
  const [notice, setNotice] = useState<string | null>(null);
  const [generatorOpen, setGeneratorOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);
  const [editor, setEditor] = useState<EditorState | null>(null);
  const [review, setReview] = useState<ReviewState | null>(null);
  const [held, setHeld] = useState<HeldChange[]>([]);
  const [heldOpen, setHeldOpen] = useState(false);
  // An item's history, while it is open.
  const [history, setHistory] = useState<{ id: string; title: string; versions: HistoryEntry[] } | null>(null);
  // The items deleted, while that list is open.
  const [deleted, setDeleted] = useState<DeletedEntry[] | null>(null);
  // The owner's auto-lock setting, in minutes.
  const [autoLockMinutes, setAutoLockMinutes] = useState(5);
  /** The generator's choice kept on this device, once read. */
  const [generator, setGenerator] = useState<GeneratorChoice | null>(null);
  /** Copy a login's current TOTP code for 30s right after filling it in a browser. */
  const [copyTotpOnFill, setCopyTotpOnFill] = useState(true);
  const [checkUpdatesPeriodically, setCheckUpdatesPeriodically] = useState(false);
  const [availableUpdate, setAvailableUpdate] = useState<UpdateCheck | null>(null);
  /** Availability and state of Touch ID / Face ID / Windows Hello vault unlock. */
  const [biometric, setBiometric] = useState<BiometricUnlockStatus>({ available: false, enabled: false, label: null });
  const [biometricWorking, setBiometricWorking] = useState(false);
  /** Local keyfile 2FA state for the active vault slot (ADR-0007 Track A). */
  const [keyfile, setKeyfile] = useState<KeyfileStatus>({ enabled: false, currentFileName: null, newFileName: null });
  const [keyfileWorking, setKeyfileWorking] = useState(false);
  const [vaultSlots, setVaultSlots] = useState<VaultSlotSummary[]>([]);
  const [addVaultOpen, setAddVaultOpen] = useState(false);
  const [manageSlot, setManageSlot] = useState<VaultSlotSummary | null>(null);
  const [transferOpen, setTransferOpen] = useState(false);
  const autoLockRef = useRef(autoLockMinutes);
  const workspaceEpochRef = useRef(0);
  const lockedRef = useRef(locked);
  lockedRef.current = locked;
  const pendingSlotIdRef = useRef<string | null>(null);
  const workspacesSeqRef = useRef(0);
  const vaultChangedSeqRef = useRef(0);
  const fillSeqRef = useRef(0);
  const sshSignSeqRef = useRef(0);
  const unlockingEpochRef = useRef<number | null>(null);
  // When the vault locks for want of activity. Tracks both monotonic
  // `performance.now()` (blocks backward wall-clock jumps) and `Date.now()`
  // (catches sleep/throttle jumps), taking whichever elapsed more.
  const lockDue = useRef(Infinity);
  const lastActivePerf = useRef(performance.now());
  const lastActiveWall = useRef(Date.now());
  const idleWaitMs = useRef(autoLockMinutes * 60 * 1000);
  // The open item's details: its notes and which secrets it has.
  const [shown, setShown] = useState<EntryDetail | null>(null);
  // A request from a browser extension that waits for a decision here.
  const [fill, setFill] = useState<FillAsked | null>(null);
  // A signing request from the opt-in local SSH Agent waiting for owner approval.
  const [sshSign, setSshSign] = useState<SshSignAsked | null>(null);
  const [sshKeyModalOpen, setSshKeyModalOpen] = useState(false);
  // The request last seen waiting, and the one decided in this window, so
  // that one which ends on its own can be told apart.
  const fillSeen = useRef<string | null>(null);
  const fillDecided = useRef<string | null>(null);
  // A device joining with the vault it has must stay unlocked to finish.
  const [rejoining, setRejoining] = useState(false);
  // Pairing sends the owner to another device or window, for no longer
  // than the time without activity: the lock then ends it.
  const pairing = Boolean(invite) || rejoining;
  const pairingRef = useRef(pairing);
  const searchRef = useRef<HTMLInputElement>(null);
  const importBtnRef = useRef<HTMLButtonElement>(null);
  const exportBtnRef = useRef<HTMLButtonElement>(null);
  const pendingFocusRef = useRef<"import" | "export" | null>(null);

  const loadWorkspaces = () => {
    const seq = ++workspacesSeqRef.current;
    void bridge.listVaultSlots()
      .then((slots) => { if (workspacesSeqRef.current === seq) setVaultSlots(slots); })
      .catch(() => {});
  };

  async function reloadActiveWorkspace() {
    const epoch = ++workspaceEpochRef.current;
    pendingSlotIdRef.current = null;
    switchView(null);
    setEntries([]);
    setEditor(null);
    setReview(null);
    setHeld([]);
    setHistory(null);
    setDeleted(null);
    setHeldOpen(false);
    setTransferOpen(false);
    setPaletteOpen(false);
    setShortcutsOpen(false);
    setGeneratorOpen(false);
    setAddVaultOpen(false);
    setManageSlot(null);
    setSshKeyModalOpen(false);
    setJoining(false);
    setRestoring(false);
    setResetting(false);
    setUnlockPassword("");
    setQuery("");
    setSelectedTag(null);
    setShown(null);
    setRecoveryKey(null);
    setRecoveryKit(null);
    setHealth(null);
    setBreachReport(null);
    setBreachChecking(false);
    setBreachConfirmOpen(false);
    setBiometricWorking(false);
    setKeyfileWorking(false);
    setRowsChanged(false);
    setRowsUnchecked(false);
    setBackupAge(null);
    setSelected("");
    endPairing();
    setInvite(null);
    setRejoining(false);
    void bridge.cancelSshKeyImport().catch(() => {});
    void bridge.vaultProblem()
      .then((problem) => { if (workspaceEpochRef.current === epoch) setVaultProblem(problem); })
      .catch(() => { if (workspaceEpochRef.current === epoch) setVaultProblem(null); });
    void bridge.syncStatus()
      .then((next) => { if (workspaceEpochRef.current === epoch) setSync(next); })
      .catch(() => {});
    void bridge.devices()
      .then((next) => { if (workspaceEpochRef.current === epoch) setDevices(next); })
      .catch(() => {});
    void bridge.biometricUnlockStatus()
      .then((next) => { if (workspaceEpochRef.current === epoch) setBiometric(next); })
      .catch(() => {});
    void bridge.keyfileStatus()
      .then((next) => { if (next && workspaceEpochRef.current === epoch) setKeyfile(next); })
      .catch(() => {});
    try {
      const status = await bridge.status();
      if (workspaceEpochRef.current !== epoch) return;
      setVaultStatus(status);
      const isLocked = status !== "unlocked";
      lockedRef.current = isLocked;
      setLocked(isLocked);
      if (!isLocked) {
        const listed = await bridge.listEntries();
        if (workspaceEpochRef.current !== epoch) return;
        setEntries(listed);
        setSelected(listed[0]?.id ?? "");
        void bridge.backupAge()
          .then((age) => { if (workspaceEpochRef.current === epoch && !lockedRef.current) setBackupAge(age); })
          .catch(() => {});
        void bridge.rowsChanged()
          .then((changed) => { if (workspaceEpochRef.current === epoch && !lockedRef.current) setRowsChanged(changed); })
          .catch(() => {});
        void bridge.rowsUnchecked()
          .then((unchecked) => { if (workspaceEpochRef.current === epoch && !lockedRef.current) setRowsUnchecked(unchecked); })
          .catch(() => {});
        const unconfirmed = await bridge.pendingRecoveryKey().catch(() => null);
        if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
        if (unconfirmed) setRecoveryKey(unconfirmed);
      } else {
        setEntries([]);
        setBackupAge(null);
        setRowsChanged(false);
        setRowsUnchecked(false);
      }
    } catch {
      if (workspaceEpochRef.current !== epoch) return;
      setVaultStatus("missing");
      lockedRef.current = true;
      setLocked(true);
      setEntries([]);
    }
    if (workspaceEpochRef.current !== epoch) return;
    loadFill();
    loadSshSign();
  }

  /**
   * Reconciles UI state if a verified-update handoff fails after we pre-wiped
   * unlocked React state: stays locked if the backend already locked vaults,
   * or restores the unlocked workspace while keeping Settings open to show the error.
   */
  async function syncWorkspaceAfterFailedUpdateLock() {
    const epoch = workspaceEpochRef.current;
    loadWorkspaces();
    try {
      const status = await bridge.status();
      if (workspaceEpochRef.current !== epoch) return;
      setVaultStatus(status);
      const isLocked = status !== "unlocked";
      lockedRef.current = isLocked;
      setLocked(isLocked);
      if (!isLocked) {
        const listed = await bridge.listEntries();
        if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
        setEntries(listed);
        setSelected(listed[0]?.id ?? "");
        const unconfirmed = await bridge.pendingRecoveryKey().catch(() => null);
        if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
        if (unconfirmed) setRecoveryKey(unconfirmed);
      } else {
        endPairing();
        loadFill();
      }
    } catch {
      if (workspaceEpochRef.current !== epoch) return;
      endPairing();
    }
  }

  useEffect(() => {
    const epoch = workspaceEpochRef.current;
    loadWorkspaces();
    void bridge.vaultProblem()
      .then((problem) => { if (workspaceEpochRef.current === epoch) setVaultProblem(problem); })
      .catch(() => {});
    void bridge.status().then(async (status) => {
      if (workspaceEpochRef.current !== epoch) return;
      setVaultStatus(status);
      const isLocked = status !== "unlocked";
      lockedRef.current = isLocked;
      setLocked(isLocked);
      if (!isLocked) {
        const listed = await bridge.listEntries();
        if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
        setEntries(listed);
      }
    }).catch(() => {
      if (workspaceEpochRef.current !== epoch) return;
      setVaultStatus("missing");
      lockedRef.current = true;
      setLocked(true);
    });
  }, []);
  // Each unlock checks the vault's file; what it found is said here, however it was unlocked.
  useEffect(() => {
    if (locked) { setRowsChanged(false); setRowsUnchecked(false); return; }
    let active = true;
    const epoch = workspaceEpochRef.current;
    void bridge.rowsChanged()
      .then((changed) => { if (active && workspaceEpochRef.current === epoch && !lockedRef.current) setRowsChanged(changed); })
      .catch(() => {});
    void bridge.rowsUnchecked()
      .then((unchecked) => { if (active && workspaceEpochRef.current === epoch && !lockedRef.current) setRowsUnchecked(unchecked); })
      .catch(() => {});
    return () => { active = false; };
  }, [locked]);
  // How long since this computer last saved a backup: read at each unlock and after each backup.
  const loadBackupAge = () => {
    const epoch = workspaceEpochRef.current;
    void bridge.backupAge()
      .then((age) => { if (workspaceEpochRef.current === epoch && !lockedRef.current) setBackupAge(age); })
      .catch(() => {});
  };
  const loadBiometric = () => {
    const epoch = workspaceEpochRef.current;
    void bridge.biometricUnlockStatus()
      .then((status) => { if (workspaceEpochRef.current === epoch) setBiometric(status); })
      .catch(() => {});
  };
  const loadKeyfile = () => {
    const epoch = workspaceEpochRef.current;
    void bridge.keyfileStatus()
      .then((status) => { if (status && workspaceEpochRef.current === epoch) setKeyfile(status); })
      .catch(() => {});
  };
  const handleKeyfileChange = (next: KeyfileStatus) => {
    setKeyfile(next);
    loadBiometric();
    loadWorkspaces();
  };
  useEffect(() => {
    if (locked) { setBackupAge(null); return; }
    loadBackupAge();
  }, [locked]);
  useEffect(() => {
    loadBiometric();
    loadKeyfile();
  }, [locked, vaultStatus]);
  useEffect(() => {
    const initialEpoch = workspaceEpochRef.current;
    void bridge.syncStatus()
      .then((next) => { if (workspaceEpochRef.current === initialEpoch) setSync(next); })
      .catch(() => {});
    const loadDevices = () => {
      const epoch = workspaceEpochRef.current;
      void bridge.devices()
        .then((info) => { if (workspaceEpochRef.current === epoch) setDevices(info); })
        .catch(() => {});
    };
    loadDevices();
    loadFill();
    const subscriptions = [
      // A request arrived from a browser, or the one waiting ended.
      bridge.listen("fill-request", () => {
        const locking = lockIfDue();
        if (locking) void locking.then(loadFill, loadFill); else loadFill();
      }),
      bridge.listen<SshSignAsked | null>("ssh-sign-request", (asked) => {
        const locking = lockIfDue();
        sshSignSeqRef.current += 1;
        if (locking) void locking.then(() => setSshSign(null), () => setSshSign(null));
        else setSshSign(asked);
      }),
      bridge.listen<SyncStatus>("sync-status", setSync),
      bridge.listen("devices-changed", loadDevices),
      bridge.listen("workspaces-changed", () => { loadWorkspaces(); loadFill(); }),
      // This device's copy of the vault was put away, because it learned
      // that it was removed or because the owner asked for it here: it is a
      // device without a vault again.
      bridge.listen<string>("device-reset", () => {
        showLocked();
        const epoch = workspaceEpochRef.current;
        setVaultStatus("missing");
        endPairing();
        setInvite(null); setRejoining(false); setJoining(false);
        void bridge.devices().then((info) => {
          if (workspaceEpochRef.current !== epoch) return;
          setDevices(info);
          setNotice(info.resetReason === "left"
            ? tStatic("This device's copy was moved to an archive folder · join the new vault with an invitation")
            : tStatic("This device was removed from the vault · its copy was moved to an archive folder"));
        }).catch(() => {});
      }),
      // A sync merged revisions: reload the list if the vault is readable.
      bridge.listen("vault-changed", () => {
        if (lockedRef.current) return;
        const epoch = workspaceEpochRef.current;
        const seq = ++vaultChangedSeqRef.current;
        void bridge.status().then(async (status) => {
          if (workspaceEpochRef.current !== epoch || vaultChangedSeqRef.current !== seq || lockedRef.current || status !== "unlocked") return;
          const listed = await bridge.listEntries();
          if (workspaceEpochRef.current !== epoch || vaultChangedSeqRef.current !== seq || lockedRef.current) return;
          setEntries(listed);
        }).catch(() => {});
      }),
      // The system said the owner's session went away, and the app locked.
      // A pairing needs the owner here, so it ends too.
      bridge.listen<string>("vault-locked", (reason) => {
        loadWorkspaces();
        if (reason === "idle") { showIdleLocked(); return; }
        if (reason === "tray") {
          showLocked();
          const cancelled = endPairing();
          setNotice(cancelled
            ? tStatic("All vaults locked from the system tray · the pairing was cancelled")
            : tStatic("All vaults locked from the system tray"));
          return;
        }
        showLocked();
        const cancelled = endPairing();
        if (!reason) return;
        const why = tStatic(AWAY[reason] ?? "the session went away");
        setNotice(cancelled
          ? tStatic("Vault locked because {reason} · the pairing was cancelled", { reason: why })
          : tStatic("Vault locked because {reason}", { reason: why }));
      }),
      bridge.listen<string>("pairing-code", (sas) => setInvite((current) => current && { ...current, sas })),
      bridge.listen<{ paired: boolean; code?: string; message?: string }>("pairing-finished", (result) => {
        setInvite(null);
        loadDevices();
        setNotice(result.paired ? tStatic("Device accepted · it joins once it has caught up") : commandMessage(result, tStatic("Pairing was not completed")));
      }),
    ];
    return () => { for (const subscription of subscriptions) void subscription.then((unlisten) => unlisten()); };
  }, []);
  function loadFill() {
    const seq = ++fillSeqRef.current;
    void bridge.fillRequest()
      .then((asked) => { if (fillSeqRef.current === seq) setFill(asked); })
      .catch(() => {});
  }
  function loadSshSign() {
    const seq = ++sshSignSeqRef.current;
    void bridge.sshSignRequest()
      .then((asked) => { if (sshSignSeqRef.current === seq) setSshSign(asked); })
      .catch(() => {});
  }
  // The logins for a waiting request are listed only while the vault is
  // unlocked, so locking and unlocking both change what is shown.
  useEffect(loadFill, [locked]);
  useEffect(loadSshSign, [locked]);
  useEffect(() => {
    const before = fillSeen.current;
    const now = fill?.requestId ?? null;
    fillSeen.current = now;
    if (before && before !== now && fillDecided.current !== before) setNotice(tStatic("The browser stopped waiting · nothing was sent"));
  }, [fill]);
  /** A locked vault cannot finish a pairing, so locking ends one in progress. */
  function endPairing() {
    if (!pairingRef.current) return false;
    pairingRef.current = false;
    void bridge.cancelInvite().catch(() => {});
    void bridge.cancelJoin().catch(() => {});
    setInvite(null);
    setRejoining(false);
    return true;
  }
  function switchView(next: WorkspaceView | null, restoreTo?: "import" | "export") {
    pendingFocusRef.current = next === null ? (restoreTo ?? null) : null;
    setActiveView((current) => {
      if (current === "archives" && next !== "archives") void bridge.closeArchive().catch(() => {});
      if (current === "import" && next !== "import") void bridge.cancelImport().catch(() => {});
      if (current === "deleted" && next !== "deleted") setDeleted(null);
      return next;
    });
  }
  /**
   * Clears every unlocked/sensitive React state, closes transient modals,
   * cancels pending SSH key imports, and advances `workspaceEpochRef` so any
   * in-flight async IPC responses for the prior unlocked session are discarded.
   */
  function clearUnlockedUiState(options?: { keepView?: boolean }) {
    workspaceEpochRef.current += 1;
    pendingSlotIdRef.current = null;
    sshSignSeqRef.current += 1;
    if (!options?.keepView) switchView(null);
    setEntries([]);
    lockedRef.current = true;
    setLocked(true);
    setVaultStatus((current) => (current === "unlocked" ? "locked" : current));
    setUnlockPassword("");
    setRecoveryKey(null);
    setRecoveryKit(null);
    setRowsChanged(false);
    setRowsUnchecked(false);
    setBackupAge(null);
    setEditor(null);
    setReview(null);
    setHeld([]);
    setHeldOpen(false);
    setShown(null);
    setHistory(null);
    setDeleted(null);
    setGeneratorOpen(false);
    setPaletteOpen(false);
    setShortcutsOpen(false);
    setBreachReport(null);
    setBreachChecking(false);
    setBreachConfirmOpen(false);
    setSshSign(null);
    setSshKeyModalOpen(false);
    setAddVaultOpen(false);
    setManageSlot(null);
    setTransferOpen(false);
    setInvite(null);
    setRejoining(false);
    setJoining(false);
    setRestoring(false);
    setResetting(false);
    setBiometricWorking(false);
    setKeyfileWorking(false);
    setKeyfile((current) => ({ ...current, currentFileName: null, newFileName: null }));
    setQuery("");
    setSelectedTag(null);
    setHealth(null);
    setSelected("");
    void bridge.cancelSshKeyImport().catch(() => {});
  }
  function showLocked() {
    clearUnlockedUiState();
  }
  /** A lock for want of activity, which says nothing unless it ends a pairing. */
  function showIdleLocked() {
    lockDue.current = Infinity;
    showLocked();
    if (endPairing()) setNotice(tStatic("Vault locked after {duration} without activity · the pairing was cancelled", { duration: minutesText(autoLockRef.current) }));
  }
  function lockQuietly() {
    const locking = bridge.lock();
    showIdleLocked();
    return locking;
  }
  function remainingIdleMs(): number {
    if (!Number.isFinite(lockDue.current)) return Infinity;
    const perfElapsed = Math.max(0, performance.now() - lastActivePerf.current);
    const wallElapsed = Math.max(0, Date.now() - lastActiveWall.current);
    return Math.max(0, idleWaitMs.current - Math.max(perfElapsed, wallElapsed));
  }
  /** Locks if the time without activity has run out, as the timer, late, would have. */
  function lockIfDue() {
    return remainingIdleMs() <= 0 ? lockQuietly() : null;
  }
  useEffect(() => {
    void bridge.settings().then((settings) => {
      setAutoLockMinutes(settings.autoLockMinutes);
      setGenerator(settings.generator);
      setCopyTotpOnFill(settings.copyTotpOnFill);
      setCheckUpdatesPeriodically(settings.checkUpdatesPeriodically);
    }).catch(() => {});
  }, []);
  useEffect(() => {
    if (!checkUpdatesPeriodically || locked) return;
    const STORAGE_KEY = "osm-last-update-check-ms";
    const INTERVAL_MS = 24 * 60 * 60 * 1000;
    const now = Date.now();
    const last = Number(window.localStorage?.getItem(STORAGE_KEY) ?? "0");
    if (Number.isFinite(last) && last > 0 && now - last < INTERVAL_MS) return;
    let active = true;
    window.localStorage?.setItem(STORAGE_KEY, String(now));
    void bridge.checkForUpdates().then((check) => {
      if (active && check.available) setAvailableUpdate(check);
    }).catch(() => {});
    return () => { active = false; };
  }, [checkUpdatesPeriodically, locked]);
  useEffect(() => {
    autoLockRef.current = autoLockMinutes;
    const wait = autoLockMinutes * 60 * 1000;
    let timer = 0;
    // When input last started the native side's time again while in view.
    let reported = -Infinity;
    const reset = () => {
      window.clearTimeout(timer);
      lastActivePerf.current = performance.now();
      lastActiveWall.current = Date.now();
      idleWaitMs.current = wait;
      lockDue.current = lastActiveWall.current + wait;
      timer = window.setTimeout(lockQuietly, wait);
      // Input while hidden, should a system give it: the native side's time starts again too.
      if (document.visibilityState === "hidden") void bridge.lockWhenIdle(wait).catch(() => void lockQuietly());
      // In view, input starts the native backstop again, every 10 seconds at most, so that it locks a window gone that long without reported input: up to 10 seconds before this window's own timer.
      else if (performance.now() - reported >= ACTIVITY_REPORTED_EVERY_MS) {
        reported = performance.now();
        void bridge.lockWhenIdle(null).catch(() => {});
      }
    };
    // Only input counts as activity: not the window being shown again, which
    // a browser's request does too.
    const onVisibility = () => {
      if (document.visibilityState === "hidden") {
        const left = remainingIdleMs();
        // Whole milliseconds, rounded up; a hand-over the native side did not take locks now, as it could otherwise be late.
        if (Number.isFinite(left)) void bridge.lockWhenIdle(Math.ceil(left)).catch(() => void lockQuietly());
        return;
      }
      void bridge.lockWhenIdle(null).catch(() => {});
      lockIfDue();
    };
    reset();
    for (const event of ["pointerdown", "keydown", "touchstart"]) window.addEventListener(event, reset, { passive: true });
    document.addEventListener("visibilitychange", onVisibility);
    return () => { window.clearTimeout(timer); for (const event of ["pointerdown", "keydown", "touchstart"]) window.removeEventListener(event, reset); document.removeEventListener("visibilitychange", onVisibility); };
  }, [autoLockMinutes]);
  useEffect(() => { pairingRef.current = pairing; }, [pairing]);
  const onGlobalKeyRef = useRef<(event: KeyboardEvent) => void>(() => {});
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => onGlobalKeyRef.current(event);
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
  useEffect(() => {
    if (activeView !== null) return;
    const target = pendingFocusRef.current;
    if (!target) return;
    pendingFocusRef.current = null;
    if (target === "import") importBtnRef.current?.focus({ preventScroll: true });
    else if (target === "export") exportBtnRef.current?.focus({ preventScroll: true });
  }, [activeView]);
  useEffect(() => {
    if (activeView !== "devices" && activeView !== "backup") return;
    let active = true;
    const epoch = workspaceEpochRef.current;
    void bridge.recoveryStatus()
      .then((on) => { if (active && workspaceEpochRef.current === epoch) setRecoveryOn(on); })
      .catch(() => {});
    if (activeView === "devices") {
      void bridge.devices()
        .then((info) => { if (active && workspaceEpochRef.current === epoch) setDevices(info); })
        .catch(() => {});
    }
    return () => { active = false; };
  }, [activeView, locked]);
  // Held changes are read with the vault. A sync can add to them, and a
  // decision made on another device settles them here; both reload the list.
  // The preview has some only when its address asks.
  useEffect(() => {
    if (locked) { setHeld([]); return; }
    let active = true;
    const epoch = workspaceEpochRef.current;
    void bridge.listHeld()
      .then((items) => { if (active && workspaceEpochRef.current === epoch && !lockedRef.current) setHeld(items); })
      .catch(() => { if (active && workspaceEpochRef.current === epoch) setHeld([]); });
    return () => { active = false; };
  }, [locked, entries]);
  // Something else answers where one of the vault's devices used to: most
  // likely that device started over as a new vault and this one was left
  // behind. The owner is told once; the Devices panel says what to do.
  const deviceReplaced = sync.replaced.length > 0;
  useEffect(() => {
    if (deviceReplaced) setNotice(tStatic("One of your devices answers as a different device · open Devices"));
  }, [deviceReplaced]);
  useEffect(() => {
    if (!notice) return;
    const timer = window.setTimeout(() => setNotice(null), 3200);
    return () => window.clearTimeout(timer);
  }, [notice]);

  // Asked for again only when live login revisions change, and dropped at a lock: which logins share a password is not kept.
  const loginRevisionKey = useMemo(
    () => entries.filter((entry) => entry.kind === "login").map((entry) => `${entry.id}:${entry.revision ?? ""}`).sort().join("|"),
    [entries],
  );
  useEffect(() => {
    setBreachReport(null);
    if (locked || !loginRevisionKey) { setHealth(null); return; }
    let current = true;
    const epoch = workspaceEpochRef.current;
    void bridge.passwordHealth()
      .then((found) => { if (current && workspaceEpochRef.current === epoch && !lockedRef.current) setHealth(found); })
      .catch(() => { if (current && workspaceEpochRef.current === epoch) setHealth(null); });
    return () => { current = false; };
  }, [loginRevisionKey, locked]);
  const attention = useMemo(() => attentionOf(health, breachReport), [health, breachReport, locale, t]);
  const filterCounts = useMemo<Record<Filter, number>>(() => {
    const counts: Record<Filter, number> = {
      "All items": entries.length,
      Favorites: 0,
      Logins: 0,
      Cards: 0,
      "Secure notes": 0,
      "SSH keys": 0,
      "Needs attention": 0,
    };
    for (const entry of entries) {
      if (entry.favorite) counts.Favorites += 1;
      if (entry.kind === "login") counts.Logins += 1;
      else if (entry.kind === "card") counts.Cards += 1;
      else if (entry.kind === "secure_note") counts["Secure notes"] += 1;
      if (entry.hasSshKey) counts["SSH keys"] += 1;
      if (attention.has(entry.id)) counts["Needs attention"] += 1;
    }
    return counts;
  }, [entries, attention]);

  async function runBreachCheck() {
    if (locked || breachChecking) return;
    const epoch = workspaceEpochRef.current;
    setBreachChecking(true);
    try {
      const found = await bridge.checkBreachedPasswords();
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
      setBreachReport(found);
      setBreachConfirmOpen(false);
      if (found.checkedLogins === 0) {
        setNotice(t("No login passwords to check"));
      } else if (found.breached.length === 0) {
        setNotice(t("No breached passwords found ({checked} checked)", { checked: found.checkedLogins }));
      } else if (found.breached.length === 1) {
        setNotice(t("Checked {checked} logins · 1 breached", { checked: found.checkedLogins }));
      } else {
        setNotice(t("Checked {checked} logins · {count} breached", { checked: found.checkedLogins, count: found.breached.length }));
      }
    } catch (error) {
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
      setBreachConfirmOpen(false);
      setNotice(commandMessage(error, t("Could not complete breached password check")));
    } finally {
      if (workspaceEpochRef.current === epoch) setBreachChecking(false);
    }
  }
  const allTags = useMemo(() => {
    const seen = new Map<string, string>();
    for (const entry of entries) {
      for (const tag of entry.tags ?? []) {
        const key = tag.toLowerCase();
        if (!seen.has(key)) seen.set(key, tag);
      }
    }
    return [...seen.values()].sort((a, b) => a.localeCompare(b));
  }, [entries]);
  useEffect(() => {
    if (selectedTag && !allTags.some((tag) => tag.toLowerCase() === selectedTag.toLowerCase())) {
      setSelectedTag(null);
    }
  }, [allTags, selectedTag]);
  const visible = useMemo(() => {
    const queryNeedle = query.toLowerCase();
    const selectedTagLower = selectedTag?.toLowerCase() ?? null;
    return entries.filter((entry) => {
      const matchesQuery = !queryNeedle || `${entry.title} ${entry.username ?? ""} ${entry.url ?? ""} ${(entry.extraUrls ?? []).join(" ")} ${entry.brand ?? ""} ${(entry.tags ?? []).join(" ")}`.toLowerCase().includes(queryNeedle);
      const matchesTag = !selectedTagLower || (entry.tags ?? []).some((tag) => tag.toLowerCase() === selectedTagLower);
      return matchesQuery && matchesTag && inFilter(entry, filter, attention);
    });
  }, [entries, filter, query, selectedTag, attention]);
  const active = entries.find((entry) => entry.id === selected) ?? visible[0];
  // The open item's details, read again when it changes.
  useEffect(() => {
    if (!active || locked) { setShown(null); return; }
    let current = true;
    const epoch = workspaceEpochRef.current;
    void bridge.getEntry(active.id)
      .then((detail) => { if (current && workspaceEpochRef.current === epoch && !lockedRef.current) setShown(detail); })
      .catch(() => { if (current && workspaceEpochRef.current === epoch) setShown(null); });
    return () => { current = false; };
  }, [active?.id, active?.revision, locked]);

  /** Copies a secret of the open item through the shell, which clears it after 30 seconds. */
  async function copySecret(what: "password" | "code" | "field", name = "", label?: string) {
    if (!active) return;
    if (previewMode) {
      setNotice(t("Copying is not available in the browser preview"));
      return;
    }
    try {
      if (what === "password") await bridge.copyPassword(active.id);
      else if (what === "code") await bridge.copyTotp(active.id);
      else await bridge.copyField(active.id, name);
      const shownLabel = what === "password" ? t("Password") : what === "code" ? t("One-time code") : (label ?? name);
      setNotice(t("{label} copied · cleared in 30 seconds", { label: shownLabel }));
    } catch (error) {
      setNotice(commandMessage(error, t("Nothing was copied")));
    }
  }

  async function openHistory() {
    if (!active) return;
    const epoch = workspaceEpochRef.current;
    const itemId = active.id;
    const itemTitle = active.title;
    try {
      const versions = await bridge.itemHistory(itemId);
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
      setHistory({ id: itemId, title: itemTitle, versions });
    } catch (error) {
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
      setNotice(commandMessage(error, t("The history could not be read")));
    }
  }

  async function openDeleted() {
    const epoch = workspaceEpochRef.current;
    try {
      const items = await bridge.deletedEntries();
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
      setDeleted(items);
      switchView("deleted");
    } catch (error) {
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
      setNotice(commandMessage(error, t("The deleted items could not be read")));
    }
  }

  /** Brings back a version of an item; `heads` are the current versions the owner was shown. */
  async function restore(id: string, revision: string, heads: string[], what: string) {
    const epoch = workspaceEpochRef.current;
    try {
      const restored = await bridge.restoreEntry(id, revision, heads);
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
      const listed = await bridge.listEntries();
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
      setEntries(listed);
      setSelected(restored.id);
      setHistory(null);
      setDeleted(null);
      switchView(null);
      setNotice(t("{what} · on all your devices at the next sync", { what }));
    } catch (error) {
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
      setNotice(commandMessage(error, t("It could not be restored")));
    }
  }

  async function dismissDeleted(item: DeletedEntry) {
    const epoch = workspaceEpochRef.current;
    try {
      await bridge.dismissDeletedEntry(item.id, item.heads);
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
      const remaining = await bridge.deletedEntries();
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
      setDeleted(remaining);
      setNotice(t("{title} removed from Recently deleted · on all your devices at the next sync", { title: item.title }));
    } catch (error) {
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
      setNotice(commandMessage(error, t("It could not be removed")));
    }
  }

  async function emptyTrash() {
    const epoch = workspaceEpochRef.current;
    try {
      const removed = await bridge.emptyTrash();
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
      const remaining = await bridge.deletedEntries();
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
      setDeleted(remaining);
      setNotice(removed === 0
        ? t("Recently deleted is already empty")
        : removed === 1
          ? t("{count} item removed from Recently deleted · on all your devices at the next sync", { count: removed })
          : t("{count} items removed from Recently deleted · on all your devices at the next sync", { count: removed }));
    } catch (error) {
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
      setNotice(commandMessage(error, t("Recently deleted could not be emptied")));
    }
  }

  async function changeGenerator(choice: GeneratorChoice) {
    setGenerator(choice);
    try {
      setGenerator((await bridge.setGenerator(choice)).generator);
    } catch (error) {
      setNotice(commandMessage(error, t("The generator's choice was not saved")));
    }
  }

  async function changeCopyTotpOnFill(enabled: boolean) {
    setCopyTotpOnFill(enabled);
    try {
      setCopyTotpOnFill((await bridge.setCopyTotpOnFill(enabled)).copyTotpOnFill);
    } catch (error) {
      setNotice(commandMessage(error, t("The setting was not saved")));
    }
  }

  async function changeCheckUpdatesPeriodically(enabled: boolean) {
    setCheckUpdatesPeriodically(enabled);
    if (!enabled) setAvailableUpdate(null);
    try {
      setCheckUpdatesPeriodically((await bridge.setCheckUpdatesPeriodically(enabled)).checkUpdatesPeriodically);
    } catch (error) {
      setNotice(commandMessage(error, t("The setting was not saved")));
    }
  }

  async function copyGenerated(value: string) {
    if (previewMode) {
      setNotice(t("Copying is not available in the browser preview"));
      return;
    }
    try {
      await bridge.copyGenerated(value);
      setNotice(t("Generated password copied · cleared in 30 seconds"));
    } catch (error) {
      setNotice(commandMessage(error, t("Nothing was copied")));
    }
  }

  async function changeAutoLock(minutes: number) {
    try {
      const settings = await bridge.setAutoLock(minutes);
      setAutoLockMinutes(settings.autoLockMinutes);
      setNotice(t("The vault locks after {duration} without activity", { duration: minutesText(settings.autoLockMinutes) }));
    } catch (error) {
      setNotice(commandMessage(error, t("The setting was not saved")));
    }
  }

  async function imported(added: number) {
    const epoch = workspaceEpochRef.current;
    setActiveView(null);
    const listed = await bridge.listEntries().catch(() => null);
    if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
    if (listed) setEntries(listed);
    setNotice(added === 1 ? t("{count} item imported", { count: added }) : t("{count} items imported", { count: added }));
  }

  function closeImport() {
    switchView(null, "import");
  }

  async function openReview() {
    if (!active) return;
    const epoch = workspaceEpochRef.current;
    const itemId = active.id;
    const itemTitle = active.title;
    try {
      const diff = await bridge.conflictDiff(itemId);
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
      setReview({ id: itemId, title: itemTitle, diff });
    } catch (error) {
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
      setNotice(commandMessage(error, t("The conflicting versions could not be loaded")));
    }
  }

  async function keepVersion(revision: string) {
    if (!review) return;
    const epoch = workspaceEpochRef.current;
    const reviewId = review.id;
    const heads = review.diff.versions.map((version) => version.revision);
    try {
      // Name exactly the versions that were shown; one that arrived since
      // stays visible rather than being discarded unseen.
      await bridge.resolveEntry(reviewId, revision, heads);
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
      const listed = await bridge.listEntries();
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
      setEntries(listed);
      setReview(null);
      setNotice(t("Conflict resolved"));
    } catch (error) {
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
      setNotice(commandMessage(error, t("The conflict could not be resolved")));
    }
  }

  async function decideHeld(change: HeldChange, keep: boolean) {
    const epoch = workspaceEpochRef.current;
    try {
      if (keep) await bridge.acceptHeld(change.revision);
      else await bridge.discardHeld(change.revision);
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
      // Reloading the items reloads what is still held.
      const listed = await bridge.listEntries();
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
      setEntries(listed);
      const follows = change.removedDevice && sync.devices > 0 ? t(" · your other devices follow at the next sync") : "";
      setNotice(keep ? t("Change kept{follows}", { follows }) : t("Change rejected{follows}", { follows }));
    } catch (error) {
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
      // Settled meanwhile, here or by a decision made on another device.
      const settled = (error as { code?: string } | null)?.code === "not_found";
      if (settled) {
        const listed = await bridge.listEntries().catch(() => null);
        if (listed && workspaceEpochRef.current === epoch && !lockedRef.current) setEntries(listed);
      }
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
      setNotice(settled ? t("That change was already settled") : commandMessage(error, t("That change could not be settled")));
    }
  }

  async function openEditor() {
    if (!active) return;
    if (active.conflict) { await openReview(); return; }
    const epoch = workspaceEpochRef.current;
    const itemId = active.id;
    try {
      const detail = await bridge.getEntry(itemId);
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
      setEditor({ mode: "edit", detail });
    } catch (error) {
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
      setNotice(commandMessage(error, t("This item could not be opened")));
    }
  }

  async function saveEntry(input: EntryInput) {
    const epoch = workspaceEpochRef.current;
    const isEdit = editor?.mode === "edit";
    try {
      const saved = editor?.mode === "edit"
        ? await bridge.updateEntry(editor.detail.id, editor.detail.revision, input)
        : await bridge.createEntry(input);
      if (workspaceEpochRef.current !== epoch || lockedRef.current) {
        loadWorkspaces();
        return;
      }
      const listed = await bridge.listEntries();
      if (workspaceEpochRef.current !== epoch || lockedRef.current) {
        loadWorkspaces();
        return;
      }
      setEntries(listed);
      setSelected(saved.id);
      setEditor(null);
      loadWorkspaces();
      setNotice(isEdit ? t("Changes saved") : t("Item created"));
    } catch (error) {
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
      setNotice(commandMessage(error, t("The item could not be saved")));
    }
  }

  async function removePasskey(rpId: string, credentialId: string) {
    if (!shown) return;
    const epoch = workspaceEpochRef.current;
    const itemId = shown.id;
    const revision = shown.revision;
    try {
      await bridge.removePasskey(itemId, revision, rpId, credentialId);
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
      const listed = await bridge.listEntries();
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
      setEntries(listed);
      setNotice(t("Passkey removed"));
    } catch (error) {
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
      setNotice(commandMessage(error, t("The passkey could not be removed")));
    }
  }

  async function attachFile() {
    if (!shown) return;
    const epoch = workspaceEpochRef.current;
    const itemId = shown.id;
    const revision = shown.revision;
    try {
      const result = await bridge.attachFile(itemId, revision);
      if (!result || workspaceEpochRef.current !== epoch || lockedRef.current) return;
      const listed = await bridge.listEntries();
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
      setEntries(listed);
      setNotice(t("{filename} attached", { filename: result.attachment.filename }));
    } catch (error) {
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
      setNotice(commandMessage(error, t("The file could not be attached")));
    }
  }

  async function saveAttachment(attachment: AttachmentSummary) {
    if (!shown) return;
    try {
      const saved = await bridge.saveAttachment(shown.id, attachment.id);
      if (!saved) return;
      setNotice(t("Saved unencrypted copy of {filename} · delete it when you are done", { filename: saved.filename }));
    } catch (error) {
      const code = (error as { code?: string } | null)?.code;
      if (code === "exists") setNotice(t("A file of that name is already there · choose a new name to avoid overwriting"));
      else if (code === "not_available") setNotice(t("This attachment is not on this device yet · sync with a device that holds it"));
      else setNotice(commandMessage(error, t("The attachment could not be saved")));
    }
  }

  async function copyAttachmentText(attachment: AttachmentSummary) {
    if (!shown) return;
    try {
      await bridge.copyAttachmentText(shown.id, attachment.id);
      setNotice(t("{filename} copied · cleared in 30 seconds", { filename: attachment.filename }));
    } catch (error) {
      const code = (error as { code?: string } | null)?.code;
      if (code === "not_available") setNotice(t("This attachment is not on this device yet · sync with a device that holds it"));
      else setNotice(commandMessage(error, t("The attachment could not be copied")));
    }
  }

  async function removeAttachment(attachmentId: string) {
    if (!shown) return;
    const epoch = workspaceEpochRef.current;
    const itemId = shown.id;
    const revision = shown.revision;
    try {
      await bridge.removeAttachment(itemId, revision, attachmentId);
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
      const listed = await bridge.listEntries();
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
      setEntries(listed);
      setNotice(t("Attachment removed"));
    } catch (error) {
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
      setNotice(commandMessage(error, t("The attachment could not be removed")));
    }
  }

  async function generateSshKey(algorithm: SshKeyAlgorithm, comment: string) {
    if (!shown) return;
    const epoch = workspaceEpochRef.current;
    const itemId = shown.id;
    const revision = shown.revision;
    try {
      await bridge.generateSshKey(itemId, revision, algorithm, comment);
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
      const listed = await bridge.listEntries();
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
      setEntries(listed);
      const detail = await bridge.getEntry(itemId);
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
      setShown(detail);
      setSshKeyModalOpen(false);
      setNotice(t("SSH key generated and saved"));
    } catch (error) {
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
      setNotice(commandMessage(error, t("Could not generate SSH key")));
    }
  }

  function closeSshKeyModal() {
    setSshKeyModalOpen(false);
    void bridge.cancelSshKeyImport().catch(() => {});
  }

  async function importSshKey(comment: string): Promise<string | null> {
    if (!shown) return null;
    const epoch = workspaceEpochRef.current;
    const itemId = shown.id;
    const revision = shown.revision;
    try {
      const result = await bridge.importSshKey(itemId, revision, comment.trim() || undefined);
      if (workspaceEpochRef.current !== epoch || lockedRef.current) {
        if (result?.status === "needsPassphrase") void bridge.cancelSshKeyImport().catch(() => {});
        return null;
      }
      if (!result) return null;
      if (result.status === "needsPassphrase") {
        return result.fileName;
      }
      const listed = await bridge.listEntries();
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return null;
      setEntries(listed);
      const detail = await bridge.getEntry(itemId);
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return null;
      setShown(detail);
      setSshKeyModalOpen(false);
      setNotice(t("SSH key imported and saved"));
      return null;
    } catch (error) {
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return null;
      setNotice(commandMessage(error, t("Could not import SSH key")));
      return null;
    }
  }

  async function completeSshKeyImport(passphrase: string): Promise<string | null> {
    if (!shown) return t("Could not import SSH key");
    const epoch = workspaceEpochRef.current;
    const itemId = shown.id;
    try {
      await bridge.completeSshKeyImport(passphrase);
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return null;
      const listed = await bridge.listEntries();
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return null;
      setEntries(listed);
      const detail = await bridge.getEntry(itemId);
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return null;
      setShown(detail);
      setSshKeyModalOpen(false);
      setNotice(t("SSH key imported and saved"));
      return null;
    } catch (error) {
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return null;
      return commandMessage(error, t("Could not import SSH key"));
    }
  }

  async function removeSshKey() {
    if (!shown) return;
    const epoch = workspaceEpochRef.current;
    const itemId = shown.id;
    const revision = shown.revision;
    try {
      await bridge.removeSshKey(itemId, revision);
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
      const listed = await bridge.listEntries();
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
      setEntries(listed);
      const detail = await bridge.getEntry(itemId);
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
      setShown(detail);
      setNotice(t("SSH key removed"));
    } catch (error) {
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
      setNotice(commandMessage(error, t("The SSH key could not be removed")));
    }
  }

  async function copySshPublicKey() {
    if (!shown) return;
    try {
      await bridge.copySshPublicKey(shown.id);
      setNotice(t("SSH public key copied"));
    } catch (error) {
      setNotice(commandMessage(error, t("Could not copy SSH public key")));
    }
  }

  async function copySshAllowedSigners(principal: string): Promise<string | null> {
    if (!shown) return null;
    try {
      await bridge.copySshAllowedSigners(shown.id, principal);
      setNotice(t("allowed_signers line copied"));
      return null;
    } catch (error) {
      return commandMessage(error, t("Could not copy allowed_signers"));
    }
  }

  async function exportSshAllowedSigners(principal: string): Promise<string | null> {
    if (!shown) return null;
    try {
      const saved = await bridge.exportSshAllowedSigners(shown.id, principal);
      if (saved) setNotice(t("Saved {file}", { file: saved }));
      return null;
    } catch (error) {
      return commandMessage(error, t("Could not save allowed_signers"));
    }
  }

  async function copyGitSigningConfig() {
    if (!shown) return;
    try {
      await bridge.copyGitSigningConfig(shown.id);
      setNotice(t("Git SSH signing setup copied"));
    } catch (error) {
      setNotice(commandMessage(error, t("Could not copy Git signing setup")));
    }
  }

  async function decideSshSign(approve: boolean, allowForTenMinutes = false) {
    if (!sshSign) return;
    const requestId = sshSign.requestId;
    try {
      if (approve) {
        await bridge.approveSshSign(requestId, allowForTenMinutes);
        setNotice(allowForTenMinutes ? t("SSH signature approved · allowed for 10 minutes") : t("SSH signature approved"));
      } else {
        await bridge.denySshSign(requestId);
        setNotice(t("SSH signature request denied"));
      }
      sshSignSeqRef.current += 1;
      setSshSign(null);
    } catch (error) {
      setNotice(commandMessage(error, t("Could not answer SSH signing request")));
      sshSignSeqRef.current += 1;
      setSshSign(null);
    }
  }

  async function deleteEntry() {
    if (editor?.mode !== "edit") return;
    const epoch = workspaceEpochRef.current;
    const itemId = editor.detail.id;
    const revision = editor.detail.revision;
    try {
      await bridge.deleteEntry(itemId, revision);
      if (workspaceEpochRef.current !== epoch || lockedRef.current) {
        loadWorkspaces();
        return;
      }
      const listed = await bridge.listEntries();
      if (workspaceEpochRef.current !== epoch || lockedRef.current) {
        loadWorkspaces();
        return;
      }
      setEntries(listed);
      setSelected("");
      setEditor(null);
      loadWorkspaces();
      setNotice(t("Item deleted"));
    } catch (error) {
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
      setNotice(commandMessage(error, t("The item could not be deleted")));
    }
  }

  async function startInvite(votes: boolean, away = false) {
    const epoch = workspaceEpochRef.current;
    try {
      const created = await bridge.startInvite(votes, away);
      if (workspaceEpochRef.current !== epoch || lockedRef.current) {
        void bridge.cancelInvite().catch(() => {});
        return;
      }
      setInvite({ code: created.code, votes, away, qr: created.qr });
    } catch (error) {
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
      setNotice(commandMessage(error, t("An invitation could not be created")));
    }
  }

  async function answerInvite(accept: boolean) {
    try {
      await bridge.confirmInvite(accept);
      if (!accept) setInvite(null);
    } catch (error) {
      setNotice(commandMessage(error, t("That pairing is no longer waiting")));
    }
  }

  async function cancelInvite() {
    await bridge.cancelInvite().catch(() => {});
    setInvite(null);
  }

  async function openRecoveryKit() {
    if (lockedRef.current) return;
    const epoch = workspaceEpochRef.current;
    try {
      const kit = await bridge.recoveryKitData();
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
      if (!kit) {
        setRecoveryKey(null);
        setRecoveryKit(null);
        return;
      }
      setRecoveryKit(kit);
    } catch (error) {
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
      setNotice(commandMessage(error, t("Could not prepare the emergency recovery kit")));
    }
  }

  function confirmRecoveryKeyStored() {
    setRecoveryKit(null);
    setRecoveryKey(null);
    void bridge.confirmRecoveryKey().catch(() => {});
  }

  async function enableRecovery(recoveryKey: string) {
    try {
      await bridge.enableRecovery(recoveryKey);
      setRecoveryOn(true);
      setNotice(t("Recovery is on for this device"));
    } catch (error) {
      setNotice(commandMessage(error, t("Recovery could not be turned on")));
    }
  }

  async function syncNow() {
    try {
      await bridge.syncNow();
    } catch (error) {
      setNotice(commandMessage(error, t("Sync could not start")));
    }
  }

  async function foundControlPlane() {
    try {
      await bridge.foundControlPlane();
      setDevices(await bridge.devices());
      setNotice(t("Device management is set up · invite your other device from here"));
    } catch (error) {
      setNotice(commandMessage(error, t("Device management could not be set up")));
    }
  }

  async function removeDevice(device: string) {
    try {
      await bridge.removeDevice(device);
      setDevices(await bridge.devices());
      setNotice(t("Removal accepted · the other devices are moving to a new key"));
    } catch (error) {
      setNotice(commandMessage(error, t("The device could not be removed")));
    }
  }

  async function cancelEnrollment() {
    try {
      await bridge.cancelEnrollment();
      setDevices(await bridge.devices());
      setNotice(t("Enrollment cancelled · that device received no key"));
    } catch (error) {
      setNotice(commandMessage(error, t("The enrollment could not be cancelled")));
    }
  }

  async function rotateVaultKey() {
    try {
      const epoch = await bridge.rotateVaultKey();
      setDevices(await bridge.devices());
      setNotice(t("Vault moved to key epoch {epoch}", { epoch }));
    } catch (error) {
      setNotice(commandMessage(error, t("The vault key could not be rotated")));
    }
  }

  async function recovered(recoveryKey: string, summary: string) {
    const epoch = workspaceEpochRef.current;
    const nextDevices = await bridge.devices();
    if (workspaceEpochRef.current !== epoch) return;
    const listed = await bridge.listEntries();
    if (workspaceEpochRef.current !== epoch) return;
    setDevices(nextDevices);
    setEntries(listed);
    lockedRef.current = false;
    setLocked(false);
    setVaultStatus("unlocked");
    switchView(null);
    setRecoveryKey(recoveryKey);
    setNotice(summary);
  }

  async function restored(result: Restored) {
    setRestoring(false);
    const carried = result.items === 1 ? t("{count} item", { count: result.items }) : t("{count} items", { count: result.items });
    const conflicts = result.conflicts > 0 ? t(" · {count} still need your decision", { count: result.conflicts }) : "";
    const held = result.heldLeftBehind > 0 ? t(" · {count} held for review stayed in the archived copy", { count: result.heldLeftBehind }) : "";
    await recovered(result.recoveryKey, t("Backup restored as a new vault · {carried}{conflicts}{held} · the backup with its history is in the Archive", { carried, conflicts, held }));
  }

  async function putUnreadableAway() {
    try {
      const archive = await bridge.putUnreadableAway();
      setVaultProblem(null);
      setNotice(t("The vault file was moved to {archive} · nothing was deleted", { archive }));
    } catch (error) {
      if ((error as { code?: string } | null)?.code === "opened") {
        setVaultProblem(null);
        setVaultStatus("locked");
        setNotice(t("The vault file opens now · unlock it"));
      } else {
        setNotice(commandMessage(error, t("The vault file could not be moved")));
      }
    }
  }

  async function passwordReset() {
    const epoch = workspaceEpochRef.current;
    setResetting(false);
    const listed = await bridge.listEntries();
    if (workspaceEpochRef.current !== epoch) return;
    setEntries(listed);
    lockedRef.current = false;
    setLocked(false);
    setVaultStatus("unlocked");
    const unconfirmed = await bridge.pendingRecoveryKey().catch(() => null);
    if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
    if (unconfirmed) setRecoveryKey(unconfirmed);
    setNotice(t("New password set · the vault is unlocked"));
  }

  async function resetDevice() {
    try {
      await bridge.resetDevice();
      showLocked();
      const epoch = workspaceEpochRef.current;
      endPairing();
      setVaultStatus("missing");
      setJoining(true);
      const nextDevices = await bridge.devices();
      if (workspaceEpochRef.current !== epoch) return;
      setDevices(nextDevices);
      setNotice(t("This device was reset · its old copy is in an archive folder · join again with an invitation"));
    } catch (error) {
      setNotice(commandMessage(error, t("This device could not be reset")));
    }
  }

  async function rejoined() {
    const epoch = workspaceEpochRef.current;
    const nextDevices = await bridge.devices();
    if (workspaceEpochRef.current !== epoch) return;
    const listed = await bridge.listEntries();
    if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
    setDevices(nextDevices);
    setEntries(listed);
    setNotice(t("Joined · this device kept its vault"));
  }

  async function joined() {
    const epoch = workspaceEpochRef.current;
    const listed = await bridge.listEntries();
    if (workspaceEpochRef.current !== epoch) return;
    setVaultStatus("unlocked");
    lockedRef.current = false;
    setLocked(false);
    setEntries(listed);
    setNotice(t("Joined · copying the vault from the other device"));
  }

  async function sendFill(login: FillLogin, other = false) {
    const session = login.session ?? fill?.session;
    if (!fill || !session) return;
    fillDecided.current = fill.requestId;
    try {
      const totpCopied = other
        ? await bridge.approveFillOther(fill.requestId, login.id, session, login.slotId)
        : await bridge.approveFill(fill.requestId, login.id, session, login.slotId);
      fillSeqRef.current += 1;
      setFill(null);
      setNotice(
        totpCopied
          ? t("{title} was sent to the page · one-time code copied for 30 seconds", { title: login.title })
          : t("{title} was sent to the page · the form was not submitted", { title: login.title }),
      );
    } catch (error) {
      fillDecided.current = null;
      const code = (error as { code?: string } | null)?.code;
      setNotice(code === "locked" ? t("The vault locked before the login was sent · unlock and choose again")
        : code === "fill_ended" ? t("The browser no longer waits for this · nothing was sent")
        : code === "not_for_this_page" ? t("That item is not a login for this page · nothing was sent")
        : commandMessage(error, t("The login could not be sent")));
      loadFill();
    }
  }

  async function sendNewLogin(draft: { title: string; username: string; password: string; slotId?: string; session?: string }) {
    const session = draft.session ?? fill?.session;
    if (!fill || !session) return;
    const epoch = workspaceEpochRef.current;
    fillDecided.current = fill.requestId;
    try {
      await bridge.approveNewLogin(fill.requestId, session, draft.title, draft.username, draft.password, draft.slotId);
      fillSeqRef.current += 1;
      setFill(null);
      if (!lockedRef.current && workspaceEpochRef.current === epoch) {
        const listed = await bridge.listEntries().catch(() => null);
        if (listed && !lockedRef.current && workspaceEpochRef.current === epoch) setEntries(listed);
      }
      loadWorkspaces();
      setNotice(t("{title} was saved and sent to the page · the form was not submitted", { title: draft.title }));
    } catch (error) {
      fillDecided.current = null;
      const code = (error as { code?: string } | null)?.code;
      setNotice(code === "locked" ? t("The vault locked before the login was saved · unlock and try again")
        : code === "fill_ended" ? t("The browser no longer waits for this · nothing was saved or sent")
        : commandMessage(error, t("The new login could not be saved")));
      loadFill();
    }
  }

  async function sendUpdatedPassword(login: FillLogin, password: string) {
    const session = login.session ?? fill?.session;
    if (!fill || !session) return;
    const epoch = workspaceEpochRef.current;
    fillDecided.current = fill.requestId;
    try {
      await bridge.approveUpdatePassword(fill.requestId, login.id, session, password, login.slotId);
      fillSeqRef.current += 1;
      setFill(null);
      if (!lockedRef.current && workspaceEpochRef.current === epoch) {
        const listed = await bridge.listEntries().catch(() => null);
        if (listed && !lockedRef.current && workspaceEpochRef.current === epoch) setEntries(listed);
      }
      loadWorkspaces();
      setNotice(t("Updated {title} and sent the new password · the form was not submitted", { title: login.title }));
    } catch (error) {
      fillDecided.current = null;
      const code = (error as { code?: string } | null)?.code;
      setNotice(code === "locked" ? t("The vault locked before the password was saved · unlock and try again")
        : code === "fill_ended" ? t("The browser no longer waits for this · nothing was saved or sent")
        : code === "not_for_this_page" ? t("That item cannot be updated for this page · nothing was saved or sent")
        : commandMessage(error, t("The password could not be updated")));
      loadFill();
    }
  }

  async function sendSaveNew(draft: { title: string; username: string; slotId?: string; session?: string }) {
    const session = draft.session ?? fill?.session;
    if (!fill || !session) return;
    const epoch = workspaceEpochRef.current;
    fillDecided.current = fill.requestId;
    try {
      await bridge.approveSaveNew(fill.requestId, session, draft.title, draft.username, draft.slotId);
      fillSeqRef.current += 1;
      setFill(null);
      if (!lockedRef.current && workspaceEpochRef.current === epoch) {
        const listed = await bridge.listEntries().catch(() => null);
        if (listed && !lockedRef.current && workspaceEpochRef.current === epoch) setEntries(listed);
      }
      loadWorkspaces();
      setNotice(t("{title} was saved to your vault", { title: draft.title }));
    } catch (error) {
      fillDecided.current = null;
      const code = (error as { code?: string } | null)?.code;
      setNotice(code === "locked" ? t("The vault locked before the login was saved · unlock and try again")
        : code === "fill_ended" ? t("The browser no longer waits for this · nothing was saved")
        : commandMessage(error, t("The new login could not be saved")));
      loadFill();
    }
  }

  async function sendSaveUpdate(login: FillLogin) {
    const session = login.session ?? fill?.session;
    if (!fill || !session) return;
    const epoch = workspaceEpochRef.current;
    fillDecided.current = fill.requestId;
    try {
      await bridge.approveSaveUpdate(fill.requestId, login.id, session, login.slotId);
      fillSeqRef.current += 1;
      setFill(null);
      if (!lockedRef.current && workspaceEpochRef.current === epoch) {
        const listed = await bridge.listEntries().catch(() => null);
        if (listed && !lockedRef.current && workspaceEpochRef.current === epoch) setEntries(listed);
      }
      loadWorkspaces();
      setNotice(t("Updated {title} with the captured password", { title: login.title }));
    } catch (error) {
      fillDecided.current = null;
      const code = (error as { code?: string } | null)?.code;
      setNotice(code === "locked" ? t("The vault locked before the password was saved · unlock and try again")
        : code === "fill_ended" ? t("The browser no longer waits for this · nothing was saved")
        : code === "not_for_this_page" ? t("That item cannot be updated for this page · nothing was saved")
        : commandMessage(error, t("The password could not be updated")));
      loadFill();
    }
  }

  async function sendCard(card: FillCardChoice) {
    const session = card.session ?? fill?.session;
    if (!fill || !session) return;
    fillDecided.current = fill.requestId;
    try {
      await bridge.approveCard(fill.requestId, card.id, session, card.slotId);
      fillSeqRef.current += 1;
      setFill(null);
      setNotice(t("{title} was sent to the page · the form was not submitted", { title: card.title }));
    } catch (error) {
      fillDecided.current = null;
      const code = (error as { code?: string } | null)?.code;
      setNotice(code === "locked" ? t("The vault locked before the card was sent · unlock and choose again")
        : code === "fill_ended" ? t("The browser no longer waits for this · nothing was sent")
        : code === "not_a_card" ? t("That card cannot be filled · nothing was sent")
        : commandMessage(error, t("The card could not be sent")));
      loadFill();
    }
  }

  async function sendIdentity(identity: FillIdentityChoice) {
    const session = identity.session ?? fill?.session;
    if (!fill || !session) return;
    fillDecided.current = fill.requestId;
    try {
      await bridge.approveIdentity(fill.requestId, identity.id, session, identity.slotId);
      fillSeqRef.current += 1;
      setFill(null);
      setNotice(t("{title} was sent to the page · the form was not submitted", { title: identity.title }));
    } catch (error) {
      fillDecided.current = null;
      const code = (error as { code?: string } | null)?.code;
      setNotice(code === "locked" ? t("The vault locked before the identity was sent · unlock and choose again")
        : code === "fill_ended" ? t("The browser no longer waits for this · nothing was sent")
        : code === "not_an_identity" ? t("That identity cannot be filled · nothing was sent")
        : commandMessage(error, t("The identity could not be sent")));
      loadFill();
    }
  }

  async function sendPasskey(choice: PasskeyChoice) {
    const session = choice.session ?? fill?.session;
    if (!fill || !session || !fill.passkey) return;
    const epoch = workspaceEpochRef.current;
    const asked = fill.passkey;
    fillDecided.current = fill.requestId;
    try {
      await bridge.approvePasskey(fill.requestId, session, choice);
      fillSeqRef.current += 1;
      setFill(null);
      if (asked.ceremony === "create") {
        if (!lockedRef.current && workspaceEpochRef.current === epoch) {
          const listed = await bridge.listEntries().catch(() => null);
          if (listed && !lockedRef.current && workspaceEpochRef.current === epoch) setEntries(listed);
        }
        loadWorkspaces();
      }
      setNotice(asked.ceremony === "create"
        ? t("A passkey for {rpId} was saved and sent to the page", { rpId: asked.rpId })
        : t("You were signed in to {rpId} with your passkey", { rpId: asked.rpId }));
    } catch (error) {
      fillDecided.current = null;
      const code = (error as { code?: string } | null)?.code;
      if (code === "passkey_exists") { fillDecided.current = fill.requestId; fillSeqRef.current += 1; setFill(null); }
      setNotice(code === "locked" ? t("The vault locked before the passkey was sent · unlock and choose again")
        : code === "fill_ended" ? t("The browser no longer waits for this · nothing was sent")
        : code === "not_verified" ? t("You were not verified · nothing was sent")
        : code === "wrong_password" ? t("That is not this device's password · nothing was sent")
        : code === "passkey_exists" ? t("{rpId} already has a passkey of yours for this account · nothing new was made", { rpId: asked.rpId })
        : code === "not_for_this_page" ? t("That is not for this site · nothing was sent")
        : commandMessage(error, t("The passkey could not be sent")));
      if (code !== "passkey_exists") loadFill();
    }
  }

  async function useBrowserPasskey() {
    if (!fill) return;
    fillDecided.current = fill.requestId;
    await bridge.useBrowserPasskey(fill.requestId).catch(() => {});
    fillSeqRef.current += 1;
    setFill(null);
    setNotice(t("The browser's own passkeys answer the page instead"));
  }

  async function denyFill() {
    if (!fill) return;
    fillDecided.current = fill.requestId;
    await bridge.denyFill(fill.requestId).catch(() => {});
    fillSeqRef.current += 1;
    setFill(null);
    setNotice(t("Request denied · nothing was sent"));
  }

  const activeSlot = vaultSlots.find((slot) => slot.active) ?? vaultSlots[0] ?? null;
  const unlockedSlotCount = vaultSlots.filter((slot) => slot.status === "unlocked").length;
  const activeVaultLabel = !activeSlot || (vaultSlots.length <= 1 && activeSlot.slotId === "default" && activeSlot.name === "Personal")
    ? t("Personal vault")
    : activeSlot.name;

  async function selectSlot(slotId: string) {
    if (pendingSlotIdRef.current === slotId || (!pendingSlotIdRef.current && activeSlot?.slotId === slotId)) return;
    const epoch = ++workspaceEpochRef.current;
    pendingSlotIdRef.current = slotId;
    setRecoveryKit(null);
    setRecoveryKey(null);
    try {
      const slots = await bridge.selectVaultSlot(slotId);
      if (workspaceEpochRef.current !== epoch) return;
      pendingSlotIdRef.current = null;
      workspacesSeqRef.current += 1;
      setVaultSlots(slots);
      switchView(null);
      await reloadActiveWorkspace();
    } catch (error) {
      if (workspaceEpochRef.current !== epoch) return;
      pendingSlotIdRef.current = null;
      setNotice(commandMessage(error, t("The vault could not be updated")));
    }
  }

  async function createSlot(name: string, badgeColor: string) {
    const epoch = ++workspaceEpochRef.current;
    try {
      const created = await bridge.createVaultSlot(name, badgeColor);
      if (workspaceEpochRef.current !== epoch) {
        loadWorkspaces();
        return;
      }
      setAddVaultOpen(false);
      switchView(null);
      loadWorkspaces();
      await reloadActiveWorkspace();
      setNotice(t("Vault “{name}” added", { name: created.name }));
    } catch (error) {
      if (workspaceEpochRef.current !== epoch) return;
      setNotice(commandMessage(error, t("The vault slot could not be added")));
    }
  }

  async function renameSlot(slotId: string, name: string, badgeColor: string) {
    try {
      await bridge.renameVaultSlot(slotId, name, badgeColor);
      setManageSlot(null);
      loadWorkspaces();
      setNotice(t("Vault updated"));
    } catch (error) {
      setNotice(commandMessage(error, t("The vault could not be updated")));
    }
  }

  async function removeSlot(slotId: string, keepArchive: boolean) {
    const epoch = ++workspaceEpochRef.current;
    try {
      const slots = await bridge.removeVaultSlot(slotId, keepArchive);
      if (workspaceEpochRef.current !== epoch) {
        loadWorkspaces();
        return;
      }
      setManageSlot(null);
      workspacesSeqRef.current += 1;
      setVaultSlots(slots);
      switchView(null);
      await reloadActiveWorkspace();
      setNotice(keepArchive ? t("Vault removed · an archived copy was kept on this device") : t("Vault removed from this device"));
    } catch (error) {
      if (workspaceEpochRef.current !== epoch) return;
      setNotice(commandMessage(error, t("The vault could not be removed")));
    }
  }

  async function lockSingleSlot(slotId: string) {
    try {
      const slots = await bridge.lockVaultSlot(slotId);
      workspacesSeqRef.current += 1;
      setVaultSlots(slots);
      setManageSlot(null);
      const lockedIsActive = slots.some((slot) => slot.slotId === slotId && slot.active) || activeSlot?.slotId === slotId;
      if (lockedIsActive) {
        showLocked();
        setVaultStatus("locked");
      }
      loadFill();
      setNotice(lockedIsActive && endPairing() ? t("Vault locked · the pairing was cancelled") : t("Vault locked"));
    } catch (error) {
      setNotice(commandMessage(error, t("The vault could not be updated")));
    }
  }

  async function lockAll() {
    const slots = await bridge.lockAllVaults();
    workspacesSeqRef.current += 1;
    setVaultSlots(slots);
    showLocked();
    loadFill();
    setNotice(endPairing() ? t("Vault locked · the pairing was cancelled") : t("All vaults locked"));
  }

  async function transferActiveItem(destSlotId: string, moveItem: boolean) {
    if (!activeSlot || !shown) return;
    const epoch = workspaceEpochRef.current;
    const sourceSlotId = activeSlot.slotId;
    const itemId = shown.id;
    const revision = shown.revision;
    const itemTitle = shown.title;
    try {
      await bridge.copyOrMoveItemToVault(sourceSlotId, destSlotId, itemId, revision, moveItem);
      if (workspaceEpochRef.current !== epoch || lockedRef.current) {
        loadWorkspaces();
        return;
      }
      const destName = vaultSlots.find((s) => s.slotId === destSlotId)?.name ?? destSlotId;
      setTransferOpen(false);
      const listed = await bridge.listEntries();
      if (workspaceEpochRef.current !== epoch || lockedRef.current) {
        loadWorkspaces();
        return;
      }
      setEntries(listed);
      if (moveItem) setSelected("");
      loadWorkspaces();
      setNotice(moveItem
        ? t("Moved “{title}” to {vault}", { title: itemTitle, vault: destName })
        : t("Copied “{title}” to {vault}", { title: itemTitle, vault: destName }));
    } catch (error) {
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
      setNotice(commandMessage(error, t("The item could not be transferred")));
    }
  }

  async function lock() {
    if (vaultSlots.length > 1 && activeSlot) {
      await lockSingleSlot(activeSlot.slotId);
      return;
    }
    await bridge.lock();
    showLocked();
    loadWorkspaces();
    setNotice(endPairing() ? t("Vault locked · the pairing was cancelled") : t("Vault locked"));
  }

  async function finishUnlock(epoch: number) {
    if (workspaceEpochRef.current !== epoch) return;
    setUnlockPassword("");
    // Unlocked, the window leaves the locked view even if the items cannot
    // all be read, so that it says what an unlock found in the file.
    const listed = await bridge.listEntries().then(
      (entries) => ({ entries, problem: null as string | null }),
      (error) => ({ entries: [] as VaultEntry[], problem: (error as { message?: string } | null)?.message ?? t("something went wrong") }),
    );
    if (workspaceEpochRef.current !== epoch) return;
    setEntries(listed.entries);
    lockedRef.current = false;
    setLocked(false);
    setVaultStatus("unlocked");
    loadWorkspaces();
    // A recovery key the owner never confirmed storing is shown again.
    const unconfirmed = await bridge.pendingRecoveryKey().catch(() => null);
    if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
    if (unconfirmed) setRecoveryKey(unconfirmed);
    setNotice(listed.problem !== null ? t("Vault unlocked · its items could not be read · {problem}", { problem: listed.problem })
      : unconfirmed ? t("Vault unlocked · store the recovery key shown here") : t("Vault unlocked"));
  }

  async function pickUnlockKeyfile() {
    if (keyfileWorking) return;
    setKeyfileWorking(true);
    try {
      const next = await bridge.chooseVaultKeyfile();
      if (next) setKeyfile(next);
    } catch (error) {
      setNotice(commandMessage(error, t("Could not choose the key file")));
    } finally {
      setKeyfileWorking(false);
    }
  }

  async function clearUnlockKeyfile() {
    try {
      setKeyfile(await bridge.clearVaultKeyfile());
    } catch {
      // Ignore cleanup errors.
    }
  }

  async function unlock() {
    // A second press while the first is still unlocking would only be told
    // the vault is unlocked already.
    const epoch = workspaceEpochRef.current;
    if (!unlockPassword || unlockingEpochRef.current === epoch) return;
    if (keyfile.enabled && !keyfile.currentFileName) {
      setNotice(t("Choose this device's key file before unlocking"));
      return;
    }
    unlockingEpochRef.current = epoch;
    try {
      await bridge.unlock(unlockPassword);
    } catch (error) {
      if (workspaceEpochRef.current !== epoch) return;
      // Only a wrong password is said to be one: a file that did not pass
      // the unlock's checks is not put right by typing the password again.
      const failure = error as { code?: string; message?: string } | null;
      if (failure?.code === "keyfile_required") {
        loadKeyfile();
        setNotice(t("Choose this device's key file before unlocking"));
      } else if (failure?.code === "invalid_keyfile") {
        setNotice(commandMessage(error, t("Could not choose the key file")));
      } else {
        setNotice(failure?.code === "invalid_credentials"
          ? (keyfile.enabled ? t("That password or key file was rejected") : t("That unlock password was rejected"))
          : t("The vault was not unlocked · {problem}", { problem: failure?.message ?? t("something went wrong") }));
      }
      return;
    } finally {
      if (unlockingEpochRef.current === epoch) unlockingEpochRef.current = null;
    }
    if (workspaceEpochRef.current !== epoch) {
      loadWorkspaces();
      return;
    }
    setKeyfile((current) => ({ ...current, currentFileName: null }));
    await finishUnlock(epoch);
  }

  async function unlockWithBiometrics() {
    const epoch = workspaceEpochRef.current;
    if (unlockingEpochRef.current === epoch || biometricWorking) return;
    unlockingEpochRef.current = epoch;
    setBiometricWorking(true);
    try {
      await bridge.unlockWithBiometrics();
    } catch (error) {
      if (workspaceEpochRef.current !== epoch) return;
      const failure = error as { code?: string; message?: string } | null;
      if (failure?.code === "biometric_invalidated" || failure?.code === "biometric_disabled" || failure?.code === "biometric_unavailable") {
        loadBiometric();
      }
      setNotice(commandMessage(error, t("{label} unlock did not complete", { label: biometric.label ?? t("Biometric") })));
      return;
    } finally {
      if (unlockingEpochRef.current === epoch) unlockingEpochRef.current = null;
      if (workspaceEpochRef.current === epoch) setBiometricWorking(false);
    }
    if (workspaceEpochRef.current !== epoch) {
      loadWorkspaces();
      return;
    }
    await finishUnlock(epoch);
  }

  async function createVault() {
    if (unlockPassword.length < 12) { setNotice(t("Use at least 12 characters for this device password")); return; }
    const epoch = workspaceEpochRef.current;
    try {
      const recovery = await bridge.createVault(unlockPassword);
      if (workspaceEpochRef.current !== epoch) {
        loadWorkspaces();
        return;
      }
      if (recovery) setRecoveryKey(recovery);
      setUnlockPassword("");
      setVaultStatus("unlocked");
      lockedRef.current = false;
      setLocked(false);
      const listed = await bridge.listEntries().catch(() => []);
      if (workspaceEpochRef.current !== epoch || lockedRef.current) return;
      setEntries(listed);
      loadWorkspaces();
      setNotice(t("Vault created · store the recovery key offline"));
    } catch {
      if (workspaceEpochRef.current !== epoch) return;
      setNotice(t("The vault could not be created at this location"));
    }
  }

  const filterLabel = t(filter);
  const effectiveView: WorkspaceView | null = activeView && (!locked || activeView === "settings" || activeView === "devices" || activeView === "archives" || activeView === "browser")
    ? activeView
    : null;
  const breadcrumbLabel = effectiveView === "settings"
    ? t("Settings")
    : effectiveView === "devices"
      ? t("Devices and sync")
      : effectiveView === "deleted"
        ? t("Recently deleted")
        : effectiveView === "backup"
          ? t("Back up")
          : effectiveView === "archives"
            ? t("Archive")
            : effectiveView === "browser"
              ? t("Browser")
              : effectiveView === "import"
                ? t("Import")
                : effectiveView === "export"
                  ? t("Export")
                  : filterLabel;
  const themeToggleLabel = theme === "dark" ? t("Switch to light theme") : t("Switch to dark theme");
  const hasBlockingModal = Boolean(fill || review || heldOpen || history || addVaultOpen || manageSlot || transferOpen || generatorOpen || breachConfirmOpen);

  onGlobalKeyRef.current = (event: KeyboardEvent) => {
    const mod = event.metaKey || event.ctrlKey;
    const key = event.key.toLowerCase();
    if (mod && !event.altKey) {
      if (key === "k" && !locked && !fill) {
        event.preventDefault();
        setShortcutsOpen(false);
        setPaletteOpen((open) => !open);
        return;
      }
      if (key === "n" && !event.shiftKey && !locked && !fill) {
        event.preventDefault();
        setPaletteOpen(false);
        setShortcutsOpen(false);
        switchView(null);
        setEditor({ mode: "create" });
        return;
      }
      if (key === "l" && !locked && !fill) {
        event.preventDefault();
        setPaletteOpen(false);
        setShortcutsOpen(false);
        if (event.shiftKey && unlockedSlotCount > 1) void lockAll();
        else void lock();
        return;
      }
      if (!event.shiftKey && /^[1-8]$/.test(event.key) && vaultSlots.length > 1 && !editor && !hasBlockingModal) {
        const slot = vaultSlots[Number(event.key) - 1];
        if (slot) {
          event.preventDefault();
          setPaletteOpen(false);
          setShortcutsOpen(false);
          void selectSlot(slot.slotId);
        }
        return;
      }
      if (event.shiftKey && !locked && !editor && !hasBlockingModal && !paletteOpen && !shortcutsOpen && !effectiveView && !isTypingTarget(event.target)) {
        if (key === "c" && shown?.hasPassword) {
          event.preventDefault();
          void copySecret("password");
          return;
        }
        if (key === "t" && shown?.hasTotp) {
          event.preventDefault();
          void copySecret("code");
          return;
        }
      }
      return;
    }
    if (!event.altKey && !isTypingTarget(event.target)) {
      if (event.key === "/" && !locked && !editor && !hasBlockingModal && !paletteOpen && !shortcutsOpen) {
        event.preventDefault();
        if (effectiveView === null && searchRef.current) {
          searchRef.current.focus();
        } else {
          switchView(null);
          window.requestAnimationFrame(() => searchRef.current?.focus());
        }
        return;
      }
      if (event.key === "?" && !fill && !hasBlockingModal && !paletteOpen) {
        event.preventDefault();
        setShortcutsOpen((open) => !open);
      }
    }
  };

  function onEntryKeyDown(event: ReactKeyboardEvent<HTMLButtonElement>, index: number) {
    let next = -1;
    if (event.key === "ArrowDown") next = Math.min(visible.length - 1, index + 1);
    else if (event.key === "ArrowUp") next = Math.max(0, index - 1);
    else if (event.key === "Home") next = 0;
    else if (event.key === "End") next = visible.length - 1;
    if (next === -1 || next === index) return;
    event.preventDefault();
    setEditor(null);
    setSelected(visible[next].id);
    const list = event.currentTarget.parentElement;
    const buttons = list?.querySelectorAll<HTMLButtonElement>(".entry-row");
    buttons?.[next]?.focus();
  }

  return (
    <div className="app-shell">
      <a href="#main-content" className="skip-link" onClick={(event) => { event.preventDefault(); document.getElementById("main-content")?.focus(); }}>{t("Skip to main content")}</a>
      <aside className="sidebar" aria-label={t("Vault navigation")}>
        <div className="sidebar-scroll">
          <div className="brand"><div className="brand-mark" aria-hidden="true"><BrandMark size={27} /></div><span>open secret</span><span className="brand-dot" aria-hidden="true">·</span></div>
          <div className="vault-chip">
            <div className={`vault-emblem vault-color-${activeSlot?.badgeColor ?? "cobalt"}`} aria-hidden="true"><ShieldCheck size={16} /></div>
            <div>
              <strong>{activeVaultLabel}</strong>
              <span>{previewMode ? t("Development preview · local only") : sync.state === "removed" ? t("Removed from this vault") : sync.devices > 0 ? t("Owner device · {count} devices", { count: sync.devices + 1 }) : t("Owner device · local only")}</span>
            </div>
            {activeSlot && <button type="button" className="vault-manage-btn" title={t("Manage {name}", { name: activeSlot.name })} aria-label={t("Manage {name}", { name: activeSlot.name })} onClick={() => setManageSlot(activeSlot)}><MoreHorizontal size={15} aria-hidden="true" /></button>}
          </div>
          <div className="vault-switcher" aria-label={t("Vault workspaces")}>
            {vaultSlots.length > 1 && <div className="vault-slot-list" role="navigation" aria-label={t("Vault workspaces")}>
              {vaultSlots.map((slot) => (
                <button
                  key={slot.slotId}
                  type="button"
                  className={`vault-slot-row ${slot.active ? "active" : ""}`}
                  aria-current={slot.active ? "true" : undefined}
                  onClick={() => void selectSlot(slot.slotId)}
                >
                  <span className={`vault-dot vault-color-${slot.badgeColor}`} aria-hidden="true" />
                  <span className="vault-slot-name">{slot.name}</span>
                  <span className="vault-slot-meta">
                    {slot.status === "unlocked"
                      ? (slot.itemCount ?? 0)
                      : slot.status === "locked"
                        ? <LockKeyhole size={12} aria-label={t("Locked")} />
                        : t("Setup")}
                  </span>
                </button>
              ))}
            </div>}
            {vaultSlots.length < MAX_VAULT_SLOTS && <button type="button" className="add-vault-btn" onClick={() => setAddVaultOpen(true)}><Plus size={13} aria-hidden="true" /> {t("Add vault")}</button>}
          </div>
          <button className="new-item" onClick={() => { if (!locked) { switchView(null); setEditor({ mode: "create" }); } }} disabled={locked}><Plus size={17} aria-hidden="true" /> {t("New item")} <span aria-hidden="true">⌘ N</span></button>
          <nav className="nav-list" aria-label={t("Vault filters")}>
            <p className="nav-caption">{t("YOUR VAULT")} <span>{entries.length}</span></p>
            {filters.map((item) => <button key={item} className={`nav-item ${!effectiveView && filter === item ? "active" : ""}`} aria-current={!effectiveView && filter === item ? "page" : undefined} onClick={() => { switchView(null); setEditor(null); setFilter(item); }}><span className={`nav-icon ${item === "Favorites" ? "star" : ""}`} aria-hidden="true">{FILTER_ICONS[item]}</span>{t(item)}<span className="nav-count">{filterCounts[item]}</span></button>)}
          </nav>
          <div className="sidebar-bottom">
            <button className="utility" onClick={() => setGeneratorOpen(true)}><Sparkles size={16} aria-hidden="true" /> {t("Generator")}</button>
            <button className={`utility ${effectiveView === "archives" ? "active" : ""}`} aria-current={effectiveView === "archives" ? "page" : undefined} onClick={() => switchView("archives")} disabled={previewMode}><Archive size={16} aria-hidden="true" /> {t("Archive")}</button>
            <button className={`utility ${effectiveView === "backup" ? "active" : ""}`} aria-current={effectiveView === "backup" ? "page" : undefined} onClick={() => switchView("backup")} disabled={(previewMode && !previewHasBackup()) || locked}><HardDriveDownload size={16} aria-hidden="true" /> {t("Back up")}</button>
            <button className={`utility ${effectiveView === "browser" ? "active" : ""}`} aria-current={effectiveView === "browser" ? "page" : undefined} onClick={() => switchView("browser")} disabled={previewMode}><Globe size={16} aria-hidden="true" /> {t("Browser")}</button>
            <button className={`utility ${effectiveView === "deleted" ? "active" : ""}`} aria-current={effectiveView === "deleted" ? "page" : undefined} onClick={() => void openDeleted()} disabled={locked}><Trash2 size={16} aria-hidden="true" /> {t("Recently deleted")}</button>
            <button className={`utility ${effectiveView === "settings" ? "active" : ""}`} aria-current={effectiveView === "settings" ? "page" : undefined} onClick={() => switchView("settings")}><SettingsIcon size={16} aria-hidden="true" /> {t("Settings")}</button>
          </div>
        </div>
        <button className={`device-card ${effectiveView === "devices" ? "active" : ""}`} aria-current={effectiveView === "devices" ? "page" : undefined} onClick={() => switchView("devices")} disabled={devicesUnavailable}><div className="device-icon" aria-hidden="true"><Fingerprint size={18} /></div><div><strong>{t("This device")}</strong><span>{previewMode ? t("Preview data only") : sync.state === "removed" ? t("Removed · tap for details") : sync.devices > 0 ? (sync.devices === 1 ? t("Syncs with {count} other device", { count: sync.devices }) : t("Syncs with {count} other devices", { count: sync.devices })) : t("Only device · tap to add one")}</span></div><span className={`online-dot ${sync.state === "synced" || sync.state === "idle" ? "" : "offline-dot"}`} aria-hidden="true" /></button>
      </aside>

      <main id="main-content" className="content-pane" tabIndex={-1}>
        <header className="topbar">
          <nav className="breadcrumbs" aria-label={t("Breadcrumb")}><span className="breadcrumb-vault">{activeSlot && vaultSlots.length > 1 && <span className={`vault-dot vault-color-${activeSlot.badgeColor}`} aria-hidden="true" />}{activeVaultLabel}</span><ChevronRight size={15} aria-hidden="true" /><strong>{breadcrumbLabel}</strong></nav>
          <div className="top-actions">
            <button className={`sync-status ${syncLabel(sync).tone}`} onClick={() => switchView("devices")} disabled={devicesUnavailable} title={sync.message ?? undefined}><span className="status-dot" aria-hidden="true" />{syncLabel(sync).text}</button>
            <button className="icon-button" title={themeToggleLabel} aria-label={themeToggleLabel} onClick={toggleTheme}>{theme === "dark" ? <Sun size={17} aria-hidden="true" /> : <Moon size={17} aria-hidden="true" />}</button>
            {unlockedSlotCount > 1 && <button className="lock-all-btn" title={t("Lock all vaults")} onClick={() => void lockAll()}><LockKeyhole size={14} aria-hidden="true" /> {t("Lock all")}</button>}
            <button className="icon-button" title={t("Lock vault")} aria-label={t("Lock vault")} onClick={lock}><LockKeyhole size={18} aria-hidden="true" /></button>
          </div>
        </header>
        {effectiveView === "settings" ? (
          <WorkspacePanel key="settings" view="settings" eyebrow={t("SETTINGS")} title={t("On this computer")} closeLabel={t("Close")} onClose={() => switchView(null)}>
            <Suspense fallback={PANEL_FALLBACK}>
              <SettingsPanel localePreference={preference} onLocaleChange={setPreference} themePreference={themePreference} onThemeChange={setThemePreference} minutes={autoLockMinutes} copyTotpOnFill={copyTotpOnFill} checkUpdatesPeriodically={checkUpdatesPeriodically} biometric={biometric} keyfile={keyfile} locked={locked} storageRefreshKey={`${activeSlot?.slotId ?? "default"}:${entries.length}:${entries.reduce((sum, entry) => sum + (entry.attachments ?? 0), 0)}`} breachReport={breachReport} breachChecking={breachChecking} onChange={(minutes) => void changeAutoLock(minutes)} onCopyTotpOnFill={(enabled) => void changeCopyTotpOnFill(enabled)} onCheckUpdatesPeriodically={(enabled) => void changeCheckUpdatesPeriodically(enabled)} onBiometricChange={setBiometric} onKeyfileChange={handleKeyfileChange} onPasswordChanged={() => { loadBiometric(); loadKeyfile(); }} onBeforeVaultLock={() => { clearUnlockedUiState({ keepView: true }); }} onVaultLocked={() => { showLocked(); endPairing(); loadWorkspaces(); loadFill(); }} onUpdateHandoffFailed={() => { void syncWorkspaceAfterFailedUpdateLock(); }} onOpenShortcuts={() => setShortcutsOpen(true)} onOpenBreachCheck={() => setBreachConfirmOpen(true)} onNotice={setNotice} />
            </Suspense>
          </WorkspacePanel>
        ) : effectiveView === "devices" ? (
          <WorkspacePanel key="devices" view="devices" eyebrow={t("DEVICES")} title={t("Devices and sync")} closeLabel={t("Close")} onClose={() => switchView(null)}>
            <Suspense fallback={PANEL_FALLBACK}>
              {!locked && !recoveryOn && devices.setup === "ready" && <RecoveryPrompt onEnable={(key) => void enableRecovery(key)} />}
              <DevicesPanel sync={sync} devices={devices} invite={invite} locked={locked} onInvite={(votes, away) => void startInvite(votes, away)} onAnswer={(accept) => void answerInvite(accept)} onCancelInvite={() => void cancelInvite()} onSync={() => void syncNow()} onFound={() => void foundControlPlane()} onRemove={(device) => void removeDevice(device)} onCancelEnrollment={() => void cancelEnrollment()} onRotateKey={() => void rotateVaultKey()} onRejoined={() => void rejoined()} onRecovered={(key, summary) => void recovered(key, summary)} onUnlock={() => { switchView(null); setNotice(t("Enter the vault password to unlock")); }} rejoining={rejoining} onRejoining={setRejoining} onReset={() => void resetDevice()} onNotice={setNotice} onCopy={(text) => { void bridge.copyInvitation(text).then(() => setNotice(t("Invitation copied · it works once · cleared in 30 seconds")), (error) => setNotice(commandMessage(error, t("Nothing was copied")))); }} onRelayChanged={() => { void bridge.devices().then(setDevices).catch(() => {}); }} />
            </Suspense>
          </WorkspacePanel>
        ) : effectiveView === "deleted" && deleted && !locked ? (
          <WorkspacePanel key="deleted" view="deleted" eyebrow={t("DELETED")} title={t("Recently deleted")} closeLabel={t("Close")} onClose={() => switchView(null)}>
            <Suspense fallback={PANEL_FALLBACK}>
              <DeletedPanel items={deleted} onRestore={(item) => void restore(item.id, item.last, item.heads, t("{title} restored", { title: item.title }))} onDismiss={(item) => void dismissDeleted(item)} onEmpty={() => void emptyTrash()} />
            </Suspense>
          </WorkspacePanel>
        ) : effectiveView === "backup" && !locked ? (
          <WorkspacePanel key="backup" view="backup" eyebrow={t("BACKUP")} title={t("Back up this vault")} closeLabel={t("Close")} onClose={() => switchView(null)}>
            <Suspense fallback={PANEL_FALLBACK}>
              <BackupPanel recoveryOn={recoveryOn} onOpenDevices={() => switchView("devices")} onSaved={loadBackupAge} onNotice={setNotice} />
            </Suspense>
          </WorkspacePanel>
        ) : effectiveView === "archives" ? (
          <WorkspacePanel key="archives" view="archives" eyebrow={t("ARCHIVE")} title={t("Copies put away on this device")} closeLabel={t("Close")} onClose={() => switchView(null)}>
            <Suspense fallback={PANEL_FALLBACK}>
              <ArchivesPanel canCopy={!locked} onCopied={() => { const epoch = workspaceEpochRef.current; if (lockedRef.current) return; void bridge.listEntries().then((listed) => { if (workspaceEpochRef.current === epoch && !lockedRef.current) setEntries(listed); }).catch(() => {}); }} onNotice={setNotice} />
            </Suspense>
          </WorkspacePanel>
        ) : effectiveView === "browser" ? (
          <WorkspacePanel key="browser" view="browser" eyebrow={t("BROWSER")} title={t("Filling into a browser")} closeLabel={t("Close")} onClose={() => switchView(null)}>
            <Suspense fallback={PANEL_FALLBACK}>
              <BrowserPanel locked={locked} onNotice={setNotice} />
            </Suspense>
          </WorkspacePanel>
        ) : effectiveView === "import" && !locked ? (
          <WorkspacePanel key="import" view="import" eyebrow={t("IMPORT")} title={t("Bring in logins from another app")} closeLabel={t("Close")} onClose={closeImport}>
            <Suspense fallback={PANEL_FALLBACK}>
              <ImportPanel onImported={(added) => void imported(added)} onNotice={setNotice} />
            </Suspense>
          </WorkspacePanel>
        ) : effectiveView === "export" && !locked ? (
          <WorkspacePanel key="export" view="export" eyebrow={t("EXPORT")} title={t("Export as FIDO CXF")} closeLabel={t("Close")} onClose={() => switchView(null, "export")}>
            <Suspense fallback={PANEL_FALLBACK}>
              <ExportPanel keyfile={keyfile} onKeyfileChange={setKeyfile} onOpenBackup={previewMode ? undefined : () => switchView("backup")} onNotice={setNotice} />
            </Suspense>
          </WorkspacePanel>
        ) : (
        <div className="workspace">
          <div className="list-column">
            <div className="list-heading"><div><p className="eyebrow">{locale === "en" ? filterLabel.toUpperCase() : filterLabel}</p><h1>{visible.length} <span>{t("items")}</span></h1></div><div className="list-heading-actions"><button ref={importBtnRef} className="icon-button bordered" title={t("Import")} aria-label={t("Import")} onClick={() => switchView("import")} disabled={locked}><ArrowDownToLine size={17} aria-hidden="true" /></button><button ref={exportBtnRef} className="icon-button bordered" title={t("Export")} aria-label={t("Export")} onClick={() => switchView("export")} disabled={locked}><ArrowUpFromLine size={17} aria-hidden="true" /></button></div></div>
            {!locked && availableUpdate?.available && <div className="backup-reminder" role="status"><ShieldCheck size={13} aria-hidden="true" /><span>{t("Desktop {latest} is available", { latest: availableUpdate.latest })}</span><button onClick={() => switchView("settings")}>{t("Review")}</button></div>}
            {!locked && backupAge?.due && <div className="backup-reminder" role="status"><HardDriveDownload size={13} aria-hidden="true" /><span>{backupAge.days === null ? t("No backup of this vault yet") : t("Last backup {days} days ago, from {where}", { days: backupAge.days, where: backupAge.device ? t("device {device}", { device: backupAge.device }) : t("this computer") })}</span><button onClick={() => switchView("backup")} disabled={previewMode}>{t("Back up")}</button></div>}
            {!locked && held.length > 0 && <div className="conflict-banner held-banner" role="alert"><CircleAlert size={16} aria-hidden="true" /><div><strong>{held.length === 1 ? t("{count} change is held for review", { count: held.length }) : t("{count} changes are held for review", { count: held.length })}</strong><span>{t("Written by a device that is not one of this vault's devices. Not part of your vault until you decide.")}</span></div><button className="conflict-action" onClick={() => setHeldOpen(true)}>{t("Review")}</button></div>}
            {!locked && filter === "Needs attention" && <div className="backup-reminder" role="status" data-testid="breach-reminder"><ShieldCheck size={13} aria-hidden="true" /><span>{breachReport ? (breachReport.checkedLogins === 0 ? t("No login passwords to check") : breachReport.breached.length === 0 ? t("No breached passwords found ({checked} checked)", { checked: breachReport.checkedLogins }) : breachReport.breached.length === 1 ? t("Checked {checked} logins · 1 breached", { checked: breachReport.checkedLogins }) : t("Checked {checked} logins · {count} breached", { checked: breachReport.checkedLogins, count: breachReport.breached.length })) : t("Check against known breaches (opt-in)")}</span><button disabled={breachChecking} onClick={() => setBreachConfirmOpen(true)}>{breachChecking ? t("Checking…") : breachReport ? t("Check again…") : t("Check…")}</button></div>}
            <label className="search-box"><Search size={17} aria-hidden="true" /><input ref={searchRef} aria-label={t("Search vault")} value={query} onChange={(event) => setQuery(event.target.value)} placeholder={t("Search your vault")} /><kbd aria-hidden="true">⌘ K</kbd></label>
            {!locked && allTags.length > 0 && <div className="tag-bar" role="group" aria-label={t("Filter by tag")}>{allTags.map((tag) => {
              const on = selectedTag?.toLowerCase() === tag.toLowerCase();
              return <button key={tag} type="button" className={`tag-chip ${on ? "active" : ""}`} aria-pressed={on} onClick={() => setSelectedTag(on ? null : tag)}>#{tag}</button>;
            })}</div>}
            <div className="entry-list" role="region" aria-label={t("Vault items")}>{visible.map((entry, index) => <button key={entry.id} className={`entry-row ${active?.id === entry.id ? "selected" : ""}`} aria-current={active?.id === entry.id ? "true" : undefined} onClick={() => { setEditor(null); setSelected(entry.id); }} onKeyDown={(event) => onEntryKeyDown(event, index)}><div className={`entry-logo logo-${entry.kind}`} aria-hidden="true">{entry.kind === "secure_note" ? "▤" : entry.title.slice(0, 1)}</div><div className="entry-copy"><strong>{entry.title}</strong><span>{subtitle(entry)}</span></div><div className="entry-meta">{attention.has(entry.id) && <span className="attention" title={attention.get(entry.id)?.join(" ")} aria-label={t("Needs attention")}>!</span>}{entry.favorite && <span className="favorite" aria-label={t("Favorite")}>★</span>}</div></button>)}{visible.length === 0 && <div className="empty-list"><Search size={22} aria-hidden="true" /><strong>{t("No matching items")}</strong><span>{t("Try a different search or filter.")}</span></div>}</div>
          </div>
          <div className="detail-column">{locked && vaultStatus === "missing" && vaultProblem ? <UnreadablePanel problem={vaultProblem} onPutAway={() => void putUnreadableAway()} /> : locked && vaultStatus === "missing" && joining ? <Suspense fallback={PANEL_FALLBACK}><JoinPanel onCancel={() => setJoining(false)} onJoined={() => void joined()} onNotice={setNotice} /></Suspense> : locked && vaultStatus === "missing" && restoring ? <Suspense fallback={PANEL_FALLBACK}><RestorePanel onCancel={() => setRestoring(false)} onRestored={(result) => void restored(result)} onNotice={setNotice} /></Suspense> : locked && vaultStatus === "locked" && resetting ? <Suspense fallback={PANEL_FALLBACK}><ResetPasswordPanel onCancel={() => setResetting(false)} onReset={() => void passwordReset()} onNotice={setNotice} /></Suspense> : locked ? <div className="empty-detail">{fill && <div className="conflict-banner fill-banner" role="alert"><CircleAlert size={16} aria-hidden="true" /><div><strong>{fill.passkey ? t("{origin} asks for a passkey in {browser}", { origin: fill.origin, browser: fill.browser }) : fill.save ? t("{browser} asks to save a login for {origin}", { browser: fill.browser, origin: fill.origin }) : t("{browser} asks to fill {what} into {origin}", { browser: fill.browser, what: fill.card ? t("a card") : fill.identity ? t("an identity") : t("a login"), origin: fill.origin })}</strong><span>{vaultStatus === "missing" ? t("This device has no vault to fill from.") : fill.save ? t("Unlock to save or update this login. Nothing is saved until you confirm.") : t("Unlock to choose {what}. Nothing is sent until you choose.", { what: fill.passkey ? t("how to answer") : fill.card ? t("a card") : fill.identity ? t("an identity") : t("a login") })}</span></div><button className="conflict-action" onClick={() => void denyFill()}>{t("Deny")}</button></div>}{vaultStatus === "missing" ? devices.resetArchive ? devices.resetReason === "left" ? <><CircleAlert size={25} aria-hidden="true" /><h2>{t("This device's copy was put away")}</h2><span>{t("You had it moved to {archive}. Nothing was deleted. Join the new vault with an invitation from the device that started it, or create a new vault here.", { archive: devices.resetArchive })}</span></> : <><CircleAlert size={25} aria-hidden="true" /><h2>{t("This device was removed from its vault")}</h2><span>{t("Your other devices removed it, so its copy was moved to {archive}. Nothing was deleted. Join again with an invitation from one of your other devices, or create a new vault here.", { archive: devices.resetArchive })}</span></> : <><Sparkles size={25} aria-hidden="true" /><h2>{t("Create your encrypted vault")}</h2><span>{t("This device keeps its own vault. Choose a strong local password.")}</span></> : <><LockKeyhole size={25} aria-hidden="true" /><h2>{t("Vault locked")}</h2><span>{sync.pending > 0 ? (sync.pending === 1 ? t("{count} received change is waiting to be verified when you unlock.", { count: sync.pending }) : t("{count} received changes are waiting to be verified when you unlock.", { count: sync.pending })) : t("Unlock in the desktop window to view encrypted records.")}</span></>}<div className="unlock-form"><input aria-label={t("Vault password")} type="password" placeholder={vaultStatus === "missing" ? t("New device password") : t("Vault password")} value={unlockPassword} onChange={(event) => setUnlockPassword(event.target.value)} onKeyDown={(event) => { if (event.key === "Enter") void (vaultStatus === "missing" ? createVault() : unlock()); }} /><button onClick={() => void (vaultStatus === "missing" ? createVault() : unlock())}>{vaultStatus === "missing" ? <><Plus size={15} aria-hidden="true" /> {t("Create")}</> : <><UnlockKeyhole size={15} aria-hidden="true" /> {t("Unlock")}</>}</button></div>{vaultStatus === "locked" && keyfile.enabled && <div className="unlock-keyfile-row" data-testid="unlock-keyfile-row"><div className="unlock-keyfile-meta"><strong>{t("Local key file required")}</strong><span>{keyfile.currentFileName ? t("Key file: {file}", { file: keyfile.currentFileName }) : t("No key file chosen yet")}</span></div><div className="unlock-keyfile-actions"><button type="button" className="secondary" disabled={keyfileWorking} onClick={() => void pickUnlockKeyfile()}>{t("Choose key file…")}</button>{keyfile.currentFileName && <button type="button" className="secondary" disabled={keyfileWorking} onClick={() => void clearUnlockKeyfile()}>{t("Clear")}</button>}</div></div>}{vaultStatus !== "missing" && biometric.available && biometric.enabled && !biometric.blockedByKeyfile && !keyfile.enabled && <button className="biometric-unlock-button" disabled={biometricWorking} onClick={() => void unlockWithBiometrics()}><Fingerprint size={15} aria-hidden="true" /> {biometricWorking ? t("Waiting for {label}…", { label: biometric.label ?? t("biometrics") }) : t("Unlock with {label}", { label: biometric.label ?? t("biometrics") })}</button>}{vaultStatus === "missing" && !previewMode && <button className="link-button" onClick={() => setJoining(true)}>{t("Join a vault from another device instead")}</button>}{vaultStatus === "missing" && !previewMode && <button className="link-button" onClick={() => setRestoring(true)}>{t("Restore from a backup instead")}</button>}{vaultStatus === "locked" && !previewMode && <button className="link-button" onClick={() => setResetting(true)}>{keyfile.enabled ? t("Forgot the password or lost the key file? Use the recovery key") : t("Forgot the password? Use the recovery key")}</button>}{vaultStatus === "missing" && devices.resetArchive && <button className="link-button" onClick={() => switchView("archives")}>{t("Look into the copy that was put away")}</button>}</div> : editor ? <InlineEditorPanel key={editor.mode === "edit" ? editor.detail.id : "create"} eyebrow={editor.mode === "edit" ? t("EDIT ITEM") : t("NEW ITEM")} title={editor.mode === "edit" ? editor.detail.title : t("Create an item")} closeLabel={t("Close")} onClose={() => setEditor(null)}><EntryEditor detail={editor.mode === "edit" ? editor.detail : undefined} generator={generator} onGeneratorChoice={(choice) => void changeGenerator(choice)} onCancel={() => setEditor(null)} onSave={saveEntry} onDelete={editor.mode === "edit" ? deleteEntry : undefined} onNotice={setNotice} /></InlineEditorPanel> : active ? <div className="detail-inner"><div className="detail-head"><div className={`detail-logo logo-${active.kind}`} aria-hidden="true">{active.kind === "secure_note" ? "▤" : active.title.slice(0, 1)}</div><div className="detail-title"><div><h2>{active.title}</h2>{active.url && <span>{active.url}</span>}</div></div></div><div className="detail-actions"><button onClick={() => void openEditor()}><span className="action-icon" aria-hidden="true">✎</span> {t("Edit")}</button>{shown?.hasPassword && <button onClick={() => void copySecret("password")}><Copy size={15} aria-hidden="true" /> {t("Copy password")}</button>}{shown?.hasTotp && <button onClick={() => void copySecret("code")}><Copy size={15} aria-hidden="true" /> {t("Copy one-time code")}</button>}{shown && !active.conflict && (shown.attachments?.length ?? 0) < 16 && <button onClick={() => void attachFile()}><Paperclip size={15} aria-hidden="true" /> {t("Attach file")}</button>}{shown && !active.conflict && !shown.sshKey && (active.kind === "secure_note" || active.kind === "login") && <button onClick={() => setSshKeyModalOpen(true)}><Terminal size={15} aria-hidden="true" /> {t("Add SSH key")}</button>}{vaultSlots.length > 1 && shown && !active.conflict && <button onClick={() => setTransferOpen(true)}><ArrowRightLeft size={15} aria-hidden="true" /> {t("Move / Copy")}</button>}</div><ItemRecord entry={active} detail={shown?.id === active.id ? shown : null} onCopyUsername={() => { void navigator.clipboard?.writeText(active.username ?? ""); setNotice(t("Username copied")); }} onCopy={(what, name, label) => void copySecret(what, name, label)} onRemovePasskey={(rpId, credentialId) => void removePasskey(rpId, credentialId)} onSaveAttachment={(attachment) => void saveAttachment(attachment)} onCopyAttachmentText={(attachment) => void copyAttachmentText(attachment)} onRemoveAttachment={(attachmentId) => void removeAttachment(attachmentId)} onCopySshPublicKey={() => void copySshPublicKey()} onCopySshAllowedSigners={copySshAllowedSigners} onExportSshAllowedSigners={exportSshAllowedSigners} onCopyGitSigningConfig={() => void copyGitSigningConfig()} onRemoveSshKey={() => void removeSshKey()} onSelectTag={(tag) => setSelectedTag((current) => current?.toLowerCase() === tag.toLowerCase() ? null : tag)} />{attention.has(active.id) && <div className="conflict-banner attention-note" role="status"><CircleAlert size={16} aria-hidden="true" /><div><strong>{t("Worth changing this password")}</strong><span>{attention.get(active.id)?.join(" ")}</span></div></div>}<button className="history-note" onClick={() => void openHistory()}><Clock3 size={15} aria-hidden="true" /><div><strong>{t("History")}</strong><span>{t("Every version of this item, which device made it, and what it changed")}</span></div><ChevronRight size={15} aria-hidden="true" /></button>{active.conflict && <div className="conflict-banner" role="alert"><CircleAlert size={16} aria-hidden="true" /><div><strong>{t("Needs your decision")}</strong><span>{t("Two signed revisions changed this item concurrently. Autofill is paused.")}</span></div><button className="conflict-action" onClick={() => void openReview()}>{t("Review versions")}</button></div>}</div> : <div className="empty-detail"><Sparkles size={25} aria-hidden="true" /><h2>{t("Select an item")}</h2><span>{t("Your encrypted record will appear here after selection.")}</span></div>}</div>
        </div>
        )}
        {rowsChanged && !locked ? <div className="recovery-overlay" role="alert"><div className="recovery-card rows-changed-card"><strong>{t("Something in this vault's file was taken out, changed, or set back")}</strong><span>{t("Since this computer last wrote to it, something outside Open Secret Manager removed or changed records in the vault's file, or put an earlier copy of the file in its place: an item, an edit, or a device's keys may be missing. Your other devices send back what they have at the next sync. If this is your only device, restore a backup to get it back. If you did not put back an earlier copy yourself, check this computer for software you do not trust.")}</span><button onClick={() => { setRowsChanged(false); void bridge.confirmRowsChanged().catch(() => {}); }}>{t("I understand")}</button></div></div> : rowsUnchecked && !locked ? <div className="recovery-overlay" role="alert"><div className="recovery-card rows-unchecked-card"><strong>{t("The vault's file could not be checked against an earlier copy")}</strong><span>{t("This computer's keystore did not answer, so this unlock could not tell whether an earlier copy of the vault's file was put in its place. Nothing was found changed. Allow Open Secret Manager in the keystore (the Keychain on macOS, the keyring on Linux) to have it checked again at the next unlock.")}</span><button onClick={() => setRowsUnchecked(false)}>{t("I understand")}</button></div></div> : recoveryKey && !locked && <div className="recovery-overlay" role="region" aria-label={t("Recovery key · store this offline")}><div className="recovery-card"><strong>{t("Recovery key · store this offline")}</strong><code>{recoveryKey}</code><span>{t("It is shown after every unlock until you confirm here that you stored it.")}</span><div className="recovery-card-actions"><button type="button" className="recovery-secondary-btn" onClick={() => void openRecoveryKit()}>{t("Print Emergency Recovery Kit…")}</button><button type="button" onClick={confirmRecoveryKeyStored}>{t("I stored it")}</button></div></div></div>}
        <footer className="footer-bar"><div><Wifi size={14} aria-hidden="true" /><span>{previewMode ? t("Development preview") : t("Local vault")}</span><span className="footer-separator" aria-hidden="true">•</span><span>{previewMode ? t("No native sync session") : syncDetail(sync)}</span></div><button onClick={() => devicesUnavailable ? setNotice(t("Sync is unavailable in the browser preview")) : switchView("devices")}>{t("Devices")} <ChevronRight size={14} aria-hidden="true" /></button></footer>
      </main>
      {generatorOpen && <ModalDialog className="generator-modal" eyebrow={t("TOOLS")} title={t("Password generator")} closeLabel={t("Close")} onClose={() => setGeneratorOpen(false)}>{generator && <Generator choice={generator} onChoice={(choice) => void changeGenerator(choice)} onCopy={(value) => void copyGenerated(value)} />}</ModalDialog>}
      {paletteOpen && !locked && <ModalDialog className="generator-modal palette-modal" eyebrow={t("COMMAND PALETTE")} title={t("Quick search and commands")} closeLabel={t("Close")} onClose={() => setPaletteOpen(false)}><Suspense fallback={PANEL_FALLBACK}><CommandPalettePanel entries={entries} slots={vaultSlots} activeSlotId={activeSlot?.slotId ?? null} unlockedSlotCount={unlockedSlotCount} canCopyPassword={Boolean(shown?.hasPassword)} canCopyTotp={Boolean(shown?.hasTotp)} devicesUnavailable={devicesUnavailable} onClose={() => setPaletteOpen(false)} onSelectEntry={(id) => { switchView(null); setEditor(null); setFilter("All items"); setSelectedTag(null); setSelected(id); }} onSelectSlot={(slotId) => void selectSlot(slotId)} onNewItem={() => { switchView(null); setEditor({ mode: "create" }); }} onCopyPassword={() => void copySecret("password")} onCopyTotp={() => void copySecret("code")} onOpenGenerator={() => setGeneratorOpen(true)} onOpenSettings={() => switchView("settings")} onOpenDevices={() => switchView("devices")} onLock={() => void lock()} onLockAll={() => void lockAll()} onOpenShortcuts={() => setShortcutsOpen(true)} /></Suspense></ModalDialog>}
      {shortcutsOpen && <ModalDialog className="generator-modal" eyebrow={t("SHORTCUTS")} title={t("Keyboard shortcuts")} closeLabel={t("Close")} onClose={() => setShortcutsOpen(false)}><Suspense fallback={PANEL_FALLBACK}><KeyboardShortcutsPanel /></Suspense></ModalDialog>}
      {breachConfirmOpen && !locked && <ModalDialog className="generator-modal" eyebrow={t("BREACH CHECK")} title={t("Check for breached passwords")} closeLabel={t("Close")} onClose={() => { if (!breachChecking) setBreachConfirmOpen(false); }}>
        <div className="device-panel">
          <p className="review-hint">{t("Sends only the first 5 characters of each login password's SHA-1 hash (k-Anonymity with padding) to api.pwnedpasswords.com in randomized order.")}</p>
          <p className="review-hint">{t("Plaintext passwords, full hashes, usernames, and websites never leave this device. Results stay in memory only until the vault locks.")}</p>
          <div className="form-actions">
            <button type="button" className="secondary" disabled={breachChecking} onClick={() => setBreachConfirmOpen(false)}>{t("Cancel")}</button>
            <button type="button" className="generate-button" disabled={breachChecking} onClick={() => void runBreachCheck()}>{breachChecking ? t("Checking…") : t("Check now")}</button>
          </div>
        </div>
      </ModalDialog>}
      {review && <ModalDialog className="generator-modal modal-wide conflict-modal" eyebrow={t("RESOLVE CONFLICT")} title={review.title} closeLabel={t("Close")} onClose={() => setReview(null)}><Suspense fallback={PANEL_FALLBACK}><ConflictReviewPanel diff={review.diff} onKeep={(revision) => void keepVersion(revision)} /></Suspense></ModalDialog>}
      {heldOpen && !locked && held.length > 0 && <ModalDialog className="generator-modal modal-wide" eyebrow={t("HELD FOR REVIEW")} title={t("Changes from outside this vault")} closeLabel={t("Close")} onClose={() => setHeldOpen(false)}><Suspense fallback={PANEL_FALLBACK}><HeldPanel held={held} otherDevices={sync.devices > 0} onDecide={(change, keep) => void decideHeld(change, keep)} /></Suspense></ModalDialog>}
      {history && !locked && <ModalDialog className="generator-modal modal-wide" eyebrow={t("HISTORY")} title={history.title} closeLabel={t("Close")} onClose={() => setHistory(null)}><Suspense fallback={PANEL_FALLBACK}><HistoryPanel versions={history.versions} onRestore={(revision) => void restore(history.id, revision, history.versions.filter((version) => version.current).map((version) => version.revision), t("Version restored"))} /></Suspense></ModalDialog>}
      {addVaultOpen && <ModalDialog className="generator-modal" eyebrow={t("VAULTS")} title={t("Add vault")} closeLabel={t("Close")} onClose={() => setAddVaultOpen(false)}><AddVaultPanel existingCount={vaultSlots.length} onCancel={() => setAddVaultOpen(false)} onCreate={(name, color) => void createSlot(name, color)} /></ModalDialog>}
      {manageSlot && <ModalDialog className="generator-modal" eyebrow={t("VAULTS")} title={t("Manage vault")} closeLabel={t("Close")} onClose={() => setManageSlot(null)}><ManageVaultPanel slot={manageSlot} canRemove={vaultSlots.length > 1} onCancel={() => setManageSlot(null)} onSave={(name, color) => void renameSlot(manageSlot.slotId, name, color)} onLock={() => void lockSingleSlot(manageSlot.slotId)} onRemove={(keepArchive) => void removeSlot(manageSlot.slotId, keepArchive)} /></ModalDialog>}
      {transferOpen && !locked && activeSlot && shown && <ModalDialog className="generator-modal" eyebrow={t("TRANSFER ITEM")} title={t("Copy or move “{title}”", { title: shown.title })} closeLabel={t("Close")} onClose={() => setTransferOpen(false)}><TransferItemPanel sourceSlotId={activeSlot.slotId} slots={vaultSlots} onCancel={() => setTransferOpen(false)} onConfirm={(destSlotId, moveItem) => void transferActiveItem(destSlotId, moveItem)} /></ModalDialog>}
      {sshKeyModalOpen && !locked && shown && <ModalDialog className="generator-modal" eyebrow={t("SSH KEY")} title={t("Add an SSH key")} closeLabel={t("Close")} onClose={closeSshKeyModal}><AddSshKeyPanel onCancel={closeSshKeyModal} onGenerate={(algorithm, comment) => generateSshKey(algorithm, comment)} onImport={(comment) => importSshKey(comment)} onCompletePassphrase={(passphrase) => completeSshKeyImport(passphrase)} onCancelPassphrase={() => void bridge.cancelSshKeyImport().catch(() => {})} /></ModalDialog>}
      {sshSign && <ModalDialog className="generator-modal modal-wide" eyebrow={t("SSH AGENT")} title={sshSign.operationKind === "userauth" ? t("SSH login as {user}", { user: sshSign.operationDetail }) : sshSign.operationKind === "sshsig" && sshSign.operationDetail === "git" ? t("Git commit / tag signature") : sshSign.operationKind === "sshsig" ? t("SSH signature ({namespace})", { namespace: sshSign.operationDetail }) : t("SSH signature request")} closeLabel={t("Close")} onClose={() => void decideSshSign(false)}><SshSignApprovalPanel asked={sshSign} onApprove={(allowForTenMinutes) => void decideSshSign(true, allowForTenMinutes)} onDeny={() => void decideSshSign(false)} /></ModalDialog>}
      {recoveryKit && !locked && <ModalDialog className="generator-modal modal-wide recovery-kit-modal" eyebrow={t("EMERGENCY RECOVERY KIT")} title={t("Print Emergency Recovery Kit")} closeLabel={t("Close")} onClose={() => setRecoveryKit(null)}><Suspense fallback={PANEL_FALLBACK}><RecoveryKitPanel kit={recoveryKit} onClose={() => setRecoveryKit(null)} onConfirmStored={confirmRecoveryKeyStored} /></Suspense></ModalDialog>}
      {fill && (!locked || Boolean(fill.session)) && <ModalDialog className="generator-modal modal-wide" eyebrow={t("ASKED BY {browser}", { browser: fill.browser.toUpperCase() })} title={fill.passkey ? fill.passkey.ceremony === "create" ? t("Save a passkey for {rpId}", { rpId: fill.passkey.rpId }) : t("Sign in to {rpId} with a passkey", { rpId: fill.passkey.rpId }) : fill.save ? t("Save a login for {origin}", { origin: fill.origin }) : fill.signUp && !fill.signUp.hasCurrentPassword && fill.logins.length === 0 ? t("Make a strong password for {origin}", { origin: fill.origin }) : t("Fill {what} into {origin}", { what: fill.card ? t("a card") : fill.identity ? t("an identity") : t("a login"), origin: fill.origin })} titleClassName="fill-origin" ariaLabel={fill.passkey ? t("A passkey") : fill.save ? t("Save a login") : fill.card ? t("Fill a card") : fill.identity ? t("Fill an identity") : t("Fill a login")}>{fill.passkey ? <PasskeyPanel key={`${fill.requestId} ${fill.session}`} asked={fill} passkey={fill.passkey} showVaultBadges={vaultSlots.length > 1 || (fill.unlockedVaults?.length ?? 0) > 1} onSend={sendPasskey} onUseBrowser={() => void useBrowserPasskey()} onDeny={() => void denyFill()} /> : fill.save ? <SavePanel key={`${fill.requestId} ${fill.session}`} asked={fill} showVaultBadges={vaultSlots.length > 1 || (fill.unlockedVaults?.length ?? 0) > 1} onSaveNew={sendSaveNew} onUpdateExisting={sendSaveUpdate} onDeny={() => void denyFill()} /> : fill.card ? <CardFillPanel key={`${fill.requestId} ${fill.session}`} asked={fill} showVaultBadges={vaultSlots.length > 1 || (fill.unlockedVaults?.length ?? 0) > 1} onFill={(card) => void sendCard(card)} onDeny={() => void denyFill()} /> : fill.identity ? <IdentityFillPanel key={`${fill.requestId} ${fill.session}`} asked={fill} showVaultBadges={vaultSlots.length > 1 || (fill.unlockedVaults?.length ?? 0) > 1} onFill={(identity) => void sendIdentity(identity)} onDeny={() => void denyFill()} /> : <FillPanel key={`${fill.requestId} ${fill.session}`} asked={fill} generator={generator} showVaultBadges={vaultSlots.length > 1 || (fill.unlockedVaults?.length ?? 0) > 1} onFill={(login, other) => void sendFill(login, other)} onCreateNew={sendNewLogin} onUpdatePassword={sendUpdatedPassword} onDeny={() => void denyFill()} />}</ModalDialog>}
      {notice && <div className={recoveryKey && !locked ? "toast toast-raised" : "toast"} role="status" aria-live="polite" aria-atomic="true"><ShieldCheck size={15} aria-hidden="true" />{notice}</div>}
    </div>
  );
}

const MIN_GENERATED_PASSWORD_LENGTH = 8;

/** A request from a browser extension, for the owner to decide: which
 * login, if any, goes to the page that asked. Logins stored for exactly
 * the page's origin are offered first; the owner can also explicitly choose
 * another login (same-site or searched) after a mismatch warning, update an
 * existing same-origin login's password on a change-password form, or save a
 * brand-new login with a strong generated password and fill it immediately. */
function FillPanel({
  asked,
  generator,
  showVaultBadges,
  onFill,
  onCreateNew,
  onUpdatePassword,
  onDeny,
}: {
  asked: FillAsked;
  generator: GeneratorChoice | null;
  showVaultBadges: boolean;
  onFill: (login: FillLogin, other: boolean) => void;
  onCreateNew: (draft: { title: string; username: string; password: string; slotId?: string; session?: string }) => Promise<void>;
  onUpdatePassword: (login: FillLogin, password: string) => Promise<void>;
  onDeny: () => void;
}) {
  const { t } = useI18n();
  const otherLogins = asked.otherLogins ?? [];
  const signUp = asked.signUp ?? null;
  const unlockedVaults = asked.unlockedVaults ?? [];
  const maxLength = signUp?.maxLength ?? 0;
  const fieldTooShort = maxLength > 0 && maxLength < MIN_GENERATED_PASSWORD_LENGTH;
  const startCreating = Boolean(signUp && !signUp.hasCurrentPassword && asked.logins.length === 0);
  const candidateKey = (candidate: FillLogin) => `${candidate.slotId ?? "default"}:${candidate.id}`;
  const [chosen, setChosen] = useState<string | null>(asked.logins.length === 1 ? candidateKey(asked.logins[0]) : null);
  const [chosenIsOther, setChosenIsOther] = useState(false);
  const [showOther, setShowOther] = useState(asked.logins.length === 0 && otherLogins.length > 0);
  const [otherQuery, setOtherQuery] = useState("");
  const [creating, setCreating] = useState(startCreating);
  const defaultTitle = (() => { try { return new URL(asked.origin).hostname; } catch { return asked.origin; } })();
  const [newTitle, setNewTitle] = useState(defaultTitle);
  const [newUsername, setNewUsername] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [targetSlotId, setTargetSlotId] = useState(asked.defaultTargetSlotId ?? unlockedVaults[0]?.slotId ?? "");
  const [passwordCapped, setPasswordCapped] = useState(false);
  const [showNewPassword, setShowNewPassword] = useState(startCreating);
  const [showGenOptions, setShowGenOptions] = useState(false);
  const [localGen, setLocalGen] = useState<GeneratorChoice | null>(generator);
  const [left, setLeft] = useState(asked.secondsLeft);
  const [sending, setSending] = useState(false);
  const [cooling, setCooling] = useState(true);
  useEffect(() => {
    if (generator && !localGen) setLocalGen(generator);
  }, [generator, localGen]);
  useEffect(() => {
    setCooling(true);
    const delay = window.setTimeout(() => setCooling(false), 500);
    return () => window.clearTimeout(delay);
  }, [asked.requestId]);
  useEffect(() => {
    const started = Date.now();
    const timer = window.setInterval(() => setLeft(Math.max(0, asked.secondsLeft - Math.floor((Date.now() - started) / 1000))), 1000);
    return () => window.clearInterval(timer);
  }, [asked.secondsLeft]);

  async function generateForCreate(choice: GeneratorChoice | null) {
    const activeChoice = choice ?? localGen ?? generator;
    if (!activeChoice || fieldTooShort) return;
    try {
      const kinds = [activeChoice.lowercase, activeChoice.uppercase, activeChoice.digits, activeChoice.symbols].filter(Boolean).length;
      const cappedChoice: GeneratorChoice = maxLength >= MIN_GENERATED_PASSWORD_LENGTH && activeChoice.length > maxLength
        ? { ...activeChoice, passphrase: false, length: Math.max(maxLength, Math.max(kinds, 1)) }
        : { ...activeChoice, passphrase: false };
      if (activeChoice.passphrase) {
        const phrase = await bridge.generatePassword({ ...activeChoice, passphrase: true });
        if (maxLength < MIN_GENERATED_PASSWORD_LENGTH || phrase.length <= maxLength) {
          setNewPassword(phrase);
          setPasswordCapped(false);
          return;
        }
        const fallback = await bridge.generatePassword(cappedChoice);
        setNewPassword(fallback);
        setPasswordCapped(true);
        return;
      }
      const generated = await bridge.generatePassword(cappedChoice);
      setNewPassword(generated);
      setPasswordCapped(maxLength >= MIN_GENERATED_PASSWORD_LENGTH && cappedChoice.length < activeChoice.length);
    } catch { /* keep current */ }
  }

  useEffect(() => {
    if (startCreating && !newPassword && (localGen ?? generator) && !fieldTooShort) {
      void generateForCreate(localGen ?? generator);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [startCreating, generator, fieldTooShort]);

  async function openCreate() {
    setCreating(true);
    if (!newPassword && (localGen ?? generator) && !fieldTooShort) {
      await generateForCreate(localGen ?? generator);
    }
  }

  function updateLocalGen(patch: Partial<GeneratorChoice>) {
    const base = localGen ?? generator;
    if (!base) return;
    const next = { ...base, ...patch };
    setLocalGen(next);
    void generateForCreate(next);
  }

  const exactLogin = !chosenIsOther ? asked.logins.find((candidate) => candidateKey(candidate) === chosen) ?? null : null;
  const otherLogin = chosenIsOther ? otherLogins.find((candidate) => candidateKey(candidate) === chosen) ?? null : null;
  const selected = exactLogin ?? otherLogin;
  const selectedTargetVault = unlockedVaults.find((v) => v.slotId === targetSlotId) ?? unlockedVaults[0];
  const needle = otherQuery.trim().toLowerCase();
  const filteredOther = otherLogins.filter((candidate) =>
    !needle
    || candidate.title.toLowerCase().includes(needle)
    || candidate.username.toLowerCase().includes(needle)
    || candidate.url.toLowerCase().includes(needle),
  );
  const sameSite = filteredOther.filter((candidate) => candidate.sameSite);
  const differentSite = filteredOther.filter((candidate) => !candidate.sameSite);

  if (creating) {
    const activeGen = localGen ?? generator;
    const updatable = asked.logins.filter((candidate) => !candidate.conflict);
    const canUpdate = Boolean(newPassword && !sending && !cooling);
    const canSave = Boolean(newTitle.trim() && newPassword && !sending && !cooling);
    return <div className="device-panel">
      <p className="review-hint">{signUp ? <>{t("Make a strong password for ")}<strong>{asked.origin}</strong>{t(", save it in your vault, and fill the page's new-password fields. The form is not submitted for you.")}</> : <>{t("Save a new login for ")}<strong>{asked.origin}</strong>{t(" and fill it into this page. The form is not submitted for you.")}</>}</p>
      {fieldTooShort && <div className="conflict-banner"><CircleAlert size={16} /><div><strong>{t("This field takes at most {max} characters", { max: maxLength })}</strong><span>{t("Open Secret Manager will not generate a password shorter than {min} characters because it would be too weak to protect this account.", { min: MIN_GENERATED_PASSWORD_LENGTH })}</span></div></div>}
      <div className="passkey-verify">
        <label className="field-label">{t("Password")}
          <div className="password-row">
            <input aria-label={t("Password")} type={showNewPassword ? "text" : "password"} value={newPassword} autoComplete="off" onChange={(event) => { setNewPassword(event.target.value); setPasswordCapped(false); }} />
            <button type="button" className="secondary" onClick={() => setShowNewPassword((shown) => !shown)}>{showNewPassword ? t("Hide") : t("Show")}</button>
            {activeGen && !fieldTooShort && <button type="button" className="secondary" onClick={() => void generateForCreate(activeGen)}>{t("Generate")}</button>}
          </div>
        </label>
        {passwordCapped && <p className="review-hint">{t("This field takes at most {max} characters, so the password has {length}.", { max: maxLength, length: newPassword.length })}</p>}
        {activeGen && !fieldTooShort && <div className="form-actions" role="group" aria-label={t("New login password mode")}>
          <button type="button" className={activeGen.passphrase ? "secondary" : "generate-button"} aria-pressed={!activeGen.passphrase} onClick={() => updateLocalGen({ passphrase: false })}>{t("Password")}</button>
          <button type="button" className={activeGen.passphrase ? "generate-button" : "secondary"} aria-pressed={activeGen.passphrase} onClick={() => updateLocalGen({ passphrase: true })}>{t("Passphrase")}</button>
          <button type="button" className="secondary" aria-expanded={showGenOptions} onClick={() => setShowGenOptions((open) => !open)}>{showGenOptions ? t("Hide options") : t("Customize generator")}</button>
        </div>}
        {activeGen && !fieldTooShort && showGenOptions && <div className="generator" aria-label={t("Generator options")}>
          {activeGen.passphrase ? <>
            <div className="range-label" aria-hidden="true">{t("Words")} <strong>{activeGen.words}</strong></div>
            <input type="range" aria-label={t("Words")} min="3" max="10" value={activeGen.words} onChange={(event) => updateLocalGen({ words: Number(event.target.value) })} />
            <label>{t("Separator")}
              <select aria-label={t("Separator")} value={activeGen.separator} onChange={(event) => updateLocalGen({ separator: event.target.value })}>
                {([["-", "Hyphen (-)"], [".", "Period (.)"], ["_", "Underscore (_)"], [" ", "Space"], ["", "None"]] as const).map(([sep, label]) => <option key={label} value={sep}>{t(label)}</option>)}
              </select>
            </label>
            <div className="generator-options">
              <label className="check-row"><input type="checkbox" checked={activeGen.capitalize} onChange={(event) => updateLocalGen({ capitalize: event.target.checked })} /> {t("Capitalize")}</label>
              <label className="check-row"><input type="checkbox" checked={activeGen.includeNumber} onChange={(event) => updateLocalGen({ includeNumber: event.target.checked })} /> {t("Include a number")}</label>
            </div>
          </> : <>
            <div className="range-label" aria-hidden="true">{t("Length")} <strong>{activeGen.length}</strong></div>
            <input type="range" aria-label={t("Length")} min="8" max={maxLength >= MIN_GENERATED_PASSWORD_LENGTH ? Math.min(64, maxLength) : 64} value={Math.min(activeGen.length, maxLength >= MIN_GENERATED_PASSWORD_LENGTH ? Math.min(64, maxLength) : 64)} onChange={(event) => updateLocalGen({ length: Number(event.target.value) })} />
            <div className="generator-options">
              {([["uppercase", "A–Z"], ["lowercase", "a–z"], ["digits", "0–9"], ["symbols", "!@#$"]] as const).map(([kind, label]) => {
                const chosenKinds = (["uppercase", "lowercase", "digits", "symbols"] as const).filter((k) => activeGen[k]).length;
                return <label key={kind} className="check-row"><input type="checkbox" checked={activeGen[kind]} disabled={activeGen[kind] && chosenKinds === 1} onChange={(event) => updateLocalGen({ [kind]: event.target.checked })} /> {label}</label>;
              })}
            </div>
            <label className="check-row generator-look-alike"><input type="checkbox" checked={activeGen.avoidLookAlike} onChange={(event) => updateLocalGen({ avoidLookAlike: event.target.checked })} /> {t("Avoid look-alikes")} <code>l I 1 O 0</code></label>
          </>}
        </div>}
        {updatable.length > 0 && <>
          <p className="review-hint">{t("Update an existing login for {origin} (its earlier password stays in History)", { origin: asked.origin })}</p>
          {updatable.map((candidate) => <button key={candidateKey(candidate)} type="button" className="secondary" disabled={!canUpdate} onClick={() => {
            if (!canUpdate) return;
            setSending(true);
            void onUpdatePassword(candidate, newPassword).finally(() => setSending(false));
          }}>{t("Update password of {title}{user} & fill", { title: candidate.title, user: candidate.username ? ` (${candidate.username})` : "" })}{showVaultBadges && candidate.vaultName && <VaultBadge name={candidate.vaultName} color={candidate.vaultColor} />}</button>)}
        </>}
        {unlockedVaults.length > 1 && <label className="field-label">{t("Save to vault")}
          <select aria-label={t("Save to vault")} value={selectedTargetVault?.slotId ?? ""} onChange={(event) => setTargetSlotId(event.target.value)}>
            {unlockedVaults.map((vault) => <option key={vault.slotId} value={vault.slotId}>{vault.name}</option>)}
          </select>
        </label>}
        <label className="field-label">{t("Title")}<input aria-label={t("Title")} type="text" value={newTitle} autoComplete="off" onChange={(event) => setNewTitle(event.target.value)} /></label>
        <label className="field-label">{t("User name")}<input aria-label={t("User name")} type="text" placeholder={t("Optional")} value={newUsername} autoComplete="off" onChange={(event) => setNewUsername(event.target.value)} /></label>
      </div>
      <LockedVaultHint count={asked.lockedVaultCount} />
      <p className="review-hint">{left > 0 ? (left === 1 ? t("The browser waits {count} more second.", { count: left }) : t("The browser waits {count} more seconds.", { count: left })) : t("The browser has stopped waiting.")}</p>
      <div className="form-actions">
        <button className="secondary" disabled={sending} onClick={() => setCreating(false)}>{signUp ? t("Choose a login instead") : t("Back")}</button>
        <button className="secondary" disabled={sending} onClick={onDeny}>{t("Deny")}</button>
        <button className="generate-button" disabled={!canSave} onClick={() => {
          if (!canSave) return;
          setSending(true);
          void onCreateNew({
            title: newTitle.trim(),
            username: newUsername,
            password: newPassword,
            slotId: selectedTargetVault?.slotId,
            session: selectedTargetVault?.session,
          }).finally(() => setSending(false));
        }}>{t("Save & fill")}</button>
      </div>
    </div>;
  }

  const renderOtherRow = (candidate: typeof otherLogins[number]) => {
    const key = candidateKey(candidate);
    return (
      <button
        key={key}
        className={`peer-row fill-choice ${chosenIsOther && chosen === key ? "selected" : ""}`}
        aria-pressed={chosenIsOther && chosen === key}
        onClick={() => { setChosen(key); setChosenIsOther(true); }}
      >
        <div className="entry-logo logo-login">{candidate.title.slice(0, 1)}</div>
        <div>
          <strong>{candidate.title}{showVaultBadges && candidate.vaultName && <VaultBadge name={candidate.vaultName} color={candidate.vaultColor} />}</strong>
          <span>{[candidate.username || t("No user name"), candidate.url || t("No website"), candidate.hasTotp ? t("2FA code") : ""].filter(Boolean).join(" · ")}</span>
        </div>
      </button>
    );
  };

  return <div className="device-panel">
    <p className="review-hint">{signUp?.hasCurrentPassword ? t("This page looks like a password change form. Fill your existing login into the current password field, or make a strong new password below.") : t("You asked for this in the browser. Choose a login, and its user name and password go to that page. The form is not submitted for you.")}</p>
    {signUp && <button type="button" className="generate-button" onClick={() => void openCreate()}>{t("Make a strong password for {origin}", { origin: asked.origin })}</button>}
    {asked.logins.map((candidate) => {
      const key = candidateKey(candidate);
      return <button key={key} className={`peer-row fill-choice ${!chosenIsOther && chosen === key ? "selected" : ""}`} aria-pressed={!chosenIsOther && chosen === key} onClick={() => { setChosen(key); setChosenIsOther(false); }}>
        <div className="entry-logo logo-login">{candidate.title.slice(0, 1)}</div>
        <div><strong>{candidate.title}{showVaultBadges && candidate.vaultName && <VaultBadge name={candidate.vaultName} color={candidate.vaultColor} />}</strong><span>{[candidate.username || t("No user name"), candidate.hasTotp ? t("2FA code") : "", candidate.conflict ? t("has conflicting versions · the one your vault shows is sent") : ""].filter(Boolean).join(" · ")}</span></div>
      </button>;
    })}
    {asked.logins.length === 0 && <div className="conflict-banner"><CircleAlert size={16} /><div><strong>{t("No login is stored for this exact address")}</strong><span>{t("No login is saved for {origin}. You can choose another login below after checking its address, or create a new one for this page.", { origin: asked.origin })}</span></div></div>}
    {asked.notOffered.map((other) => <p key={`${other.slotId ?? "default"} ${other.title} ${other.url}`} className="review-hint">{other.reason === "no_scheme" ? t("“{title}” has the address {url}. Put https:// in front of that address for it to be offered here.", { title: other.title, url: other.url }) : t("“{title}” has the address {url}. That is an http address, and a login is only sent to an https page.", { title: other.title, url: other.url })}</p>)}
    {otherLogins.length > 0 && !showOther && <button type="button" className="link-button" onClick={() => setShowOther(true)}>{t("Choose a login for another address…")}</button>}
    {showOther && otherLogins.length > 0 && <div className="passkey-verify">
      <input aria-label={t("Search other logins")} type="search" placeholder={t("Search other logins…")} value={otherQuery} autoComplete="off" onChange={(event) => setOtherQuery(event.target.value)} />
      {sameSite.length > 0 && <>
        <p className="review-hint">{t("Same site, different address")}</p>
        {sameSite.map(renderOtherRow)}
      </>}
      {differentSite.length > 0 && (needle || sameSite.length === 0 || asked.logins.length === 0) && <>
        <p className="review-hint">{sameSite.length > 0 ? t("Other sites") : t("Other logins in your vault")}</p>
        {differentSite.slice(0, needle ? 50 : 8).map(renderOtherRow)}
        {!needle && differentSite.length > 8 && <p className="review-hint">{t("Type above to search {count} more logins.", { count: differentSite.length - 8 })}</p>}
      </>}
      {filteredOther.length === 0 && <p className="review-hint">{t("No other login matches “{query}”.", { query: otherQuery })}</p>}
    </div>}
    {otherLogin && <div className="conflict-banner"><CircleAlert size={16} /><div><strong>{t("Different address")}</strong><span>{t("“{title}” is saved for {url}, not {origin}. Only fill if you trust this page.", { title: otherLogin.title, url: otherLogin.url || t("no website"), origin: asked.origin })}</span></div></div>}
    {!signUp && <button type="button" className="link-button" onClick={() => void openCreate()}>{t("+ Create a new login for {origin}", { origin: asked.origin })}</button>}
    <LockedVaultHint count={asked.lockedVaultCount} />
    <p className="review-hint">{left > 0 ? (left === 1 ? t("The browser waits {count} more second.", { count: left }) : t("The browser waits {count} more seconds.", { count: left })) : t("The browser has stopped waiting.")}</p>
    <div className="form-actions"><button className="secondary" disabled={sending} onClick={onDeny}>{t("Deny")}</button><button className="generate-button" disabled={!selected || sending || cooling} onClick={() => { if (selected && !cooling) { setSending(true); onFill(selected, chosenIsOther); } }}>{selected ? (chosenIsOther ? t("Fill {title} anyway", { title: selected.title }) : t("Fill {title}", { title: selected.title })) : t("Choose a login")}</button></div>
  </div>;
}

/** A captured browser login (`save_request` v3) waiting to be saved as a new
 * item or to update an existing login for that exact origin. The captured
 * password stays strictly inside Rust memory and never enters the window. */
function SavePanel({
  asked,
  showVaultBadges,
  onSaveNew,
  onUpdateExisting,
  onDeny,
}: {
  asked: FillAsked;
  showVaultBadges: boolean;
  onSaveNew: (draft: { title: string; username: string; slotId?: string; session?: string }) => Promise<void>;
  onUpdateExisting: (login: FillLogin) => Promise<void>;
  onDeny: () => void;
}) {
  const { t } = useI18n();
  const save = asked.save!;
  const unlockedVaults = asked.unlockedVaults ?? [];
  const defaultTitle = (() => { try { return new URL(asked.origin).hostname; } catch { return asked.origin; } })();
  const [title, setTitle] = useState(defaultTitle);
  const [username, setUsername] = useState(save.username);
  const [targetSlotId, setTargetSlotId] = useState(asked.defaultTargetSlotId ?? unlockedVaults[0]?.slotId ?? "");
  const [left, setLeft] = useState(asked.secondsLeft);
  const [sending, setSending] = useState(false);
  const [cooling, setCooling] = useState(true);
  useEffect(() => {
    setCooling(true);
    const delay = window.setTimeout(() => setCooling(false), 500);
    return () => window.clearTimeout(delay);
  }, [asked.requestId]);
  useEffect(() => {
    const started = Date.now();
    const timer = window.setInterval(() => setLeft(Math.max(0, asked.secondsLeft - Math.floor((Date.now() - started) / 1000))), 1000);
    return () => window.clearInterval(timer);
  }, [asked.secondsLeft]);

  const updatable = asked.logins.filter((candidate) => !candidate.conflict);
  const selectedTargetVault = unlockedVaults.find((v) => v.slotId === targetSlotId) ?? unlockedVaults[0];
  const canSave = Boolean(title.trim() && !sending && !cooling);

  return <div className="device-panel">
    <p className="review-hint">{t("Save this login captured on ")}<strong>{asked.origin}</strong>{t(" into your vault, or update an existing login below.")}</p>
    <div className="passkey-verify">
      {unlockedVaults.length > 1 && <label className="field-label">{t("Save to vault")}
        <select aria-label={t("Save to vault")} value={selectedTargetVault?.slotId ?? ""} onChange={(event) => setTargetSlotId(event.target.value)}>
          {unlockedVaults.map((vault) => <option key={vault.slotId} value={vault.slotId}>{vault.name}</option>)}
        </select>
      </label>}
      <label className="field-label">{t("Title")}<input aria-label={t("Title")} type="text" value={title} autoComplete="off" onChange={(event) => setTitle(event.target.value)} /></label>
      <label className="field-label">{t("User name")}<input aria-label={t("User name")} type="text" placeholder={t("Optional")} value={username} autoComplete="off" onChange={(event) => setUsername(event.target.value)} /></label>
      <div className="field-label">
        <span>{t("Captured password")}</span>
        <p className="captured-secret-hint">•••••••• · {t("{count} characters · kept inside the vault process", { count: save.passwordLen })}</p>
      </div>
      {updatable.length > 0 && <>
        <p className="review-hint">{t("Update existing login for {origin} (previous password stays in History)", { origin: asked.origin })}</p>
        {updatable.map((candidate) => <button key={`${candidate.slotId ?? "default"}:${candidate.id}`} type="button" className={candidate.username && candidate.username.toLowerCase() === save.username.trim().toLowerCase() ? "generate-button" : "secondary"} disabled={sending || cooling} onClick={() => {
          if (sending || cooling) return;
          setSending(true);
          void onUpdateExisting(candidate).finally(() => setSending(false));
        }}>{t("Update password of {title}{user}", { title: candidate.title, user: candidate.username ? ` (${candidate.username})` : "" })}{showVaultBadges && candidate.vaultName && <VaultBadge name={candidate.vaultName} color={candidate.vaultColor} />}</button>)}
      </>}
    </div>
    <LockedVaultHint count={asked.lockedVaultCount} />
    <p className="review-hint">{left > 0 ? (left === 1 ? t("The browser waits {count} more second.", { count: left }) : t("The browser waits {count} more seconds.", { count: left })) : t("The browser has stopped waiting.")}</p>
    <div className="form-actions">
      <button className="secondary" disabled={sending} onClick={onDeny}>{t("Deny")}</button>
      <button className="generate-button" disabled={!canSave} onClick={() => {
        if (!canSave) return;
        setSending(true);
        void onSaveNew({
          title: title.trim(),
          username,
          slotId: selectedTargetVault?.slotId,
          session: selectedTargetVault?.session,
        }).finally(() => setSending(false));
      }}>{t("Save as new login")}</button>
    </div>
  </div>;
}

/** How a card form's fields are named to the owner. */
const CARD_FIELD_NAMES: Record<CardFieldName, MessageKey> = {
  number: "the number", cardholder: "the cardholder's name", expiry: "the expiry", expiry_month: "the expiry month", expiry_year: "the expiry year", security_code: "the security code",
};

const IDENTITY_FIELD_NAMES: Record<IdentityFieldName, MessageKey> = {
  full_name: "full name",
  title_prefix: "prefix",
  first_name: "first name",
  middle_name: "middle name",
  last_name: "last name",
  company: "company",
  email: "email",
  phone: "phone",
  address1: "address line 1",
  address2: "address line 2",
  address3: "address line 3",
  city: "city",
  state: "state",
  postal_code: "postal code",
  country: "country",
};

/** "a, b, and c", as a sentence names several things. */
function listed(names: string[]): string {
  if (getActiveLocale() === "ko") return names.join(", ");
  return names.length <= 2 ? names.join(" and ") : `${names.slice(0, -1).join(", ")}, and ${names[names.length - 1]}`;
}

/** A request from a browser extension for a card: where each of its fields would go, and the card the owner chooses. A card belongs to no site, so every card is offered. */
function CardFillPanel({ asked, showVaultBadges, onFill, onDeny }: { asked: FillAsked; showVaultBadges: boolean; onFill: (card: FillCardChoice) => void; onDeny: () => void }) {
  const { locale, t } = useI18n();
  const cards = asked.card?.cards ?? [];
  const cardKey = (candidate: FillCardChoice) => `${candidate.slotId ?? "default"}:${candidate.id}`;
  const [chosen, setChosen] = useState<string | null>(cards.length === 1 ? cardKey(cards[0]) : null);
  const [left, setLeft] = useState(asked.secondsLeft);
  const [sending, setSending] = useState(false);
  const [cooling, setCooling] = useState(true);
  useEffect(() => {
    setCooling(true);
    const delay = window.setTimeout(() => setCooling(false), 500);
    return () => window.clearTimeout(delay);
  }, [asked.requestId]);
  useEffect(() => {
    const started = Date.now();
    const timer = window.setInterval(() => setLeft(Math.max(0, asked.secondsLeft - Math.floor((Date.now() - started) / 1000))), 1000);
    return () => window.clearInterval(timer);
  }, [asked.secondsLeft]);
  const card = cards.find((candidate) => cardKey(candidate) === chosen);

  return <div className="device-panel">
    <p className="review-hint">{t("You asked for this in the browser. A card belongs to no site, so any page can ask for one: choose a card only if this is where you mean to pay. The form is not submitted for you.")}</p>
    {(asked.card?.documents ?? []).map((document) => {
      const joined = listed(document.fields.map((field) => t(CARD_FIELD_NAMES[field])));
      const fields = locale === "en" ? joined.replace(/^./, (first) => first.toUpperCase()) : joined;
      return <p key={`${document.origin} ${document.page}`} className="review-hint card-document">{document.fields.length === 1 ? t("{fields} goes to ", { fields }) : t("{fields} go to ", { fields })}<strong>{document.origin}</strong>{document.page ? t(", the page itself.") : t(", a frame in the page.")}</p>;
    })}
    {cards.map((candidate) => {
      const key = cardKey(candidate);
      return <button key={key} className={`peer-row fill-choice ${chosen === key ? "selected" : ""}`} aria-pressed={chosen === key} onClick={() => setChosen(key)}>
        <div className="entry-logo logo-card">{candidate.title.slice(0, 1)}</div>
        <div><strong>{candidate.title}{showVaultBadges && candidate.vaultName && <VaultBadge name={candidate.vaultName} color={candidate.vaultColor} />}</strong><span>{[candidate.brand || t("Card"), candidate.ending ? `•••• ${candidate.ending}` : ""].filter(Boolean).join(" ")}</span></div>
      </button>;
    })}
    {cards.length === 0 && <div className="conflict-banner"><CircleAlert size={16} /><div><strong>{t("No card is stored")}</strong><span>{t("Add a card in this app first. A card two devices changed at once is filled only once you settle which version to keep.")}</span></div></div>}
    <LockedVaultHint count={asked.lockedVaultCount} />
    <p className="review-hint">{left > 0 ? (left === 1 ? t("The browser waits {count} more second.", { count: left }) : t("The browser waits {count} more seconds.", { count: left })) : t("The browser has stopped waiting.")}</p>
    <div className="form-actions"><button className="secondary" disabled={sending} onClick={onDeny}>{t("Deny")}</button><button className="generate-button" disabled={!card || sending || cooling} onClick={() => { if (card && !cooling) { setSending(true); onFill(card); } }}>{card ? t("Fill {title}", { title: card.title }) : cards.length === 0 ? t("Nothing to fill") : t("Choose a card")}</button></div>
  </div>;
}

/** A request from a browser extension for an identity's non-secret contact and address fields. */
function IdentityFillPanel({ asked, showVaultBadges, onFill, onDeny }: { asked: FillAsked; showVaultBadges: boolean; onFill: (identity: FillIdentityChoice) => void; onDeny: () => void }) {
  const { locale, t } = useI18n();
  const identities = asked.identity?.identities ?? [];
  const fields = asked.identity?.fields ?? [];
  const identityKey = (candidate: FillIdentityChoice) => `${candidate.slotId ?? "default"}:${candidate.id}`;
  const [chosen, setChosen] = useState<string | null>(identities.length === 1 ? identityKey(identities[0]) : null);
  const [left, setLeft] = useState(asked.secondsLeft);
  const [sending, setSending] = useState(false);
  const [cooling, setCooling] = useState(true);
  useEffect(() => {
    setCooling(true);
    const delay = window.setTimeout(() => setCooling(false), 500);
    return () => window.clearTimeout(delay);
  }, [asked.requestId]);
  useEffect(() => {
    const started = Date.now();
    const timer = window.setInterval(() => setLeft(Math.max(0, asked.secondsLeft - Math.floor((Date.now() - started) / 1000))), 1000);
    return () => window.clearInterval(timer);
  }, [asked.secondsLeft]);
  const identity = identities.find((candidate) => identityKey(candidate) === chosen);
  const listedFields = listed(fields.map((field) => t(IDENTITY_FIELD_NAMES[field])));
  const shownFields = locale === "en" ? listedFields.replace(/^./, (first) => first.toUpperCase()) : listedFields;

  return <div className="device-panel">
    <p className="review-hint">{t("You asked for this in the browser. Only contact and address fields are sent; government ID numbers (SSN, passport, license) are never autofilled. The form is not submitted for you.")}</p>
    {fields.length > 0 && <p className="review-hint card-document">{fields.length === 1 ? t("{fields} goes to ", { fields: shownFields }) : t("{fields} go to ", { fields: shownFields })}<strong>{asked.origin}</strong>.</p>}
    {identities.map((candidate) => {
      const key = identityKey(candidate);
      return <button key={key} className={`peer-row fill-choice ${chosen === key ? "selected" : ""}`} aria-pressed={chosen === key} onClick={() => setChosen(key)}>
        <div className="entry-logo logo-identity">{candidate.title.slice(0, 1)}</div>
        <div><strong>{candidate.title}{showVaultBadges && candidate.vaultName && <VaultBadge name={candidate.vaultName} color={candidate.vaultColor} />}</strong><span>{t("Identity")}</span></div>
      </button>;
    })}
    {identities.length === 0 && <div className="conflict-banner"><CircleAlert size={16} /><div><strong>{t("No identity is stored")}</strong><span>{t("Add an identity in this app first. An identity two devices changed at once is filled only once you settle which version to keep.")}</span></div></div>}
    <LockedVaultHint count={asked.lockedVaultCount} />
    <p className="review-hint">{left > 0 ? (left === 1 ? t("The browser waits {count} more second.", { count: left }) : t("The browser waits {count} more seconds.", { count: left })) : t("The browser has stopped waiting.")}</p>
    <div className="form-actions"><button className="secondary" disabled={sending} onClick={onDeny}>{t("Deny")}</button><button className="generate-button" disabled={!identity || sending || cooling} onClick={() => { if (identity && !cooling) { setSending(true); onFill(identity); } }}>{identity ? t("Fill {title}", { title: identity.title }) : identities.length === 0 ? t("Nothing to fill") : t("Choose an identity")}</button></div>
  </div>;
}

/**
 * A page's request for a passkey: for a new one, where it goes; to sign in,
 * which passkey. When the site asks to verify the owner, the owner is
 * verified here each time: by the system's check (Touch ID or the Mac's
 * password) or this device's password. The browser's own passkeys can
 * answer instead.
 */
function PasskeyPanel({ asked, passkey, showVaultBadges, onSend, onUseBrowser, onDeny }: { asked: FillAsked; passkey: PasskeyAsked; showVaultBadges: boolean; onSend: (choice: PasskeyChoice) => Promise<void>; onUseBrowser: () => void; onDeny: () => void }) {
  const { t } = useI18n();
  const creating = passkey.ceremony === "create";
  const unlockedVaults = asked.unlockedVaults ?? [];
  const loginKey = (login: FillLogin) => `${login.slotId ?? "default"}:${login.id}`;
  const passkeyKey = (candidate: PasskeyAsked["passkeys"][number]) => `${candidate.slotId ?? "default"}:${candidate.itemId}:${candidate.credentialId}`;
  const [into, setInto] = useState<string | null>(null);
  const [targetSlotId, setTargetSlotId] = useState(asked.defaultTargetSlotId ?? unlockedVaults[0]?.slotId ?? "");
  const [chosen, setChosen] = useState<string | null>(passkey.passkeys.length === 1 ? passkeyKey(passkey.passkeys[0]) : null);
  const [password, setPassword] = useState("");
  const [left, setLeft] = useState(asked.secondsLeft);
  const [sending, setSending] = useState(false);
  const [cooling, setCooling] = useState(true);
  useEffect(() => {
    setCooling(true);
    const delay = window.setTimeout(() => setCooling(false), 500);
    return () => window.clearTimeout(delay);
  }, [asked.requestId]);
  useEffect(() => {
    const started = Date.now();
    const timer = window.setInterval(() => setLeft(Math.max(0, asked.secondsLeft - Math.floor((Date.now() - started) / 1000))), 1000);
    return () => window.clearInterval(timer);
  }, [asked.secondsLeft]);
  const verifying = passkey.verification !== "discouraged";
  const intoLogin = into ? passkey.logins.find((candidate) => loginKey(candidate) === into) ?? null : null;
  const targetVault = unlockedVaults.find((v) => v.slotId === targetSlotId) ?? unlockedVaults[0];
  const signIn = passkey.passkeys.find((candidate) => passkeyKey(candidate) === chosen);
  const account = (name: string, shown: string) => shown && shown !== name ? `${name} (${shown})` : name || t("No account name");
  const ready = !cooling && (creating || signIn) && (!verifying || password.length > 0 || passkey.ownerCheck);
  const send = () => {
    if (!ready) return;
    setSending(true);
    // A refused choice leaves the panel for the owner to choose again.
    void onSend({
      into: creating ? (intoLogin?.id ?? null) : undefined,
      itemId: signIn?.itemId,
      credentialId: signIn?.credentialId,
      password: verifying && password ? password : undefined,
      ownerCheck: verifying && !password && passkey.ownerCheck,
      slotId: creating ? (intoLogin?.slotId ?? targetVault?.slotId) : signIn?.slotId,
      session: creating ? (intoLogin?.session ?? targetVault?.session) : signIn?.session,
    }).finally(() => setSending(false));
  };

  return <div className="device-panel">
    <p className="review-hint">{creating
      ? <>{t("The page ")}<strong>{asked.origin}</strong>{t(" asks to make a passkey for ")}<strong>{passkey.rpId}</strong>{t(", for the account {account}. It goes into your vault, on all your devices; the page gets only what lets the site check a sign-in.", { account: account(passkey.userName, passkey.userDisplayName) })}</>
      : <>{t("The page ")}<strong>{asked.origin}</strong>{t(" asks you to sign in to ")}<strong>{passkey.rpId}</strong>{t(" with a passkey. Choose one, and only the site's sign-in, signed with it, goes to the page.")}</>}</p>
    {creating ? <>
      {into === null && unlockedVaults.length > 1 && <label className="field-label">{t("Save to vault")}
        <select aria-label={t("Save to vault")} value={targetVault?.slotId ?? ""} onChange={(event) => setTargetSlotId(event.target.value)}>
          {unlockedVaults.map((vault) => <option key={vault.slotId} value={vault.slotId}>{vault.name}</option>)}
        </select>
      </label>}
      <button className={`peer-row fill-choice ${into === null ? "selected" : ""}`} aria-pressed={into === null} onClick={() => setInto(null)}>
        <div className="entry-logo logo-login">+</div>
        <div><strong>{t("A new login for {rpId}", { rpId: passkey.rpId })}</strong><span>{passkey.userName || t("No account name")}</span></div>
      </button>
      {passkey.logins.map((login) => {
        const key = loginKey(login);
        return <button key={key} className={`peer-row fill-choice ${into === key ? "selected" : ""}`} aria-pressed={into === key} onClick={() => setInto(key)}>
          <div className="entry-logo logo-login">{login.title.slice(0, 1)}</div>
          <div><strong>{t("Add to {title}", { title: login.title })}{showVaultBadges && login.vaultName && <VaultBadge name={login.vaultName} color={login.vaultColor} />}</strong><span>{login.username || t("No user name")}</span></div>
        </button>;
      })}
    </> : <>
      {passkey.passkeys.map((candidate) => {
        const key = passkeyKey(candidate);
        return <button key={key} className={`peer-row fill-choice ${chosen === key ? "selected" : ""}`} aria-pressed={chosen === key} onClick={() => setChosen(key)}>
          <div className="entry-logo logo-login">{candidate.title.slice(0, 1)}</div>
          <div><strong>{account(candidate.userName, candidate.userDisplayName)}{showVaultBadges && candidate.vaultName && <VaultBadge name={candidate.vaultName} color={candidate.vaultColor} />}</strong><span>{t("On {title}", { title: candidate.title })}</span></div>
        </button>;
      })}
      {passkey.passkeys.length === 0 && <div className="conflict-banner"><CircleAlert size={16} /><div><strong>{t("No passkey for {rpId} is in your vault", { rpId: passkey.rpId })}</strong><span>{t("Use the browser's own passkeys, or deny.")}</span></div></div>}
    </>}
    {verifying && <div className="passkey-verify">
      <p className="review-hint">{t("The site asks to verify it is you. ")}{passkey.ownerCheck ? (navigator.userAgent.includes("Windows") ? t("Windows Hello checks it when you go on, or type this device's password here instead.") : t("This Mac checks it with Touch ID or its password when you go on, or type this device's password here instead.")) : t("Type this device's password.")}</p>
      <input aria-label={t("This device's password")} type="password" placeholder={t("This device's password")} value={password} autoComplete="off" onChange={(event) => setPassword(event.target.value)} onKeyDown={(event) => { if (event.key === "Enter") send(); }} />
    </div>}
    <LockedVaultHint count={asked.lockedVaultCount} />
    <p className="review-hint">{left > 0 ? (left === 1 ? t("The browser waits {count} more second.", { count: left }) : t("The browser waits {count} more seconds.", { count: left })) : t("The browser has stopped waiting.")}</p>
    <div className="form-actions">
      <button className="secondary" disabled={sending} onClick={onDeny}>{t("Deny")}</button>
      <button className="secondary" disabled={sending} onClick={onUseBrowser}>{t("Use the browser's passkeys")}</button>
      <button className="generate-button" disabled={!ready || sending} onClick={send}>{creating ? t("Save passkey") : signIn ? t("Sign in") : t("Choose a passkey")}</button>
    </div>
  </div>;
}

/** A vault file is on this device that cannot be opened. Nothing can be
 * made over it, so the owner has it put away first. */
/** In place of the whole window when the app could not start on this
 * computer's files: what it found, and nothing to do here but read it. */
export function StartupProblem({ problem }: { problem: string }) {
  const { t } = useI18n();
  return <main className="app-shell">
    <div className="empty-detail startup-problem">
      <CircleAlert size={25} /><h2>{t("Open Secret Manager cannot start on this computer's files")}</h2>
      <span>{problem}</span>
      <span>{t("If a later version of this app wrote them, install that version again. Nothing was changed, and nothing runs until then.")}</span>
    </div>
  </main>;
}

function UnreadablePanel({ problem, onPutAway }: { problem: string; onPutAway: () => void }) {
  const { t } = useI18n();
  return <div className="empty-detail">
    <CircleAlert size={25} /><h2>{t("This device's vault cannot be opened")}</h2>
    <span>{problem}</span>
    <span>{t("If it was written by a newer version of this app, install that version instead. Otherwise put it away: it moves, untouched, to an archive folder on this computer, and nothing is deleted. Then join from another of your devices, restore a backup, or create a new vault.")}</span>
    <div className="form-actions join-actions"><button className="generate-button" onClick={onPutAway}>{t("Put it away")}</button></div>
  </div>;
}

/**
 * What an item holds, as the item's page shows it: its username and website,
 * that it has a password, its other fields by name, and its notes. A secret
 * is copied by the shell and never shown here.
 */
function ItemRecord({ entry, detail, onCopyUsername, onCopy, onRemovePasskey, onSaveAttachment, onCopyAttachmentText, onRemoveAttachment, onCopySshPublicKey, onCopySshAllowedSigners, onExportSshAllowedSigners, onCopyGitSigningConfig, onRemoveSshKey, onSelectTag }: { entry: VaultEntry; detail: EntryDetail | null; onCopyUsername: () => void; onCopy: (what: "password" | "code" | "field", name?: string, label?: string) => void; onRemovePasskey: (rpId: string, credentialId: string) => void; onSaveAttachment: (attachment: AttachmentSummary) => void; onCopyAttachmentText: (attachment: AttachmentSummary) => void; onRemoveAttachment: (attachmentId: string) => void; onCopySshPublicKey: () => void; onCopySshAllowedSigners: (principal: string) => Promise<string | null>; onExportSshAllowedSigners: (principal: string) => Promise<string | null>; onCopyGitSigningConfig: () => void; onRemoveSshKey: () => void; onSelectTag: (tag: string) => void }) {
  const { t } = useI18n();
  const card = detail?.card;
  const identity = detail?.identity;
  const identityName = identity ? [identity.titlePrefix, identity.firstName, identity.middleName, identity.lastName].filter(Boolean).join(" ") : "";
  const identityAddress = identity ? [identity.address1, identity.address2, identity.address3, [identity.city, identity.state, identity.postalCode].filter(Boolean).join(", "), identity.country].filter(Boolean).join(" · ") : "";
  const tags = detail?.tags ?? entry.tags ?? [];
  const fields = [
    ...(card ? [
      card.cardholder ? <RecordField key="cardholder" label={t("Cardholder name")} value={card.cardholder} onCopy={() => onCopy("field", "Cardholder name", t("Cardholder name"))} /> : null,
      card.hasNumber ? <RecordField key="number" label={t("Number")} value={card.numberEnding ? `•••• ${card.numberEnding}` : "••••••••"} masked onCopy={() => onCopy("field", "Number", t("Number"))} /> : null,
      card.expiryMonth || card.expiryYear ? <RecordField key="expiry" label={t("Expires")} value={`${card.expiryMonth || "--"} / ${card.expiryYear || "----"}`} /> : null,
      card.hasSecurityCode ? <RecordField key="code" label={t("Security code")} value="•••" masked onCopy={() => onCopy("field", "Security code", t("Security code"))} /> : null,
      card.brand ? <RecordField key="brand" label={t("Brand")} value={card.brand} /> : null,
    ] : []),
    ...(identity ? [
      identityName ? <RecordField key="id-name" label={t("Name")} value={identityName} onCopy={() => onCopy("field", identity.firstName ? "First name" : "Last name", identity.firstName ? t("First name") : t("Last name"))} /> : null,
      identity.company ? <RecordField key="id-company" label={t("Company")} value={identity.company} onCopy={() => onCopy("field", "Company", t("Company"))} /> : null,
      identity.email ? <RecordField key="id-email" label={t("Email")} value={identity.email} onCopy={() => onCopy("field", "Email", t("Email"))} /> : null,
      identity.phone ? <RecordField key="id-phone" label={t("Phone")} value={identity.phone} onCopy={() => onCopy("field", "Phone", t("Phone"))} /> : null,
      identityAddress ? <RecordField key="id-address" label={t("Address")} value={identityAddress} onCopy={() => onCopy("field", identity.address1 ? "Address line 1" : "Postal code", identity.address1 ? t("Address line 1") : t("Postal code"))} /> : null,
      identity.hasSsn ? <RecordField key="id-ssn" label={t("Social security number")} value="••••••••" masked onCopy={() => onCopy("field", "Social security number", t("Social security number"))} /> : null,
      identity.hasPassportNumber ? <RecordField key="id-passport" label={t("Passport number")} value="••••••••" masked onCopy={() => onCopy("field", "Passport number", t("Passport number"))} /> : null,
      identity.hasLicenseNumber ? <RecordField key="id-license" label={t("License number")} value="••••••••" masked onCopy={() => onCopy("field", "License number", t("License number"))} /> : null,
    ] : []),
    entry.username ? <RecordField key="username" label={t("Username")} value={entry.username} onCopy={onCopyUsername} /> : null,
    detail?.hasPassword ? <RecordField key="password" label={t("Password")} value="••••••••••••" masked onCopy={() => onCopy("password")} /> : null,
    detail?.hasTotp ? <TotpLiveField key={`totp:${detail.id}:${detail.revision}`} itemId={detail.id} revision={detail.revision} onCopy={() => onCopy("code")} /> : null,
    entry.url ? <RecordField key="url" label={t("Website")} value={entry.url} /> : null,
    (detail?.extraUrls ?? entry.extraUrls ?? []).length > 0 ? <div key="extra-urls" className="record-field"><label>{t("Additional websites")}</label><div className="extra-urls-view">{(detail?.extraUrls ?? entry.extraUrls ?? []).map((extraUrl, index) => <span key={`${index}:${extraUrl}`}>{extraUrl}</span>)}</div></div> : null,
    ...(detail?.fields ?? []).map((name) => <RecordField key={`field:${name}`} label={name} value="••••••••" masked onCopy={() => onCopy("field", name, name)} />),
  ].filter(Boolean);
  return <>{fields.length > 0 && <div className="record-card">{fields}</div>}{tags.length > 0 && <div className="record-card record-tags"><div className="record-field"><label>{t("Tags")}</label><div className="tag-list">{tags.map((tag) => <button key={tag} type="button" className="tag-chip" onClick={() => onSelectTag(tag)}>#{tag}</button>)}</div></div></div>}{detail?.passkeys && detail.passkeys.length > 0 && <PasskeyList passkeys={detail.passkeys} onRemove={onRemovePasskey} />}{detail?.sshKey && <SshKeyCard key={`${detail.id}:${detail.sshKey.fingerprint}`} sshKey={detail.sshKey} defaultPrincipal={entry.username || detail.sshKey.comment} onCopyPublicKey={onCopySshPublicKey} onCopyAllowedSigners={onCopySshAllowedSigners} onExportAllowedSigners={onExportSshAllowedSigners} onCopyGitSigningConfig={onCopyGitSigningConfig} onRemove={onRemoveSshKey} />}{detail?.attachments && detail.attachments.length > 0 && <AttachmentList attachments={detail.attachments} onSave={onSaveAttachment} onCopyText={onCopyAttachmentText} onRemove={onRemoveAttachment} />}{detail?.notes && <div className="record-card record-notes"><div className="record-field"><label>{t("Notes")}</label><p>{detail.notes}</p></div></div>}</>;
}

/** Formats a 6- or 8-digit TOTP code into two readable halves. */
function formatTotp(code: string): string {
  const mid = Math.floor(code.length / 2);
  return code.length >= 6 ? `${code.slice(0, mid)} ${code.slice(mid)}` : code;
}

/** Displays the live ephemeral TOTP code and remaining countdown without ever fetching the Base32 secret. */
function TotpLiveField({ itemId, revision, onCopy }: { itemId: string; revision: string; onCopy: () => void }) {
  const { t } = useI18n();
  const [live, setLive] = useState<{ code: string; period: number } | null>(null);
  const [remaining, setRemaining] = useState(0);
  const expiresAtRef = useRef(0);
  const fetchingRef = useRef(false);

  useEffect(() => {
    let active = true;
    fetchingRef.current = false;
    const refresh = () => {
      if (fetchingRef.current) return;
      fetchingRef.current = true;
      void bridge.currentTotp(itemId).then((totp: TotpCode) => {
        fetchingRef.current = false;
        if (!active) return;
        const period = Math.max(1, totp.period);
        const seconds = Math.max(1, totp.remainingSeconds);
        expiresAtRef.current = Date.now() + seconds * 1000;
        setLive({ code: totp.code, period });
        setRemaining(seconds);
      }).catch(() => {
        fetchingRef.current = false;
        if (active) {
          expiresAtRef.current = 0;
          setLive(null);
          setRemaining(0);
        }
      });
    };
    refresh();
    const timer = window.setInterval(() => {
      if (!expiresAtRef.current) return;
      const left = Math.ceil((expiresAtRef.current - Date.now()) / 1000);
      if (left <= 0) {
        refresh();
      } else {
        setRemaining(left);
      }
    }, 500);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [itemId, revision]);

  const ratio = live ? Math.max(0, Math.min(1, remaining / live.period)) : 0;
  return <div className="record-field totp-field">
    <label>{t("One-time code")}</label>
    <div className="totp-row">
      <span className="totp-code" aria-label={t("Current one-time code")}>{live ? formatTotp(live.code) : "••• •••"}</span>
      {live && <span className={`totp-ttl ${remaining <= 5 ? "low" : ""}`} aria-label={t("Seconds remaining")}>{t("{seconds}s", { seconds: remaining })}</span>}
      <button className="field-action" title={t("Copy one-time code")} aria-label={t("Copy one-time code")} onClick={onCopy}><Copy size={14} /></button>
    </div>
    {live && <div className="totp-bar" aria-hidden="true"><div className={`totp-bar-fill ${remaining <= 5 ? "low" : ""}`} style={{ width: `${ratio * 100}%` }} /></div>}
  </div>;
}

/** A login's passkeys, by site and account; each is removed after the owner is told what that does. */
function PasskeyList({ passkeys, onRemove }: { passkeys: PasskeySummary[]; onRemove: (rpId: string, credentialId: string) => void }) {
  const { locale, t } = useI18n();
  const [confirming, setConfirming] = useState<string | null>(null);
  const account = (passkey: PasskeySummary) => passkey.userDisplayName && passkey.userDisplayName !== passkey.userName ? `${passkey.userName} (${passkey.userDisplayName})` : passkey.userName || t("No account name");
  return <div className="record-card passkey-list">{passkeys.map((passkey) => {
    const key = `${passkey.rpId}\0${passkey.credentialId}`;
    return <div key={key} className="record-field">
      <label>{t("Passkey for {rpId}", { rpId: passkey.rpId })}</label>
      <div><span>{account(passkey)}{passkey.createdAt > 0 && <span className="passkey-made">{t(" · made {date}", { date: new Date(passkey.createdAt * 1000).toLocaleDateString(locale === "ko" ? "ko-KR" : undefined, { dateStyle: "medium" }) })}</span>}</span>{confirming !== key && <button className="field-action" title={t("Remove passkey")} aria-label={t("Remove the passkey for {rpId}", { rpId: passkey.rpId })} onClick={() => setConfirming(key)}><Trash2 size={14} /></button>}</div>
      {confirming === key && <div className="delete-confirm"><span>{t("Remove this passkey on all your devices? You will no longer sign in to {rpId} with it. Its key stays in this item's history and in backups.", { rpId: passkey.rpId })}</span><div className="form-actions"><button type="button" className="secondary" onClick={() => setConfirming(null)}>{t("Keep")}</button><button type="button" className="generate-button" onClick={() => { setConfirming(null); onRemove(passkey.rpId, passkey.credentialId); }}>{t("Remove passkey")}</button></div></div>}
    </div>;
  })}</div>;
}

/** Displays non-secret SSH key metadata (public key, fingerprint, algorithm) and Git commit signing setup inside item detail. */
function SshKeyCard({
  sshKey,
  defaultPrincipal,
  onCopyPublicKey,
  onCopyAllowedSigners,
  onExportAllowedSigners,
  onCopyGitSigningConfig,
  onRemove,
}: {
  sshKey: SshKeySummary;
  defaultPrincipal: string;
  onCopyPublicKey: () => void;
  onCopyAllowedSigners: (principal: string) => Promise<string | null>;
  onExportAllowedSigners: (principal: string) => Promise<string | null>;
  onCopyGitSigningConfig: () => void;
  onRemove: () => void;
}) {
  const { t } = useI18n();
  const [confirming, setConfirming] = useState(false);
  const [gitOpen, setGitOpen] = useState(false);
  const [principal, setPrincipal] = useState(() => defaultPrincipal.trim());
  const [principalError, setPrincipalError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function runAllowedSigners(action: "copy" | "export") {
    if (busy) return;
    if (!principal) {
      setPrincipalError(t("Enter a signing identity (such as your Git email) with no spaces or quotes."));
      return;
    }
    setPrincipalError(null);
    setBusy(true);
    try {
      const error = action === "copy"
        ? await onCopyAllowedSigners(principal)
        : await onExportAllowedSigners(principal);
      if (error) setPrincipalError(error);
    } finally {
      setBusy(false);
    }
  }

  return <div className="record-card ssh-key-card" data-testid="ssh-key-card">
    <div className="record-field">
      <label>{t("SSH key")}</label>
      <div className="ssh-key-head">
        <span className="ssh-alg-badge">{sshKey.keyType}</span>
        {!confirming && <div className="attachment-actions">
          <button type="button" className="field-action" title={t("Copy public key")} aria-label={t("Copy public key")} onClick={onCopyPublicKey}><Copy size={14} /></button>
          <button type="button" className="field-action" title={t("Remove SSH key")} aria-label={t("Remove SSH key")} onClick={() => setConfirming(true)}><Trash2 size={14} /></button>
        </div>}
      </div>
    </div>
    <div className="record-field">
      <label>{t("Fingerprint")}</label>
      <div><code className="ssh-mono">{sshKey.fingerprint}</code></div>
    </div>
    <div className="record-field">
      <label>{t("Public key")}</label>
      <div><code className="ssh-mono ssh-pubkey">{sshKey.publicKey}</code></div>
    </div>
    <div className="record-field ssh-git-section">
      <button type="button" className="ssh-git-toggle" aria-expanded={gitOpen} onClick={() => setGitOpen((open) => !open)}>
        <Terminal size={13} aria-hidden="true" /> {t("Git commit signing")}
      </button>
      {gitOpen && <div className="ssh-git-panel" data-testid="ssh-git-panel">
        <label>{t("Git signing identity")}</label>
        <input
          aria-label={t("Git signing identity")}
          type="text"
          autoComplete="off"
          placeholder={t("e.g. alice@example.com")}
          value={principal}
          disabled={busy}
          onChange={(event) => {
            setPrincipal(event.target.value);
            if (principalError) setPrincipalError(null);
          }}
        />
        {principalError && <p className="field-hint" role="alert">{principalError}</p>}
        <div className="ssh-git-actions">
          <button type="button" className="secondary" disabled={busy} onClick={() => void runAllowedSigners("copy")}><Copy size={13} aria-hidden="true" /> {t("Copy allowed_signers")}</button>
          <button type="button" className="secondary" disabled={busy} onClick={() => void runAllowedSigners("export")}><ArrowDownToLine size={13} aria-hidden="true" /> {t("Save allowed_signers…")}</button>
          <button type="button" className="secondary" disabled={busy} onClick={onCopyGitSigningConfig}><Copy size={13} aria-hidden="true" /> {t("Copy Git signing config")}</button>
        </div>
        <p className="review-hint">{t("Exports a single line scoped to namespaces=\"git\" with your public key only. Private keys never leave the vault.")}</p>
      </div>}
    </div>
    {confirming && <div className="delete-confirm"><span>{t("Remove this SSH key on all your devices? You will no longer sign with it from the SSH Agent. Its key stays in this item's history and in backups.")}</span><div className="form-actions"><button type="button" className="secondary" onClick={() => setConfirming(false)}>{t("Keep")}</button><button type="button" className="generate-button" onClick={() => { setConfirming(false); onRemove(); }}>{t("Remove SSH key")}</button></div></div>}
  </div>;
}

/** Modal panel for generating a fresh SSH key or importing an OpenSSH (unencrypted or passphrase-protected) / PKCS#8 key file. */
function AddSshKeyPanel({
  onCancel,
  onGenerate,
  onImport,
  onCompletePassphrase,
  onCancelPassphrase,
}: {
  onCancel: () => void;
  onGenerate: (algorithm: SshKeyAlgorithm, comment: string) => Promise<void>;
  onImport: (comment: string) => Promise<string | null>;
  onCompletePassphrase: (passphrase: string) => Promise<string | null>;
  onCancelPassphrase: () => void;
}) {
  const { t } = useI18n();
  const [algorithm, setAlgorithm] = useState<SshKeyAlgorithm>("ed25519");
  const [comment, setComment] = useState("");
  const [pendingFile, setPendingFile] = useState<string | null>(null);
  const [passphrase, setPassphrase] = useState("");
  const [passphraseError, setPassphraseError] = useState<string | null>(null);
  const [busy, setBusy] = useState<"generate" | "import" | "decrypt" | null>(null);

  async function startImport() {
    setBusy("import");
    try {
      const fileName = await onImport(comment);
      if (fileName) {
        setPendingFile(fileName);
        setPassphrase("");
        setPassphraseError(null);
      }
    } finally {
      setBusy(null);
    }
  }

  async function submitPassphrase() {
    if (!passphrase || busy !== null) return;
    const submitted = passphrase;
    setPassphrase("");
    setPassphraseError(null);
    setBusy("decrypt");
    try {
      const error = await onCompletePassphrase(submitted);
      if (error) setPassphraseError(error);
    } finally {
      setBusy(null);
    }
  }

  if (pendingFile) {
    return <div className="entry-form" data-testid="ssh-passphrase-form">
      <p className="review-hint">{t("Enter the passphrase for {file}. It is sent directly to native code to decrypt the key into this vault and is never stored.", { file: pendingFile })}</p>
      <label>{t("SSH key passphrase")}<input aria-label={t("SSH key passphrase")} type="password" autoComplete="off" autoFocus placeholder={t("Key file passphrase")} value={passphrase} disabled={busy !== null} onChange={(event) => { setPassphrase(event.target.value); if (passphraseError) setPassphraseError(null); }} onKeyDown={(event) => { if (event.key === "Enter" && passphrase) void submitPassphrase(); }} /></label>
      {passphraseError && <p className="field-hint" role="alert">{passphraseError}</p>}
      <div className="form-actions">
        <button type="button" className="secondary" disabled={busy !== null} onClick={() => { setPassphrase(""); setPassphraseError(null); setPendingFile(null); onCancelPassphrase(); }}>{t("Back")}</button>
        <button type="button" className="secondary" disabled={busy !== null} onClick={() => { setPassphrase(""); setPassphraseError(null); onCancel(); }}>{t("Cancel")}</button>
        <button type="button" className="generate-button" disabled={busy !== null || !passphrase} onClick={() => void submitPassphrase()}>{busy === "decrypt" ? t("Decrypting…") : t("Unlock & import")}</button>
      </div>
    </div>;
  }

  return <div className="entry-form">
    <p className="review-hint">{t("Private keys stay encrypted inside this vault and never cross to the interface. Import an OpenSSH private key (unencrypted or passphrase-protected) or generate a fresh key here.")}</p>
    <label>{t("Algorithm")}<select aria-label={t("Algorithm")} value={algorithm} disabled={busy !== null} onChange={(event) => setAlgorithm(event.target.value as SshKeyAlgorithm)}>
      <option value="ed25519">{t("Ed25519 (recommended)")}</option>
      <option value="ecdsa_p256">{t("ECDSA P-256")}</option>
    </select></label>
    <label>{t("Comment (optional)")}<input type="text" placeholder={t("e.g. dev@workstation")} value={comment} disabled={busy !== null} onChange={(event) => setComment(event.target.value)} /></label>
    <div className="form-actions">
      <button type="button" className="secondary" disabled={busy !== null} onClick={onCancel}>{t("Cancel")}</button>
      <button type="button" className="secondary" disabled={busy !== null} onClick={() => void startImport()}>{busy === "import" ? t("Importing…") : t("Import OpenSSH key…")}</button>
      <button type="button" className="generate-button" disabled={busy !== null} onClick={() => { setBusy("generate"); void onGenerate(algorithm, comment).finally(() => setBusy(null)); }}>{busy === "generate" ? t("Generating…") : t("Generate SSH key")}</button>
    </div>
  </div>;
}

/** Approval modal for an incoming local `SSH_AGENTC_SIGN_REQUEST` (ADR-0006). */
function SshSignApprovalPanel({ asked, onApprove, onDeny }: { asked: SshSignAsked; onApprove: (allowForTenMinutes: boolean) => void; onDeny: () => void }) {
  const { t } = useI18n();
  return <div className="device-panel" data-testid="ssh-sign-approval">
    <div className="ssh-sign-meta">
      <VaultBadge name={asked.vaultName} color={asked.vaultColor} />
      <strong>{asked.itemTitle}</strong>
    </div>
    {asked.operationKind === "sshsig" && <>
      <div className="ssh-sign-badges">
        <span className="ssh-alg-badge">{`SSHSIG · ${asked.operationDetail}`}</span>
        {asked.hashAlgorithm && <span className="ssh-alg-badge">{asked.hashAlgorithm}</span>}
      </div>
      <p className="review-hint">{asked.operationDetail === "git" ? t("Git is requesting an SSH commit or tag signature with this key.") : t("A client is requesting an SSHSIG signature in the {namespace} namespace.", { namespace: asked.operationDetail })}</p>
    </>}
    <p className="review-hint"><code className="ssh-mono">{asked.algorithm}</code> · <code className="ssh-mono">{asked.fingerprint}</code>{asked.comment ? ` · ${asked.comment}` : ""}</p>
    {asked.operationKind === "unknown" && <div className="conflict-banner" role="alert"><CircleAlert size={16} aria-hidden="true" /><div><strong>{t("SSH signature request")}</strong><span>{t("The request payload format was not recognized. Approve only if you just started an SSH command.")}</span></div></div>}
    <div className="form-actions">
      <button type="button" className="secondary" onClick={onDeny}>{t("Deny")}</button>
      <button type="button" className="secondary" onClick={() => onApprove(true)}>{t("Approve & allow for 10 min")}</button>
      <button type="button" className="generate-button" onClick={() => onApprove(false)}>{t("Approve once")}</button>
    </div>
  </div>;
}

/** An item's encrypted file attachments; keys and file bytes never enter the window. */
function AttachmentList({ attachments, onSave, onCopyText, onRemove }: { attachments: AttachmentSummary[]; onSave: (attachment: AttachmentSummary) => void; onCopyText: (attachment: AttachmentSummary) => void; onRemove: (attachmentId: string) => void }) {
  const { t } = useI18n();
  const [confirming, setConfirming] = useState<string | null>(null);
  return <div className="record-card attachment-list">
    <div className="record-field">
      <label>{t("Attachments")} ({attachments.length}/16)</label>
    </div>
    {attachments.map((attachment) => <div key={attachment.id} className="record-field">
      <div className="attachment-row">
        <div className="attachment-meta">
          <span className="attachment-name">{attachment.filename}</span>
          <span className="attachment-sub">
            {formatBytes(attachment.plaintextSize)}
            {attachment.mimeType ? ` · ${attachment.mimeType}` : ""}
            {!attachment.availableLocally && !attachment.pruned && <span className="attachment-pending"> · {t("Not on this device yet · sync with a device that holds it")}</span>}
            {attachment.pruned && <span className="attachment-pending"> · {t("Removed from older history")}</span>}
          </span>
        </div>
        {confirming !== attachment.id && <div className="attachment-actions">
          {attachment.availableLocally && attachment.copyableText && <button type="button" className="field-action" title={t("Copy text")} aria-label={t("Copy text of {filename}", { filename: attachment.filename })} onClick={() => onCopyText(attachment)}><Copy size={14} /></button>}
          {attachment.availableLocally && <button type="button" className="field-action" title={t("Save copy")} aria-label={t("Save an unencrypted copy of {filename}", { filename: attachment.filename })} onClick={() => onSave(attachment)}><ArrowDownToLine size={14} /></button>}
          <button type="button" className="field-action" title={t("Remove")} aria-label={t("Remove {filename}", { filename: attachment.filename })} onClick={() => setConfirming(attachment.id)}><Trash2 size={14} /></button>
        </div>}
      </div>
      {confirming === attachment.id && <div className="delete-confirm"><span>{t("Remove {filename} on all your devices? Local storage is reclaimed after removal.", { filename: attachment.filename })}</span><div className="form-actions"><button type="button" className="secondary" onClick={() => setConfirming(null)}>{t("Keep")}</button><button type="button" className="generate-button" onClick={() => { setConfirming(null); onRemove(attachment.id); }}>{t("Remove attachment")}</button></div></div>}
    </div>)}
  </div>;
}

function RecordField({ label, value, masked, onCopy }: { label: string; value: string; masked?: boolean; onCopy?: () => void }) {
  const { locale, t } = useI18n();
  return <div className="record-field"><label>{label}</label><div><span className={masked ? "masked" : ""}>{value}</span>{onCopy && <button className="field-action" title={t("Copy {label}", { label: locale === "en" ? label.toLowerCase() : label })} aria-label={t("Copy {label}", { label })} onClick={onCopy}><Copy size={14} /></button>}</div></div>;
}

const entryKinds: { value: EntryKind; label: MessageKey }[] = [
  { value: "login", label: "Login" },
  { value: "secure_note", label: "Secure note" },
  { value: "identity", label: "Identity" },
  { value: "card", label: "Card" },
];

function EntryEditor({ detail, generator, onGeneratorChoice, onCancel, onSave, onDelete, onNotice }: { detail?: EntryDetail; generator: GeneratorChoice | null; onGeneratorChoice: (choice: GeneratorChoice) => void; onCancel: () => void; onSave: (input: EntryInput) => Promise<void>; onDelete?: () => Promise<void>; onNotice: (message: string) => void }) {
  const { t } = useI18n();
  const [confirmingDelete, setConfirmingDelete] = useState(false);
  const [title, setTitle] = useState(detail?.title ?? "");
  const [kind, setKind] = useState<EntryKind>(detail?.kind ?? "login");
  const [username, setUsername] = useState(detail?.username ?? "");
  const [url, setUrl] = useState(detail?.url ?? "");
  const nextExtraUrlKey = useRef(0);
  const [extraUrls, setExtraUrls] = useState<{ key: string; value: string }[]>(() =>
    (detail?.extraUrls ?? []).map((value, index) => ({ key: `existing-url-${index}`, value })),
  );
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  // The password the generator made, until the owner types over it.
  const [made, setMade] = useState(false);
  const [generatorOpen, setGeneratorOpen] = useState(false);
  /** The owner set the password, which a password still being made then leaves alone. */
  const passwordSet = useRef(false);
  const prefilled = useRef(false);
  const [totpSecret, setTotpSecret] = useState("");
  const [removeTotp, setRemoveTotp] = useState(false);
  const [notes, setNotes] = useState(detail?.notes ?? "");
  const [tagsText, setTagsText] = useState((detail?.tags ?? []).join(", "));
  const [favorite, setFavorite] = useState(detail?.favorite ?? false);
  const nextCustomFieldKey = useRef(0);
  const [customFields, setCustomFields] = useState<{ key: string; name: string; existing: boolean; value: string; showValue: boolean }[]>(() =>
    (detail?.fields ?? []).map((name, index) => ({ key: `existing-${index}-${name}`, name, existing: true, value: "", showValue: false })),
  );
  const [existingAttachments, setExistingAttachments] = useState<AttachmentSummary[]>(() => detail?.attachments ?? []);
  const [removedAttachmentIds, setRemovedAttachmentIds] = useState<string[]>([]);
  const [pendingAttachments, setPendingAttachments] = useState<PendingAttachment[]>([]);
  const [pickingAttachment, setPickingAttachment] = useState(false);
  const pendingRef = useRef<PendingAttachment[]>([]);
  pendingRef.current = pendingAttachments;
  useEffect(() => () => {
    if (pendingRef.current.length > 0) void bridge.clearPendingAttachments().catch(() => {});
  }, []);
  const [saving, setSaving] = useState(false);
  const stored = detail?.card;
  const [cardholder, setCardholder] = useState(stored?.cardholder ?? "");
  const [number, setNumber] = useState("");
  const [showNumber, setShowNumber] = useState(false);
  const [expiryMonth, setExpiryMonth] = useState(stored?.expiryMonth ?? "");
  const [expiryYear, setExpiryYear] = useState(stored?.expiryYear ?? "");
  const [securityCode, setSecurityCode] = useState("");
  const [removeCode, setRemoveCode] = useState(false);
  // Untouched, the brand is the one a new number names, or else the stored one.
  const [brand, setBrand] = useState<string | null>(null);
  const storedId = detail?.identity;
  const [idTitlePrefix, setIdTitlePrefix] = useState(storedId?.titlePrefix ?? "");
  const [idFirstName, setIdFirstName] = useState(storedId?.firstName ?? "");
  const [idMiddleName, setIdMiddleName] = useState(storedId?.middleName ?? "");
  const [idLastName, setIdLastName] = useState(storedId?.lastName ?? "");
  const [idCompany, setIdCompany] = useState(storedId?.company ?? "");
  const [idEmail, setIdEmail] = useState(storedId?.email ?? "");
  const [idPhone, setIdPhone] = useState(storedId?.phone ?? "");
  const [idAddress1, setIdAddress1] = useState(storedId?.address1 ?? "");
  const [idAddress2, setIdAddress2] = useState(storedId?.address2 ?? "");
  const [idAddress3, setIdAddress3] = useState(storedId?.address3 ?? "");
  const [idCity, setIdCity] = useState(storedId?.city ?? "");
  const [idState, setIdState] = useState(storedId?.state ?? "");
  const [idPostalCode, setIdPostalCode] = useState(storedId?.postalCode ?? "");
  const [idCountry, setIdCountry] = useState(storedId?.country ?? "");
  const [idSsn, setIdSsn] = useState("");
  const [removeIdSsn, setRemoveIdSsn] = useState(false);
  const [idPassport, setIdPassport] = useState("");
  const [removeIdPassport, setRemoveIdPassport] = useState(false);
  const [idLicense, setIdLicense] = useState("");
  const [removeIdLicense, setRemoveIdLicense] = useState(false);
  const detected = cardBrand(number);
  const numberSlip = cardDigits(number) !== null && !passesCardCheck(number);

  // A new item opens with a password made for it, shown, unless the owner
  // set one before it came.
  useEffect(() => {
    if (detail || !generator || prefilled.current) return;
    prefilled.current = true;
    void bridge.generatePassword(generator).then((value) => {
      if (passwordSet.current) return;
      setPassword(value); setShowPassword(true); setMade(true);
    }).catch(() => {});
  }, [detail, generator]);
  function setPasswordTo(value: string, generated: boolean) {
    passwordSet.current = true;
    setPassword(value); setMade(generated);
    if (generated) setShowPassword(true);
  }
  async function generate() { if (generator) setPasswordTo(await bridge.generatePassword(generator), true); }
  async function submit(event: React.FormEvent) {
    event.preventDefault();
    if (!title.trim() || saving) return;
    setSaving(true);
    await onSave({
      title: title.trim(), kind, username, url: url.trim(),
      extraUrls: kind === "login" ? extraUrls.map((row) => row.value.trim()).filter(Boolean) : [],
      notes, favorite,
      tags: tagsText.split(",").map((tag) => tag.trim()).filter(Boolean),
      // Blank password/TOTP fields keep the stored value. Only a login
      // editor submits a password now.
      password: password && kind === "login" ? password : undefined,
      totpSecret: kind === "login" ? (removeTotp ? "" : totpSecret.trim() ? totpSecret : undefined) : undefined,
      // Blank number and code keep the stored ones too.
      card: kind === "card" ? {
        cardholder, expiryMonth, expiryYear,
        brand: brand ?? undefined,
        number: number.trim() ? number : undefined,
        securityCode: removeCode ? "" : securityCode.trim() ? securityCode : undefined,
      } : undefined,
      identity: kind === "identity" ? {
        titlePrefix: idTitlePrefix, firstName: idFirstName, middleName: idMiddleName, lastName: idLastName,
        company: idCompany, email: idEmail, phone: idPhone,
        address1: idAddress1, address2: idAddress2, address3: idAddress3,
        city: idCity, state: idState, postalCode: idPostalCode, country: idCountry,
        ssn: removeIdSsn ? "" : idSsn.trim() ? idSsn : undefined,
        passportNumber: removeIdPassport ? "" : idPassport.trim() ? idPassport : undefined,
        licenseNumber: removeIdLicense ? "" : idLicense.trim() ? idLicense : undefined,
      } : undefined,
      customFields: customFields
        .filter((row) => row.existing || row.name.trim() || row.value)
        .map((row) => ({
          name: row.name.trim(),
          value: row.value ? row.value : undefined,
        })),
      pendingAttachments: pendingAttachments.length > 0 ? pendingAttachments.map((row) => row.token) : undefined,
      removeAttachments: removedAttachmentIds.length > 0 ? removedAttachmentIds : undefined,
    });
    setSaving(false);
  }

  function addExtraUrl() {
    if (extraUrls.length >= 20) return;
    nextExtraUrlKey.current += 1;
    setExtraUrls((rows) => [...rows, { key: `new-url-${nextExtraUrlKey.current}`, value: "" }]);
  }

  function updateExtraUrl(key: string, value: string) {
    setExtraUrls((rows) => rows.map((row) => row.key === key ? { ...row, value } : row));
  }

  function removeExtraUrl(key: string) {
    setExtraUrls((rows) => rows.filter((row) => row.key !== key));
  }

  function addCustomField() {
    nextCustomFieldKey.current += 1;
    setCustomFields((rows) => [...rows, { key: `new-${nextCustomFieldKey.current}`, name: "", existing: false, value: "", showValue: false }]);
  }

  function updateCustomField(key: string, patch: Partial<{ name: string; value: string; showValue: boolean }>) {
    setCustomFields((rows) => rows.map((row) => row.key === key ? { ...row, ...patch } : row));
  }

  function removeCustomField(key: string) {
    setCustomFields((rows) => rows.filter((row) => row.key !== key));
  }

  const totalAttachments = existingAttachments.length + pendingAttachments.length;

  async function pickAttachment() {
    if (pickingAttachment || totalAttachments >= 16) return;
    setPickingAttachment(true);
    try {
      const picked = await bridge.pickPendingAttachment();
      if (picked) setPendingAttachments((rows) => [...rows, picked]);
    } catch (error) {
      onNotice(commandMessage(error, t("The file could not be attached")));
    } finally {
      setPickingAttachment(false);
    }
  }

  function removeExistingAttachment(id: string) {
    setExistingAttachments((rows) => rows.filter((row) => row.id !== id));
    setRemovedAttachmentIds((ids) => ids.includes(id) ? ids : [...ids, id]);
  }

  function removePendingAttachment(token: string) {
    setPendingAttachments((rows) => rows.filter((row) => row.token !== token));
    void bridge.discardPendingAttachment(token).catch(() => {});
  }

  return <form className="entry-form" onSubmit={submit}>
    <label>{t("Title")}<input autoFocus value={title} onChange={(event) => setTitle(event.target.value)} placeholder={t("e.g. GitHub")} /></label>
    <label>{t("Type")}<select value={kind} onChange={(event) => setKind(event.target.value as EntryKind)}>{entryKinds.map((option) => <option key={option.value} value={option.value}>{t(option.label)}</option>)}</select></label>
    {kind === "card" && <>
      <label>{t("Cardholder name")}<input value={cardholder} onChange={(event) => setCardholder(event.target.value)} autoComplete="off" /></label>
      <label>{t("Number")}<div className="field-row"><input type={showNumber ? "text" : "password"} inputMode="numeric" value={number} onChange={(event) => setNumber(event.target.value)} placeholder={stored?.hasNumber ? (stored.numberEnding ? t("Unchanged (•••• {ending})", { ending: stored.numberEnding }) : t("Unchanged")) : ""} autoComplete="off" /><button type="button" className="icon-button" title={showNumber ? t("Hide") : t("Show")} aria-label={showNumber ? t("Hide") : t("Show")} onClick={() => setShowNumber(!showNumber)}>{showNumber ? <EyeOff size={15} aria-hidden="true" /> : <Eye size={15} aria-hidden="true" />}</button></div></label>
      {numberSlip && <p className="field-hint" role="alert">{t("This number fails a card number's check: a digit may be mistyped. It is saved as typed.")}</p>}
      <div className="field-pair">
        <label>{t("Expiry month")}<select value={expiryMonth} onChange={(event) => setExpiryMonth(event.target.value)}><option value="">--</option>{Array.from({ length: 12 }, (_, index) => String(index + 1).padStart(2, "0")).map((month) => <option key={month} value={month}>{month}</option>)}{expiryMonth && !/^(0[1-9]|1[0-2])$/.test(expiryMonth) && <option value={expiryMonth}>{expiryMonth}</option>}</select></label>
        <label>{t("Expiry year")}<input value={expiryYear} onChange={(event) => setExpiryYear(event.target.value)} inputMode="numeric" placeholder={t("YYYY")} autoComplete="off" /></label>
      </div>
      <label>{t("Security code")}<input type="password" inputMode="numeric" value={securityCode} disabled={removeCode} onChange={(event) => setSecurityCode(event.target.value)} placeholder={stored?.hasSecurityCode ? t("Unchanged") : ""} autoComplete="off" /></label>
      {stored?.hasSecurityCode && <label className="check-row"><input type="checkbox" checked={removeCode} onChange={(event) => setRemoveCode(event.target.checked)} /> {t("Remove security code")}</label>}
      <label>{t("Brand")}<input value={brand ?? (number.trim() ? detected ?? "" : stored?.brand ?? "")} onChange={(event) => setBrand(event.target.value)} placeholder={t("From the number")} list="card-brands" autoComplete="off" /></label>
      <datalist id="card-brands">{["Visa", "Mastercard", "Amex", "JCB", "UnionPay", "Discover", "Diners Club"].map((name) => <option key={name} value={name} />)}</datalist>
    </>}
    {kind === "identity" && <>
      <div className="field-pair">
        <label>{t("Prefix")}<input value={idTitlePrefix} onChange={(event) => setIdTitlePrefix(event.target.value)} placeholder={t("Mr / Ms / Dr")} autoComplete="off" /></label>
        <label>{t("First name")}<input value={idFirstName} onChange={(event) => setIdFirstName(event.target.value)} autoComplete="off" /></label>
      </div>
      <div className="field-pair">
        <label>{t("Middle name")}<input value={idMiddleName} onChange={(event) => setIdMiddleName(event.target.value)} autoComplete="off" /></label>
        <label>{t("Last name")}<input value={idLastName} onChange={(event) => setIdLastName(event.target.value)} autoComplete="off" /></label>
      </div>
      <label>{t("Company")}<input value={idCompany} onChange={(event) => setIdCompany(event.target.value)} autoComplete="off" /></label>
      <div className="field-pair">
        <label>{t("Email")}<input value={idEmail} onChange={(event) => setIdEmail(event.target.value)} autoComplete="off" /></label>
        <label>{t("Phone")}<input value={idPhone} onChange={(event) => setIdPhone(event.target.value)} autoComplete="off" /></label>
      </div>
      <label>{t("Address line 1")}<input value={idAddress1} onChange={(event) => setIdAddress1(event.target.value)} autoComplete="off" /></label>
      <label>{t("Address line 2")}<input value={idAddress2} onChange={(event) => setIdAddress2(event.target.value)} autoComplete="off" /></label>
      <label>{t("Address line 3")}<input value={idAddress3} onChange={(event) => setIdAddress3(event.target.value)} autoComplete="off" /></label>
      <div className="field-pair">
        <label>{t("City")}<input value={idCity} onChange={(event) => setIdCity(event.target.value)} autoComplete="off" /></label>
        <label>{t("State or province")}<input value={idState} onChange={(event) => setIdState(event.target.value)} autoComplete="off" /></label>
      </div>
      <div className="field-pair">
        <label>{t("Postal code")}<input value={idPostalCode} onChange={(event) => setIdPostalCode(event.target.value)} autoComplete="off" /></label>
        <label>{t("Country")}<input value={idCountry} onChange={(event) => setIdCountry(event.target.value)} autoComplete="off" /></label>
      </div>
      <label>{t("Social security number")}<input type="password" value={idSsn} disabled={removeIdSsn} onChange={(event) => setIdSsn(event.target.value)} placeholder={storedId?.hasSsn ? t("Unchanged") : ""} autoComplete="off" /></label>
      {storedId?.hasSsn && <label className="check-row"><input type="checkbox" checked={removeIdSsn} onChange={(event) => setRemoveIdSsn(event.target.checked)} /> {t("Remove social security number")}</label>}
      <label>{t("Passport number")}<input type="password" value={idPassport} disabled={removeIdPassport} onChange={(event) => setIdPassport(event.target.value)} placeholder={storedId?.hasPassportNumber ? t("Unchanged") : ""} autoComplete="off" /></label>
      {storedId?.hasPassportNumber && <label className="check-row"><input type="checkbox" checked={removeIdPassport} onChange={(event) => setRemoveIdPassport(event.target.checked)} /> {t("Remove passport number")}</label>}
      <label>{t("License number")}<input type="password" value={idLicense} disabled={removeIdLicense} onChange={(event) => setIdLicense(event.target.value)} placeholder={storedId?.hasLicenseNumber ? t("Unchanged") : ""} autoComplete="off" /></label>
      {storedId?.hasLicenseNumber && <label className="check-row"><input type="checkbox" checked={removeIdLicense} onChange={(event) => setRemoveIdLicense(event.target.checked)} /> {t("Remove license number")}</label>}
    </>}
    {kind === "login" && <>
      <label>{t("Username")}<input value={username} onChange={(event) => setUsername(event.target.value)} autoComplete="off" /></label>
      <label>{t("Website")}<input value={url} onChange={(event) => setUrl(event.target.value)} placeholder="https://" autoComplete="off" /></label>
      <div className="custom-fields-section">
        <div className="custom-fields-head">
          <span>{t("Additional websites")}</span>
          <button type="button" className="secondary" disabled={extraUrls.length >= 20} onClick={addExtraUrl}><Plus size={13} /> {t("Add website")}</button>
        </div>
        {extraUrls.length > 0 && <div className="custom-fields-list">{extraUrls.map((row, index) => <div key={row.key} className="field-row">
          <input aria-label={t("Additional website {index}", { index: index + 1 })} value={row.value} onChange={(event) => updateExtraUrl(row.key, event.target.value)} placeholder="https://" autoComplete="off" />
          <button type="button" className="icon-button" aria-label={t("Remove website {index}", { index: index + 1 })} title={t("Remove website")} onClick={() => removeExtraUrl(row.key)}><X size={15} aria-hidden="true" /></button>
        </div>)}</div>}
      </div>
      <label>{t("Password")}<div className="field-row"><input type={showPassword ? "text" : "password"} value={password} onChange={(event) => setPasswordTo(event.target.value, false)} placeholder={detail?.hasPassword ? t("Unchanged") : ""} autoComplete="new-password" /><button type="button" className="icon-button" title={showPassword ? t("Hide") : t("Show")} aria-label={showPassword ? t("Hide") : t("Show")} onClick={() => setShowPassword(!showPassword)}>{showPassword ? <EyeOff size={15} aria-hidden="true" /> : <Eye size={15} aria-hidden="true" />}</button>{password && <button type="button" className="icon-button" title={t("Clear")} aria-label={t("Clear")} onClick={() => setPasswordTo("", false)}><Eraser size={15} aria-hidden="true" /></button>}<button type="button" className="icon-button" title={t("Generate")} aria-label={t("Generate")} onClick={() => void generate()} disabled={!generator}><Sparkles size={15} aria-hidden="true" /></button><button type="button" className="icon-button" title={t("Generator options")} aria-label={t("Generator options")} aria-expanded={generatorOpen} onClick={() => setGeneratorOpen(!generatorOpen)} disabled={!generator}><SlidersHorizontal size={15} aria-hidden="true" /></button></div></label>
      {made && <p className="field-note">{t("Made for this item with the generator's choice. Type over it, or clear it.")}</p>}
      {generatorOpen && generator && <Generator choice={generator} onChoice={onGeneratorChoice} onUse={(value) => { setPasswordTo(value, true); setGeneratorOpen(false); }} />}
      <label>{t("TOTP secret")}<input type="password" value={totpSecret} disabled={removeTotp} onChange={(event) => setTotpSecret(event.target.value)} placeholder={detail?.hasTotp ? t("Unchanged") : t("Base32 secret or otpauth:// URI (optional)")} autoComplete="off" /></label>
      {detail?.hasTotp && <label className="check-row"><input type="checkbox" checked={removeTotp} onChange={(event) => setRemoveTotp(event.target.checked)} /> {t("Remove one-time code")}</label>}
    </>}
    <div className="custom-fields-section">
      <div className="custom-fields-head">
        <span>{t("Custom fields")}</span>
        <button type="button" className="secondary" onClick={addCustomField}><Plus size={13} /> {t("Add field")}</button>
      </div>
      {customFields.length > 0 && <div className="custom-fields-list">{customFields.map((row, index) => <div key={row.key} className="custom-field-row">
        {row.existing
          ? <span className="custom-field-name" title={row.name}>{row.name}</span>
          : <input aria-label={t("Custom field name {index}", { index: index + 1 })} value={row.name} onChange={(event) => updateCustomField(row.key, { name: event.target.value })} placeholder={t("Field name")} autoComplete="off" />}
        <div className="field-row">
          <input aria-label={row.existing ? t("Replace {name}", { name: row.name }) : t("Custom field value {index}", { index: index + 1 })} type={row.showValue ? "text" : "password"} value={row.value} onChange={(event) => updateCustomField(row.key, { value: event.target.value })} placeholder={row.existing ? t("Unchanged") : t("Value")} autoComplete="off" />
          <button type="button" className="icon-button" title={row.showValue ? t("Hide") : t("Show")} aria-label={row.showValue ? t("Hide") : t("Show")} onClick={() => updateCustomField(row.key, { showValue: !row.showValue })}>{row.showValue ? <EyeOff size={15} aria-hidden="true" /> : <Eye size={15} aria-hidden="true" />}</button>
          <button type="button" className="icon-button" aria-label={t("Remove {name}", { name: row.name || t("custom field {index}", { index: index + 1 }) })} title={t("Remove field")} onClick={() => removeCustomField(row.key)}><X size={15} aria-hidden="true" /></button>
        </div>
      </div>)}</div>}
    </div>
    <div className="custom-fields-section editor-attachments-section">
      <div className="custom-fields-head">
        <span>{t("Attachments")}</span>
        <button type="button" className="secondary" onClick={() => void pickAttachment()} disabled={totalAttachments >= 16 || pickingAttachment}><Paperclip size={13} aria-hidden="true" /> {t("Attach file")}</button>
      </div>
      {totalAttachments === 0
        ? <p className="field-note editor-attachments-hint">{t("Up to 10 MiB per file · 16 per item")}</p>
        : <div className="custom-fields-list">{existingAttachments.map((attachment) => <div key={attachment.id} className="editor-attachment-row">
          <div className="editor-attachment-copy">
            <strong title={attachment.filename}>{attachment.filename}</strong>
            <span>{formatBytes(attachment.plaintextSize)}{!attachment.availableLocally && !attachment.pruned ? ` · ${t("Not on this device yet · sync with a device that holds it")}` : attachment.pruned ? ` · ${t("Removed from older history")}` : ""}</span>
          </div>
          <button type="button" className="icon-button" aria-label={t("Remove {filename}", { filename: attachment.filename })} title={t("Remove attachment")} onClick={() => removeExistingAttachment(attachment.id)}><X size={15} aria-hidden="true" /></button>
        </div>)}{pendingAttachments.map((attachment) => <div key={attachment.token} className="editor-attachment-row pending">
          <div className="editor-attachment-copy">
            <strong title={attachment.filename}>{attachment.filename}</strong>
            <span>{formatBytes(attachment.size)} · {t("Attached on save")}</span>
          </div>
          <button type="button" className="icon-button" aria-label={t("Remove {filename}", { filename: attachment.filename })} title={t("Remove attachment")} onClick={() => removePendingAttachment(attachment.token)}><X size={15} aria-hidden="true" /></button>
        </div>)}</div>}
    </div>
    <label>{t("Tags")}<input value={tagsText} onChange={(event) => setTagsText(event.target.value)} placeholder={t("e.g. work, finance")} autoComplete="off" /></label>
    <label>{t("Notes")}<textarea rows={kind === "secure_note" ? 7 : 3} value={notes} onChange={(event) => setNotes(event.target.value)} /></label>
    <label className="check-row"><input type="checkbox" checked={favorite} onChange={(event) => setFavorite(event.target.checked)} /> {t("Favorite")}</label>
    {confirmingDelete
      ? <div className="delete-confirm"><span>{t("Delete this item on all your devices? Its earlier versions stay in the vault's history and in backups.")}</span><div className="form-actions"><button type="button" className="secondary" onClick={() => setConfirmingDelete(false)}>{t("Keep")}</button><button type="button" className="generate-button" onClick={() => void onDelete?.()}>{t("Delete")}</button></div></div>
      : <div className="form-actions">{onDelete && <button type="button" className="secondary" onClick={() => setConfirmingDelete(true)}>{t("Delete…")}</button>}<button type="button" className="secondary" onClick={onCancel}>{t("Cancel")}</button><button type="submit" className="generate-button" disabled={!title.trim() || saving}>{detail ? t("Save changes") : t("Create item")}</button></div>}
  </form>;
}

/**
 * The generator: the owner's choice of length and of characters, kept on
 * this device, and a password made with it, made again at each change. From
 * the sidebar, `onCopy` copies it; in the editor, `onUse` puts it in the
 * password field.
 */
function Generator({ choice, onChoice, onCopy, onUse }: { choice: GeneratorChoice; onChoice: (choice: GeneratorChoice) => void; onCopy?: (value: string) => void; onUse?: (value: string) => void }) {
  const { t } = useI18n();
  const [length, setLength] = useState(choice.length);
  const [words, setWords] = useState(choice.words);
  const [value, setValue] = useState("");
  const shown = { ...choice, length, words };
  async function generate() {
    try { setValue(await bridge.generatePassword(shown)); } catch { setValue(""); }
  }
  useEffect(() => {
    void generate();
  }, [
    choice.passphrase,
    length,
    choice.lowercase,
    choice.uppercase,
    choice.digits,
    choice.symbols,
    choice.avoidLookAlike,
    words,
    choice.separator,
    choice.capitalize,
    choice.includeNumber,
  ]);
  // The sliders are kept once they rest, or the generator closes.
  const latest = useRef({ choice, length, words, onChoice });
  latest.current = { choice, length, words, onChoice };
  useEffect(() => {
    if (length === choice.length && words === choice.words) return;
    // The options as they are when it fires, not as they were when the slider
    // moved: a box unchecked meanwhile would be put back.
    const timer = setTimeout(() => {
      const { choice, length, words, onChoice } = latest.current;
      onChoice({ ...choice, length, words });
    }, 300);
    return () => clearTimeout(timer);
  }, [length, words]);
  useEffect(() => () => {
    const { choice, length, words, onChoice } = latest.current;
    if (length !== choice.length || words !== choice.words) onChoice({ ...choice, length, words });
  }, []);
  const kinds = [["uppercase", "A–Z"], ["lowercase", "a–z"], ["digits", "0–9"], ["symbols", "!@#$"]] as const;
  const chosen = kinds.filter(([kind]) => choice[kind]).length;
  const separators: readonly (readonly [string, MessageKey])[] = [["-", "Hyphen (-)"], [".", "Period (.)"], ["_", "Underscore (_)"], [" ", "Space"], ["", "None"]];
  return <div className="generator">
    <div className="generated-value"><code>{value || t("Generate a fresh password")}</code>{onCopy && <button type="button" title={t("Copy")} aria-label={t("Copy")} disabled={!value} onClick={() => onCopy(value)}><Copy size={16} aria-hidden="true" /></button>}</div>
    <div className="form-actions" role="group" aria-label={t("Generator mode")}>
      <button type="button" className={choice.passphrase ? "secondary" : "generate-button"} aria-pressed={!choice.passphrase} onClick={() => onChoice({ ...shown, passphrase: false })}>{t("Password")}</button>
      <button type="button" className={choice.passphrase ? "generate-button" : "secondary"} aria-pressed={choice.passphrase} onClick={() => onChoice({ ...shown, passphrase: true })}>{t("Passphrase")}</button>
    </div>
    {choice.passphrase ? <>
      <div className="range-label" aria-hidden="true">{t("Words")} <strong>{words}</strong></div>
      <input type="range" aria-label={t("Words")} min="3" max="12" value={words} onChange={(event) => setWords(Number(event.target.value))} />
      <label>{t("Separator")}
        <select aria-label={t("Separator")} value={choice.separator} onChange={(event) => onChoice({ ...shown, separator: event.target.value })}>
          {separators.map(([sep, label]) => <option key={label} value={sep}>{t(label)}</option>)}
        </select>
      </label>
      <div className="generator-options">
        <label className="check-row"><input type="checkbox" checked={choice.capitalize} onChange={(event) => onChoice({ ...shown, capitalize: event.target.checked })} /> {t("Capitalize")}</label>
        <label className="check-row"><input type="checkbox" checked={choice.includeNumber} onChange={(event) => onChoice({ ...shown, includeNumber: event.target.checked })} /> {t("Include a number")}</label>
      </div>
    </> : <>
      <div className="range-label" aria-hidden="true">{t("Length")} <strong>{length}</strong></div>
      <input type="range" aria-label={t("Length")} min="8" max="64" value={length} onChange={(event) => setLength(Number(event.target.value))} />
      {/* The last kind chosen stays: a password needs one. */}
      <div className="generator-options">{kinds.map(([kind, label]) => <label key={kind} className="check-row"><input type="checkbox" checked={choice[kind]} disabled={choice[kind] && chosen === 1} onChange={(event) => onChoice({ ...shown, [kind]: event.target.checked })} /> {label}</label>)}</div>
      <label className="check-row generator-look-alike"><input type="checkbox" checked={choice.avoidLookAlike} onChange={(event) => onChoice({ ...shown, avoidLookAlike: event.target.checked })} /> {t("Avoid look-alikes")} <code>l I 1 O 0</code></label>
    </>}
    <div className="generator-actions"><button type="button" className="generate-button" onClick={() => void generate()}><Sparkles size={16} aria-hidden="true" /> {choice.passphrase ? t("Generate new passphrase") : t("Generate new password")}</button>{onUse && <button type="button" className="generate-button" disabled={!value} onClick={() => onUse(value)}>{t("Use this password")}</button>}</div>
  </div>;
}

function AddVaultPanel({ existingCount, onCancel, onCreate }: { existingCount: number; onCancel: () => void; onCreate: (name: string, color: string) => void }) {
  const { t } = useI18n();
  const [name, setName] = useState("");
  const [color, setColor] = useState<string>(VAULT_COLORS[existingCount % VAULT_COLORS.length]);
  const valid = name.trim().length > 0;
  return (
    <div className="device-panel">
      <p className="review-hint">{t("Each vault has its own encrypted file, master password, recovery key, and device sync group. After adding a slot, create a new vault, join an existing vault from another device, or restore from a backup.")}</p>
      <label className="field-label">
        {t("Vault name")}
        <input aria-label={t("Vault name")} type="text" maxLength={64} placeholder={t("e.g. Work, Finance, Family")} value={name} autoFocus onChange={(event) => setName(event.target.value)} onKeyDown={(event) => { if (event.key === "Enter" && valid) onCreate(name.trim(), color); }} />
      </label>
      <div className="field-label">
        <span>{t("Badge color")}</span>
        <div className="color-palette" role="radiogroup" aria-label={t("Badge color")}>
          {VAULT_COLORS.map((swatch) => (
            <button key={swatch} type="button" role="radio" aria-checked={color === swatch} aria-label={t("Color {color}", { color: swatch })} className={`color-swatch vault-color-${swatch} ${color === swatch ? "selected" : ""}`} onClick={() => setColor(swatch)} />
          ))}
        </div>
      </div>
      <div className="form-actions">
        <button type="button" className="secondary" onClick={onCancel}>{t("Cancel")}</button>
        <button type="button" className="generate-button" disabled={!valid} onClick={() => onCreate(name.trim(), color)}>{t("Create slot")}</button>
      </div>
    </div>
  );
}

function ManageVaultPanel({ slot, canRemove, onCancel, onSave, onLock, onRemove }: {
  slot: VaultSlotSummary;
  canRemove: boolean;
  onCancel: () => void;
  onSave: (name: string, color: string) => void;
  onLock: () => void;
  onRemove: (keepArchive: boolean) => void;
}) {
  const { t } = useI18n();
  const [name, setName] = useState(slot.name);
  const [color, setColor] = useState(slot.badgeColor);
  const [confirmingRemove, setConfirmingRemove] = useState(false);
  const [keepArchive, setKeepArchive] = useState(true);
  const valid = name.trim().length > 0;
  return (
    <div className="device-panel">
      <label className="field-label">
        {t("Vault name")}
        <input aria-label={t("Vault name")} type="text" maxLength={64} value={name} onChange={(event) => setName(event.target.value)} onKeyDown={(event) => { if (event.key === "Enter" && valid) onSave(name.trim(), color); }} />
      </label>
      <div className="field-label">
        <span>{t("Badge color")}</span>
        <div className="color-palette" role="radiogroup" aria-label={t("Badge color")}>
          {VAULT_COLORS.map((swatch) => (
            <button key={swatch} type="button" role="radio" aria-checked={color === swatch} aria-label={t("Color {color}", { color: swatch })} className={`color-swatch vault-color-${swatch} ${color === swatch ? "selected" : ""}`} onClick={() => setColor(swatch)} />
          ))}
        </div>
      </div>
      <div className="form-actions">
        {slot.status === "unlocked" && <button type="button" className="secondary" onClick={onLock}><LockKeyhole size={14} aria-hidden="true" /> {t("Lock this vault")}</button>}
        <button type="button" className="secondary" onClick={onCancel}>{t("Cancel")}</button>
        <button type="button" className="generate-button" disabled={!valid} onClick={() => onSave(name.trim(), color)}>{t("Save changes")}</button>
      </div>
      <div className="vault-danger-zone">
        {!canRemove ? (
          <p className="review-hint">{t("At least one vault must remain on this device.")}</p>
        ) : !confirmingRemove ? (
          <button type="button" className="secondary danger-action" onClick={() => setConfirmingRemove(true)}>{t("Remove vault")}</button>
        ) : (
          <>
            <p className="review-hint"><strong>{t("Remove “{name}” from this device?", { name: slot.name })}</strong></p>
            <label className="check-row"><input type="checkbox" checked={keepArchive} onChange={(event) => setKeepArchive(event.target.checked)} /> {t("Keep an archived copy on this device")}</label>
            <div className="form-actions">
              <button type="button" className="secondary" onClick={() => setConfirmingRemove(false)}>{t("Cancel")}</button>
              <button type="button" className="generate-button danger-action" onClick={() => onRemove(keepArchive)}>{t("Confirm remove vault")}</button>
            </div>
          </>
        )}
      </div>
    </div>
  );
}

function TransferItemPanel({ sourceSlotId, slots, onCancel, onConfirm }: {
  sourceSlotId: string;
  slots: VaultSlotSummary[];
  onCancel: () => void;
  onConfirm: (destSlotId: string, moveItem: boolean) => void;
}) {
  const { t } = useI18n();
  const candidates = slots.filter((slot) => slot.slotId !== sourceSlotId);
  const unlocked = candidates.filter((slot) => slot.status === "unlocked");
  const [moveItem, setMoveItem] = useState(false);
  const [destSlotId, setDestSlotId] = useState(unlocked[0]?.slotId ?? "");
  return (
    <div className="device-panel">
      <p className="review-hint">{t("Secrets and encrypted file attachments are re-encrypted directly inside the native vault process for the destination vault. Plaintext never crosses the UI bridge.")}</p>
      <div className="form-actions" role="group" aria-label={t("TRANSFER ITEM")}>
        <button type="button" className={!moveItem ? "generate-button" : "secondary"} aria-pressed={!moveItem} onClick={() => setMoveItem(false)}>{t("Copy to vault")}</button>
        <button type="button" className={moveItem ? "generate-button" : "secondary"} aria-pressed={moveItem} onClick={() => setMoveItem(true)}>{t("Move to vault")}</button>
      </div>
      <div className="field-label">
        <span>{t("Destination vault")}</span>
        <div className="vault-slot-list">
          {candidates.map((slot) => {
            const ready = slot.status === "unlocked";
            return (
              <button
                key={slot.slotId}
                type="button"
                disabled={!ready}
                className={`peer-row fill-choice ${destSlotId === slot.slotId ? "selected" : ""}`}
                aria-pressed={destSlotId === slot.slotId}
                onClick={() => setDestSlotId(slot.slotId)}
              >
                <span className={`vault-dot vault-color-${slot.badgeColor}`} aria-hidden="true" />
                <div>
                  <strong>{slot.name}</strong>
                  <span>{ready ? `${slot.itemCount ?? 0} ${t("items")}` : t("Locked · unlock to transfer")}</span>
                </div>
              </button>
            );
          })}
        </div>
      </div>
      {unlocked.length === 0 && <p className="review-hint">{t("Unlock another vault first to copy or move this item into it.")}</p>}
      <div className="form-actions">
        <button type="button" className="secondary" onClick={onCancel}>{t("Cancel")}</button>
        <button type="button" className="generate-button" disabled={!destSlotId} onClick={() => onConfirm(destSlotId, moveItem)}>{moveItem ? t("Move item") : t("Copy item")}</button>
      </div>
    </div>
  );
}

export default App;
