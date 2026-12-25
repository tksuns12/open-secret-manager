// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
import { useEffect, useState } from "react";
import { Copy, FolderOpen, HardDriveDownload, Keyboard, ShieldCheck } from "lucide-react";
import { bridge } from "../bridge";
import { useI18n, type LocalePreference } from "../i18n";
import type { ThemePreference } from "../theme";
import { AUTO_LOCK_CHOICES, commandMessage, formatBytes, minutesText } from "../uiHelpers";
import type { AttachmentStorageInfo, AutoBackupSchedule, AutoBackupStatus, BiometricUnlockStatus, BreachCheckResult, DownloadedUpdate, KeyfileStatus, SshAgentStatus, TrayStatus, UpdateCheck } from "../types";

/** Opt-in per-vault automatic local encrypted backup snapshots with rotation (#95). */
function AutoBackupSection({ locked, refreshKey, onNotice }: { locked: boolean; refreshKey: string; onNotice: (text: string) => void }) {
  const { locale, t } = useI18n();
  const [status, setStatus] = useState<AutoBackupStatus | null>(null);
  const [keepInput, setKeepInput] = useState("5");
  const [working, setWorking] = useState(false);

  useEffect(() => {
    if (locked) {
      setStatus(null);
      return;
    }
    let active = true;
    void bridge.autoBackupStatus().then((found) => {
      if (!active) return;
      setStatus(found);
      setKeepInput(String(found.keepCount));
    }).catch(() => {});
    return () => { active = false; };
  }, [locked, refreshKey]);

  async function chooseFolder() {
    if (working) return;
    setWorking(true);
    try {
      const next = await bridge.chooseAutoBackupFolder();
      if (next) {
        setStatus(next);
        setKeepInput(String(next.keepCount));
        onNotice(t("Automatic backup folder selected"));
      }
    } catch (error) {
      onNotice(commandMessage(error, t("Could not select automatic backup folder")));
    } finally {
      setWorking(false);
    }
  }

  async function clearFolder() {
    if (working) return;
    setWorking(true);
    try {
      const next = await bridge.clearAutoBackupFolder();
      setStatus(next);
      setKeepInput(String(next.keepCount));
      onNotice(t("Automatic backup folder cleared"));
    } catch (error) {
      onNotice(commandMessage(error, t("Could not update automatic backup setting")));
    } finally {
      setWorking(false);
    }
  }

  async function saveConfig(enabled: boolean, schedule: AutoBackupSchedule, keepCount: number) {
    if (working) return;
    setWorking(true);
    try {
      const next = await bridge.configureAutoBackup(enabled, schedule, keepCount);
      setStatus(next);
      setKeepInput(String(next.keepCount));
      onNotice(enabled ? t("Automatic local backups updated") : t("Automatic local backups disabled"));
    } catch (error) {
      onNotice(commandMessage(error, t("Could not update automatic backup setting")));
      if (status) setKeepInput(String(status.keepCount));
    } finally {
      setWorking(false);
    }
  }

  async function runNow() {
    if (working) return;
    setWorking(true);
    try {
      const next = await bridge.runAutoBackupNow();
      setStatus(next);
      setKeepInput(String(next.keepCount));
      onNotice(t("Automatic encrypted backup verified and saved"));
    } catch (error) {
      onNotice(commandMessage(error, t("Automatic backup failed · previous backups were kept")));
      void bridge.autoBackupStatus().then(setStatus).catch(() => {});
    } finally {
      setWorking(false);
    }
  }

  const parsedKeep = Number.parseInt(keepInput, 10);
  const validKeep = Number.isInteger(parsedKeep) && parsedKeep >= 1 && parsedKeep <= 50;

  return <>
    <h3 className="settings-heading">{t("Automatic local backups")}</h3>
    {locked ? (
      <p className="review-hint">{t("Unlock the vault to configure automatic local backups.")}</p>
    ) : (
      <div className="storage-card" data-testid="settings-auto-backup">
        <p className="review-hint">{t("Off by default. Saves verified encrypted .osmbackup (v5) snapshots for this vault into a folder you choose and rotates only this vault's managed snapshots.")}</p>
        <div className="form-actions">
          <button type="button" className="secondary" disabled={working} onClick={() => void chooseFolder()}><FolderOpen size={14} aria-hidden="true" /> {status?.hasFolder ? t("Change folder…") : t("Choose folder…")}</button>
          {status?.hasFolder && <button type="button" className="secondary" disabled={working} onClick={() => void clearFolder()}>{t("Clear folder")}</button>}
          {status?.hasFolder && status.recoveryEnabled && <button type="button" className="secondary" disabled={working} onClick={() => void runNow()}><HardDriveDownload size={14} aria-hidden="true" /> {t("Back up now")}</button>}
        </div>
        <p className="review-hint">
          {status?.hasFolder && status.folderLabel
            ? t("Destination folder: {folder}", { folder: status.folderLabel })
            : t("No destination folder selected.")}
        </p>
        {status && !status.recoveryEnabled && (
          <p className="field-hint">{t("Enable recovery on this device before turning on automatic backups.")}</p>
        )}
        <label className="check-row">
          <input
            type="checkbox"
            checked={Boolean(status?.enabled)}
            disabled={working || !status?.hasFolder || !status?.recoveryEnabled}
            onChange={(event) => {
              if (!status) return;
              const keep = validKeep ? parsedKeep : status.keepCount;
              void saveConfig(event.target.checked, status.schedule, keep);
            }}
          /> {t("Enable automatic local backups")}
        </label>
        {status?.hasFolder && <>
          <label>{t("Backup schedule")}
            <select
              aria-label={t("Backup schedule")}
              value={status.schedule}
              disabled={working}
              onChange={(event) => {
                const nextSchedule = event.target.value as AutoBackupSchedule;
                const keep = validKeep ? parsedKeep : status.keepCount;
                void saveConfig(status.enabled, nextSchedule, keep);
              }}
            >
              <option value="on_change">{t("On change (debounced)")}</option>
              <option value="daily">{t("Daily while unlocked")}</option>
              <option value="weekly">{t("Weekly while unlocked")}</option>
            </select>
          </label>
          <label>{t("Snapshots to keep (1–50)")}
            <input
              aria-label={t("Snapshots to keep (1–50)")}
              type="number"
              min={1}
              max={50}
              value={keepInput}
              disabled={working}
              onChange={(event) => setKeepInput(event.target.value)}
              onBlur={() => {
                if (!status) return;
                if (validKeep && parsedKeep !== status.keepCount) {
                  void saveConfig(status.enabled, status.schedule, parsedKeep);
                } else if (!validKeep) {
                  setKeepInput(String(status.keepCount));
                }
              }}
            />
          </label>
          {status.lastSnapshotAt && status.lastSnapshotName ? (
            <p className="review-hint">
              <strong>{t("Last snapshot: {name}", { name: status.lastSnapshotName })}</strong>
              {` · ${new Date(status.lastSnapshotAt * 1000).toLocaleString(locale === "ko" ? "ko-KR" : undefined)}`}
              {` · ${status.snapshotCount === 1 ? t("1 managed snapshot in folder") : t("{count} managed snapshots in folder", { count: status.snapshotCount })}`}
            </p>
          ) : (
            <p className="review-hint">{t("No automatic snapshot saved yet.")}</p>
          )}
        </>}
        {status?.lastError && <p className="field-hint" role="alert">{status.lastError}</p>}
      </div>
    )}
  </>;
}

function SshAgentSection({ locked, refreshKey, onNotice }: { locked: boolean; refreshKey: string; onNotice: (text: string) => void }) {
  const { t } = useI18n();
  const [status, setStatus] = useState<SshAgentStatus | null>(null);
  const [working, setWorking] = useState(false);

  useEffect(() => {
    let active = true;
    void bridge.sshAgentStatus().then((found) => { if (active) setStatus(found); }).catch(() => {});
    return () => { active = false; };
  }, [locked, refreshKey]);

  async function toggle(enabled: boolean) {
    if (working) return;
    setWorking(true);
    try {
      const next = await bridge.setSshAgentEnabled(enabled);
      setStatus(next);
      onNotice(enabled ? t("SSH Agent enabled") : t("SSH Agent disabled"));
    } catch (error) {
      onNotice(commandMessage(error, t("Could not update SSH Agent setting")));
    } finally {
      setWorking(false);
    }
  }

  async function copyConfig() {
    try {
      await bridge.copySshAgentConfig();
      onNotice(t("SSH config snippet copied"));
    } catch (error) {
      onNotice(commandMessage(error, t("Could not copy SSH config snippet")));
    }
  }

  const runningText = !status?.running
    ? t("Stopped")
    : status.unlockedKeyCount === 0
      ? t("Running · no unlocked keys yet")
      : status.unlockedKeyCount === 1
        ? t("Running · 1 unlocked key")
        : t("Running · {count} unlocked keys", { count: status.unlockedKeyCount });

  return <>
    <h3 className="settings-heading">{t("SSH Agent")}</h3>
    <div className="storage-card" data-testid="settings-ssh-agent">
      <label className="check-row"><input type="checkbox" checked={Boolean(status?.enabled)} disabled={locked || working} onChange={(event) => void toggle(event.target.checked)} /> {t("Enable local SSH Agent")}</label>
      <p className="review-hint">{locked ? t("Unlock the vault to change SSH Agent.") : t("Off by default. Serves unlocked SSH keys from all unlocked vaults over an owner-only local socket or named pipe, requiring approval before signing.")}</p>
      {status?.enabled && <>
        <p className="review-hint"><strong>{runningText}</strong></p>
        <pre className="ssh-config-snippet"><code>{status.configSnippet}</code></pre>
        <div className="form-actions"><button type="button" className="secondary" onClick={() => void copyConfig()}><Copy size={14} aria-hidden="true" /> {t("Copy ~/.ssh/config snippet")}</button></div>
      </>}
      {status?.error && <p className="field-hint">{status.error}</p>}
    </div>
  </>;
}

function TrayModeSection({ locked, refreshKey, onNotice }: { locked: boolean; refreshKey: string; onNotice: (text: string) => void }) {
  const { t } = useI18n();
  const [status, setStatus] = useState<TrayStatus | null>(null);
  const [working, setWorking] = useState(false);

  useEffect(() => {
    let active = true;
    void bridge.trayStatus().then((found) => { if (active) setStatus(found); }).catch(() => {});
    return () => { active = false; };
  }, [locked, refreshKey]);

  async function toggle(enabled: boolean) {
    if (working) return;
    setWorking(true);
    try {
      const next = await bridge.setKeepInTray(enabled);
      setStatus(next);
      if (enabled && !next.active) {
        onNotice(t("System tray is unavailable in this desktop session"));
      } else {
        onNotice(next.enabled ? t("System tray mode enabled") : t("System tray mode disabled"));
      }
    } catch (error) {
      onNotice(commandMessage(error, t("Could not update system tray setting")));
    } finally {
      setWorking(false);
    }
  }

  return <>
    <h3 className="settings-heading">{t("System tray & menu bar")}</h3>
    <div className="storage-card" data-testid="settings-tray-mode">
      <label className="check-row"><input type="checkbox" checked={Boolean(status?.enabled)} disabled={locked || working} onChange={(event) => void toggle(event.target.checked)} /> {t("Keep in system tray / menu bar when closing window")}</label>
      <p className="review-hint">{locked ? t("Unlock the vault to change system tray mode.") : t("Off by default. Closing the window hides it to the system tray or menu bar with only Open, Lock all vaults now, and Quit actions (never showing vault names, items, or secrets). Auto-lock and OS sleep/screen-lock timers stay unchanged.")}</p>
      {status?.active && (
        <p className="review-hint"><strong>{t("Active in system tray / menu bar")}</strong></p>
      )}
      {status?.enabled && !status.active && (
        <p className="field-hint">{t("Enabled in settings · unavailable in this desktop session (closing the window will quit normally)")}</p>
      )}
      {status?.error && <p className="field-hint" role="alert">{status.error}</p>}
    </div>
  </>;
}

/** Shows encrypted attachment storage usage and per-file limits for the active vault. */
function AttachmentStorageSection({ locked, refreshKey }: { locked: boolean; refreshKey: string }) {
  const { t } = useI18n();
  const [info, setInfo] = useState<AttachmentStorageInfo | null>(null);

  useEffect(() => {
    if (locked) {
      setInfo(null);
      return;
    }
    let active = true;
    void bridge.attachmentStorageBytes()
      .then((found) => { if (active) setInfo(found); })
      .catch(() => { if (active) setInfo(null); });
    return () => { active = false; };
  }, [locked, refreshKey]);

  const percent = info && info.maxBytes > 0 ? Math.min(100, Math.round((info.usedBytes / info.maxBytes) * 100)) : 0;

  return <>
    <h3 className="settings-heading">{t("Encrypted attachment storage")}</h3>
    {locked ? (
      <p className="review-hint">{t("Unlock the vault to view encrypted attachment storage.")}</p>
    ) : info ? (
      <div className="storage-card" data-testid="settings-attachment-storage">
        <div className="storage-head">
          <strong>{t("{used} of {max} used", { used: formatBytes(info.usedBytes), max: formatBytes(info.maxBytes) })}</strong>
          <span>{t("Up to {maxFile} per file · up to 16 files per item", { maxFile: formatBytes(info.maxFileBytes) })}</span>
        </div>
        <div className="storage-bar" role="progressbar" aria-label={t("Encrypted attachment storage")} aria-valuenow={percent} aria-valuemin={0} aria-valuemax={100}>
          <div className={`storage-bar-fill ${percent >= 85 ? "high" : ""}`} style={{ width: `${percent}%` }} />
        </div>
        <p className="review-hint">{t("Attachments are encrypted inside this vault's local storage with independent per-attachment keys. Removed attachments are reclaimed automatically.")}</p>
      </div>
    ) : null}
  </>;
}

/** Opt-in Touch ID / Face ID / Windows Hello vault unlock on this computer. */
function BiometricUnlockSection({ status, locked, onChange, onNotice }: { status: BiometricUnlockStatus; locked: boolean; onChange: (status: BiometricUnlockStatus) => void; onNotice: (text: string) => void }) {
  const { t } = useI18n();
  const [password, setPassword] = useState("");
  const [working, setWorking] = useState(false);
  const label = status.label ?? t("Biometric");
  const isWindows = status.label === "Windows Hello";

  async function enable() {
    if (!password || working) return;
    setWorking(true);
    try {
      const next = await bridge.enableBiometricUnlock(password);
      setPassword("");
      onChange(next);
      onNotice(t("{label} unlock enabled on this computer", { label }));
    } catch (error) {
      const code = (error as { code?: string } | null)?.code;
      onNotice(code === "invalid_credentials"
        ? t("That is not this device's current password · nothing was changed")
        : commandMessage(error, t("{label} unlock was not enabled", { label })));
    } finally {
      setWorking(false);
    }
  }

  async function disable() {
    if (working) return;
    setWorking(true);
    try {
      const next = await bridge.disableBiometricUnlock();
      onChange(next);
      onNotice(t("{label} unlock disabled", { label }));
    } catch (error) {
      onNotice(commandMessage(error, t("{label} unlock was not disabled", { label })));
    } finally {
      setWorking(false);
    }
  }

  return <>
    <h3 className="settings-heading">{t("{label} unlock", { label })}</h3>
    {locked
      ? <p className="review-hint">{t("Unlock the vault to change {label} unlock.", { label })}</p>
      : status.blockedByKeyfile
        ? <p className="review-hint" data-testid="biometric-blocked-by-keyfile">{t("{label} unlock is disabled while local keyfile two-factor unlock is active on this device. Remove the key file below to use {label} unlock again.", { label })}</p>
        : status.enabled
          ? <>
              <p className="review-hint">{isWindows ? t("{label} unlock is enabled for this vault. Changing this device's password turns it off automatically.", { label }) : t("{label} unlock is enabled for this vault. Changing this device's password or enrolled fingerprints turns it off automatically.", { label })}</p>
              <div className="form-actions"><button className="secondary" disabled={working} onClick={() => void disable()}>{working ? t("Turning off…") : t("Disable {label} unlock", { label })}</button></div>
            </>
          : <>
              <p className="review-hint">{isWindows
                ? t("Keeps this device's password encrypted under a key in Windows Credential Manager (DPAPI) and asks Windows Hello before unlocking. Changing this device's password turns this off. Credential Manager protects at rest against other accounts, not against software already running inside your unlocked Windows session.")
                : t("Keeps this device's password encrypted under a key in the macOS Keychain, bound to your currently enrolled fingerprints. Adding or removing a fingerprint, or changing this device's password, turns this off automatically. Like the network key, Keychain entries protect at rest against other accounts, not against software already allowed by your macOS Keychain.")}</p>
              <label>{t("Confirm device password")}<input aria-label={t("Current device password for biometric unlock")} type="password" placeholder={t("Current device password")} value={password} disabled={working} onChange={(event) => setPassword(event.target.value)} onKeyDown={(event) => { if (event.key === "Enter" && password) void enable(); }} /></label>
              <div className="form-actions"><button className="generate-button" disabled={working || !password} onClick={() => void enable()}>{working ? t("Waiting for {label}…", { label }) : t("Enable {label} unlock", { label })}</button></div>
            </>}
  </>;
}

/** Local keyfile second-factor unlock configuration (ADR-0007 Track A). */
function KeyfileSection({ status, locked, onChange, onNotice }: { status: KeyfileStatus; locked: boolean; onChange: (next: KeyfileStatus) => void; onNotice: (text: string) => void }) {
  const { t } = useI18n();
  const [action, setAction] = useState<"idle" | "rotate" | "remove">("idle");
  const [password, setPassword] = useState("");
  const [working, setWorking] = useState(false);

  useEffect(() => {
    if (locked || !status.enabled) {
      setAction("idle");
      setPassword("");
    }
  }, [locked, status.enabled]);

  async function generateNew() {
    if (working) return;
    setWorking(true);
    try {
      const next = await bridge.generateVaultKeyfile();
      if (next) {
        onChange(next);
        onNotice(t("Key file generated and selected"));
      }
    } catch (error) {
      const code = (error as { code?: string } | null)?.code;
      onNotice(code === "exists"
        ? t("A file of that name is already there · an existing file is never replaced, so choose another name")
        : commandMessage(error, t("Could not generate key file")));
    } finally {
      setWorking(false);
    }
  }

  async function chooseNew() {
    if (working) return;
    setWorking(true);
    try {
      const next = await bridge.chooseNewVaultKeyfile();
      if (next) {
        onChange(next);
        onNotice(t("Key file selected"));
      }
    } catch (error) {
      onNotice(commandMessage(error, t("Could not choose the key file")));
    } finally {
      setWorking(false);
    }
  }

  async function clearNew() {
    try {
      onChange(await bridge.clearNewVaultKeyfile());
    } catch {
      // Ignore cleanup errors.
    }
  }

  async function chooseCurrent() {
    if (working) return;
    setWorking(true);
    try {
      const next = await bridge.chooseVaultKeyfile();
      if (next) onChange(next);
    } catch (error) {
      onNotice(commandMessage(error, t("Could not choose the key file")));
    } finally {
      setWorking(false);
    }
  }

  async function clearCurrent() {
    try {
      onChange(await bridge.clearVaultKeyfile());
    } catch {
      // Ignore cleanup errors.
    }
  }

  async function enable() {
    if (!password || !status.newFileName || working) return;
    setWorking(true);
    try {
      const next = await bridge.enableVaultKeyfile(password);
      setPassword("");
      onChange(next);
      onNotice(t("Local keyfile two-factor unlock enabled · keep a backup copy of the key file"));
    } catch (error) {
      const code = (error as { code?: string } | null)?.code;
      onNotice(code === "invalid_credentials"
        ? t("That is not this device's current password · nothing was changed")
        : commandMessage(error, t("Could not enable keyfile two-factor unlock")));
    } finally {
      setWorking(false);
    }
  }

  async function rotate() {
    if (!password || !status.currentFileName || !status.newFileName || working) return;
    setWorking(true);
    try {
      const next = await bridge.rotateVaultKeyfile(password);
      setPassword("");
      setAction("idle");
      onChange(next);
      onNotice(t("Local keyfile rotated · old key file no longer unlocks this device"));
    } catch (error) {
      const code = (error as { code?: string } | null)?.code;
      onNotice(code === "invalid_credentials"
        ? t("That password or key file is invalid · nothing was changed")
        : commandMessage(error, t("Could not rotate key file")));
    } finally {
      setWorking(false);
    }
  }

  async function remove() {
    if (!password || !status.currentFileName || working) return;
    setWorking(true);
    try {
      const next = await bridge.removeVaultKeyfile(password);
      setPassword("");
      setAction("idle");
      onChange(next);
      onNotice(t("Local keyfile two-factor unlock removed · this device now unlocks with its password"));
    } catch (error) {
      const code = (error as { code?: string } | null)?.code;
      onNotice(code === "invalid_credentials"
        ? t("That password or key file is invalid · nothing was changed")
        : commandMessage(error, t("Could not remove key file")));
    } finally {
      setWorking(false);
    }
  }

  return <>
    <h3 className="settings-heading">{t("Local keyfile two-factor unlock")}</h3>
    {locked ? (
      <p className="review-hint">{t("Unlock the vault to manage local keyfile two-factor unlock.")}</p>
    ) : (
      <div className="storage-card" data-testid="settings-keyfile-2fa">
        <p className="review-hint">{t("Off by default. Requires both this device's password and a local key file (1 B–1 MiB) to unlock this device. Your other devices keep their own unlock settings. Turning this on automatically turns off Touch ID / Windows Hello on this device. Keep your recovery key offline in case the key file is lost.")}</p>
        {!status.enabled ? <>
          <div className="form-actions">
            <button type="button" className="secondary" disabled={working} onClick={() => void generateNew()}>{t("Generate key file…")}</button>
            <button type="button" className="secondary" disabled={working} onClick={() => void chooseNew()}>{t("Choose existing file…")}</button>
            {status.newFileName && <button type="button" className="secondary" disabled={working} onClick={() => void clearNew()}>{t("Clear")}</button>}
          </div>
          <p className="review-hint">
            {status.newFileName
              ? t("Selected key file: {file}", { file: status.newFileName })
              : t("No key file selected yet.")}
          </p>
          <label>{t("Confirm device password")}<input aria-label={t("Device password for keyfile setup")} type="password" placeholder={t("Current device password")} value={password} disabled={working} onChange={(event) => setPassword(event.target.value)} onKeyDown={(event) => { if (event.key === "Enter" && password && status.newFileName) void enable(); }} /></label>
          <div className="form-actions">
            <button type="button" className="generate-button" disabled={working || !password || !status.newFileName} onClick={() => void enable()}>{working ? t("Enabling…") : t("Enable keyfile 2FA")}</button>
          </div>
        </> : <>
          <p className="review-hint"><strong>{t("Enabled on this device · required with your password to unlock")}</strong></p>
          {action === "idle" && (
            <div className="form-actions">
              <button type="button" className="secondary" disabled={working} onClick={() => { setPassword(""); setAction("rotate"); }}>{t("Rotate key file")}</button>
              <button type="button" className="secondary" disabled={working} onClick={() => { setPassword(""); setAction("remove"); }}>{t("Remove key file")}</button>
            </div>
          )}
          {action === "rotate" && <>
            <div className="form-actions">
              <span className="review-hint">{t("Current key file")}: {status.currentFileName ? <code>{status.currentFileName}</code> : "—"}</span>
              <button type="button" className="secondary" disabled={working} onClick={() => void chooseCurrent()}>{t("Choose current key file…")}</button>
              {status.currentFileName && <button type="button" className="secondary" disabled={working} onClick={() => void clearCurrent()}>{t("Clear")}</button>}
            </div>
            <div className="form-actions">
              <span className="review-hint">{t("Replacement key file")}: {status.newFileName ? <code>{status.newFileName}</code> : "—"}</span>
              <button type="button" className="secondary" disabled={working} onClick={() => void generateNew()}>{t("Generate key file…")}</button>
              <button type="button" className="secondary" disabled={working} onClick={() => void chooseNew()}>{t("Choose existing file…")}</button>
              {status.newFileName && <button type="button" className="secondary" disabled={working} onClick={() => void clearNew()}>{t("Clear")}</button>}
            </div>
            <label>{t("Confirm device password")}<input aria-label={t("Device password for keyfile rotation")} type="password" placeholder={t("Current device password")} value={password} disabled={working} onChange={(event) => setPassword(event.target.value)} onKeyDown={(event) => { if (event.key === "Enter" && password && status.currentFileName && status.newFileName) void rotate(); }} /></label>
            <div className="form-actions">
              <button type="button" className="secondary" disabled={working} onClick={() => { setPassword(""); setAction("idle"); }}>{t("Cancel")}</button>
              <button type="button" className="generate-button" disabled={working || !password || !status.currentFileName || !status.newFileName} onClick={() => void rotate()}>{working ? t("Rotating…") : t("Rotate key file")}</button>
            </div>
          </>}
          {action === "remove" && <>
            <div className="form-actions">
              <span className="review-hint">{t("Current key file")}: {status.currentFileName ? <code>{status.currentFileName}</code> : "—"}</span>
              <button type="button" className="secondary" disabled={working} onClick={() => void chooseCurrent()}>{t("Choose current key file…")}</button>
              {status.currentFileName && <button type="button" className="secondary" disabled={working} onClick={() => void clearCurrent()}>{t("Clear")}</button>}
            </div>
            <label>{t("Confirm device password")}<input aria-label={t("Device password to remove key file")} type="password" placeholder={t("Current device password")} value={password} disabled={working} onChange={(event) => setPassword(event.target.value)} onKeyDown={(event) => { if (event.key === "Enter" && password && status.currentFileName) void remove(); }} /></label>
            <div className="form-actions">
              <button type="button" className="secondary" disabled={working} onClick={() => { setPassword(""); setAction("idle"); }}>{t("Cancel")}</button>
              <button type="button" className="generate-button" disabled={working || !password || !status.currentFileName} onClick={() => void remove()}>{working ? t("Removing…") : t("Remove keyfile protection")}</button>
            </div>
          </>}
        </>}
      </div>
    )}
  </>;
}

/** Opt-in 2-of-2 verified update check, download, and installer handoff (ADR-0003). */
function UpdateCheckSection({ checkUpdatesPeriodically, locked, onCheckUpdatesPeriodically, onBeforeVaultLock, onVaultLocked, onUpdateHandoffFailed, onNotice }: { checkUpdatesPeriodically: boolean; locked: boolean; onCheckUpdatesPeriodically: (enabled: boolean) => void; onBeforeVaultLock: () => void; onVaultLocked: () => void; onUpdateHandoffFailed: () => void; onNotice: (text: string) => void }) {
  const { t } = useI18n();
  const [version, setVersion] = useState<string>("");
  const [checking, setChecking] = useState(false);
  const [downloading, setDownloading] = useState(false);
  const [opening, setOpening] = useState(false);
  const [result, setResult] = useState<UpdateCheck | null>(null);
  const [downloaded, setDownloaded] = useState<DownloadedUpdate | null>(null);
  const [showManualOverride, setShowManualOverride] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    void bridge.appVersion().then((found) => { if (active) setVersion(found); }).catch(() => {});
    return () => { active = false; };
  }, []);

  async function check() {
    setChecking(true);
    setProblem(null);
    setDownloaded(null);
    setShowManualOverride(false);
    try {
      setResult(await bridge.checkForUpdates());
    } catch (error) {
      setResult(null);
      setProblem(commandMessage(error, t("Could not check for updates")));
    } finally {
      setChecking(false);
    }
  }

  async function downloadVerified() {
    setDownloading(true);
    setProblem(null);
    try {
      setDownloaded(await bridge.downloadVerifiedUpdate());
    } catch (error) {
      setDownloaded(null);
      setProblem(commandMessage(error, t("Could not download or verify the update")));
    } finally {
      setDownloading(false);
    }
  }

  async function openVerified() {
    setOpening(true);
    setProblem(null);
    onBeforeVaultLock();
    try {
      await bridge.openVerifiedUpdate();
      onVaultLocked();
      onNotice(t("Vault locked and verified installer opened"));
    } catch (error) {
      setProblem(commandMessage(error, t("Could not open the verified installer")));
      onUpdateHandoffFailed();
    } finally {
      setOpening(false);
    }
  }

  async function copyLink(url: string) {
    try {
      await bridge.copyReleaseUrl(url);
      onNotice(t("Release link copied"));
    } catch (error) {
      onNotice(commandMessage(error, t("Could not copy the release link")));
    }
  }

  async function copyCommand(kind: "package_manager" | "staged_install") {
    try {
      await bridge.copyUpdateCommand(kind);
      onNotice(kind === "package_manager" ? t("Upgrade command copied") : t("Install command copied"));
    } catch (error) {
      onNotice(commandMessage(error, kind === "package_manager" ? t("Could not copy the upgrade command") : t("Could not copy the install command")));
    }
  }

  const isManagedByPackageManager = Boolean(result?.packageManagerCommand);
  const allowDirectDownload = Boolean(result?.available && result.verified2of2 && result.installSource !== "flatpak");
  const handoffLabel = downloaded
    ? (downloaded.handoffKind === "reveal_deb"
        ? t("Lock vault & reveal .deb")
        : downloaded.handoffKind === "reveal_appimage"
          ? t("Lock vault & reveal AppImage")
          : t("Lock vault & open installer"))
    : "";

  return <>
    <h3 className="settings-heading">{version ? t("Updates · version {version}", { version }) : t("Updates")}</h3>
    <p className="review-hint">{t("This app never checks for updates on its own. Checking asks GitHub once for the latest desktop release number; nothing is downloaded or installed automatically.")}</p>
    <label className="check-row"><input type="checkbox" checked={checkUpdatesPeriodically} disabled={locked} onChange={(event) => onCheckUpdatesPeriodically(event.target.checked)} /> {t("Check periodically for new releases")}</label>
    <p className="review-hint">{t("Off by default. When turned on, asks GitHub once every 24 hours for the latest desktop release and shows a quiet notice. Nothing is ever downloaded or installed automatically.")}</p>
    <div className="form-actions">
      <button className="secondary" disabled={checking || downloading || opening} onClick={() => void check()}>{checking ? t("Checking…") : t("Check for updates")}</button>
      {result?.available && result.packageManagerCommand && !downloaded && (
        <button className="generate-button" onClick={() => void copyCommand("package_manager")}>{t("Copy upgrade command")}</button>
      )}
      {allowDirectDownload && !isManagedByPackageManager && !downloaded && (
        <button className="generate-button" disabled={downloading} onClick={() => void downloadVerified()}>{downloading ? t("Downloading & verifying…") : t("Download & verify installer")}</button>
      )}
      {downloaded && (
        <button className="generate-button" disabled={opening} onClick={() => void openVerified()}>{opening ? t("Opening…") : handoffLabel}</button>
      )}
      {downloaded?.installCommand && (
        <button className="secondary" onClick={() => void copyCommand("staged_install")}>{t("Copy install command")}</button>
      )}
      {result?.available && <button className="secondary" onClick={() => void copyLink(result.releaseUrl)}>{t("Copy release link")}</button>}
    </div>
    {result && (result.available
      ? <p className="review-hint">{t("Desktop {latest} is available{published}: ", { latest: result.latest, published: result.publishedAt ? ` (${result.publishedAt})` : "" })}<code>{result.releaseUrl}</code></p>
      : <p className="review-hint">{t("Up to date ({current}).", { current: result.current })}</p>)}
    {result?.available && result.verified2of2 && result.manifestKeyId && result.rekorLogIndex !== null && (
      <p className="review-hint">{t("2-of-2 verified (key {keyId} · Rekor #{logIndex})", { keyId: result.manifestKeyId, logIndex: result.rekorLogIndex })}</p>
    )}
    {result?.available && result.verified2of2 && result.packageManagerCommand && result.artifactSha256 && (
      <p className="review-hint">{t("Verified installer SHA-256 ({name}): ", { name: result.artifactName ?? "" })}<code>{result.artifactSha256}</code></p>
    )}
    {result?.available && result.packageManagerCommand && (
      <p className="review-hint">
        {result.installSource === "homebrew_cask"
          ? t("Installed via Homebrew Cask. Update with Homebrew so Caskroom stays in sync: ")
          : result.installSource === "flatpak"
            ? t("Installed via Flatpak. Update through Flatpak so sandbox permissions stay intact: ")
            : t("Installed via WinGet. Update with WinGet: ")}
        <code>{result.packageManagerCommand}</code>
      </p>
    )}
    {result?.available && isManagedByPackageManager && allowDirectDownload && !downloaded && (
      <div className="update-override">
        <button type="button" className="link-button" aria-expanded={showManualOverride} onClick={() => setShowManualOverride((open) => !open)}>
          {result.installSource === "homebrew_cask"
            ? (showManualOverride ? t("Hide direct .dmg download") : t("Download verified .dmg directly instead"))
            : (showManualOverride ? t("Hide direct installer download") : t("Download verified installer directly instead"))}
        </button>
        {showManualOverride && <>
          <p className="review-hint update-drift-warning">
            {result.installSource === "homebrew_cask"
              ? <>{t("Replacing Open Secret Manager.app directly from a .dmg leaves Homebrew Caskroom on the older version. To resync Homebrew afterward, run: ")}<code>brew reinstall --cask open-secret-manager</code></>
              : t("You can also download and run the 2-of-2 verified Windows installer directly; it updates the installed version in place.")}
          </p>
          <div className="form-actions">
            <button className="secondary" disabled={downloading} onClick={() => void downloadVerified()}>{downloading ? t("Downloading & verifying…") : t("Download & verify installer")}</button>
          </div>
        </>}
      </div>
    )}
    {result?.available && !result.verified2of2 && result.verificationNote && (
      <p className="field-hint">{result.verificationNote}</p>
    )}
    {downloaded && <>
      <p className="review-hint">{t("Verified installer ready ({name}) · SHA-256 ", { name: downloaded.artifactName })}<code>{downloaded.artifactSha256}</code></p>
      {downloaded.installCommand && <p className="review-hint">{t("Install from a terminal with: ")}<code>{downloaded.installCommand}</code></p>}
    </>}
    {problem && <p className="field-hint">{problem}</p>}
  </>;
}

/** This device's password changed, given the current one (and local keyfile if enabled). */
function ChangePassword({ keyfile, onKeyfileChange, onPasswordChanged, onNotice }: { keyfile: KeyfileStatus; onKeyfileChange: (next: KeyfileStatus) => void; onPasswordChanged: () => void; onNotice: (text: string) => void }) {
  const { t } = useI18n();
  const [current, setCurrent] = useState("");
  const [password, setPassword] = useState("");
  const [again, setAgain] = useState("");
  const [working, setWorking] = useState(false);

  async function pickCurrentKeyfile() {
    if (working) return;
    setWorking(true);
    try {
      const next = await bridge.chooseVaultKeyfile();
      if (next) onKeyfileChange(next);
    } catch (error) {
      onNotice(commandMessage(error, t("Could not choose the key file")));
    } finally {
      setWorking(false);
    }
  }

  async function clearCurrentKeyfile() {
    try {
      onKeyfileChange(await bridge.clearVaultKeyfile());
    } catch {
      // Ignore cleanup errors.
    }
  }

  async function change() {
    if (password.length < 12) { onNotice(t("Use at least 12 characters for this device password")); return; }
    if (password !== again) { onNotice(t("The two passwords differ")); return; }
    if (keyfile.enabled && !keyfile.currentFileName) {
      onNotice(t("Choose this device's key file to continue"));
      return;
    }
    setWorking(true);
    try {
      await bridge.changePassword(current, password);
      setCurrent("");
      setPassword("");
      setAgain("");
      onPasswordChanged();
      onNotice(t("Password changed · unlock with the new one from now on"));
    } catch (error) {
      const code = (error as { code?: string } | null)?.code;
      onNotice(code === "invalid_credentials"
        ? (keyfile.enabled ? t("That password or key file is invalid · nothing was changed") : t("That is not this device's current password · nothing was changed"))
        : commandMessage(error, t("The password was not changed")));
    } finally {
      setWorking(false);
    }
  }

  return <>
    <h3 className="settings-heading">{t("This device's password")}</h3>
    <label>{t("Current password")}<input aria-label={t("Current device password")} type="password" value={current} disabled={working} onChange={(event) => setCurrent(event.target.value)} /></label>
    {keyfile.enabled && (
      <div className="form-actions">
        <span className="review-hint">{t("Current vault key file")}: {keyfile.currentFileName ? <code>{keyfile.currentFileName}</code> : "—"}</span>
        <button type="button" className="secondary" disabled={working} onClick={() => void pickCurrentKeyfile()}>{t("Choose key file…")}</button>
        {keyfile.currentFileName && <button type="button" className="secondary" disabled={working} onClick={() => void clearCurrentKeyfile()}>{t("Clear")}</button>}
      </div>
    )}
    <label>{t("New password")}<input aria-label={t("New device password")} type="password" value={password} disabled={working} onChange={(event) => setPassword(event.target.value)} /></label>
    <label>{t("New password again")}<input aria-label={t("New device password again")} type="password" value={again} disabled={working} onChange={(event) => setAgain(event.target.value)} /></label>
    <div className="form-actions"><button className="generate-button" disabled={working || !current || !password || !again || (keyfile.enabled && !keyfile.currentFileName)} onClick={() => void change()}>{working ? t("Changing…") : t("Change this device's password")}</button></div>
    <p className="review-hint">{t("Only this device's password changes: your other devices keep their own, and the recovery key and backups open the vault as before.")}</p>
  </>;
}

/** What the owner sets on this computer. */
export function SettingsPanel({ localePreference, onLocaleChange, themePreference, onThemeChange, minutes, copyTotpOnFill, checkUpdatesPeriodically, biometric, keyfile, locked, storageRefreshKey, breachReport, breachChecking, onChange, onCopyTotpOnFill, onCheckUpdatesPeriodically, onBiometricChange, onKeyfileChange, onPasswordChanged, onBeforeVaultLock, onVaultLocked, onUpdateHandoffFailed, onOpenShortcuts, onOpenBreachCheck, onNotice }: { localePreference: LocalePreference; onLocaleChange: (next: LocalePreference) => void; themePreference: ThemePreference; onThemeChange: (next: ThemePreference) => void; minutes: number; copyTotpOnFill: boolean; checkUpdatesPeriodically: boolean; biometric: BiometricUnlockStatus; keyfile: KeyfileStatus; locked: boolean; storageRefreshKey: string; breachReport: BreachCheckResult | null; breachChecking: boolean; onChange: (minutes: number) => void; onCopyTotpOnFill: (enabled: boolean) => void; onCheckUpdatesPeriodically: (enabled: boolean) => void; onBiometricChange: (status: BiometricUnlockStatus) => void; onKeyfileChange: (status: KeyfileStatus) => void; onPasswordChanged: () => void; onBeforeVaultLock: () => void; onVaultLocked: () => void; onUpdateHandoffFailed: () => void; onOpenShortcuts: () => void; onOpenBreachCheck: () => void; onNotice: (text: string) => void }) {
  const { t } = useI18n();
  return <div className="entry-form">
    <label>{t("Language")}<select aria-label={t("Language")} value={localePreference} onChange={(event) => onLocaleChange(event.target.value as LocalePreference)}>
      <option value="auto">{t("Automatic (system)")}</option>
      <option value="en">English</option>
      <option value="ko">한국어</option>
    </select></label>
    <p className="review-hint">{t("Follows this computer's language automatically, or uses the language you choose here. This setting stays on this computer.")}</p>
    <label>{t("Theme")}<select aria-label={t("Theme")} value={themePreference} onChange={(event) => onThemeChange(event.target.value as ThemePreference)}>
      <option value="system">{t("System")}</option>
      <option value="light">{t("Light")}</option>
      <option value="dark">{t("Dark")}</option>
    </select></label>
    <p className="review-hint">{t("Uses Warm Paper in light mode and Warm Obsidian in dark mode. This setting stays on this computer.")}</p>
    <label>{t("Lock the vault after")}<select aria-label={t("Lock the vault after")} value={minutes} disabled={locked} onChange={(event) => onChange(Number(event.target.value))}>{AUTO_LOCK_CHOICES.map((choice) => <option key={choice} value={choice}>{t("{duration} without activity", { duration: minutesText(choice) })}</option>)}</select></label>
    <p className="review-hint">{t("Hiding or covering the window leaves the vault unlocked for this long too. The computer going to sleep and the screen locking lock it at once, whatever this says. This setting stays on this computer; your other devices keep their own.")}</p>
    <label className="check-row"><input type="checkbox" checked={copyTotpOnFill} disabled={locked} onChange={(event) => onCopyTotpOnFill(event.target.checked)} /> {t("Copy one-time code after filling a login")}</label>
    <p className="review-hint">{t("When a login has a 2FA code, copies the current code to the clipboard for 30 seconds right after filling it in a browser (cleared on lock and kept out of clipboard history).")}</p>
    {biometric.available && <BiometricUnlockSection status={biometric} locked={locked} onChange={onBiometricChange} onNotice={onNotice} />}
    <KeyfileSection status={keyfile} locked={locked} onChange={onKeyfileChange} onNotice={onNotice} />
    <AttachmentStorageSection locked={locked} refreshKey={storageRefreshKey} />
    <h3 className="settings-heading">{t("Breached password check")}</h3>
    {locked ? (
      <p className="review-hint">{t("Unlock the vault to check for breached passwords.")}</p>
    ) : (
      <div className="storage-card" data-testid="settings-breach-check">
        <p className="review-hint">{t("Off by default and never runs automatically. Checks your login passwords against Have I Been Pwned using k-Anonymity only when you click below.")}</p>
        {breachReport && (
          <p className="review-hint"><strong>{breachReport.checkedLogins === 0 ? t("No login passwords to check") : breachReport.breached.length === 0 ? t("No breached passwords found ({checked} checked)", { checked: breachReport.checkedLogins }) : breachReport.breached.length === 1 ? t("Checked {checked} logins · 1 breached", { checked: breachReport.checkedLogins }) : t("Checked {checked} logins · {count} breached", { checked: breachReport.checkedLogins, count: breachReport.breached.length })}</strong>{breachReport.truncated ? ` · ${t("Stopped at the 500-prefix safety cap.")}` : ""}</p>
        )}
        <div className="form-actions"><button type="button" className="secondary" disabled={breachChecking} onClick={onOpenBreachCheck}><ShieldCheck size={15} aria-hidden="true" /> {breachChecking ? t("Checking…") : t("Check for breached passwords…")}</button></div>
      </div>
    )}
    <AutoBackupSection locked={locked} refreshKey={storageRefreshKey} onNotice={onNotice} />
    <SshAgentSection locked={locked} refreshKey={storageRefreshKey} onNotice={onNotice} />
    <TrayModeSection locked={locked} refreshKey={storageRefreshKey} onNotice={onNotice} />
    <h3 className="settings-heading">{t("Keyboard shortcuts")}</h3>
    <p className="review-hint">{t("Open the quick command palette, jump between vaults, or copy secrets directly from the keyboard.")}</p>
    <div className="form-actions"><button type="button" className="secondary" onClick={onOpenShortcuts}><Keyboard size={15} aria-hidden="true" /> {t("View keyboard shortcuts…")}</button></div>
    {locked ? <p className="review-hint">{t("Unlock the vault to change this device's password.")}</p> : <ChangePassword keyfile={keyfile} onKeyfileChange={onKeyfileChange} onPasswordChanged={onPasswordChanged} onNotice={onNotice} />}
    <UpdateCheckSection checkUpdatesPeriodically={checkUpdatesPeriodically} locked={locked} onCheckUpdatesPeriodically={onCheckUpdatesPeriodically} onBeforeVaultLock={onBeforeVaultLock} onVaultLocked={onVaultLocked} onUpdateHandoffFailed={onUpdateHandoffFailed} onNotice={onNotice} />
  </div>;
}

export default SettingsPanel;
