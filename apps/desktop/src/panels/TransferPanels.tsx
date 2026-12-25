// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
import { useEffect, useRef, useState } from "react";
import { CircleAlert, HardDriveDownload, KeyRound, Printer, ShieldCheck } from "lucide-react";
import { bridge } from "../bridge";
import { tStatic, useI18n } from "../i18n";
import type { MessageKey } from "../locales/ko";
import { commandMessage } from "../uiHelpers";
import type { ExportedCxf, ExportedKdbx, ImportFormat, ImportSummary, KdbxExportCipher, KeyfileStatus, RecoveryKitData, Restored, SavedBackup, VerifiedBackup } from "../types";

const importSources: { format: ImportFormat; name: string; detail: MessageKey }[] = [
  { format: "kdbx", name: "KeePass (.kdbx)", detail: "Encrypted KDBX 3.1 / 4 database (no plaintext CSV needed)" },
  { format: "1password-1pux", name: "1Password (.1pux)", detail: "Structured 1Password archive (logins, cards, identities, notes, and tags)" },
  { format: "bitwarden", name: "Bitwarden", detail: "An unencrypted JSON export" },
  { format: "protonpass", name: "Proton Pass (JSON)", detail: "Unencrypted JSON export (data.json)" },
  { format: "protonpass-csv", name: "Proton Pass (CSV)", detail: "Logins, cards, identities, and notes as CSV" },
  { format: "cxf", name: "FIDO CXF", detail: "Passkeys and credentials in Credential Exchange JSON" },
  { format: "apple", name: "Apple Passwords / Safari", detail: "Passwords and verification codes exported as CSV" },
  { format: "lastpass", name: "LastPass", detail: "Logins, folders, and secure notes exported as CSV" },
  { format: "1password", name: "1Password (CSV)", detail: "Logins and notes exported as CSV" },
  { format: "keepassxc", name: "KeePassXC", detail: "Entries exported as CSV" },
  { format: "chrome", name: "Chrome", detail: "Passwords exported as CSV" },
  { format: "firefox", name: "Firefox", detail: "Logins exported as CSV" },
];

function describeCounts(counts: { logins: number; notes: number; cards: number; identities: number }): string {
  const parts: string[] = [];
  if (counts.logins > 0) parts.push(counts.logins === 1 ? tStatic("{count} login", { count: counts.logins }) : tStatic("{count} logins", { count: counts.logins }));
  if (counts.notes > 0) parts.push(counts.notes === 1 ? tStatic("{count} secure note", { count: counts.notes }) : tStatic("{count} secure notes", { count: counts.notes }));
  if (counts.cards > 0) parts.push(counts.cards === 1 ? tStatic("{count} card", { count: counts.cards }) : tStatic("{count} cards", { count: counts.cards }));
  if (counts.identities > 0) parts.push(counts.identities === 1 ? tStatic("{count} identity", { count: counts.identities }) : tStatic("{count} identities", { count: counts.identities }));
  return parts.join(", ");
}

/**
 * Brings in another app's export: the owner picks the file in the system's
 * dialog, which the shell reads, sees what it would add, and confirms.
 */
export function ImportPanel({ onImported, onNotice }: { onImported: (added: number) => void; onNotice: (text: string) => void }) {
  const { t } = useI18n();
  const [summary, setSummary] = useState<ImportSummary | null>(null);
  const [kdbxFile, setKdbxFile] = useState<string | null>(null);
  const [kdbxKeyfile, setKdbxKeyfile] = useState<string | null>(null);
  const [kdbxPassword, setKdbxPassword] = useState("");
  const [kdbxError, setKdbxError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function choose(format: ImportFormat) {
    setBusy(true);
    try {
      if (format === "kdbx") {
        const picked = await bridge.chooseKdbxImport();
        if (picked) {
          setKdbxFile(picked);
          setKdbxKeyfile(null);
          setKdbxPassword("");
          setKdbxError(null);
        }
        return;
      }
      const read = await bridge.chooseImport(format);
      if (read) setSummary(read);
    } catch (error) {
      onNotice(commandMessage(error, t("That file could not be read")));
    } finally {
      setBusy(false);
    }
  }

  async function pickKeyfile() {
    setBusy(true);
    try {
      const picked = await bridge.chooseKdbxKeyfile();
      if (picked) {
        setKdbxKeyfile(picked);
        setKdbxError(null);
      }
    } catch (error) {
      setKdbxError(commandMessage(error, t("That file could not be read")));
    } finally {
      setBusy(false);
    }
  }

  async function removeKeyfile() {
    try {
      await bridge.clearKdbxKeyfile();
      setKdbxKeyfile(null);
    } catch {
      // Ignore cleanup errors.
    }
  }

  async function unlockKdbx() {
    if ((!kdbxPassword && !kdbxKeyfile) || busy) return;
    const submitted = kdbxPassword;
    setKdbxPassword("");
    setKdbxError(null);
    setBusy(true);
    try {
      const read = await bridge.unlockKdbxImport(submitted);
      setKdbxFile(null);
      setKdbxKeyfile(null);
      setSummary(read);
    } catch (error) {
      setKdbxError(commandMessage(error, t("Could not decrypt that KeePass database")));
    } finally {
      setBusy(false);
    }
  }

  async function confirm() {
    setBusy(true);
    try {
      onImported(await bridge.confirmImport());
    } catch (error) {
      onNotice(commandMessage(error, t("Nothing was imported")));
      setBusy(false);
    }
  }

  if (kdbxFile && !summary) {
    return <div className="entry-form" data-testid="kdbx-unlock-form">
      <p className="review-hint">{t("Decrypt {file} directly in native memory without exporting a plaintext CSV. Your database password is never stored.", { file: kdbxFile })}</p>
      <label>{t("KeePass database password")}<input aria-label={t("KeePass database password")} type="password" autoComplete="off" autoFocus placeholder={t("Database password (optional if using key file)")} value={kdbxPassword} disabled={busy} onChange={(event) => { setKdbxPassword(event.target.value); if (kdbxError) setKdbxError(null); }} onKeyDown={(event) => { if (event.key === "Enter" && (kdbxPassword || kdbxKeyfile)) void unlockKdbx(); }} /></label>
      <div className="form-actions">
        <span className="review-hint">{t("Key file (optional)")}: {kdbxKeyfile ? <code>{kdbxKeyfile}</code> : "—"}</span>
        <button type="button" className="secondary" disabled={busy} onClick={() => void pickKeyfile()}>{t("Choose key file…")}</button>
        {kdbxKeyfile && <button type="button" className="secondary" disabled={busy} onClick={() => void removeKeyfile()}>{t("Remove")}</button>}
      </div>
      {kdbxError && <p className="field-hint" role="alert">{kdbxError}</p>}
      <div className="form-actions">
        <button type="button" className="secondary" disabled={busy} onClick={() => { setKdbxPassword(""); setKdbxFile(null); setKdbxKeyfile(null); setKdbxError(null); void bridge.cancelImport().catch(() => {}); }}>{t("Back")}</button>
        <button type="button" className="generate-button" disabled={busy || (!kdbxPassword && !kdbxKeyfile)} onClick={() => void unlockKdbx()}>{busy ? t("Decrypting…") : t("Decrypt & preview")}</button>
      </div>
    </div>;
  }

  if (!summary) {
    return <div className="entry-form">
      <p className="review-hint">{t("Export your logins from the other app first, then choose the export here. It is read on this computer, and nothing is added until you confirm.")}</p>
      <div className="import-sources">{importSources.map((source) => <button key={source.format} className="version-card import-source" disabled={busy} onClick={() => void choose(source.format)}><strong>{source.name}</strong><span>{t(source.detail)}</span></button>)}</div>
    </div>;
  }
  const described = describeCounts(summary);
  const itemsLabel = summary.items === 1 ? t("{count} item", { count: summary.items }) : t("{count} items", { count: summary.items });
  const attachmentLabel = summary.attachments && summary.attachments > 0
    ? (summary.attachments === 1 ? t(" · {count} attachment", { count: summary.attachments }) : t(" · {count} attachments", { count: summary.attachments }))
    : "";
  return <div className="entry-form" aria-label={t("What the import adds")}>
    <div className="version-card">
      <div className="version-meta"><strong>{summary.file}</strong></div>
      <span className="import-count">{t("{items} to add: {described}", { items: itemsLabel, described })}{attachmentLabel}</span>
      {summary.already > 0 && <span className="review-hint">{summary.already === 1 ? t("{count} of them looks like an item you already have (the same website and username). It is added all the same; delete what you do not need.", { count: summary.already }) : t("{count} of them look like items you already have (the same website and username). They are added all the same; delete what you do not need.", { count: summary.already })}</span>}
      {summary.warnings.length > 0 && <details className="import-skipped"><summary>{summary.warnings.length === 1 ? t("{count} entry was skipped", { count: summary.warnings.length }) : t("{count} entries were skipped", { count: summary.warnings.length })}</summary><ul>{summary.warnings.slice(0, 50).map((warning, index) => <li key={index}>{t("Entry {row}: {message}", { row: warning.row, message: warning.message })}</li>)}{summary.warnings.length > 50 && <li>{t("and {count} more", { count: summary.warnings.length - 50 })}</li>}</ul></details>}
    </div>
    <p className="review-hint">{summary.encryptedSource ? t("Your .kdbx database stays encrypted and untouched on disk. Nothing is added until you confirm.") : t("The export holds your passwords unencrypted. Once they are here, delete it and empty the trash.")}</p>
    <div className="form-actions"><button className="generate-button" disabled={busy} onClick={() => void confirm()}>{t("Add {items}", { items: itemsLabel })}</button><button className="secondary" disabled={busy} onClick={() => { setSummary(null); void bridge.cancelImport().catch(() => {}); }}>{t("Choose another")}</button></div>
  </div>;
}

/**
 * Exports all live vault items either as an encrypted KeePass `.kdbx` v4.0
 * database or as unencrypted FIDO CXF 1.0 JSON directly from native code after
 * confirming this device's vault password. No exported secret or archive byte
 * ever crosses into the window.
 */
export function ExportPanel({ keyfile, onKeyfileChange, onOpenBackup, onNotice }: { keyfile: KeyfileStatus; onKeyfileChange: (next: KeyfileStatus) => void; onOpenBackup?: () => void; onNotice: (text: string) => void }) {
  const { t } = useI18n();
  const [kdbxCurrentPassword, setKdbxCurrentPassword] = useState("");
  const [kdbxPassword, setKdbxPassword] = useState("");
  const [kdbxPasswordAgain, setKdbxPasswordAgain] = useState("");
  const [kdbxCipher, setKdbxCipher] = useState<KdbxExportCipher>("chacha20");
  const [kdbxKeyfile, setKdbxKeyfile] = useState<string | null>(null);
  const kdbxKeyfileRef = useRef<string | null>(null);
  const [kdbxError, setKdbxError] = useState<string | null>(null);
  const [kdbxExporting, setKdbxExporting] = useState(false);
  const [exportedKdbx, setExportedKdbx] = useState<ExportedKdbx | null>(null);

  const [password, setPassword] = useState("");
  const [includePasskeys, setIncludePasskeys] = useState(true);
  const [exporting, setExporting] = useState(false);
  const [exported, setExported] = useState<ExportedCxf | null>(null);

  async function pickVaultKeyfile() {
    try {
      const next = await bridge.chooseVaultKeyfile();
      if (next) onKeyfileChange(next);
    } catch (error) {
      onNotice(commandMessage(error, t("Could not choose the key file")));
    }
  }

  async function clearVaultKeyfile() {
    try {
      onKeyfileChange(await bridge.clearVaultKeyfile());
    } catch {
      // Ignore cleanup errors.
    }
  }

  useEffect(() => {
    kdbxKeyfileRef.current = kdbxKeyfile;
  }, [kdbxKeyfile]);

  useEffect(() => {
    return () => {
      if (kdbxKeyfileRef.current) {
        void bridge.clearKdbxExportKeyfile().catch(() => {});
      }
    };
  }, []);

  async function pickKdbxExportKeyfile() {
    setKdbxExporting(true);
    try {
      const picked = await bridge.chooseKdbxExportKeyfile();
      if (picked) {
        setKdbxKeyfile(picked);
        setKdbxError(null);
      }
    } catch (error) {
      setKdbxError(commandMessage(error, t("That file could not be read")));
    } finally {
      setKdbxExporting(false);
    }
  }

  async function removeKdbxExportKeyfile() {
    try {
      await bridge.clearKdbxExportKeyfile();
      setKdbxKeyfile(null);
    } catch {
      // Ignore cleanup errors.
    }
  }

  async function runKdbxExport() {
    if (!kdbxCurrentPassword || (!kdbxPassword && !kdbxKeyfile) || kdbxExporting) return;
    if (keyfile.enabled && !keyfile.currentFileName) {
      onNotice(t("Choose this device's key file to continue"));
      return;
    }
    if (kdbxPassword !== kdbxPasswordAgain) {
      setKdbxError(t("The two KeePass passwords differ"));
      return;
    }
    setKdbxError(null);
    setKdbxExporting(true);
    try {
      const result = await bridge.exportKdbx(kdbxCurrentPassword, kdbxPassword, kdbxCipher);
      if (result) {
        setKdbxCurrentPassword("");
        setKdbxPassword("");
        setKdbxPasswordAgain("");
        setKdbxKeyfile(null);
        if (keyfile.enabled) onKeyfileChange({ ...keyfile, currentFileName: null });
        setExportedKdbx(result);
      }
    } catch (error) {
      const code = (error as { code?: string } | null)?.code;
      if (code === "invalid_credentials") {
        onNotice(keyfile.enabled
          ? t("That password or key file is invalid · nothing was exported")
          : t("That is not this device's current password · nothing was exported"));
      } else if (code === "exists") {
        onNotice(t("A file of that name is already there · an existing file is never replaced, so choose another name"));
      } else {
        onNotice(commandMessage(error, t("The vault could not be exported")));
      }
    } finally {
      setKdbxExporting(false);
    }
  }

  async function runExport() {
    if (!password || exporting) return;
    if (keyfile.enabled && !keyfile.currentFileName) {
      onNotice(t("Choose this device's key file to continue"));
      return;
    }
    setExporting(true);
    try {
      const result = await bridge.exportFidoCxf(password, includePasskeys);
      setPassword("");
      if (result) {
        if (keyfile.enabled) onKeyfileChange({ ...keyfile, currentFileName: null });
        setExported(result);
      }
    } catch (error) {
      const code = (error as { code?: string } | null)?.code;
      if (code === "invalid_credentials") {
        onNotice(keyfile.enabled
          ? t("That password or key file is invalid · nothing was exported")
          : t("That is not this device's current password · nothing was exported"));
      } else if (code === "exists") {
        onNotice(t("A file of that name is already there · an existing file is never replaced, so choose another name"));
      } else {
        onNotice(commandMessage(error, t("The vault could not be exported")));
      }
    } finally {
      setExporting(false);
    }
  }

  const kdbxKinds = exportedKdbx ? describeCounts(exportedKdbx) : "";
  const kdbxExtras: string[] = [];
  if (exportedKdbx) {
    if (exportedKdbx.attachments > 0) {
      kdbxExtras.push(exportedKdbx.attachments === 1 ? t(" · {count} attachment", { count: exportedKdbx.attachments }) : t(" · {count} attachments", { count: exportedKdbx.attachments }));
    }
    if (exportedKdbx.skippedPasskeys > 0) {
      kdbxExtras.push(exportedKdbx.skippedPasskeys === 1 ? t(" · {count} passkey omitted", { count: exportedKdbx.skippedPasskeys }) : t(" · {count} passkeys omitted", { count: exportedKdbx.skippedPasskeys }));
    }
    if (exportedKdbx.skippedSshKeys > 0) {
      kdbxExtras.push(exportedKdbx.skippedSshKeys === 1 ? t(" · {count} SSH key omitted", { count: exportedKdbx.skippedSshKeys }) : t(" · {count} SSH keys omitted", { count: exportedKdbx.skippedSshKeys }));
    }
    if (exportedKdbx.skippedAttachments > 0) {
      kdbxExtras.push(exportedKdbx.skippedAttachments === 1 ? t(" · {count} attachment skipped", { count: exportedKdbx.skippedAttachments }) : t(" · {count} attachments skipped", { count: exportedKdbx.skippedAttachments }));
    }
  }

  const kinds = exported ? describeCounts(exported) : "";
  const passkeyDetail = exported
    ? exported.passkeys > 0
      ? (exported.passkeys === 1 ? t(" · {count} passkey", { count: exported.passkeys }) : t(" · {count} passkeys", { count: exported.passkeys }))
      : exported.skippedPasskeys > 0
        ? (exported.skippedPasskeys === 1 ? t(" · {count} passkey omitted", { count: exported.skippedPasskeys }) : t(" · {count} passkey omitted", { count: exported.skippedPasskeys }))
        : ""
    : "";

  const kdbxCanSubmit = !kdbxExporting && Boolean(kdbxCurrentPassword) && (!keyfile.enabled || Boolean(keyfile.currentFileName)) && (Boolean(kdbxPassword) || Boolean(kdbxKeyfile));

  return <div className="device-panel">
    <section className="storage-card entry-form" data-testid="export-kdbx-card" aria-label={t("Export vault as encrypted KeePass (.kdbx)")}>
      <h3 className="settings-heading">{t("Encrypted KeePass (.kdbx)")}</h3>
      <p className="review-hint">{t("Writes an encrypted KDBX 4.0 database (Argon2id + ChaCha20 or AES-256-CBC) directly from native storage with owner-only permissions. Compatible with KeePassXC, KeePassDX, and Strongbox. Exports live items and attachments up to 10 MiB; passkeys and SSH keys are omitted.")}{onOpenBackup && <> <button type="button" className="link-button" onClick={onOpenBackup}>{t("Open Back up")}</button></>}</p>
      <label>{t("Confirm this device's password")}<input aria-label={t("Current device password for KeePass export")} type="password" autoComplete="off" placeholder={t("Current device password")} value={kdbxCurrentPassword} disabled={kdbxExporting} onChange={(event) => setKdbxCurrentPassword(event.target.value)} /></label>
      {keyfile.enabled && (
        <div className="form-actions">
          <span className="review-hint">{t("Current vault key file")}: {keyfile.currentFileName ? <code>{keyfile.currentFileName}</code> : "—"}</span>
          <button type="button" className="secondary" disabled={kdbxExporting} onClick={() => void pickVaultKeyfile()}>{t("Choose key file…")}</button>
          {keyfile.currentFileName && <button type="button" className="secondary" disabled={kdbxExporting} onClick={() => void clearVaultKeyfile()}>{t("Clear")}</button>}
        </div>
      )}
      <label>{t("New KeePass database password")}<input aria-label={t("New KeePass database password")} type="password" autoComplete="new-password" placeholder={t("Password for the exported .kdbx file")} value={kdbxPassword} disabled={kdbxExporting} onChange={(event) => { setKdbxPassword(event.target.value); if (kdbxError) setKdbxError(null); }} /></label>
      <label>{t("Confirm KeePass database password")}<input aria-label={t("Confirm KeePass database password")} type="password" autoComplete="new-password" placeholder={t("The KeePass password again")} value={kdbxPasswordAgain} disabled={kdbxExporting} onChange={(event) => { setKdbxPasswordAgain(event.target.value); if (kdbxError) setKdbxError(null); }} onKeyDown={(event) => { if (event.key === "Enter" && kdbxCanSubmit) void runKdbxExport(); }} /></label>
      <label>{t("Outer cipher")}
        <select aria-label={t("KeePass outer cipher")} value={kdbxCipher} disabled={kdbxExporting} onChange={(event) => setKdbxCipher(event.target.value as KdbxExportCipher)}>
          <option value="chacha20">{t("ChaCha20 (recommended)")}</option>
          <option value="aes256">{t("AES-256-CBC")}</option>
        </select>
      </label>
      <div className="form-actions">
        <span className="review-hint">{t("Key file (optional)")}: {kdbxKeyfile ? <code>{kdbxKeyfile}</code> : "—"}</span>
        <button type="button" className="secondary" disabled={kdbxExporting} onClick={() => void pickKdbxExportKeyfile()}>{t("Choose key file…")}</button>
        {kdbxKeyfile && <button type="button" className="secondary" disabled={kdbxExporting} onClick={() => void removeKdbxExportKeyfile()}>{t("Remove")}</button>}
      </div>
      {kdbxError && <p className="field-hint" role="alert">{kdbxError}</p>}
      {exportedKdbx && <div className="conflict-banner saved-banner" data-testid="export-kdbx-banner"><ShieldCheck size={16} /><div><strong>{t("Exported as encrypted KeePass (.kdbx)")}</strong><span>{exportedKdbx.path}</span><span>{exportedKdbx.items === 1 ? t("{count} item", { count: exportedKdbx.items }) : t("{count} items", { count: exportedKdbx.items })}{kdbxKinds ? `: ${kdbxKinds}` : ""}{kdbxExtras.join("")}</span></div></div>}
      <div className="form-actions"><button type="button" className="generate-button" disabled={!kdbxCanSubmit} onClick={() => void runKdbxExport()}>{kdbxExporting ? t("Exporting…") : exportedKdbx ? t("Export another .kdbx") : t("Export encrypted .kdbx")}</button></div>
    </section>

    <section className="storage-card entry-form" aria-label={t("Export vault as FIDO CXF")}>
      <h3 className="settings-heading">{t("FIDO CXF (unencrypted JSON)")}</h3>
      <div className="conflict-banner"><CircleAlert size={16} /><div><strong>{t("Unencrypted file")}</strong><span>{t("FIDO CXF JSON stores passwords, one-time codes, card numbers, government IDs, custom fields, and passkey private keys without encryption. Move it directly to the other app, then delete it and empty the trash.")}</span></div></div>
      <p className="review-hint">{t("Exports all live items (excluding Recently deleted) directly from native storage with owner-only permissions. For an encrypted backup with full history, use Back up instead.")}{onOpenBackup && <> <button type="button" className="link-button" onClick={onOpenBackup}>{t("Open Back up")}</button></>}</p>
      <label className="check-row"><input type="checkbox" checked={includePasskeys} disabled={exporting} onChange={(event) => setIncludePasskeys(event.target.checked)} /> {t("Include passkey private keys")}</label>
      <label>{t("Confirm this device's password")}<input aria-label={t("Current device password for export")} type="password" placeholder={t("Current device password")} value={password} disabled={exporting} onChange={(event) => setPassword(event.target.value)} onKeyDown={(event) => { if (event.key === "Enter" && password && (!keyfile.enabled || keyfile.currentFileName)) void runExport(); }} /></label>
      {keyfile.enabled && (
        <div className="form-actions">
          <span className="review-hint">{t("Current vault key file")}: {keyfile.currentFileName ? <code>{keyfile.currentFileName}</code> : "—"}</span>
          <button type="button" className="secondary" disabled={exporting} onClick={() => void pickVaultKeyfile()}>{t("Choose key file…")}</button>
          {keyfile.currentFileName && <button type="button" className="secondary" disabled={exporting} onClick={() => void clearVaultKeyfile()}>{t("Clear")}</button>}
        </div>
      )}
      {exported && <div className="conflict-banner saved-banner"><ShieldCheck size={16} /><div><strong>{t("Exported as FIDO CXF")}</strong><span>{exported.path}</span><span>{exported.items === 1 ? t("{count} item", { count: exported.items }) : t("{count} items", { count: exported.items })}{kinds ? `: ${kinds}` : ""}{passkeyDetail}</span></div></div>}
      <div className="form-actions"><button type="button" className="generate-button" disabled={exporting || !password || (keyfile.enabled && !keyfile.currentFileName)} onClick={() => void runExport()}>{exporting ? t("Exporting…") : exported ? t("Export another copy") : t("Choose where to export")}</button></div>
    </section>
  </div>;
}

/** Saves a backup, which the recovery key opens, and says what it holds as
 * read back from the file. */
export function BackupPanel({ recoveryOn, onOpenDevices, onSaved, onNotice }: { recoveryOn: boolean; onOpenDevices: () => void; onSaved: () => void; onNotice: (text: string) => void }) {
  const { t } = useI18n();
  const [saving, setSaving] = useState(false);
  const [saved, setSaved] = useState<SavedBackup | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [verified, setVerified] = useState<VerifiedBackup | null>(null);
  const [useOfflineKey, setUseOfflineKey] = useState(false);
  const [offlineKey, setOfflineKey] = useState("");

  async function save() {
    setSaving(true);
    try {
      const result = await bridge.saveBackup();
      if (result) { setSaved(result); onSaved(); }
    } catch (error) {
      const code = (error as { code?: string } | null)?.code;
      onNotice(code === "exists" ? t("A file of that name is already there · an older backup is never replaced, so choose another name") : commandMessage(error, t("The backup could not be saved")));
    } finally {
      setSaving(false);
    }
  }

  async function verifyExisting() {
    setVerifying(true);
    try {
      const result = await bridge.verifyBackup(useOfflineKey ? offlineKey : undefined);
      if (result) {
        setVerified(result);
        setOfflineKey("");
      }
    } catch (error) {
      setVerified(null);
      onNotice(commandMessage(error, t("The backup could not be verified")));
    } finally {
      setVerifying(false);
    }
  }

  const canVerify = !verifying && (useOfflineKey ? offlineKey.trim().length > 0 : recoveryOn);

  return <div className="device-panel">
    <p className="review-hint">{t("A backup is one encrypted file with every item and its history. It opens with the vault's recovery key, not with a password. Keep the file and the key apart: the file wherever you like, the key offline.")}</p>
    <p className="review-hint">{t("If every device of this vault is lost, a new computer restores the backup with the recovery key, as a new vault that your other devices join again. Changes made after the backup are not in it.")}</p>
    {!recoveryOn && <div className="conflict-banner"><CircleAlert size={16} /><div><strong>{t("Recovery is off on this device")}</strong><span>{t("A backup needs it. Turn it on with the recovery key in Devices, or back up from another of your devices.")}</span></div><button className="conflict-action" onClick={onOpenDevices}>{t("Open Devices")}</button></div>}
    {saved && <div className="conflict-banner saved-banner"><ShieldCheck size={16} /><div><strong>{t("Saved and read back")}</strong><span>{saved.path}</span><span>{t("{items} with {revisions}{attachments}{held}", {
      items: saved.items === 1 ? t("{count} item", { count: saved.items }) : t("{count} items", { count: saved.items }),
      revisions: saved.revisions === 1 ? t("{count} version", { count: saved.revisions }) : t("{count} versions", { count: saved.revisions }),
      attachments: saved.attachments && saved.attachments > 0 ? (saved.attachments === 1 ? t(" · {count} attachment", { count: saved.attachments }) : t(" · {count} attachments", { count: saved.attachments })) : "",
      held: saved.held > 0 ? t(" · {count} held for review", { count: saved.held }) : "",
    })}</span></div></div>}
    <div className="form-actions"><button className="generate-button" disabled={saving || !recoveryOn} onClick={() => void save()}>{saving ? t("Saving…") : saved ? t("Save another backup") : t("Choose where to save")}</button></div>

    <div className="storage-card" data-testid="backup-verify-card">
      <h3 className="settings-heading">{t("Verify an existing backup")}</h3>
      <p className="review-hint">{t("Reads a backup file (v4 or v5) and checks its encryption, signatures, and every attachment chunk without changing this vault.")}</p>
      <label className="check-row"><input type="checkbox" checked={useOfflineKey} disabled={verifying} onChange={(event) => { setUseOfflineKey(event.target.checked); if (!event.target.checked) setOfflineKey(""); }} /> {t("Test a printed or offline recovery key")}</label>
      {useOfflineKey && (
        <label>{t("Recovery key")}<input type="password" aria-label={t("Recovery key (OSM-RK1-…)")} placeholder="OSM-RK1-…" value={offlineKey} disabled={verifying} onChange={(event) => setOfflineKey(event.target.value)} onKeyDown={(event) => { if (event.key === "Enter" && canVerify) void verifyExisting(); }} /></label>
      )}
      {verified && <div className="conflict-banner saved-banner" data-testid="backup-verified-banner"><ShieldCheck size={16} /><div><strong>{t("Backup verified")}</strong><span>{verified.filename}</span><span>{t("Backup v{version} · {items} with {revisions}{attachments}{held}", {
        version: verified.formatVersion,
        items: verified.items === 1 ? t("{count} item", { count: verified.items }) : t("{count} items", { count: verified.items }),
        revisions: verified.revisions === 1 ? t("{count} version", { count: verified.revisions }) : t("{count} versions", { count: verified.revisions }),
        attachments: verified.attachments > 0 ? (verified.attachments === 1 ? t(" · {count} attachment", { count: verified.attachments }) : t(" · {count} attachments", { count: verified.attachments })) : "",
        held: verified.held > 0 ? t(" · {count} held for review", { count: verified.held }) : "",
      })}</span><span>{verified.matchesActiveVault ? t("Matches this vault") : t("Belongs to another vault (valid with the recovery key provided)")}</span></div></div>}
      <div className="form-actions"><button type="button" className="secondary" disabled={!canVerify} onClick={() => void verifyExisting()}>{verifying ? t("Verifying…") : t("Verify a backup file…")}</button></div>
    </div>
  </div>;
}

/** On a device without a vault: makes a new vault from a backup, for when
 * no device of the vault is left to join from. */
export function RestorePanel({ onCancel, onRestored, onNotice }: { onCancel: () => void; onRestored: (result: Restored) => void; onNotice: (text: string) => void }) {
  const { t } = useI18n();
  const [file, setFile] = useState<string | null>(null);
  const [recoveryKey, setRecoveryKey] = useState("");
  const [password, setPassword] = useState("");
  const [working, setWorking] = useState(false);

  async function choose() {
    try {
      const name = await bridge.chooseBackup();
      if (name) setFile(name);
    } catch (error) {
      onNotice(commandMessage(error, t("The backup could not be chosen")));
    }
  }

  async function restore() {
    if (password.length < 12) { onNotice(t("Use at least 12 characters for this device password")); return; }
    setWorking(true);
    try {
      const result = await bridge.restoreBackup(recoveryKey, password);
      setRecoveryKey("");
      setPassword("");
      onRestored(result);
    } catch (error) {
      setWorking(false);
      const code = (error as { code?: string } | null)?.code;
      if (code === "invalid_credentials") onNotice(t("That recovery key does not open this backup · nothing was changed"));
      else if (code === "invalid_recovery_key") onNotice(t("That is not a recovery key · check it for typos"));
      else if (code === "vault_exists") onNotice(t("This device already has a vault · only a device without one restores"));
      else onNotice(commandMessage(error, t("The backup could not be restored · {problem}", { problem: (error as { message?: string } | null)?.message ?? t("unknown error") })));
    }
  }

  return <div className="empty-detail">
    <HardDriveDownload size={25} /><h2>{t("Restore from a backup")}</h2>
    <span>{t("Use this only when no device of the vault is left. If one is, join from it instead. A restored vault is a new vault with a new recovery key, and your other devices join it again.")}</span>
    <div className="form-actions join-actions"><button className="secondary" disabled={working} onClick={() => void choose()}>{file ? t("{file} · choose another", { file }) : t("Choose the backup file")}</button></div>
    <div className="unlock-form"><input aria-label={t("Recovery key")} type="password" placeholder={t("Recovery key, OSM-RK1-…")} value={recoveryKey} disabled={working} onChange={(event) => setRecoveryKey(event.target.value)} /></div>
    <div className="unlock-form"><input aria-label={t("New device password")} type="password" placeholder={t("New password for this device")} value={password} disabled={working} onChange={(event) => setPassword(event.target.value)} /></div>
    <div className="form-actions join-actions"><button className="secondary" disabled={working} onClick={onCancel}>{t("Cancel")}</button><button className="generate-button" disabled={working || !file || !recoveryKey.trim() || !password} onClick={() => void restore()}>{working ? t("Restoring…") : t("Restore")}</button></div>
  </div>;
}

/** For a forgotten password: the recovery key unlocks this device and a new
 * password replaces the old one here. */
export function ResetPasswordPanel({ onCancel, onReset, onNotice }: { onCancel: () => void; onReset: () => void; onNotice: (text: string) => void }) {
  const { t } = useI18n();
  const [recoveryKey, setRecoveryKey] = useState("");
  const [password, setPassword] = useState("");
  const [again, setAgain] = useState("");
  const [working, setWorking] = useState(false);

  async function reset() {
    if (password.length < 12) { onNotice(t("Use at least 12 characters for this device password")); return; }
    if (password !== again) { onNotice(t("The two passwords differ")); return; }
    setWorking(true);
    try {
      await bridge.resetPassword(recoveryKey, password);
      setRecoveryKey("");
      setPassword("");
      setAgain("");
      onReset();
    } catch (error) {
      setWorking(false);
      const code = (error as { code?: string } | null)?.code;
      if (code === "invalid_credentials") onNotice(t("That recovery key does not open this vault · nothing was changed"));
      else if (code === "invalid_recovery_key") onNotice(t("That is not a recovery key · check it for typos"));
      else if (code === "recovery_not_enabled") onNotice(t("Recovery is off on this device · ask another of your devices to remove this one, then join again"));
      else onNotice(commandMessage(error, t("The password could not be replaced")));
    }
  }

  return <div className="empty-detail">
    <KeyRound size={25} /><h2>{t("Set a new password")}</h2>
    <span>{t("The recovery key unlocks this device, replaces the old password here, and removes any local key file on this device so you can recover from a lost key file. Your other devices keep their own passwords.")}</span>
    <div className="unlock-form"><input aria-label={t("Recovery key")} type="password" placeholder={t("Recovery key, OSM-RK1-…")} value={recoveryKey} disabled={working} onChange={(event) => setRecoveryKey(event.target.value)} /></div>
    <div className="unlock-form"><input aria-label={t("New device password")} type="password" placeholder={t("New password for this device")} value={password} disabled={working} onChange={(event) => setPassword(event.target.value)} /></div>
    <div className="unlock-form"><input aria-label={t("New device password again")} type="password" placeholder={t("The new password again")} value={again} disabled={working} onChange={(event) => setAgain(event.target.value)} /></div>
    <div className="form-actions join-actions"><button className="secondary" disabled={working} onClick={onCancel}>{t("Cancel")}</button><button className="generate-button" disabled={working || !recoveryKey.trim() || !password || !again} onClick={() => void reset()}>{working ? t("Unlocking…") : t("Set the new password")}</button></div>
  </div>;
}

/** Ephemeral printable offline Emergency Recovery Kit sheet. Rendered strictly
 * from memory-only Rust data and wiped from DOM/state on close, confirm, lock,
 * or vault switch. Never writes temporary files to disk. */
export function RecoveryKitPanel({
  kit,
  onClose,
  onConfirmStored,
}: {
  kit: RecoveryKitData;
  onClose: () => void;
  onConfirmStored: () => void;
}) {
  const { t } = useI18n();
  return <div className="recovery-kit-wrap">
    <p className="review-hint no-print">{t("Generated in memory only and never saved to disk. Print directly to paper and store it offline away from your devices and encrypted backups.")}</p>
    <section className="recovery-kit-sheet" data-testid="recovery-kit-sheet" aria-label={t("Printable emergency recovery sheet")}>
      <header className="recovery-kit-header">
        <div>
          <p className="recovery-kit-brand">Open Secret Manager</p>
          <h3>{t("Emergency Recovery Kit")}</h3>
        </div>
        <dl className="recovery-kit-meta">
          <div><dt>{t("Vault")}</dt><dd>{kit.vaultName}</dd></div>
          <div><dt>{t("Vault ID")}</dt><dd><code>{kit.vaultIdPrefix}</code></dd></div>
          <div><dt>{t("Created")}</dt><dd>{kit.createdDate}</dd></div>
        </dl>
      </header>
      <div className="recovery-kit-secret-grid">
        <div className="recovery-kit-key-block">
          <span className="recovery-kit-label">{t("Recovery key")}</span>
          <code className="recovery-kit-key" data-testid="recovery-kit-key">{kit.recoveryKey}</code>
          <p className="recovery-kit-caption">{t("Keep this sheet offline. Anyone with this recovery key and an encrypted backup (.osmbackup) or device vault file can read the vault.")}</p>
        </div>
        <div className="recovery-kit-qr-block">
          <svg
            className="recovery-kit-qr"
            data-testid="recovery-kit-qr"
            viewBox={`0 0 ${kit.qr.side} ${kit.qr.side}`}
            shapeRendering="crispEdges"
            role="img"
            aria-label={t("QR code of the recovery key")}
          >
            <rect width={kit.qr.side} height={kit.qr.side} fill="#ffffff" />
            <path d={kit.qr.path} fill="#000000" />
          </svg>
        </div>
      </div>
      <div className="recovery-kit-notes">
        <div className="recovery-kit-write-field">
          <span className="recovery-kit-label">{t("Device password hint (write by hand — never write the password itself)")}</span>
          <div className="recovery-kit-write-line" aria-hidden="true" />
        </div>
        <div className="recovery-kit-write-field">
          <span className="recovery-kit-label">{t("Encrypted backup (.osmbackup) location (write by hand)")}</span>
          <div className="recovery-kit-write-line" aria-hidden="true" />
        </div>
      </div>
      <div className="recovery-kit-steps">
        <h4>{t("Offline recovery instructions")}</h4>
        <ol>
          <li><strong>{t("Forgot a device's password:")}</strong> {t("On its lock screen, choose “Forgot the password? Use the recovery key”, then enter this key and a new password for that device.")}</li>
          <li><strong>{t("Lost every device:")}</strong> {t("Install Open Secret Manager on a new computer, choose “Restore from a backup instead”, pick your latest .osmbackup file, and enter this recovery key with a new password.")}</li>
          <li><strong>{t("Separate key and backups:")}</strong> {t("Store this paper sheet apart from your computers, phones, and backup drives. Restoring or starting over creates a new vault with a new recovery key.")}</li>
        </ol>
      </div>
    </section>
    <div className="form-actions no-print">
      <button type="button" className="secondary" onClick={onClose}>{t("Close")}</button>
      <button type="button" className="secondary" onClick={onConfirmStored}>{t("I stored it")}</button>
      <button type="button" className="generate-button" onClick={() => window.print()}><Printer size={14} aria-hidden="true" /> {t("Print…")}</button>
    </div>
  </div>;
}
