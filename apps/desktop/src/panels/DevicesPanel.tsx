// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
import { useEffect, useState } from "react";
import { Activity, CircleAlert, Copy, Fingerprint, Globe, ShieldCheck } from "lucide-react";
import { bridge } from "../bridge";
import { tStatic, useI18n } from "../i18n";
import { commandMessage, KEYSTORE_LOST, KEYSTORE_UNAVAILABLE, shortDevice, syncDetail, type InviteState } from "../uiHelpers";
import type { AddressProbeReport, BrowserInfo, BrowserStatus, DevicesInfo, InviteQr, MemberInfo, SyncDiagnosticsReport, SyncStatus } from "../types";

export type DevicesPanelProps = {
  sync: SyncStatus;
  devices: DevicesInfo;
  invite: InviteState | null;
  locked: boolean;
  onInvite: (votes: boolean, away?: boolean) => void;
  onAnswer: (accept: boolean) => void;
  onCancelInvite: () => void;
  onSync: () => void;
  onFound: () => void;
  onRemove: (device: string) => void;
  onCancelEnrollment: () => void;
  onRotateKey: () => void;
  onRejoined: () => void;
  onRecovered: (recoveryKey: string, summary: string) => void;
  /** Takes the owner to the unlock form, which this dialog covers. */
  onUnlock: () => void;
  /** Whether this device is joining with the vault it already has. */
  rejoining: boolean;
  onRejoining: (active: boolean) => void;
  /** Puts a removed device's copy away so that it can join again. */
  onReset: () => void;
  onNotice: (text: string) => void;
  onCopy: (text: string) => void;
  /** The relay was set or taken away here. */
  onRelayChanged: () => void;
};

function probeStatusText(status: AddressProbeReport["status"] | string): string {
  switch (status) {
    case "reachable": return tStatic("Reachable");
    case "connected": return tStatic("Connected");
    case "refused": return tStatic("Refused");
    case "timeout": return tStatic("Timed out");
    case "tls_mismatch": return tStatic("Certificate mismatch");
    case "tls_error": return tStatic("TLS error");
    case "tls_verified_not_registered": return tStatic("TLS verified (not registered)");
    case "removed": return tStatic("Removed");
    case "vault_mismatch": return tStatic("Vault mismatch");
    case "not_a_member": return tStatic("Not a member");
    case "unsupported_version": return tStatic("Version mismatch");
    case "not_enabled": return tStatic("Not enabled");
    case "origin_or_policy": return tStatic("Active (origin policy)");
    case "not_configured": return tStatic("Relay not configured");
    default: return tStatic("Unreachable");
  }
}

/** Explicit, user-triggered, read-only P2P & osm-relay connection diagnostics (#84).
 * Never runs automatically on mount, startup, or timers. */
function SyncDiagnosticsCard({ onNotice }: { onNotice: (text: string) => void }) {
  const { t } = useI18n();
  const [running, setRunning] = useState(false);
  const [report, setReport] = useState<SyncDiagnosticsReport | null>(null);

  async function runCheck() {
    if (running) return;
    setRunning(true);
    try {
      setReport(await bridge.diagnoseSyncConnections());
    } catch (error) {
      onNotice(commandMessage(error, t("The connection check could not be run")));
    } finally {
      setRunning(false);
    }
  }

  async function copySummary() {
    try {
      await bridge.copyDiagnosticsSummary();
      onNotice(t("Scrubbed diagnostics summary copied"));
    } catch (error) {
      onNotice(commandMessage(error, t("Diagnostics summary could not be copied")));
    }
  }

  return <section className="version-card diag-card" data-testid="sync-diagnostics-card" aria-label={t("Connection diagnostics")}>
    <div className="pq-head">
      <div>
        <strong><Activity size={14} aria-hidden="true" className="diag-heading-icon" /> {t("Connection diagnostics")}</strong>
        <span className="pq-status">{t("Runs only when you click the button — never in the background. Probes direct peer addresses (pinned mTLS), your configured osm-relay, and key epoch state.")}</span>
      </div>
    </div>
    <div className="form-actions">
      <button type="button" className="secondary" disabled={running} onClick={() => void runCheck()}>
        {running ? t("Checking connections…") : report ? t("Run check again") : t("Run connection check")}
      </button>
      {report && <button type="button" className="secondary" disabled={running} onClick={() => void copySummary()}>
        <Copy size={13} aria-hidden="true" /> {t("Copy diagnostics summary")}
      </button>}
    </div>
    {report && <div className="diag-results" data-testid="sync-diagnostics-results">
      <div className="diag-meta-line">
        {t("Epoch {epoch} ({pq}) · Quorum {quorum} · Sync: {state}", {
          epoch: report.epoch,
          pq: report.epochPq,
          quorum: report.quorum,
          state: report.syncState,
        })}
      </div>

      {report.peers.length === 0
        ? <p className="review-hint">{t("No other devices are enrolled in this vault.")}</p>
        : <div className="diag-peer-list">
          {report.peers.map((peer) => <div key={peer.device} className="diag-peer-card" data-testid={`diag-peer-${peer.device}`}>
            <div className="diag-peer-head">
              <strong>{t("Device {device}", { device: peer.device })}</strong>
              <span className={`diag-badge ${peer.reachable ? "diag-ok" : "diag-warn"}`}>
                {peer.reachable ? t("Reachable") : t("Unreachable")}
              </span>
            </div>
            {peer.addresses.length === 0
              ? <span className="peer-addresses">{t("No direct address recorded")}</span>
              : <ul className="diag-address-list">
                {peer.addresses.map((addr) => <li key={addr.address} className="diag-address-row">
                  <code>{addr.address}</code>
                  <span className={`diag-badge ${addr.status === "reachable" ? "diag-ok" : "diag-warn"}`}>
                    {probeStatusText(addr.status)}
                    {addr.tlsVerified ? ` · ${t("pinned mTLS")}` : ` · ${t("mTLS unverified")}`}
                    {addr.latencyMs !== null ? ` · ${addr.latencyMs} ms` : ""}
                  </span>
                </li>)}
              </ul>}
            {peer.hints.map((hint, idx) => <p key={idx} className="diag-hint">{hint}</p>)}
          </div>)}
        </div>}

      <div className="diag-peer-card" data-testid="diag-relay-card">
        <div className="diag-peer-head">
          <strong>{report.relay.configured && report.relay.address ? t("Relay ({address})", { address: report.relay.address }) : t("Relay not configured")}</strong>
          <span className={`diag-badge ${report.relay.connected ? "diag-ok" : report.relay.configured ? "diag-warn" : "diag-neutral"}`}>
            {probeStatusText(report.relay.status)}
            {report.relay.latencyMs !== null ? ` · ${report.relay.latencyMs} ms` : ""}
          </span>
        </div>
        {report.relay.wssEndpoint && report.relay.wssStatus && (
          <span className="peer-addresses">
            {t("WSS endpoint {endpoint}: {status}", {
              endpoint: report.relay.wssEndpoint,
              status: probeStatusText(report.relay.wssStatus),
            })}
            {report.relay.wssLatencyMs !== null ? ` · ${report.relay.wssLatencyMs} ms` : ""}
          </span>
        )}
        {report.relay.hints.map((hint, idx) => <p key={idx} className="diag-hint">{hint}</p>)}
      </div>

      {report.hints.length > 0 && <div className="diag-hints-box">
        <strong>{t("Troubleshooting hints")}</strong>
        <ul>{report.hints.map((hint, idx) => <li key={idx}>{hint}</li>)}</ul>
      </div>}
    </div>}
  </section>;
}

/** The relay the vault's devices reach each other through when they are on
 * different networks, which the owner runs and sets up here once. */
function RelaySection({ relay, locked, onChanged, onNotice }: { relay: DevicesInfo["relay"]; locked: boolean; onChanged: () => void; onNotice: (text: string) => void }) {
  const { t } = useI18n();
  const [editing, setEditing] = useState(false);
  const [code, setCode] = useState("");
  const [stopping, setStopping] = useState(false);
  async function save(value: string | null) {
    try {
      await bridge.setRelay(value);
      setEditing(false); setCode(""); setStopping(false);
      onNotice(value === null ? t("Relay no longer used · your other devices stop using it once they sync") : t("Relay set · your other devices use it once they sync"));
      onChanged();
    } catch (error) {
      onNotice(commandMessage(error, t("The relay could not be set")));
    }
  }
  if (editing) {
    return <div>
      <p className="review-hint">{t("A relay passes your devices' encrypted connections along when they are on different networks, such as a phone on mobile data and this computer at home. It cannot read them or pass for a device. Run ")}<code>osm-relay</code>{t(" on a machine they can all reach, and paste the code it prints.")}</p>
      <textarea className="join-code" aria-label={t("Relay code")} rows={3} value={code} onChange={(event) => setCode(event.target.value)} placeholder="OSM-RELAY1-…" />
      <div className="form-actions"><button className="secondary" onClick={() => { setEditing(false); setCode(""); }}>{t("Cancel")}</button><button className="generate-button" disabled={!code.trim()} onClick={() => void save(code)}>{t("Use this relay")}</button></div>
    </div>;
  }
  if (!relay) {
    return <button className="link-button" disabled={locked} onClick={() => setEditing(true)}>{t("On different networks? Reach your devices through a relay you run…")}</button>;
  }
  return <div className="peer-row relay-row">
    <div className="device-icon"><Globe size={18} /></div>
    <div><strong>{t("Relay")}</strong><span>{relay.address} · {relay.connected ? t("connected") : t("not connected")}</span></div>
    {stopping
      ? <div className="form-actions"><button className="secondary" onClick={() => setStopping(false)}>{t("Keep it")}</button><button className="generate-button" onClick={() => void save(null)}>{t("Stop using it")}</button></div>
      : <div className="form-actions"><button className="secondary" disabled={locked} onClick={() => setEditing(true)}>{t("Change…")}</button><button className="secondary" disabled={locked} onClick={() => setStopping(true)}>{t("Stop using it…")}</button></div>}
  </div>;
}

/** A phone's invitation as a QR code, dark on light with its border, as scanners expect whatever the window's colours. */
function InvitationQr({ qr }: { qr: InviteQr }) {
  const { t } = useI18n();
  return <svg className="invite-qr" viewBox={`0 0 ${qr.side} ${qr.side}`} shapeRendering="crispEdges" role="img" aria-label={t("QR code of the invitation")}><rect width={qr.side} height={qr.side} fill="#fff" /><path d={qr.path} fill="#000" /></svg>;
}

/** The addresses of a device after the one shown first: for this device,
 * where it tells the others it can be reached, which they learn as they
 * connect; for another, where else it is tried. */
function addressLine(member: MemberInfo): string | null {
  if (member.thisDevice) return member.addresses.length > 0 ? tStatic("Tells your other devices it is at {addresses}", { addresses: member.addresses.join(", ") }) : null;
  const rest = member.addresses.filter((address) => address !== member.address);
  return rest.length > 0 ? tStatic("Also at {addresses}", { addresses: rest.join(", ") }) : null;
}

/** Says how many devices a change needs, in terms the owner can act on. */
function quorumHint(devices: DevicesInfo): string {
  const listed = devices.members.filter((member) => !member.cutOff);
  const count = listed.length;
  if (count <= 1) return tStatic("Each device keeps a full encrypted copy and they sync directly, with no server. You will compare a six-digit code on both screens.");
  const voting = listed.filter((member) => member.votes).length;
  const others = voting < count ? tStatic(" Devices that do not vote never count toward this.") : "";
  if (voting === 1) return tStatic("Adding or removing a device needs only the device that votes to be online. It cannot itself be removed while it is the only one: invite a computer that votes first.{others}", { others });
  if (voting === 2) return tStatic("Adding or removing a device needs both devices that vote online. With three that vote, one can be away or lost and still be removed.{others}", { others });
  return tStatic("Adding or removing a device needs {quorum} of the {voting} devices that vote online. A locked device still counts while its app is open.{others}", { quorum: devices.quorum, voting, others });
}

/** The last resort when too many devices are lost for the rest to remove
 * them: this device starts a new vault from what it holds. */
function RecoverPanel({ onCancel, onRecovered, onNotice }: { onCancel: () => void; onRecovered: (recoveryKey: string, summary: string) => void; onNotice: (text: string) => void }) {
  const { t } = useI18n();
  const [password, setPassword] = useState("");
  const [working, setWorking] = useState(false);

  async function recover() {
    setWorking(true);
    try {
      const result = await bridge.recoverVault(password);
      setPassword("");
      const carried = result.items === 1 ? t("{count} item carried over", { count: result.items }) : t("{count} items carried over", { count: result.items });
      const conflicts = result.conflicts > 0 ? t(" · {count} still need your decision", { count: result.conflicts }) : "";
      const held = result.heldLeftBehind > 0 ? t(" · {count} held for review stayed in the old vault", { count: result.heldLeftBehind }) : "";
      onRecovered(result.recoveryKey, t("New vault started · {carried}{conflicts}{held}", { carried, conflicts, held }));
    } catch (error) {
      setWorking(false);
      onNotice(commandMessage(error, t("The new vault could not be started")));
    }
  }

  return <div className="device-panel">
    <div className="conflict-banner"><CircleAlert size={16} /><div><strong>{t("Start over as a new vault")}</strong><span>{t("Use this only when you cannot reach enough of your devices to remove the lost ones. If they can be reached, remove the lost device instead.")}</span></div></div>
    <p className="review-hint">{t("This device makes a new vault from what it holds now: the current version of every item, without earlier history. The new vault has new keys and a new recovery key, which you will be shown once.")}</p>
    <p className="review-hint">{t("Your other devices are not part of the new vault and can no longer sync with this one. On each device you still have, join again with an invitation from here. A lost device keeps what it already had, so change any passwords it could have seen.")}</p>
    <p className="review-hint">{t("The old vault is not deleted. It is moved, untouched, to an archive folder next to the new one.")}</p>
    <div className="unlock-form"><input aria-label={t("Vault password")} type="password" placeholder={t("Vault password, to confirm")} value={password} disabled={working} onChange={(event) => setPassword(event.target.value)} /></div>
    <div className="form-actions"><button className="secondary" disabled={working} onClick={onCancel}>{t("Cancel")}</button><button className="generate-button" disabled={working || !password} onClick={() => void recover()}>{working ? t("Starting the new vault…") : t("Start over as a new vault")}</button></div>
  </div>;
}

/** For a device left behind when another one started over as a new vault:
 * nothing removed it, so the owner says so here. Its copy goes to an archive
 * folder and the device can then join the new vault. */
function LeavePanel({ onCancel, onNotice }: { onCancel: () => void; onNotice: (text: string) => void }) {
  const { t } = useI18n();
  const [password, setPassword] = useState("");
  const [working, setWorking] = useState(false);

  async function leave() {
    setWorking(true);
    try {
      // On success the shell reports the reset, which closes this dialog.
      await bridge.leaveVault(password);
      setPassword("");
    } catch (error) {
      setWorking(false);
      onNotice(commandMessage(error, t("This device's copy could not be put away")));
    }
  }

  return <div className="device-panel">
    <div className="conflict-banner"><CircleAlert size={16} /><div><strong>{t("Put this device's copy away")}</strong><span>{t("Use this only if this vault was replaced: another of your devices started over as a new vault, and this one was left behind.")}</span></div></div>
    <p className="review-hint">{t("This device's copy of the vault is moved, untouched, to an archive folder on this computer. Nothing is deleted. Afterwards this device has no vault, and joins the new one with an invitation from the device that started it. Anything changed here that never reached that device stays in the archived copy only.")}</p>
    <p className="review-hint">{t("If your other devices still use this vault, do not do this; remove this device from one of them instead. Put away like this, it would still count as one of the vault's devices and never answer, which can leave the others unable to add or remove a device.")}</p>
    <div className="unlock-form"><input aria-label={t("Device password")} type="password" placeholder={t("This device's password, to confirm")} value={password} disabled={working} onChange={(event) => setPassword(event.target.value)} /></div>
    <div className="form-actions"><button className="secondary" disabled={working} onClick={onCancel}>{t("Cancel")}</button><button className="generate-button" disabled={working || !password} onClick={() => void leave()}>{working ? t("Putting it away…") : t("Put this copy away")}</button></div>
  </div>;
}

/** A device that joined from another one has its own root key, so the
 * recovery key must be entered once before it can unlock this device. */
export function RecoveryPrompt({ onEnable }: { onEnable: (recoveryKey: string) => void }) {
  const { t } = useI18n();
  const [recoveryKey, setRecoveryKey] = useState("");
  return <div className="device-panel recovery-prompt">
    <p className="review-hint">{t("Recovery is off on this device. Enter the vault's recovery key once so a forgotten password can be recovered here too. It is checked before it is accepted.")}</p>
    <div className="unlock-form"><input aria-label={t("Recovery key")} type="password" placeholder="OSM-RK1-…" value={recoveryKey} onChange={(event) => setRecoveryKey(event.target.value)} /><button disabled={!recoveryKey.trim()} onClick={() => { onEnable(recoveryKey); setRecoveryKey(""); }}>{t("Turn on")}</button></div>
  </div>;
}

/** Joins a vault from an invitation. With `keepsVault`, this device already
 * holds the vault and only joins its devices, so no new password is asked. */
export function JoinPanel({ keepsVault, onCancel, onJoined, onNotice }: { keepsVault?: boolean; onCancel: () => void; onJoined: () => void; onNotice: (text: string) => void }) {
  const { t } = useI18n();
  const [code, setCode] = useState("");
  const [sas, setSas] = useState<string | null>(null);
  const [password, setPassword] = useState("");
  const [waiting, setWaiting] = useState(false);

  async function connect() {
    try {
      setSas((await bridge.joinStart(code.trim())).sas);
    } catch (error) {
      onNotice(commandMessage(error, t("Could not reach the inviting device")));
    }
  }

  async function finish() {
    if (!keepsVault && password.length < 12) { onNotice(t("Use at least 12 characters for this device password")); return; }
    setWaiting(true);
    try {
      // Resolves once the owner also confirms on the inviting device and
      // the vault's devices have enrolled this one.
      await bridge.joinFinish(keepsVault ? undefined : password);
      setPassword("");
      onJoined();
    } catch (error) {
      setWaiting(false);
      setSas(null);
      onNotice(commandMessage(error, t("Joining did not complete")));
    }
  }

  async function cancel() {
    await bridge.cancelJoin().catch(() => {});
    onCancel();
  }

  if (!sas) {
    return <div className="empty-detail">
      <Fingerprint size={25} /><h2>{keepsVault ? t("Join your other device") : t("Join an existing vault")}</h2>
      <span>{t("On your other device, open Devices and choose Invite a device. Paste the invitation here.")}</span>
      <textarea className="join-code" aria-label={t("Invitation")} rows={4} value={code} onChange={(event) => setCode(event.target.value)} placeholder="OSM-PAIR1-…" />
      <div className="form-actions join-actions"><button className="secondary" onClick={() => void cancel()}>{t("Cancel")}</button><button className="generate-button" disabled={!code.trim()} onClick={() => void connect()}>{t("Continue")}</button></div>
    </div>;
  }
  return <div className="empty-detail">
    <ShieldCheck size={25} /><h2>{t("Compare the codes")}</h2>
    <span>{t("The other device shows a code too. Continue only if they are identical.")}</span>
    <div className="sas-code">{sas}</div>
    {!keepsVault && <div className="unlock-form"><input aria-label={t("New device password")} type="password" placeholder={t("New password for this device")} value={password} disabled={waiting} onChange={(event) => setPassword(event.target.value)} /></div>}
    <div className="form-actions join-actions"><button className="secondary" disabled={waiting} onClick={() => void cancel()}>{t("They differ")}</button><button className="generate-button" disabled={waiting || (!keepsVault && !password)} onClick={() => void finish()}>{waiting ? t("Waiting for your other devices…") : t("Codes match · join")}</button></div>
  </div>;
}

export function DevicesPanel({ sync, devices, invite, locked, onInvite, onAnswer, onCancelInvite, onSync, onFound, onRemove, onCancelEnrollment, onRotateKey, onRejoined, onRecovered, onUnlock, rejoining, onRejoining: setRejoining, onReset, onNotice, onCopy, onRelayChanged }: DevicesPanelProps) {
  const { t } = useI18n();
  const [removing, setRemoving] = useState<string | null>(null);
  const [rotating, setRotating] = useState(false);
  const [choosing, setChoosing] = useState(false);
  const [away, setAway] = useState(false);
  const [resetting, setResetting] = useState(false);
  const [recovering, setRecovering] = useState(false);
  const [leaving, setLeaving] = useState(false);

  if (recovering) return <RecoverPanel onCancel={() => setRecovering(false)} onRecovered={onRecovered} onNotice={onNotice} />;
  if (leaving && devices.setup === "ready") return <LeavePanel onCancel={() => setLeaving(false)} onNotice={onNotice} />;
  if (devices.setup === "removed") {
    return <div className="device-panel">
      <div className="conflict-banner"><CircleAlert size={16} /><div><strong>{t("This device was removed from the vault")}</strong><span>{t("Your other devices moved to a new key that this device never received. It gets no further changes, and nothing it writes is accepted by them. What it already held stays readable here.")}</span></div></div>
      <p className="review-hint">{t("A removed device is normally reset on its own. That did not finish here. Resetting moves this device's copy to an archive folder on this computer; it is not deleted. Afterwards, join again with an invitation from one of your other devices.")}</p>
      {resetting
        ? <div className="form-actions"><button className="secondary" onClick={() => setResetting(false)}>{t("Keep it as it is")}</button><button className="generate-button" onClick={() => { setResetting(false); onReset(); }}>{t("Reset this device")}</button></div>
        : <button className="generate-button" onClick={() => setResetting(true)}>{t("Reset this device to join again…")}</button>}
    </div>;
  }
  if (invite?.sas) {
    return <div className="device-panel">
      <p className="review-hint">{t("Compare this code with the one on the other device. Confirm only if they are identical.")}</p>
      <div className="sas-code">{invite.sas}</div>
      <div className="form-actions"><button className="secondary" onClick={() => onAnswer(false)}>{t("They differ")}</button><button className="generate-button" onClick={() => onAnswer(true)}>{t("Codes match")}</button></div>
    </div>;
  }
  if (invite) {
    return <div className="device-panel">
      <p className="review-hint">{t("For {kind}. {how} It works once and expires in 15 minutes.", {
        kind: invite.votes ? t("a computer that is usually on: it will vote") : t("a phone, or a computer often off: it will not vote"),
        how: invite.votes ? t("On the other device, choose “Join a vault from another device” and paste this invitation.") : t("On a phone, choose Scan the QR code and point it here; on a computer, choose “Join a vault from another device” and paste this invitation."),
      })}</p>
      {invite.away && <p className="review-hint">{t("This invitation also holds your relay's key, so show it only to the device you are adding. That device reaches this one through the relay.")}</p>}
      {!invite.votes && <InvitationQr qr={invite.qr} />}
      <div className="generated-value"><code>{invite.code}</code><button onClick={() => onCopy(invite.code)} title={t("Copy invitation")}><Copy size={16} /></button></div>
      <p className="review-hint">{t("Waiting for the other device… The vault stays unlocked here meanwhile for the time without activity set in Settings; locking it ends the pairing.")}</p>
      <div className="form-actions"><button className="secondary" onClick={onCancelInvite}>{t("Cancel")}</button></div>
    </div>;
  }
  if (devices.setup === "paired-before") {
    if (rejoining) return <JoinPanel keepsVault onCancel={() => setRejoining(false)} onJoined={() => { setRejoining(false); onRejoined(); }} onNotice={onNotice} />;
    return <div className="device-panel">
      <p className="review-hint">{t("This device was paired by an earlier version. Your devices now agree together on which devices belong to the vault, so that a lost one can be removed. Set that up on one of the two devices only, then invite the other from it. Both keep their vaults.")}</p>
      {locked
        ? <button className="generate-button" onClick={onUnlock}>{t("Unlock to continue")}</button>
        : <><button className="generate-button" onClick={onFound}>{t("Set it up on this device")}</button>
          <button className="secondary" onClick={() => setRejoining(true)}>{t("I set it up on the other device · join with an invitation")}</button></>}
    </div>;
  }
  if (devices.setup === "joining") {
    return <div className="device-panel"><p className="review-hint">{t("This device is joining a vault. It becomes a member once the vault's devices have enrolled it.")}</p></div>;
  }
  if (devices.setup === "control_missing") {
    return <div className="device-panel control-missing">
      <p className="review-hint">{t("This device holds no record of which devices belong to the vault, though the vault has other devices. It takes in nothing your other devices send, and cannot set that record up on its own: a device removed meanwhile could be taken for one of yours. Your vault works here as before. Start over from this device's copy to make a new vault of what it holds, then invite your other devices to it, and remove this device on one of them.")}</p>
      {locked
        ? <button className="generate-button" onClick={onUnlock}>{t("Unlock to continue")}</button>
        : <button className="generate-button" onClick={() => setRecovering(true)}>{t("Start over from this device's copy")}</button>}
    </div>;
  }
  if (devices.setup === "keystore_unavailable" || devices.setup === "keystore_lost") {
    return <div className="device-panel keystore-refused"><p className="review-hint">{devices.setup === "keystore_lost" ? t(KEYSTORE_LOST) : t(KEYSTORE_UNAVAILABLE)}</p>{locked && <button className="generate-button" onClick={onUnlock}>{t("Unlock")}</button>}</div>;
  }
  if (devices.setup !== "ready") {
    return <div className="device-panel"><p className="review-hint">{locked ? t("Unlock the vault to set up its devices.") : t("Devices are being set up…")}</p>{locked && <button className="generate-button" onClick={onUnlock}>{t("Unlock")}</button>}</div>;
  }

  if (choosing && !invite) {
    return <div className="device-panel">
      <p className="review-hint">{t("What kind of device are you adding? The devices that vote decide together which devices belong to the vault: adding or removing one needs most of them online. A device that does not vote holds the keys and syncs like the others, and being off never holds anything up.")}</p>
      {devices.relay?.connected && <label className="check-row"><input type="checkbox" checked={away} onChange={(event) => setAway(event.target.checked)} /> <span>{t("The new device is away from your networks, and reaches this one through your relay. The invitation then holds your relay's key: show it only to that device.")}</span></label>}
      <button className="generate-button" onClick={() => { setChoosing(false); setAway(false); onInvite(true, away && !!devices.relay?.connected); }}>{t("A computer that is usually on · it votes")}</button>
      <button className="secondary" onClick={() => { setChoosing(false); setAway(false); onInvite(false, away && !!devices.relay?.connected); }}>{t("A phone, or a computer often off · it does not vote")}</button>
      <div className="form-actions"><button className="secondary" onClick={() => { setChoosing(false); setAway(false); }}>{t("Cancel")}</button></div>
    </div>;
  }

  const others = devices.members.filter((member) => !member.thisDevice);
  // This device first, then the others in the shell's order.
  const members = [...devices.members.filter((member) => member.thisDevice), ...others];
  const pending = devices.pending;
  const replaced = sync.replaced.filter((id) => others.some((member) => member.id === id));
  // The vault's only device that votes cannot be removed: no change could
  // complete without it.
  const onlyVoter = devices.members.filter((member) => member.votes && !member.cutOff).length === 1;
  const activeMembers = devices.members.filter((member) => !member.cutOff);
  const pendingPqCount = activeMembers.filter((member) => member.pqReady === false).length;
  const pqSummary = pendingPqCount > 0
    ? (pendingPqCount === 1
      ? t("Waiting for {count} device to register a post-quantum key (ML-KEM-768)", { count: pendingPqCount })
      : t("Waiting for {count} devices to register a post-quantum key (ML-KEM-768)", { count: pendingPqCount }))
    : devices.epochPq === "hybrid"
      ? t("Post-quantum hybrid (ML-KEM-768 + X25519) · transport and key envelopes")
      : devices.epochPq === "local"
        ? t("Post-quantum hybrid ready (ML-KEM-768 + X25519) · local epoch key")
        : t("Current key was sealed classically · all devices are ready to rotate to ML-KEM-768 + X25519");
  return <div className="device-panel">
    {devices.networkKey === "in_file" && <p className="review-hint">{t("No keystore on this computer sealed this device's network key, so it is kept in a file only your account can read. It is sealed the next time the app starts with a keystore that answers.")}</p>}
    {replaced.length > 0 && <div className="conflict-banner"><CircleAlert size={16} /><div><strong>{t("Device {device} answers as a different device", { device: shortDevice(replaced[0]) })}</strong><span>{t("Something else now answers at its address, so this device refuses it and cannot sync with it. If you started over as a new vault on that device, this copy was left behind: put it away to join the new vault. If you did not, change nothing here.")}</span></div><button className="conflict-action" onClick={() => setLeaving(true)}>{t("Put this copy away…")}</button></div>}
    {members.map((member) => <div key={member.id} className="peer-row">
      <div className="device-icon"><Fingerprint size={18} /></div>
      <div><strong>{member.thisDevice ? t("This device") : t("Device {device}", { device: shortDevice(member.id) })}</strong><span>{member.thisDevice ? shortDevice(member.id) : sync.replaced.includes(member.id) ? t("{address} · answers as a different device", { address: member.address ?? t("Its address") }) : member.address ?? t("Address not known yet")}{member.votes ? (onlyVoter && !member.thisDevice && !member.cutOff ? t(" · the only device that votes") : "") : t(" · does not vote")}{member.pqReady === false ? t(" · classical key only") : ""}</span>{addressLine(member) && <span className="peer-addresses">{addressLine(member)}</span>}{member.cutOff && <span className="peer-addresses cut-off-note">{member.thisDevice ? t("Cut off: a change no device signed took this device out of your devices, so it no longer takes part in their decisions.") : member.votes ? t("Cut off: a change no device signed took it out of your devices, so it cannot be removed, and what it signs is still trusted. To be rid of it, start over as a new vault.") : t("Cut off: a change no device signed took it out of your devices. The device that leads puts it back, if it has this version of the app; then it can be removed.")}</span>}</div>
      {!member.thisDevice && !member.cutOff && !pending && !(member.votes && onlyVoter) && (removing === member.id
        ? <div className="form-actions"><button className="secondary" onClick={() => setRemoving(null)}>{t("Keep")}</button><button className="generate-button" onClick={() => { setRemoving(null); onRemove(member.id); }}>{t("Remove")}</button></div>
        : <button className="secondary" disabled={locked} onClick={() => setRemoving(member.id)}>{t("Remove…")}</button>)}
    </div>)}
    {removing && <p className="review-hint">{t("Removing a device moves the others to a new key that it never receives. It keeps what it already had, so change any passwords it could have seen. This cannot be undone.")}</p>}
    {pending && pending.kind === "enroll" && <div className="conflict-banner"><CircleAlert size={16} /><div><strong>{pending.cancelled ? t("Cancelling an enrollment") : t("Device {device} is joining", { device: shortDevice(pending.device) })}</strong><span>{pending.cancelled ? t("Your devices are undoing it.") : t("It becomes a member{suffix} once it has caught up. Until then no other device can be added or removed. If it never finishes, cancel it; it has received no key.", { suffix: pending.votes ? "" : t(" without a vote") })}</span></div>{!pending.cancelled && <button className="conflict-action" disabled={locked} onClick={onCancelEnrollment}>{t("Cancel enrollment")}</button>}</div>}
    {pending && pending.kind === "remove" && <div className="conflict-banner"><CircleAlert size={16} /><div><strong>{t("Removing device {device}", { device: shortDevice(pending.device) })}</strong><span>{t("Waiting for the remaining devices. The new key takes effect only when they have all agreed; bring them online to finish.")}</span></div></div>}
    <div className="version-card pq-card">
      <div className="pq-head">
        <div>
          <strong>{t("Key epoch {epoch}", { epoch: devices.epoch })}</strong>
          <span className="pq-status">{pqSummary}</span>
        </div>
        {!rotating && <button className="secondary" disabled={locked || Boolean(pending)} onClick={() => setRotating(true)}>{t("Rotate key…")}</button>}
      </div>
      {rotating && <>
        <p className="review-hint">{t("Moves your vault to a new key epoch without removing any device. New changes use the new key, sealed with ML-KEM-768 + X25519 for every ready device. Earlier epochs stay readable.")}</p>
        <div className="form-actions">
          <button className="secondary" onClick={() => setRotating(false)}>{t("Cancel")}</button>
          <button className="generate-button" disabled={locked || Boolean(pending)} onClick={() => { setRotating(false); onRotateKey(); }}>{t("Rotate key")}</button>
        </div>
      </>}
    </div>
    <RelaySection relay={devices.relay} locked={locked} onChanged={onRelayChanged} onNotice={onNotice} />
    <SyncDiagnosticsCard onNotice={onNotice} />
    <p className="review-hint">{syncDetail(sync)}{sync.pending > 0 ? t(" · {count} waiting for unlock", { count: sync.pending }) : ""}</p>
    <p className="review-hint">{quorumHint(devices)}</p>
    {locked && <p className="review-hint">{t("The vault is locked. This device still syncs and takes part in decisions, but adding or removing a device needs it unlocked.")}</p>}
    <div className="form-actions">
      {others.some((member) => !member.cutOff) && <button className="secondary" onClick={onSync} disabled={sync.state === "syncing"}>{t("Sync now")}</button>}
      {locked
        ? <button className="generate-button" onClick={onUnlock}>{t("Unlock to invite a device")}</button>
        : <button className="generate-button" onClick={() => setChoosing(true)} disabled={Boolean(pending)}>{t("Invite a device")}</button>}
    </div>
    {others.length > 0 && <button className="link-button" onClick={() => setRecovering(true)}>{t("Lost devices and cannot remove them? Start over as a new vault…")}</button>}
    {others.length > 0 && <button className="link-button" onClick={() => setLeaving(true)}>{t("Another device started over? Put this copy away to join it…")}</button>}
  </div>;
}

export function BrowserPanel({ locked, onNotice }: { locked: boolean; onNotice: (text: string) => void }) {
  const { t } = useI18n();
  const [status, setStatus] = useState<BrowserStatus | null>(null);
  useEffect(() => { void bridge.browserStatus().then(setStatus).catch(() => {}); }, []);

  async function change(browser: BrowserInfo, connect: boolean) {
    try {
      setStatus(await (connect ? bridge.connectBrowser(browser.id) : bridge.disconnectBrowser(browser.id)));
      onNotice(connect ? t("{name} can now reach this app", { name: browser.name }) : t("{name} can no longer reach this app", { name: browser.name }));
    } catch (error) {
      const code = (error as { code?: string } | null)?.code;
      onNotice(code === "host_missing" ? t("The program that browsers start was not found beside this app")
        : code === "temporary_place" ? t("This app is running from a place that is gone when it quits")
        : code === "no_browser" ? t("{name} was not found on this device", { name: browser.name })
        : commandMessage(error, connect ? t("{name} could not be connected", { name: browser.name }) : t("{name} could not be disconnected", { name: browser.name })));
    }
  }

  if (!status) return <div className="device-panel"><p className="review-hint">{t("Looking…")}</p></div>;
  if (!status.supported) return <div className="device-panel"><p className="review-hint">{t("Filling into a browser is not available on this system.")}</p></div>;
  return <div className="device-panel">
    <p className="review-hint">{t("A browser extension can ask this app to fill a login into the page you are on. Each time, this window comes forward and you choose the login here; only its user name and password go to that page. The extension never sees what your vault holds.")}</p>
    {!status.listening && <div className="conflict-banner"><CircleAlert size={16} /><div><strong>{t("This app is not listening for the browser")}</strong><span>{status.problem ?? t("It could not start listening.")}</span></div></div>}
    {locked && <p className="review-hint">{t("Unlock the vault to connect or disconnect browsers.")}</p>}
    {status.browsers.length === 0 && <p className="review-hint">{t("No browser this app can connect was found on this account.")}</p>}
    {status.browsers.map((browser) => <div key={browser.id} className="peer-row">
      <div className="device-icon"><Globe size={18} /></div>
      <div><strong>{browser.name}</strong><span>{browser.state === "connected" ? t("Connected") : browser.state === "other" ? browser.pointsTo ? t("Set up to start another program: {target}", { target: browser.pointsTo }) : t("Set up for something other than this app") : t("Not connected")}</span></div>
      {browser.state === "connected"
        ? <button className="secondary" disabled={locked} onClick={() => void change(browser, false)}>{t("Disconnect")}</button>
        : <button className="secondary" disabled={locked || !status.host || status.temporaryPlace} onClick={() => void change(browser, true)}>{browser.state === "other" ? t("Repair") : t("Connect")}</button>}
    </div>)}
    {!status.host && <p className="review-hint">{t("The program that browsers start to reach this app was not found beside it, so no browser can be connected.")}</p>}
    {status.temporaryPlace && <p className="review-hint">{t("This app is running from a place that is gone when it quits, so no browser can be pointed at it. Install the app first (on a Mac, move it into Applications and open it from there), then connect the browser.")}</p>}
    <p className="review-hint">{t("Connecting writes one small file into the browser's own folder. It says where that program is and which one extension may start it. Disconnecting removes the file.")}</p>
    <p className="review-hint">{t("Install the extension from the Chrome Web Store or Firefox's add-ons site, then connect that browser here. Connecting changes nothing you would notice until the extension is installed.")}</p>
  </div>;
}
