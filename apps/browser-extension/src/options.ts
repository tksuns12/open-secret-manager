// The extension's options:
// 1. Access to all https sites (passkeys and cross-origin payment card frames).
// 2. Track 1 remote-device pairing (`OSM-BROWSER1-` + 6-digit SAS over relay)
//    so this browser can fill from a paired phone or other device without a
//    local desktop install. Secret material never leaves background.ts or
//    `chrome.storage.local`.

import { applyDocumentI18n, msg } from "./i18n.ts";
import { defaultBrowserLabel, type RemoteStatusSnapshot } from "./relay-transport.ts";

// Only https sites, all the extension serves: `<all_urls>` would also take
// plain http pages and the computer's own files, which Firefox lists as a
// second switch.
const ALL_SITES = { origins: ["https://*/*"] };
const box = document.getElementById("all-sites") as HTMLInputElement;
const state = document.getElementById("state") as HTMLElement;

const remoteUnavailableEl = document.getElementById("remote-unavailable") as HTMLParagraphElement;
const pairedPanelEl = document.getElementById("remote-paired-panel") as HTMLDivElement;
const deviceLabelEl = document.getElementById("remote-device-label") as HTMLElement;
const pairedMetaEl = document.getElementById("remote-paired-meta") as HTMLParagraphElement;
const modeRemoteRadio = document.getElementById("mode-remote") as HTMLInputElement;
const modeNativeRadio = document.getElementById("mode-native") as HTMLInputElement;
const disconnectBtn = document.getElementById("remote-disconnect") as HTMLButtonElement;

const pairForm = document.getElementById("remote-pair-form") as HTMLFormElement;
const linkCodeInput = document.getElementById("remote-link-code") as HTMLTextAreaElement;
const browserNameInput = document.getElementById("remote-browser-name") as HTMLInputElement;
const pairBtn = document.getElementById("remote-pair-btn") as HTMLButtonElement;

const sasBoxEl = document.getElementById("remote-sas-box") as HTMLDivElement;
const sasCodeEl = document.getElementById("remote-sas-code") as HTMLDivElement;
const sasPromptEl = document.getElementById("remote-sas-prompt") as HTMLParagraphElement;
const pairCancelBtn = document.getElementById("remote-pair-cancel") as HTMLButtonElement;

const remoteStatusEl = document.getElementById("remote-status") as HTMLParagraphElement;

applyDocumentI18n();
browserNameInput.value = defaultBrowserLabel();

async function shown() {
  box.checked = await chrome.permissions.contains(ALL_SITES);
  state.textContent = box.checked
    ? msg("optionsStateOn", "On: the extension has access to all sites.")
    : msg("optionsStateOff", "Off: the extension has access only to the page you press its button on.");
}

box.addEventListener("change", () => {
  // Asked for in the owner's click, as the browser requires.
  const asked = box.checked ? chrome.permissions.request(ALL_SITES) : chrome.permissions.remove(ALL_SITES);
  void asked.catch(() => false).finally(() => { void shown(); });
});
chrome.permissions.onAdded.addListener(() => { void shown(); });
chrome.permissions.onRemoved.addListener(() => { void shown(); });
void shown();

function formatSas(sas: string): string {
  return sas.length === 6 ? `${sas.slice(0, 3)} ${sas.slice(3)}` : sas;
}

function setRemoteStatus(kind: "info" | "error" | "none", text: string) {
  remoteStatusEl.dataset.kind = kind;
  remoteStatusEl.textContent = text;
}

function renderRemote(snapshot: RemoteStatusSnapshot) {
  if (!snapshot.wasmAvailable) {
    remoteUnavailableEl.hidden = false;
    pairedPanelEl.hidden = true;
    pairForm.hidden = true;
    sasBoxEl.hidden = true;
    setRemoteStatus("none", "");
    return;
  }
  remoteUnavailableEl.hidden = true;

  const isPairing = snapshot.pairing.state === "connecting" || snapshot.pairing.state === "awaiting_confirm";

  if (snapshot.paired && !isPairing) {
    pairedPanelEl.hidden = false;
    pairForm.hidden = true;
    sasBoxEl.hidden = true;
    deviceLabelEl.textContent = snapshot.paired.deviceLabel;
    pairedMetaEl.textContent = msg(
      "optionsRemotePairedMeta",
      "Paired as \"$1\" via $2 (fingerprint $3).",
      [snapshot.paired.browserLabel, snapshot.paired.relayHost, snapshot.paired.devicePinShort],
    );
    modeRemoteRadio.checked = snapshot.mode === "remote";
    modeNativeRadio.checked = snapshot.mode === "native";
  } else {
    pairedPanelEl.hidden = true;
    pairForm.hidden = snapshot.pairing.state === "awaiting_confirm";
    pairBtn.disabled = snapshot.pairing.state === "connecting";
  }

  if (snapshot.pairing.state === "connecting") {
    sasBoxEl.hidden = true;
    setRemoteStatus("info", msg("optionsRemoteConnecting", "Connecting to your device over the relay…"));
  } else if (snapshot.pairing.state === "awaiting_confirm") {
    sasBoxEl.hidden = false;
    sasCodeEl.dataset.sas = snapshot.pairing.sas;
    sasCodeEl.textContent = formatSas(snapshot.pairing.sas);
    sasPromptEl.textContent = msg(
      "optionsRemoteSasPrompt",
      "Confirm this 6-digit code matches the one shown on $1, then approve pairing there.",
      snapshot.pairing.deviceLabel,
    );
    setRemoteStatus("none", "");
  } else if (snapshot.pairing.state === "error") {
    sasBoxEl.hidden = true;
    setRemoteStatus("error", snapshot.pairing.message);
  } else {
    sasBoxEl.hidden = true;
    if (snapshot.paired) {
      linkCodeInput.value = "";
    }
    setRemoteStatus("none", "");
  }
}

const optionsPort = chrome.runtime.connect({ name: "options" });

optionsPort.onMessage.addListener((message: unknown) => {
  if (typeof message !== "object" || message === null) return;
  const obj = message as { type?: unknown; status?: RemoteStatusSnapshot };
  if (obj.type === "remote:status" && obj.status) {
    renderRemote(obj.status);
  }
});

pairForm.addEventListener("submit", (event) => {
  event.preventDefault();
  const linkCode = linkCodeInput.value.trim();
  if (!linkCode) {
    setRemoteStatus("error", msg("optionsRemoteCodeRequired", "Paste the OSM-BROWSER1- pairing code from your device first."));
    return;
  }
  const browserLabel = browserNameInput.value.trim() || defaultBrowserLabel();
  optionsPort.postMessage({ type: "remote:pair-start", linkCode, browserLabel });
});

pairCancelBtn.addEventListener("click", () => {
  optionsPort.postMessage({ type: "remote:pair-cancel" });
});

disconnectBtn.addEventListener("click", () => {
  optionsPort.postMessage({ type: "remote:disconnect" });
});

modeRemoteRadio.addEventListener("change", () => {
  if (modeRemoteRadio.checked) optionsPort.postMessage({ type: "remote:set-mode", mode: "remote" });
});

modeNativeRadio.addEventListener("change", () => {
  if (modeNativeRadio.checked) optionsPort.postMessage({ type: "remote:set-mode", mode: "native" });
});

optionsPort.postMessage({ type: "remote:status" });
