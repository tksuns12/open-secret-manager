// Toolbar status popup: starts a fill on open (keeping one-click UX) and shows
// live waiting/error/filled status clearly instead of hiding errors in a hover
// tooltip. Never holds or displays any vault item list.

import { applyDocumentI18n, msg } from "./i18n.ts";

type Mark = "waiting" | "filled" | "problem" | "none";

const badgeEl = document.getElementById("badge") as HTMLSpanElement;
const messageEl = document.getElementById("message") as HTMLParagraphElement;
const cancelBtn = document.getElementById("cancel") as HTMLButtonElement;
const retryBtn = document.getElementById("retry") as HTMLButtonElement;
const optionsBtn = document.getElementById("options") as HTMLButtonElement;

applyDocumentI18n();

const LABELS: Record<Mark, string> = {
  waiting: msg("badgeWaiting", "Waiting"),
  filled: msg("badgeFilled", "Filled"),
  problem: msg("badgeProblem", "Problem"),
  none: msg("badgeReady", "Ready"),
};

function render(mark: Mark, text: string) {
  badgeEl.dataset.mark = mark;
  badgeEl.textContent = LABELS[mark];
  messageEl.dataset.mark = mark;
  messageEl.textContent = text || msg("popupChooseDefault", "Choose a login or card in Open Secret Manager.");
  cancelBtn.hidden = mark !== "waiting";
  retryBtn.hidden = mark === "waiting";
  retryBtn.textContent = mark === "problem" ? msg("popupTryAgain", "Try again") : msg("popupFillPage", "Fill this page");
}

optionsBtn.addEventListener("click", () => {
  void chrome.runtime.openOptionsPage();
  window.close();
});

async function start() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const tabId = tab?.id;
  if (tabId === undefined) {
    render("problem", msg("popupNoTab", "No active tab was found."));
    return;
  }
  const port = chrome.runtime.connect({ name: "popup" });
  const closeIfOtherTab = ({ tabId: activeId }: { tabId: number }) => {
    if (activeId !== tabId) window.close();
  };
  const closeIfSameTab = (removedId: number) => {
    if (removedId === tabId) window.close();
  };
  chrome.tabs.onActivated.addListener(closeIfOtherTab);
  chrome.tabs.onRemoved.addListener(closeIfSameTab);
  port.onMessage.addListener((message: unknown) => {
    if (typeof message !== "object" || message === null) return;
    if ((message as { type?: unknown }).type === "close") {
      window.close();
      return;
    }
    if (
      (message as { type?: unknown }).type === "status"
      && typeof (message as { mark?: unknown }).mark === "string"
      && typeof (message as { text?: unknown }).text === "string"
    ) {
      const mark = (message as { mark: Mark }).mark;
      render(mark in LABELS ? mark : "none", (message as { text: string }).text);
    }
  });
  cancelBtn.addEventListener("click", () => {
    port.postMessage({ type: "cancel", tabId });
  });
  retryBtn.addEventListener("click", () => {
    render("waiting", msg("popupChecking", "Checking this page…"));
    port.postMessage({ type: "ask", tabId });
  });
  port.postMessage({ type: "open", tabId });
}

void start();
