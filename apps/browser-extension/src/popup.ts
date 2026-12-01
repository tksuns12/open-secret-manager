// Toolbar status popup: starts a fill on open (keeping one-click UX) and shows
// live waiting/error/filled status clearly instead of hiding errors in a hover
// tooltip. Never holds or displays any vault item list.

type Mark = "waiting" | "filled" | "problem" | "none";

const badgeEl = document.getElementById("badge") as HTMLSpanElement;
const messageEl = document.getElementById("message") as HTMLParagraphElement;
const cancelBtn = document.getElementById("cancel") as HTMLButtonElement;
const retryBtn = document.getElementById("retry") as HTMLButtonElement;
const optionsBtn = document.getElementById("options") as HTMLButtonElement;

const LABELS: Record<Mark, string> = {
  waiting: "Waiting",
  filled: "Filled",
  problem: "Problem",
  none: "Ready",
};

function render(mark: Mark, text: string) {
  badgeEl.dataset.mark = mark;
  badgeEl.textContent = LABELS[mark];
  messageEl.dataset.mark = mark;
  messageEl.textContent = text || "Choose a login or card in Open Secret Manager.";
  cancelBtn.hidden = mark !== "waiting";
  retryBtn.hidden = mark === "waiting";
  retryBtn.textContent = mark === "problem" ? "Try again" : "Fill this page";
}

optionsBtn.addEventListener("click", () => {
  void chrome.runtime.openOptionsPage();
  window.close();
});

async function start() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const tabId = tab?.id;
  if (tabId === undefined) {
    render("problem", "No active tab was found.");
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
    render("waiting", "Checking this page…");
    port.postMessage({ type: "ask", tabId });
  });
  port.postMessage({ type: "open", tabId });
}

void start();
