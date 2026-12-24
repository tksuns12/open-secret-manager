// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import App, { StartupProblem } from "./App";
import { bridge } from "./bridge";
import { ensureInitialLocaleLoaded, I18nProvider } from "./i18n";
import { ThemeProvider } from "./theme";
import "./styles.css";

// Before anything else asks the app for anything: whether it could start
// on this computer's files at all, and (when starting in a non-English locale)
// load that locale's message catalog before first paint.
void Promise.all([
  bridge.startupProblem().catch(() => null),
  ensureInitialLocaleLoaded().catch(() => {}),
]).then(([problem]) => {
  createRoot(document.getElementById("root")!).render(
    <StrictMode>
      <ThemeProvider>
        <I18nProvider>
          {problem ? <StartupProblem problem={problem} /> : <App />}
        </I18nProvider>
      </ThemeProvider>
    </StrictMode>,
  );
});
