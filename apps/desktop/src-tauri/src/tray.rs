// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Opt-in system tray / menu bar mode (#85).
//!
//! Disabled by default. When explicitly enabled by the owner and supported by
//! the desktop environment, closing the main window hides it instead of
//! quitting, and shows a minimal tray menu with strictly non-secret actions:
//! Open, Lock all vaults now, and Quit. Never displays vault names, item
//! titles, or secrets.

use std::sync::{
    atomic::{AtomicBool, Ordering},
    Mutex,
};

use serde::Serialize;
use tauri::{
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    AppHandle, Emitter, Manager, Runtime, Window, WindowEvent,
};

use crate::{settings, AppState, CommandError};

pub const TRAY_ID: &str = "osm-tray";
pub const MENU_OPEN_ID: &str = "tray-open";
pub const MENU_LOCK_ALL_ID: &str = "tray-lock-all";
pub const MENU_QUIT_ID: &str = "tray-quit";

const TRAY_TOOLTIP: &str = "Open Secret Manager";
const MENU_OPEN_LABEL: &str = "Open Open Secret Manager";
const MENU_LOCK_ALL_LABEL: &str = "Lock all vaults now";
const MENU_QUIT_LABEL: &str = "Quit";

/// Non-secret status of opt-in system tray / menu bar mode for Settings UI.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TrayStatus {
    pub enabled: bool,
    pub active: bool,
    pub error: Option<String>,
}

/// Process-wide runtime state for the optional tray icon.
#[derive(Default)]
pub struct TrayState {
    active: AtomicBool,
    quitting: AtomicBool,
    last_error: Mutex<Option<String>>,
}

impl TrayState {
    pub(crate) fn is_active(&self) -> bool {
        self.active.load(Ordering::SeqCst)
    }

    pub(crate) fn is_quitting(&self) -> bool {
        self.quitting.load(Ordering::SeqCst)
    }

    fn set_active(&self, active: bool) {
        self.active.store(active, Ordering::SeqCst);
    }

    fn mark_quitting(&self) {
        self.quitting.store(true, Ordering::SeqCst);
    }

    fn set_error(&self, error: Option<String>) {
        *self
            .last_error
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = error;
    }

    fn last_error(&self) -> Option<String> {
        self.last_error
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}

/// Holds the native handle to the `"Lock all vaults now"` tray menu item so its
/// enabled state tracks whether any vault slot is unlocked.
pub struct TrayLockMenuItem<R: Runtime>(Mutex<Option<MenuItem<R>>>);

impl<R: Runtime> Default for TrayLockMenuItem<R> {
    fn default() -> Self {
        Self(Mutex::new(None))
    }
}

/// Returns whether at least one configured vault slot is currently unlocked.
pub(crate) async fn any_vault_unlocked(state: &AppState) -> bool {
    for (_, slot) in state.all_slots() {
        if slot
            .vault
            .lock()
            .await
            .as_ref()
            .is_some_and(osm_vault_core::Vault::is_unlocked)
        {
            return true;
        }
    }
    false
}

/// Brings the main Desktop window back to the foreground and focuses it.
pub(crate) fn show_main_window<R: Runtime>(app: &AppHandle<R>) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

fn set_lock_menu_enabled<R: Runtime>(app: &AppHandle<R>, enabled: bool) {
    let Some(holder) = app.try_state::<TrayLockMenuItem<R>>() else {
        return;
    };
    let guard = holder
        .0
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(item) = guard.as_ref() {
        let _ = item.set_enabled(enabled);
    }
}

/// Updates the `"Lock all vaults now"` menu item on the background runtime
/// whenever workspace unlock/lock state changes, doing nothing when tray mode
/// is inactive.
pub(crate) fn schedule_sync_lock_menu<R: Runtime>(app: &AppHandle<R>) {
    let Some(tray) = app.try_state::<TrayState>() else {
        return;
    };
    if !tray.is_active() {
        return;
    }
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let unlocked = any_vault_unlocked(&app.state::<AppState>()).await;
        set_lock_menu_enabled(&app, unlocked);
    });
}

/// Creates the OS tray icon if not already present, using only the bundled app
/// icon and strictly non-secret static menu items.
fn ensure_tray_icon<R: Runtime>(app: &AppHandle<R>, any_unlocked: bool) -> Result<(), String> {
    if app.tray_by_id(TRAY_ID).is_some() {
        if let Some(tray) = app.try_state::<TrayState>() {
            tray.set_active(true);
            tray.set_error(None);
        }
        set_lock_menu_enabled(app, any_unlocked);
        return Ok(());
    }

    let open = MenuItem::with_id(app, MENU_OPEN_ID, MENU_OPEN_LABEL, true, None::<&str>)
        .map_err(|error| format!("system tray menu could not be created: {error}"))?;
    let lock_all = MenuItem::with_id(
        app,
        MENU_LOCK_ALL_ID,
        MENU_LOCK_ALL_LABEL,
        any_unlocked,
        None::<&str>,
    )
    .map_err(|error| format!("system tray menu could not be created: {error}"))?;
    let quit = MenuItem::with_id(app, MENU_QUIT_ID, MENU_QUIT_LABEL, true, None::<&str>)
        .map_err(|error| format!("system tray menu could not be created: {error}"))?;
    let menu = Menu::with_items(app, &[&open, &lock_all, &quit])
        .map_err(|error| format!("system tray menu could not be built: {error}"))?;

    let mut builder = TrayIconBuilder::with_id(TRAY_ID)
        .tooltip(TRAY_TOOLTIP)
        .menu(&menu)
        .show_menu_on_left_click(cfg!(target_os = "macos"))
        .on_menu_event(|app, event| handle_menu_event(app, event.id().as_ref()))
        .on_tray_icon_event(|tray, event| {
            if !cfg!(target_os = "macos") {
                if let TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                } = event
                {
                    show_main_window(tray.app_handle());
                }
            }
        });

    if let Some(icon) = app.default_window_icon().cloned() {
        builder = builder.icon(icon);
    }

    builder
        .build(app)
        .map_err(|error| format!("system tray is unavailable in this session: {error}"))?;

    if let Some(holder) = app.try_state::<TrayLockMenuItem<R>>() {
        *holder
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(lock_all);
    }
    if let Some(tray) = app.try_state::<TrayState>() {
        tray.set_active(true);
        tray.set_error(None);
    }
    Ok(())
}

/// Removes the tray icon if present and clears active state.
pub(crate) fn remove_tray_icon<R: Runtime>(app: &AppHandle<R>) {
    if let Some(holder) = app.try_state::<TrayLockMenuItem<R>>() {
        holder
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
    }
    let _ = app.remove_tray_by_id(TRAY_ID);
    if let Some(tray) = app.try_state::<TrayState>() {
        tray.set_active(false);
        tray.set_error(None);
    }
}

/// Starts the tray icon on app launch only if the owner opted in previously.
/// Fails softly if the desktop session lacks StatusNotifier / tray support so
/// closing the window continues to quit cleanly instead of hiding forever.
pub(crate) fn init_if_enabled<R: Runtime>(app: &AppHandle<R>) {
    let keep = settings::read(&app.state::<AppState>().settings_anchor()).keep_in_tray;
    if !keep {
        return;
    }
    if let Err(error) = ensure_tray_icon(app, false) {
        if let Some(tray) = app.try_state::<TrayState>() {
            tray.set_active(false);
            tray.set_error(Some(error));
        }
    }
}

/// Returns true only when hiding the main window to the tray is explicitly
/// enabled, not quitting, and a live tray icon is actually available so the
/// owner can always restore or quit the app.
pub(crate) fn should_hide_on_close<R: Runtime>(app: &AppHandle<R>) -> bool {
    let Some(tray) = app.try_state::<TrayState>() else {
        return false;
    };
    if tray.is_quitting() || !tray.is_active() {
        return false;
    }
    if !settings::read(&app.state::<AppState>().settings_anchor()).keep_in_tray {
        return false;
    }
    app.tray_by_id(TRAY_ID).is_some()
}

/// Intercepts `WindowEvent::CloseRequested` on the main window when opt-in tray
/// mode is active, hiding the window without extending the idle auto-lock timer.
pub(crate) fn handle_window_event<R: Runtime>(window: &Window<R>, event: &WindowEvent) {
    let WindowEvent::CloseRequested { api, .. } = event else {
        return;
    };
    if window.label() != "main" {
        return;
    }
    let app = window.app_handle();
    if !should_hide_on_close(app) {
        return;
    }
    // Only prevent close if hiding actually succeeded so a failure never leaves
    // an unclosable or unreachable window.
    if window.hide().is_ok() {
        api.prevent_close();
        // Preserve any already-running shorter idle countdown; only arm a
        // backstop if none exists yet.
        crate::idle::ensure_armed_without_extending(app);
    }
}

/// Canonical Rust lock + zeroization path triggered by the tray `"Lock all
/// vaults now"` menu action.
pub(crate) async fn lock_all_from_tray<R: Runtime>(app: &AppHandle<R>) -> bool {
    let locked_any = crate::lock_everything_with_app(app).await;
    set_lock_menu_enabled(app, false);
    if locked_any {
        crate::workspaces::emit_workspaces_changed(app);
        let _ = app.emit("vault-locked", "tray");
    }
    locked_any
}

/// Canonical Rust lock + zeroization + listener teardown path triggered by the
/// tray `"Quit"` menu action before calling `app.exit(0)`.
pub(crate) async fn prepare_quit_from_tray<R: Runtime>(app: &AppHandle<R>) -> bool {
    if let Some(tray) = app.try_state::<TrayState>() {
        tray.mark_quitting();
    }
    crate::ssh_agent::stop_listener(app);
    let locked_any = crate::lock_everything_with_app(app).await;
    set_lock_menu_enabled(app, false);
    if locked_any {
        crate::workspaces::emit_workspaces_changed(app);
    }
    locked_any
}

fn handle_menu_event<R: Runtime>(app: &AppHandle<R>, menu_id: &str) {
    match menu_id {
        MENU_OPEN_ID => show_main_window(app),
        MENU_LOCK_ALL_ID => {
            let app = app.clone();
            tauri::async_runtime::spawn(async move {
                lock_all_from_tray(&app).await;
            });
        }
        MENU_QUIT_ID => {
            let app = app.clone();
            tauri::async_runtime::spawn(async move {
                prepare_quit_from_tray(&app).await;
                remove_tray_icon(&app);
                app.exit(0);
            });
        }
        _ => {}
    }
}

/// Returns the current opt-in system tray status (safe while locked; no secret).
#[tauri::command]
pub fn tray_status(
    state: tauri::State<'_, AppState>,
    tray: tauri::State<'_, TrayState>,
) -> TrayStatus {
    let enabled = settings::read(&state.settings_anchor()).keep_in_tray;
    TrayStatus {
        enabled,
        active: tray.is_active(),
        error: tray.last_error(),
    }
}

/// Turns opt-in system tray / menu bar mode on or off. Requires at least one
/// unlocked vault. Degrades cleanly if the OS session cannot host a tray icon.
#[tauri::command]
pub async fn set_keep_in_tray<R: Runtime>(
    enabled: bool,
    state: tauri::State<'_, AppState>,
    tray: tauri::State<'_, TrayState>,
    app: AppHandle<R>,
) -> Result<TrayStatus, CommandError> {
    settings::require_unlocked(&state).await?;
    if !enabled {
        remove_tray_icon(&app);
        settings::set_keep_in_tray_at(&state.settings_anchor(), false)?;
        return Ok(TrayStatus {
            enabled: false,
            active: false,
            error: None,
        });
    }

    let any_unlocked = any_vault_unlocked(&state).await;
    match ensure_tray_icon(&app, any_unlocked) {
        Ok(()) => {
            settings::set_keep_in_tray_at(&state.settings_anchor(), true)?;
            Ok(TrayStatus {
                enabled: true,
                active: true,
                error: None,
            })
        }
        Err(error) => {
            let _ = settings::set_keep_in_tray_at(&state.settings_anchor(), false);
            tray.set_active(false);
            tray.set_error(Some(error.clone()));
            Ok(TrayStatus {
                enabled: false,
                active: false,
                error: Some(error),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex as StdMutex};

    use osm_vault_core::Vault;
    use tauri::{
        test::{mock_builder, mock_context, noop_assets, MockRuntime},
        Listener,
    };

    use super::*;
    use crate::{browser, network};

    fn test_app(dir: &tempfile::TempDir) -> tauri::App<MockRuntime> {
        let path = dir.path().join("vault.sqlite3");
        Vault::create(&path, "device password").unwrap();
        let network =
            network::Network::open(&path, std::sync::Arc::new(osm_vault_peer::NoKeystore)).unwrap();
        let browser = browser::Browser::open(&path);
        let rows_seen = crate::rows_seen::Checkpoint::new(std::sync::Arc::new(
            crate::rows_seen::MemoryRowsSeen::default(),
        ));
        mock_builder()
            .manage(crate::idle::IdleLock::default())
            .manage(TrayState::default())
            .manage(TrayLockMenuItem::<MockRuntime>::default())
            .manage(AppState::for_single_slot_test(
                Vault::open(&path).ok(),
                path,
                network,
                browser,
                rows_seen,
                crate::biometric::BiometricUnlock::disabled_for_tests(),
            ))
            .build(mock_context(noop_assets()))
            .unwrap()
    }

    #[tokio::test]
    async fn tray_mode_is_off_by_default_and_never_hides_without_live_tray() {
        let dir = tempfile::tempdir().unwrap();
        let app = test_app(&dir);
        let handle = app.handle();
        let anchor = app.state::<AppState>().settings_anchor();

        assert!(!settings::read(&anchor).keep_in_tray);
        assert!(!should_hide_on_close(handle));

        // Even if the setting is toggled on in settings.json, a missing tray
        // icon fails closed so CloseRequested never hides into a ghost process.
        settings::set_keep_in_tray_at(&anchor, true).unwrap();
        assert!(!should_hide_on_close(handle));

        // Even if `active` were true, without a live tray handle it still
        // refuses to hide.
        app.state::<TrayState>().set_active(true);
        assert!(!should_hide_on_close(handle));
    }

    #[tokio::test]
    async fn lock_all_and_quit_from_tray_invoke_canonical_lock_and_zeroization() {
        let dir = tempfile::tempdir().unwrap();
        let app = test_app(&dir);
        let handle = app.handle();
        let state = app.state::<AppState>();

        let heard = Arc::new(StdMutex::new(Vec::new()));
        let sink = heard.clone();
        app.listen_any("vault-locked", move |event| {
            sink.lock().unwrap().push(event.payload().to_owned());
        });

        state
            .active_slot()
            .vault
            .lock()
            .await
            .as_mut()
            .unwrap()
            .unlock("device password")
            .unwrap();
        assert!(any_vault_unlocked(&state).await);

        let locked = lock_all_from_tray(handle).await;
        assert!(locked);
        assert!(!any_vault_unlocked(&state).await);
        assert_eq!(*heard.lock().unwrap(), ["\"tray\""]);

        // Second call while already locked is idempotent and emits no duplicate.
        assert!(!lock_all_from_tray(handle).await);
        assert_eq!(heard.lock().unwrap().len(), 1);

        // Unlock again and verify tray Quit locks and sets `quitting`.
        state
            .active_slot()
            .vault
            .lock()
            .await
            .as_mut()
            .unwrap()
            .unlock("device password")
            .unwrap();
        assert!(prepare_quit_from_tray(handle).await);
        assert!(!any_vault_unlocked(&state).await);
        assert!(app.state::<TrayState>().is_quitting());
        assert!(!should_hide_on_close(handle));
    }

    #[test]
    fn tray_menu_labels_contain_no_dynamic_or_secret_placeholders() {
        assert_eq!(TRAY_TOOLTIP, "Open Secret Manager");
        assert_eq!(MENU_OPEN_LABEL, "Open Open Secret Manager");
        assert_eq!(MENU_LOCK_ALL_LABEL, "Lock all vaults now");
        assert_eq!(MENU_QUIT_LABEL, "Quit");
    }
}
