use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::{Mutex, PoisonError};
use tauri::{Emitter, Manager, WebviewUrl, WebviewWindow, WebviewWindowBuilder};

pub(crate) const CONNECTIONS: &str = "connections";
pub(crate) const WORKSPACE: &str = "main";
pub(crate) const SETTINGS: &str = "settings";
const ACTIONS_READY: &str = "app://desktop-actions";
const UPDATER_ACTIONS_READY: &str = "app://settings-updater-action";
const UPDATER_STATE_CHANGED: &str = "app://settings-updater-state";
const MAX_PENDING: usize = 16;

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DesktopWindow {
    Workspace,
    Connections,
    Settings,
}

impl DesktopWindow {
    fn label(self) -> &'static str {
        match self {
            Self::Workspace => WORKSPACE,
            Self::Connections => CONNECTIONS,
            Self::Settings => SETTINGS,
        }
    }

    fn from_label(label: &str) -> Option<Self> {
        match label {
            WORKSPACE => Some(Self::Workspace),
            CONNECTIONS => Some(Self::Connections),
            SETTINGS => Some(Self::Settings),
            _ => None,
        }
    }

    fn accepts(self, action: &DesktopAction) -> bool {
        match action {
            DesktopAction::Host { .. }
            | DesktopAction::Database { .. }
            | DesktopAction::QuickConnect => {
                matches!(self, Self::Workspace)
            }
            DesktopAction::Settings { .. } => matches!(self, Self::Settings),
            DesktopAction::Page { .. }
            | DesktopAction::EditHost { .. }
            | DesktopAction::NewHost => {
                matches!(self, Self::Connections)
            }
        }
    }

    fn check_sender(self, sender: &str, action: Option<&DesktopAction>) -> Result<(), String> {
        let allowed = match self {
            Self::Workspace => sender == CONNECTIONS,
            Self::Connections => {
                sender == WORKSPACE
                    || (sender == SETTINGS && matches!(action, Some(DesktopAction::Page { .. })))
            }
            Self::Settings => matches!(sender, WORKSPACE | CONNECTIONS),
        };
        if allowed && action.is_none_or(|item| self.accepts(item)) {
            Ok(())
        } else {
            Err("This action is unavailable in this window.".into())
        }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum LibraryPage {
    Keys,
    Import,
    Account,
    Activity,
    Transfer,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SettingsCategory {
    General,
    Updates,
    About,
    Appearance,
    Connection,
    Files,
    Ai,
    Sync,
    Advanced,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum DesktopAction {
    Host {
        id: String,
        tmux: bool,
    },
    Database {
        id: String,
    },
    Settings {
        category: SettingsCategory,
        database_id: Option<String>,
    },
    Page {
        page: LibraryPage,
    },
    EditHost {
        id: String,
    },
    NewHost,
    QuickConnect,
}

#[derive(Default)]
struct WindowActions {
    pending: VecDeque<DesktopAction>,
    ready: VecDeque<DesktopAction>,
}

#[derive(Default)]
pub(crate) struct DesktopWindows {
    workspace: Mutex<WindowActions>,
    connections: Mutex<WindowActions>,
    settings: Mutex<WindowActions>,
    settings_origin: Mutex<Option<DesktopWindow>>,
    updater_actions: Mutex<VecDeque<SettingsUpdateAction>>,
    updater_state: Mutex<Option<serde_json::Value>>,
    #[cfg(not(target_os = "macos"))]
    opening: tokio::sync::Mutex<()>,
}

impl DesktopWindows {
    fn queue(&self, destination: DesktopWindow) -> &Mutex<WindowActions> {
        match destination {
            DesktopWindow::Workspace => &self.workspace,
            DesktopWindow::Connections => &self.connections,
            DesktopWindow::Settings => &self.settings,
        }
    }

    fn enqueue(&self, destination: DesktopWindow, action: DesktopAction) -> Result<(), String> {
        let mut queue = self
            .queue(destination)
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if queue.pending.len() + queue.ready.len() >= MAX_PENDING {
            return Err("The destination window is still opening. Try again in a moment.".into());
        }
        queue.pending.push_back(action);
        Ok(())
    }

    fn release(&self, destination: DesktopWindow) -> bool {
        let mut queue = self
            .queue(destination)
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let WindowActions { pending, ready } = &mut *queue;
        ready.append(pending);
        !ready.is_empty()
    }

    pub(crate) fn discard_pending(&self, destination: DesktopWindow) {
        self.queue(destination)
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pending
            .clear();
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn discard_unpresented(&self) {
        self.discard_pending(DesktopWindow::Workspace);
        self.discard_pending(DesktopWindow::Connections);
        self.discard_pending(DesktopWindow::Settings);
    }

    fn take(&self, label: &str) -> Result<VecDeque<DesktopAction>, String> {
        let destination = DesktopWindow::from_label(label)
            .ok_or("This window cannot receive workspace actions.")?;
        let mut pending = self
            .queue(destination)
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        Ok(std::mem::take(&mut pending.ready))
    }
}

pub(crate) fn require_window(label: &str, owner: &str) -> Result<(), crate::error::AppError> {
    if label == owner {
        Ok(())
    } else {
        Err(crate::error::AppError::Other(
            "This action is unavailable in this window.".into(),
        ))
    }
}

pub(crate) fn require_settings_access(label: &str) -> Result<(), crate::error::AppError> {
    if label == SETTINGS {
        return Ok(());
    }
    require_window(label, WORKSPACE)
}

pub(crate) fn management_window(label: &str, subject: &str) -> Result<(), String> {
    if matches!(label, WORKSPACE | CONNECTIONS) {
        Ok(())
    } else {
        Err(format!(
            "{subject} is available in the Workspace and Connections windows only."
        ))
    }
}

fn focus(window: &WebviewWindow) -> tauri::Result<()> {
    window.show()?;
    window.unminimize()?;
    window.set_focus()
}

fn auxiliary_window(
    app: &tauri::AppHandle,
    label: &str,
    name: &str,
    width: f64,
) -> tauri::Result<WebviewWindow> {
    if let Some(window) = app.get_webview_window(label) {
        return Ok(window);
    }
    let title = app.config().product_name.as_deref().unwrap_or("Lunport");
    let builder = WebviewWindowBuilder::new(app, label, WebviewUrl::default())
        .title(format!("{title} — {name}"))
        .inner_size(width, 680.0)
        .min_inner_size(640.0, 500.0)
        .visible(false);
    #[cfg(target_os = "macos")]
    let builder = builder
        .title_bar_style(tauri::TitleBarStyle::Overlay)
        .hidden_title(true);
    builder.build()
}

fn launch_window(blocked: bool) -> DesktopWindow {
    if blocked {
        DesktopWindow::Workspace
    } else {
        DesktopWindow::Connections
    }
}

pub(crate) fn show_default_window(app: &tauri::AppHandle) {
    let destination = launch_window(crate::identity_migration::blocks_startup());
    if destination == DesktopWindow::Workspace {
        crate::show_main_window(app);
        return;
    }
    #[cfg(target_os = "macos")]
    crate::macos_health::request(app, crate::macos_health::Surface::Desktop(destination));
    #[cfg(not(target_os = "macos"))]
    {
        let app = app.clone();
        tauri::async_runtime::spawn(async move {
            let state = app.state::<DesktopWindows>();
            let _opening = state.opening.lock().await;
            if let Err(error) = present(&app, destination) {
                eprintln!("[window] cannot open Connections: {error}");
                crate::show_main_window_now(&app);
            }
        });
    }
}

pub(crate) fn present(app: &tauri::AppHandle, destination: DesktopWindow) -> Result<(), String> {
    let state = app.state::<DesktopWindows>();
    match destination {
        DesktopWindow::Workspace => {
            let workspace = crate::main_window(app).ok_or("Could not create Workspace.")?;
            // Connections starts Workspace in the background. Place it before revealing it,
            // while keeping the position of windows the user is already working in.
            if matches!(workspace.is_visible(), Ok(false))
                && matches!(workspace.is_minimized(), Ok(false))
                && matches!(workspace.is_maximized(), Ok(false))
                && matches!(workspace.is_fullscreen(), Ok(false))
            {
                if let Some(connections) = app.get_webview_window(CONNECTIONS) {
                    if let Err(error) =
                        crate::window_placement::center_on_same_monitor(&workspace, &connections)
                    {
                        eprintln!("[window] cannot position Workspace: {error}");
                    }
                }
            }
            focus(&workspace).map_err(|error| error.to_string())?;
        }
        DesktopWindow::Connections => {
            let connections = auxiliary_window(app, CONNECTIONS, "Connections", 920.0)
                .map_err(|error| error.to_string())?;
            focus(&connections).map_err(|error| error.to_string())?;
            let _ = crate::main_window(app);
        }
        DesktopWindow::Settings => {
            let settings = auxiliary_window(app, SETTINGS, "Settings", 900.0)
                .map_err(|error| error.to_string())?;
            let origin = *state
                .settings_origin
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(source) = origin.and_then(|source| app.get_webview_window(source.label())) {
                if let Err(error) =
                    crate::window_placement::center_on_same_monitor(&settings, &source)
                {
                    eprintln!("[window] cannot position Settings: {error}");
                }
            }
            focus(&settings).map_err(|error| error.to_string())?;
        }
    }
    if state.release(destination) {
        // The destination also drains once after subscribing, so an early wake-up can be lost safely.
        let _ = app.emit_to(destination.label(), ACTIONS_READY, ());
    }
    Ok(())
}

#[tauri::command]
pub(crate) async fn app_open_desktop_window(
    app: tauri::AppHandle,
    window: WebviewWindow,
    destination: DesktopWindow,
    action: Option<DesktopAction>,
) -> Result<(), String> {
    destination.check_sender(window.label(), action.as_ref())?;
    let state = app.state::<DesktopWindows>();
    #[cfg(not(target_os = "macos"))]
    let _opening = state.opening.lock().await;
    if let Some(action) = action {
        state.enqueue(destination, action)?;
    }
    if destination == DesktopWindow::Settings {
        *state
            .settings_origin
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = DesktopWindow::from_label(window.label());
    }
    #[cfg(target_os = "macos")]
    {
        crate::macos_health::request(&app, crate::macos_health::Surface::Desktop(destination));
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    {
        if let Err(error) = present(&app, destination) {
            state.discard_pending(destination);
            return Err(error);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum SettingsUpdateAction {
    Check,
    Install { version: String, channel: String },
    Restart,
}

#[tauri::command]
pub(crate) fn app_settings_updater_action(
    window: WebviewWindow,
    state: tauri::State<'_, DesktopWindows>,
    action: SettingsUpdateAction,
) -> Result<(), String> {
    require_window(window.label(), SETTINGS).map_err(|error| error.to_string())?;
    let mut pending = state
        .updater_actions
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if pending.len() >= MAX_PENDING {
        return Err("The update controls are still loading. Try again in a moment.".into());
    }
    pending.push_back(action);
    drop(pending);
    window
        .app_handle()
        .emit_to(WORKSPACE, UPDATER_ACTIONS_READY, ())
        .map_err(|error| error.to_string())
}

#[tauri::command]
pub(crate) fn app_take_settings_updater_actions(
    window: WebviewWindow,
    state: tauri::State<'_, DesktopWindows>,
) -> Result<VecDeque<SettingsUpdateAction>, crate::error::AppError> {
    require_window(window.label(), WORKSPACE)?;
    let mut actions = state
        .updater_actions
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    Ok(std::mem::take(&mut *actions))
}

#[tauri::command]
pub(crate) fn app_publish_settings_updater_state(
    window: WebviewWindow,
    state: tauri::State<'_, DesktopWindows>,
    snapshot: serde_json::Value,
) -> Result<(), String> {
    require_window(window.label(), WORKSPACE).map_err(|error| error.to_string())?;
    *state
        .updater_state
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = Some(snapshot);
    window
        .app_handle()
        .emit_to(SETTINGS, UPDATER_STATE_CHANGED, ())
        .map_err(|error| error.to_string())
}

#[tauri::command]
pub(crate) fn app_read_settings_updater_state(
    window: WebviewWindow,
    state: tauri::State<'_, DesktopWindows>,
) -> Result<Option<serde_json::Value>, crate::error::AppError> {
    require_window(window.label(), SETTINGS)?;
    Ok(state
        .updater_state
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone())
}

#[tauri::command]
pub(crate) fn app_take_desktop_actions(
    window: WebviewWindow,
    state: tauri::State<'_, DesktopWindows>,
) -> Result<VecDeque<DesktopAction>, String> {
    state.take(window.label())
}

/// True when the other window is still available to the user. A minimized window
/// is visible to the window manager and can be restored from the Dock or taskbar.
pub(crate) fn other_window_visible(window: &tauri::Window) -> bool {
    let other = match window.label() {
        WORKSPACE => CONNECTIONS,
        CONNECTIONS => WORKSPACE,
        _ => return false,
    };
    [other, SETTINGS].into_iter().any(|label| {
        window
            .app_handle()
            .get_webview_window(label)
            .is_some_and(|other| {
                other.is_visible().unwrap_or(false) || other.is_minimized().unwrap_or(false)
            })
    })
}

pub(crate) fn close_settings(window: &tauri::Window) {
    if let Err(error) = window.hide() {
        eprintln!("[window] cannot hide Settings: {error}");
        return;
    }
    let app = window.app_handle();
    let state = app.state::<DesktopWindows>();
    let origin = state
        .settings_origin
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();
    let return_to = origin
        .into_iter()
        .chain([DesktopWindow::Connections, DesktopWindow::Workspace])
        .filter_map(|candidate| app.get_webview_window(candidate.label()))
        .find(|candidate| {
            matches!(candidate.is_visible(), Ok(true)) && !candidate.is_minimized().unwrap_or(false)
        });
    if let Some(return_to) = return_to {
        let _ = return_to.set_focus();
    } else {
        show_default_window(app);
    }
}

pub(crate) fn close_hidden_peer(window: &tauri::Window) {
    let peer = match window.label() {
        WORKSPACE => CONNECTIONS,
        CONNECTIONS => WORKSPACE,
        _ => return,
    };
    for label in [peer, SETTINGS] {
        if let Some(peer) = window.app_handle().get_webview_window(label) {
            let _ = peer.destroy();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launch_opens_connections_unless_identity_migration_needs_the_recovery_window() {
        assert_eq!(launch_window(false), DesktopWindow::Connections);
        assert_eq!(launch_window(true), DesktopWindow::Workspace);
    }

    #[test]
    fn only_the_other_app_window_can_send_an_action_for_the_destination() {
        let host = DesktopAction::Host {
            id: "host-1".into(),
            tmux: false,
        };
        let keys = DesktopAction::Page {
            page: LibraryPage::Keys,
        };
        assert!(DesktopWindow::Workspace
            .check_sender(CONNECTIONS, Some(&host))
            .is_ok());
        assert!(DesktopWindow::Workspace
            .check_sender(CONNECTIONS, Some(&keys))
            .is_err());
        assert!(DesktopWindow::Workspace
            .check_sender(CONNECTIONS, Some(&DesktopAction::QuickConnect))
            .is_ok());
        assert!(DesktopWindow::Workspace
            .check_sender("authentication", Some(&host))
            .is_err());
        assert!(DesktopWindow::Connections
            .check_sender(WORKSPACE, Some(&keys))
            .is_ok());
        assert!(DesktopWindow::Connections
            .check_sender(WORKSPACE, Some(&host))
            .is_err());
        assert!(DesktopWindow::Connections
            .check_sender(CONNECTIONS, None)
            .is_err());
    }

    #[test]
    fn actions_wait_for_the_destination_and_are_taken_once_in_order() {
        let state = DesktopWindows::default();
        let first = DesktopAction::Database { id: "db-1".into() };
        let second = DesktopAction::Host {
            id: "host-1".into(),
            tmux: true,
        };
        state
            .enqueue(DesktopWindow::Workspace, first.clone())
            .unwrap();
        state
            .enqueue(DesktopWindow::Workspace, second.clone())
            .unwrap();
        assert!(state.take(WORKSPACE).unwrap().is_empty());
        assert!(state.take(CONNECTIONS).unwrap().is_empty());
        assert!(state.take("hostkey").is_err());
        assert!(state.release(DesktopWindow::Workspace));
        assert_eq!(state.take(WORKSPACE).unwrap(), [first, second]);
        assert!(state.take(WORKSPACE).unwrap().is_empty());
    }

    #[test]
    fn settings_opens_from_both_app_windows_and_can_link_to_library_pages() {
        let settings = DesktopAction::Settings {
            category: SettingsCategory::Ai,
            database_id: Some("db-1".into()),
        };
        for source in [WORKSPACE, CONNECTIONS] {
            assert!(DesktopWindow::Settings
                .check_sender(source, Some(&settings))
                .is_ok());
        }
        assert!(DesktopWindow::Settings
            .check_sender("authentication", Some(&settings))
            .is_err());
        assert!(DesktopWindow::Workspace
            .check_sender(CONNECTIONS, Some(&settings))
            .is_err());
        assert!(DesktopWindow::Connections
            .check_sender(
                SETTINGS,
                Some(&DesktopAction::Page {
                    page: LibraryPage::Account
                })
            )
            .is_ok());
        assert!(DesktopWindow::Connections
            .check_sender(SETTINGS, Some(&DesktopAction::NewHost))
            .is_err());
        assert!(require_settings_access(SETTINGS).is_ok());
        assert!(require_settings_access(CONNECTIONS).is_err());
        assert!(require_window(SETTINGS, WORKSPACE).is_err());
    }

    #[test]
    fn the_queue_counts_unpresented_actions_and_drops_a_cancelled_attempt() {
        let state = DesktopWindows::default();
        let dest = DesktopWindow::Settings;
        for _ in 0..MAX_PENDING {
            state
                .enqueue(
                    dest,
                    DesktopAction::Settings {
                        category: SettingsCategory::General,
                        database_id: None,
                    },
                )
                .unwrap();
        }
        assert!(state
            .enqueue(
                dest,
                DesktopAction::Settings {
                    category: SettingsCategory::General,
                    database_id: None
                }
            )
            .is_err());
        state.discard_pending(dest);
        assert!(!state.release(dest));
        assert!(state.take(SETTINGS).unwrap().is_empty());
    }

    #[test]
    fn a_management_window_cannot_answer_a_prompt_owned_by_another_window() {
        for owner in [WORKSPACE, "authentication", "hostkey"] {
            assert!(require_window(owner, owner).is_ok());
            assert!(require_window(CONNECTIONS, owner).is_err());
        }
    }

    #[test]
    fn management_is_available_to_app_windows_and_not_to_prompt_windows() {
        assert!(management_window(WORKSPACE, "Database management").is_ok());
        assert!(management_window(CONNECTIONS, "Database management").is_ok());
        assert!(management_window("hostkey", "Database management").is_err());
    }
}
