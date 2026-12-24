use crate::i18n::{Language, message, tr};
mod appearance;
mod frame;
mod navigation;
mod panes;
mod preferences;
#[cfg(feature = "owned-core")]
pub(crate) use preferences::external_terminal;
#[cfg(feature = "owned-core")]
mod tools;
#[cfg(feature = "owned-core")]
pub(crate) use tools::{access, migration_card};

use super::paint::TerminalStyle;
use crate::ui;
use gpui::{
    AnyWindowHandle, App, Bounds, Context, Entity, FocusHandle, Global, KeyBinding, SharedString,
    TitlebarOptions, WeakEntity, Window, WindowAppearance, WindowBounds, WindowOptions, actions,
    div, prelude::*, px, relative, rems, size,
};
use gpui_component::{
    ActiveTheme, IndexPath,
    input::{Input, InputEvent, InputState},
    select::{SelectEvent, SelectItem, SelectState},
};
// The Updates category is laid out with the same blocks as the others.
#[cfg(feature = "owned-core")]
pub(crate) use frame::{footnote, group, row, search_marker, section, switch, symbol};
use navigation::Category;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
enum Mode {
    #[default]
    System,
    Light,
    Dark,
}

impl Mode {
    fn dark(self, system: WindowAppearance) -> bool {
        match self {
            Self::Light => false,
            Self::Dark => true,
            Self::System => matches!(
                system,
                WindowAppearance::Dark | WindowAppearance::VibrantDark
            ),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Preferences {
    mode: Mode,
    font_size: u8,
    history_mib: u8,
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            mode: Mode::System,
            font_size: 14,
            history_mib: 8,
        }
    }
}

/// A host, a Group or a database of the library, as the AI access settings list it.
#[cfg(feature = "owned-core")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum AiTarget {
    Host(String),
    Group(String),
    Database(String),
}

/// What a jump goes to: a section or a control the search found, by its name, or a row of the AI access lists.
#[derive(Clone, Debug, PartialEq, Eq)]
enum JumpTarget {
    Found(&'static str),
    #[cfg(feature = "owned-core")]
    Row(AiTarget),
}

/// A one-shot jump, measured after layout so custom font sizes and wrapped rows work.
struct SearchJump {
    target: JumpTarget,
    marker: FocusHandle,
    scroll: gpui::ScrollHandle,
    pending: bool,
}

struct Settings {
    jump: Option<SearchJump>,
    prefs: Preferences,
    system: WindowAppearance,
    system_reduced_motion: bool,
    window: Option<AnyWindowHandle>,
    /// The Settings window's view, while it is open.
    view: Option<WeakEntity<SettingsView>>,
    /// The category the window shows, kept while the application runs as the web interface keeps it.
    category: Category,
    document: preferences::Document,
    notice: Option<String>,
    #[cfg(feature = "owned-core")]
    load_error: Option<String>,
    #[cfg(feature = "owned-core")]
    owner: Option<std::sync::Arc<lunport_service::desktop_core::DesktopCore>>,
    product: String,
    version: String,
}

impl Global for Settings {}

#[derive(Clone, Copy)]
pub(crate) struct Palette {
    pub background: u32,
    pub surface: u32,
    pub text: u32,
    pub muted: u32,
    pub border: u32,
    /// Only the Workspace of a desktop without a library window draws it, in its own library list.
    #[cfg_attr(feature = "owned-core", allow(dead_code))]
    pub selected: u32,
    pub hover: u32,
    /// Only the Workspace of a desktop without a library window draws it, in its own library list.
    #[cfg_attr(feature = "owned-core", allow(dead_code))]
    pub error: u32,
}

/// The owner of the active library, when this desktop is one.
#[cfg(feature = "owned-core")]
pub(crate) fn owner(cx: &App) -> Option<std::sync::Arc<lunport_service::desktop_core::DesktopCore>> {
    cx.global::<Settings>().owner.clone()
}

pub(crate) fn palette(cx: &App) -> Palette {
    let s = cx.global::<Settings>();
    appearance::palette(s.prefs.mode.dark(s.system))
}

pub(crate) fn terminal_style(cx: &App) -> TerminalStyle {
    let (preset, dark) = appearance::terminal(cx);
    TerminalStyle::from_preset(
        f32::from(cx.global::<Settings>().prefs.font_size),
        dark,
        preset,
    )
}

pub(crate) fn cursor_blinks(cx: &App) -> bool {
    let s = cx.global::<Settings>();
    appearance::blink_enabled(
        s.document.values.terminal_cursor_blink.unwrap_or(true),
        s.document.values.motion.as_deref(),
        s.system_reduced_motion,
    )
}

#[cfg(feature = "owned-core")]
pub(crate) fn set_system_motion(reduced: bool, cx: &mut App) {
    let settings = cx.global_mut::<Settings>();
    if settings.system_reduced_motion != reduced {
        settings.system_reduced_motion = reduced;
        cx.refresh_windows();
    }
}

/// GTK's animation setting on Linux, which the desktop portal's own setting adds to.
#[cfg(all(feature = "owned-core", target_os = "linux"))]
pub(crate) fn set_toolkit_motion(reduced: bool, cx: &mut App) {
    appearance::toolkit_motion(reduced, cx);
}

#[cfg(feature = "owned-core")]
pub(crate) fn close_workspace_on_last_tab(cx: &App) -> bool {
    cx.global::<Settings>()
        .document
        .values
        .close_workspace_on_last_tab
        .unwrap_or(false)
}

pub(crate) fn confirm_terminal_close(cx: &App) -> bool {
    cx.global::<Settings>()
        .document
        .values
        .confirm_terminal_close
        .unwrap_or(true)
}

/// The terminal SSH connections open in: `lunport` for Lunport's own, none for the system's default, or an installed one's id.
#[cfg(feature = "owned-core")]
pub(crate) fn terminal_choice(cx: &App) -> Option<String> {
    cx.global::<Settings>()
        .document
        .values
        .terminal_id
        .clone()
        .unwrap_or_else(|| Some("lunport".into()))
}

/// Whether an external terminal opens each connection in a new tab of its window.
#[cfg(feature = "owned-core")]
pub(crate) fn new_tab_connect(cx: &App) -> bool {
    cx.global::<Settings>().document.values.new_tab_connect.unwrap_or(false)
}

#[cfg(feature = "owned-core")]
pub(crate) fn set_terminal_choice(id: Option<String>, cx: &mut App) -> Result<(), String> {
    preferences::change(cx, |values| values.terminal_id = Some(id))
}

#[cfg(feature = "owned-core")]
pub(crate) fn set_new_tab_connect(on: bool, cx: &mut App) -> Result<(), String> {
    preferences::change(cx, |values| values.new_tab_connect = Some(on))
}

/// Toggle the interface between light and dark. Terminals set to follow the app switch too.
#[cfg(feature = "owned-core")]
pub(crate) fn toggle_theme(cx: &mut App) -> Result<(), String> {
    let mode = if cx.theme().mode.is_dark() { Mode::Light } else { Mode::Dark };
    preferences::change(cx, |values| values.theme = Some(mode))
}

/// Opens the Settings window on its AI access category.
#[cfg(feature = "owned-core")]
pub(crate) fn open_ai_access(cx: &mut App) {
    open_at(Some(Category::Ai), cx);
}

/// Opens the Settings window on AI access with the row of `target` in view and marked, whatever the window showed before.
#[cfg(feature = "owned-core")]
pub(crate) fn open_ai_access_at(target: AiTarget, cx: &mut App) {
    open_at(Some(Category::Ai), cx);
    // The window, when this opens it, exists once the step `open_at` deferred has run.
    cx.defer(move |cx| {
        if let Some(view) = cx.global::<Settings>().view.as_ref().and_then(WeakEntity::upgrade) {
            view.update(cx, |view, cx| view.reveal_row(target, cx));
        }
    });
}

/// Opens the Settings window on its Connections category, which holds the file transfer limit.
#[cfg(feature = "owned-core")]
pub(crate) fn open_transfer_limit(cx: &mut App) {
    open_at(Some(Category::Connections), cx);
    cx.defer(|cx| {
        if let Some(view) = cx.global::<Settings>().view.as_ref().and_then(WeakEntity::upgrade)
            && let Some(entry) = navigation::search("transfer limit").first()
        {
            view.update(cx, |view, cx| view.reveal(entry, "transfer limit", cx));
        }
    });
}

/// The terminals' text size, in pixels.
pub(crate) fn terminal_font_size(cx: &App) -> u8 {
    cx.global::<Settings>().prefs.font_size
}

/// Sets the terminals' text size, within the sizes the Settings window offers, or the default size for none.
pub(crate) fn set_terminal_font_size(size: Option<u8>, cx: &mut App) -> Result<(), String> {
    let size = size.unwrap_or(Preferences::default().font_size).clamp(10, 24);
    preferences::change(cx, |values| values.terminal_font_size = Some(size))
}

/// Whether an SSH terminal whose connection dropped connects again without being asked.
pub(crate) fn auto_reconnect(cx: &App) -> bool {
    cx.global::<Settings>()
        .document
        .values
        .terminal_auto_reconnect
        .unwrap_or(true)
}

fn ui_font_size(cx: &App) -> u8 {
    cx.global::<Settings>()
        .document
        .values
        .font_size
        .unwrap_or(15)
}

pub(crate) fn history_budget(cx: &App) -> usize {
    usize::from(cx.global::<Settings>().prefs.history_mib) * 1024 * 1024
}

fn apply_language(cx: &mut App) {
    let language = cx.global::<Settings>().document.values.language.unwrap_or_default();
    if !language.apply(cx) {
        return;
    }
    #[cfg(feature = "owned-core")]
    crate::system::refresh_language(cx);
    cx.defer(|cx| {
        for handle in cx.windows() {
            let title = (Some(handle) == cx.global::<Settings>().window).then(|| tr("Settings"));
            #[cfg(feature = "owned-core")]
            let title = title.or_else(|| crate::connections::window_title(handle, cx));
            if let Some(title) = title {
                let _ = handle.update(cx, |_, window, _| window.set_window_title(title));
            }
        }
    });
}

fn refresh(cx: &mut App) {
    #[cfg(feature = "owned-core")]
    {
        let settings = cx.global::<Settings>();
        let dark = settings.prefs.mode.dark(settings.system);
        let mode = if dark {
            gpui_component::ThemeMode::Dark
        } else {
            gpui_component::ThemeMode::Light
        };
        let size = ui_font_size(cx);
        gpui_component::Theme::change(mode, None, cx);
        appearance::apply_components(dark, cx);
        cx.global_mut::<gpui_component::Theme>().font_size = px(f32::from(size));
    }
    #[cfg(not(feature = "owned-core"))]
    {
        let size = px(f32::from(ui_font_size(cx)));
        cx.defer(move |cx| {
            for handle in cx.windows() {
                let _ = handle.update(cx, |_, window, _| window.set_rem_size(size));
            }
            cx.refresh_windows();
        });
    }
    #[cfg(feature = "owned-core")]
    cx.refresh_windows();
}

pub(crate) fn watch_window(window: &Window) {
    window
        .observe_window_appearance(|window, cx| {
            #[cfg(not(feature = "owned-core"))]
            {
                window.set_rem_size(px(f32::from(ui_font_size(cx))));
                window.refresh();
            }
            let appearance = window.appearance();
            let settings = cx.global_mut::<Settings>();
            if settings.system != appearance {
                settings.system = appearance;
                if settings.prefs.mode == Mode::System {
                    refresh(cx);
                }
            }
        })
        .detach();
}

actions!(
    native_settings,
    [
        OpenSettings,
        CloseSettings,
        NextControl,
        PreviousControl,
        ActivateChoice
    ]
);

pub(crate) fn init(_source: &crate::workspace::Source, cx: &mut App) {
    let config: serde_json::Value =
        serde_json::from_str(include_str!("../../../src-tauri/tauri.conf.json"))
            .expect("embedded product configuration must be valid");
    #[cfg(feature = "owned-core")]
    let product = lunport_service::identity::current().product_name;
    #[cfg(not(feature = "owned-core"))]
    let product_config = if cfg!(any(debug_assertions, feature = "development-profile")) {
        serde_json::from_str(include_str!("../../../src-tauri/tauri.dev.conf.json"))
            .expect("configured Development identity")
    } else {
        config.clone()
    };
    #[cfg(not(feature = "owned-core"))]
    let product = product_config["productName"]
        .as_str()
        .expect("configured product name");
    let version = config["version"]
        .as_str()
        .expect("configured product version");
    cx.set_global(Settings {
        jump: None,
        prefs: Preferences::default(),
        system_reduced_motion: false,
        document: Default::default(),
        notice: None,
        #[cfg(feature = "owned-core")]
        load_error: None,
        #[cfg(feature = "owned-core")]
        owner: match _source {
            crate::workspace::Source::Owned { core, .. } => Some(core.clone()),
            _ => None,
        },
        system: cx.window_appearance(),
        window: None,
        view: None,
        category: Category::first(),
        product: product.to_owned(),
        version: version.to_owned(),
    });
    #[cfg(feature = "owned-core")]
    preferences::load(cx);
    refresh(cx);
    let (open_key, close_key) = if cfg!(target_os = "macos") {
        ("cmd-,", "cmd-w")
    } else {
        ("ctrl-,", "ctrl-w")
    };
    #[cfg(all(
        feature = "owned-core",
        any(target_os = "macos", target_os = "linux", windows)
    ))]
    appearance::watch_motion(cx);
    cx.bind_keys([
        KeyBinding::new(open_key, OpenSettings, None),
        KeyBinding::new(close_key, CloseSettings, Some("Settings")),
        KeyBinding::new("enter", ActivateChoice, Some("SettingsChoice")),
        KeyBinding::new("space", ActivateChoice, Some("SettingsChoice")),
        KeyBinding::new("tab", NextControl, Some("Settings")),
        KeyBinding::new("shift-tab", PreviousControl, Some("Settings")),
    ]);
    cx.on_action(|_: &OpenSettings, cx| open(cx));
}

/// The record of what AI clients did, as a page for the library window.
#[cfg(feature = "owned-core")]
pub(crate) fn activity_page(window: &mut Window, cx: &mut App) -> gpui::AnyView {
    tools::activity_page(window, cx)
}

/// The Settings window in the state the preview names after `settings`: the category of that name, or the first one.
#[cfg(all(debug_assertions, feature = "owned-core"))]
pub(crate) fn preview(state: &str, cx: &mut App) {
    if state.starts_with("ai-") {
        return tools::preview_ai(state, cx);
    }
    // The AI access lists opened on a row of the preview library, as "Manage AI access" opens them from the library window.
    if let Some(row) = state.strip_prefix("row-") {
        return open_ai_access_at(
            match row {
                "host" => AiTarget::Host("00000000000000a2".into()),
                "group" => AiTarget::Group("00000000000000b1".into()),
                "database" => AiTarget::Database("00000000000000d1".into()),
                _ => AiTarget::Host("gone".into()),
            },
            cx,
        );
    }
    let category = match state {
        "appearance" => Category::Appearance,
        "terminal" => Category::Terminal,
        "connections" | "known-hosts" => Category::Connections,
        "local-data" => Category::LocalData,
        "ai" => Category::Ai,
        "diagnostics" => Category::Diagnostics,
        "about" => Category::About,
        _ if state.starts_with("update") => Category::Updates,
        _ => Category::General,
    };
    if category == Category::Updates {
        crate::updates::preview(state, cx);
    }
    open_at(Some(category), cx);
    if let Some(query) = state.strip_prefix("search-") {
        let query = query.replace('-', " ");
        with_view(cx, move |view, _, cx| {
            if let Some(entry) = navigation::search(&query).first() {
                view.reveal(entry, &query, cx);
            }
        });
    }
    if state == "known-hosts" {
        with_view(cx, |view, window, cx| view.show_known_hosts(window, cx));
    }
}

/// Runs `change` on the Settings window's view once the window has opened.
#[cfg(all(debug_assertions, feature = "owned-core"))]
fn with_view(
    cx: &mut App,
    change: impl FnOnce(&mut SettingsView, &mut Window, &mut Context<SettingsView>) + 'static,
) {
    cx.spawn(async move |cx| {
        for _ in 0..200 {
            cx.background_executor()
                .timer(std::time::Duration::from_millis(25))
                .await;
            let shown = cx.update(|cx| {
                let settings = cx.global::<Settings>();
                settings.window.zip(settings.view.clone().and_then(|v| v.upgrade()))
            });
            if let Ok(Some((handle, view))) = shown {
                let _ = handle.update(cx, |_, window, cx| {
                    view.update(cx, |view, cx| change(view, window, cx))
                });
                break;
            }
        }
    })
    .detach();
}

pub(crate) fn open(cx: &mut App) {
    open_at(None, cx);
}

/// Opens the Settings window, or raises the open one, on `category` or on the category it showed last.
pub(crate) fn open_at(category: Option<Category>, cx: &mut App) {
    if let Some(category) = category.filter(|category| category.available()) {
        cx.global_mut::<Settings>().category = category;
        cx.refresh_windows();
    }
    #[cfg(feature = "owned-core")]
    crate::system::refresh_login(None, cx);
    // Let the input event release its window before trying to raise that same window.
    cx.defer(|cx| {
        if let Some(handle) = cx.global::<Settings>().window
            && handle
                .update(cx, |_, window, _| {
                    if !window.is_window_active() {
                        window.activate_window();
                    }
                })
                .is_ok()
        {
            return;
        }
        let display = cx.active_window().and_then(|handle| {
            handle
                .update(cx, |_, window, cx| window.display(cx).map(|d| d.id()))
                .ok()
                .flatten()
        });
        let bounds = Bounds::centered(display, size(px(900.), px(680.)), cx);
        match cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                display_id: display,
                window_min_size: Some(size(px(640.), px(500.))),
                // The window's own buttons stand over the top of the window on macOS, as they do in the web interface.
                titlebar: Some(TitlebarOptions {
                    title: Some(tr("Settings").into()),
                    appears_transparent: cfg!(target_os = "macos"),
                    ..Default::default()
                }),
                ..crate::window_options()
            },
            |window, cx| {
                window.set_window_title(tr("Settings"));
                watch_window(window);
                window.on_window_should_close(cx, may_close);
                let view = cx.new(|cx| SettingsView::new(window, cx));
                cx.global_mut::<Settings>().view = Some(view.downgrade());
                cx.new(|cx| gpui_component::Root::new(view, window, cx))
            },
        ) {
            Ok(handle) => cx.global_mut::<Settings>().window = Some(handle.into()),
            Err(error) => eprintln!("Could not open Settings: {error}"),
        }
    });
}

/// Whether the window may close now. Closing the last window quits Lunport, which asks first while tunnels or database
/// ports run.
#[cfg(feature = "owned-core")]
fn may_close(window: &mut Window, cx: &mut App) -> bool {
    crate::connections::last_window_may_close(window, cx)
}

#[cfg(not(feature = "owned-core"))]
fn may_close(_: &mut Window, _: &mut App) -> bool {
    true
}

/// An option of one of the window's selects: its name, a detail beside it, and the value it stands for.
#[derive(Clone)]
enum ChoiceLabel {
    Ui(&'static str),
    Text(SharedString),
}

impl From<&'static str> for ChoiceLabel {
    fn from(key: &'static str) -> Self {
        Self::Ui(key)
    }
}

impl From<String> for ChoiceLabel {
    fn from(text: String) -> Self {
        Self::Text(text.into())
    }
}

impl ChoiceLabel {
    fn display(&self) -> SharedString {
        match self {
            Self::Ui(key) => tr(key).into(),
            Self::Text(text) => text.clone(),
        }
    }
}

#[derive(Clone)]
struct Choice<T> {
    label: ChoiceLabel,
    detail: Option<SharedString>,
    value: T,
}

impl<T: Clone> SelectItem for Choice<T> {
    type Value = T;
    fn title(&self) -> SharedString {
        match &self.detail {
            Some(detail) => format!("{} {detail}", self.label.display()).into(),
            None => self.label.display(),
        }
    }
    fn display_title(&self) -> Option<gpui::AnyElement> {
        self.detail.as_ref().map(|detail| {
            div()
                .flex()
                .items_baseline()
                .gap(rems(0.25))
                .child(self.label.display())
                .child(div().text_size(rems(0.75)).opacity(0.65).child(detail.clone()))
                .into_any_element()
        })
    }
    fn render(&self, _: &mut Window, _: &mut App) -> impl IntoElement {
        div()
            .flex()
            .items_baseline()
            .gap(rems(0.25))
            .child(self.label.display())
            .children(
                self.detail
                    .clone()
                    .map(|detail| div().text_size(rems(0.75)).opacity(0.65).child(detail)),
            )
    }
    fn value(&self) -> &T {
        &self.value
    }
}

type Choices<T> = Entity<SelectState<Vec<Choice<T>>>>;

/// A select's state over `options`, with `selected` chosen.
fn choices<T: Clone + PartialEq + 'static>(
    options: impl IntoIterator<Item = (ChoiceLabel, Option<SharedString>, T)>,
    selected: &T,
    window: &mut Window,
    cx: &mut App,
) -> Choices<T> {
    let items: Vec<_> = options
        .into_iter()
        .map(|(label, detail, value)| Choice {
            label,
            detail,
            value,
        })
        .collect();
    let index = items
        .iter()
        .position(|item| &item.value == selected)
        .map(IndexPath::new);
    cx.new(|cx| SelectState::new(items, index, window, cx))
}

/// Shows `value` in the select when something else changed the preference it stands for.
fn sync_choice<T: Clone + PartialEq + 'static>(
    state: &Choices<T>,
    value: &T,
    window: &mut Window,
    cx: &mut App,
) {
    if state.read(cx).selected_value() != Some(value) {
        state.update(cx, |state, cx| state.set_selected_value(value, window, cx));
    }
}

/// Saves what a select chose with `edit`.
fn on_choice<T: Clone + PartialEq + 'static>(
    state: &Choices<T>,
    edit: impl Fn(&mut preferences::Values, T) + 'static,
    window: &mut Window,
    cx: &mut Context<SettingsView>,
) {
    cx.subscribe_in(
        state,
        window,
        move |_, _, event: &SelectEvent<Vec<Choice<T>>>, _, cx| {
            if let SelectEvent::Confirm(Some(value)) = event {
                let value = value.clone();
                SettingsView::change(cx, |values| edit(values, value));
            }
        },
    )
    .detach();
}

struct SettingsView {
    focus: FocusHandle,
    content_scroll: gpui::ScrollHandle,
    previous_pane: Option<Category>,
    search: Entity<InputState>,
    /// Empties the search at the next frame, after a result or a category was chosen.
    clear_search: bool,
    show_themes: bool,
    show_theme_credits: bool,
    show_terminal_credits: bool,
    language: Choices<Language>,
    text_size: Choices<u8>,
    motion: Choices<&'static str>,
    terminal_size: Choices<u8>,
    scrollback: Choices<u8>,
    #[cfg(feature = "owned-core")]
    updates: Option<Entity<crate::updates::UpdatePanel>>,
    #[cfg(feature = "owned-core")]
    tools: Option<Entity<tools::Tools>>,
}

/// The interface text sizes, by the web interface's names.
const TEXT_SIZES: [(u8, &str); 5] = [
    (13, "Small"),
    (14, "Compact"),
    (15, "Default"),
    (16, "Large"),
    (17, "Larger"),
];

impl SettingsView {
    fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let focus = cx.focus_handle();
        focus.focus(window);
        let search = cx.new(|cx| crate::i18n::input("Search settings…", window, cx));
        cx.subscribe_in(&search, window, |this, _, event: &InputEvent, _, cx| {
            match event {
                InputEvent::Change => cx.notify(),
                InputEvent::PressEnter { .. } => {
                    let query = this.search.read(cx).value().to_string();
                    if let Some(first) = navigation::search(&query).first() {
                        this.reveal(first, &query, cx);
                    }
                }
                _ => {}
            }
        })
        .detach();
        let values = cx.global::<Settings>().document.values.clone();
        let prefs = cx.global::<Settings>().prefs;
        let language = choices(
            Language::ALL.map(|lang| (lang.name().into(), None, lang)),
            &values.language.unwrap_or_default(),
            window,
            cx,
        );
        on_choice(&language, |v, lang| v.language = Some(lang), window, cx);
        let text_size = choices(
            TEXT_SIZES.map(|(size, name)| (name.into(), Some(format!("{size}px").into()), size)),
            &values.font_size.unwrap_or(15),
            window,
            cx,
        );
        on_choice(&text_size, |v, size| v.font_size = Some(size), window, cx);
        let motion = choices(
            [("System", "system"), ("Reduced", "reduced")]
                .map(|(label, value)| (label.into(), None, value)),
            &motion_value(&values),
            window,
            cx,
        );
        on_choice(&motion, |v, motion| v.motion = Some(motion.into()), window, cx);
        let terminal_size = choices(
            (10..=24).map(|size| (format!("{size} px").into(), None, size)),
            &prefs.font_size,
            window,
            cx,
        );
        on_choice(
            &terminal_size,
            |v, size| v.terminal_font_size = Some(size),
            window,
            cx,
        );
        let scrollback = choices(
            [1, 4, 8].map(|mib| (format!("{mib} MiB").into(), None, mib)),
            &prefs.history_mib,
            window,
            cx,
        );
        on_choice(&scrollback, |v, mib| v.scrollback_mib = Some(mib), window, cx);
        #[cfg(feature = "owned-core")]
        let owned = cx.global::<Settings>().owner.is_some();
        #[cfg(feature = "owned-core")]
        let tools = owned.then(|| cx.new(|cx| tools::Tools::new(window, cx)));
        #[cfg(feature = "owned-core")]
        if let Some(tools) = &tools {
            cx.observe(tools, |_, _, cx| cx.notify()).detach();
        }
        #[cfg(feature = "owned-core")]
        crate::updates::watch(cx);
        Self {
            focus,
            content_scroll: gpui::ScrollHandle::new(),
            previous_pane: None,
            search,
            clear_search: false,
            show_themes: false,
            show_theme_credits: false,
            show_terminal_credits: false,
            language,
            text_size,
            motion,
            terminal_size,
            scrollback,
            #[cfg(feature = "owned-core")]
            updates: owned.then(|| cx.new(|cx| crate::updates::UpdatePanel::new(window, cx))),
            #[cfg(feature = "owned-core")]
            tools,
        }
    }

    fn change(cx: &mut App, edit: impl FnOnce(&mut preferences::Values)) {
        if let Err(error) = preferences::change(cx, edit) {
            cx.global_mut::<Settings>().notice = Some(error);
            cx.refresh_windows();
        }
    }

    fn reveal(&mut self, entry: &navigation::Entry, query: &str, cx: &mut Context<Self>) {
        self.navigate(entry.category, cx);
        let target = navigation::target(entry, query);
        self.show_themes = lunport_terminal_replay::colors::presets().any(|(id, _)| id == target);
        #[cfg(feature = "owned-core")]
        if entry.category == Category::Ai && let Some(tools) = &self.tools {
            tools.update(cx, |tools, _| tools.ai_target = Some(entry.title));
        }
        self.jump_to(JumpTarget::Found(target), cx);
    }

    /// Shows the AI access lists on the row of `target`, leaving any search of the settings.
    #[cfg(feature = "owned-core")]
    fn reveal_row(&mut self, target: AiTarget, cx: &mut Context<Self>) {
        self.navigate(Category::Ai, cx);
        if let Some(tools) = &self.tools {
            tools.update(cx, |tools, _| tools.ai_row = Some(target.clone()));
        }
        self.jump_to(JumpTarget::Row(target), cx);
    }

    /// Marks `target` for a moment and scrolls to it once it has been laid out.
    fn jump_to(&mut self, target: JumpTarget, cx: &mut Context<Self>) {
        let marker = cx.focus_handle();
        cx.global_mut::<Settings>().jump = Some(SearchJump {
            target, marker: marker.clone(), scroll: self.content_scroll.clone(), pending: true,
        });
        cx.spawn(async move |_, cx| {
            cx.background_executor().timer(std::time::Duration::from_millis(1600)).await;
            let _ = cx.update(|cx| {
                if cx.global::<Settings>().jump.as_ref().is_some_and(|jump| jump.marker == marker) {
                    cx.global_mut::<Settings>().jump = None;
                    cx.refresh_windows();
                }
            });
        }).detach();
    }

    /// Shows `category`, leaving any search.
    fn navigate(&mut self, category: Category, cx: &mut Context<Self>) {
        cx.global_mut::<Settings>().category = category;
        cx.global_mut::<Settings>().jump = None;
        self.clear_search = true;
        cx.notify();
    }

    #[cfg(all(debug_assertions, feature = "owned-core"))]
    fn show_known_hosts(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(tools) = &self.tools {
            tools.update(cx, |tools, cx| tools.preview_known_hosts(window, cx));
        }
    }

    /// Shows in each select the preference it stands for, after an import or another window changed it.
    fn sync_choices(&self, window: &mut Window, cx: &mut App) {
        let values = cx.global::<Settings>().document.values.clone();
        let prefs = cx.global::<Settings>().prefs;
        sync_choice(&self.language, &values.language.unwrap_or_default(), window, cx);
        sync_choice(&self.text_size, &values.font_size.unwrap_or(15), window, cx);
        sync_choice(&self.motion, &motion_value(&values), window, cx);
        sync_choice(&self.terminal_size, &prefs.font_size, window, cx);
        sync_choice(&self.scrollback, &prefs.history_mib, window, cx);
    }

    fn sidebar(&self, current: Category, searching: bool, cx: &mut Context<Self>) -> gpui::Div {
        let theme = cx.theme();
        let attention = cfg!(feature = "owned-core") && updates_need_attention(cx);
        let mut navigation = div().id("settings-categories").flex_1().min_h_0().overflow_y_scroll();
        for (index, group) in navigation::GROUPS.into_iter().enumerate() {
            let members: Vec<_> = Category::ALL
                .into_iter()
                .filter(|category| category.group() == group && category.available())
                .collect();
            if members.is_empty() {
                continue;
            }
            let mut block = div()
                .when(index > 0, |block| block.mt(rems(1.15)))
                .child(frame::navigation_heading(tr(group), cx));
            for category in members {
                let view = cx.weak_entity();
                block = block.child(frame::navigation_item(
                    gpui::ElementId::Name(format!("settings-category-{}", category.label()).into()),
                    category.icon(),
                    tr(category.label()),
                    !searching && category == current,
                    category == Category::Updates && attention,
                    std::rc::Rc::new(move |_, cx| {
                        let _ = view.update(cx, |view, cx| view.navigate(category, cx));
                    }),
                    cx,
                ));
            }
            navigation = navigation.child(block);
        }
        div()
            .w(rems(frame::NAVIGATION_WIDTH))
            .flex_none()
            .flex()
            .flex_col()
            .gap(rems(0.9))
            .py(rems(0.9))
            .px(rems(0.65))
            .border_r_1()
            .border_color(theme.border)
            .bg(theme.sidebar)
            .child(
                Input::new(&self.search)
                    .tab_index(1)
                    .h(rems(2.25))
                    .text_size(rems(0.8))
                    .prefix(ui::icon("search").size(rems(0.875)).text_color(theme.muted_foreground)),
            )
            .child(navigation)
    }

    fn results(&mut self, query: &str, cx: &mut Context<Self>) -> gpui::AnyElement {
        let theme = cx.theme();
        let results = navigation::search(query);
        if results.is_empty() {
            return div()
                .flex()
                .flex_col()
                .items_start()
                .gap(rems(0.65))
                .py(rems(2.))
                .text_size(rems(0.85))
                .text_color(theme.muted_foreground)
                .child(
                    div()
                        .font_weight(gpui::FontWeight::MEDIUM)
                        .text_color(theme.foreground)
                        .child(tr("No matching settings")),
                )
                .child(tr("Try a preference name such as “theme”, “terminal” or “logs”."))
                .child(
                    ui::small_button("clear-settings-search", None, tr("Clear search"))
                        .outline()
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.search.update(cx, |search, cx| {
                                search.set_value("", window, cx);
                                search.focus(window, cx);
                            });
                            cx.notify();
                        })),
                )
                .into_any_element();
        }
        let (border, hover, muted) = (theme.border, theme.muted, theme.muted_foreground);
        div()
            .flex()
            .flex_col()
            .gap(rems(0.5))
            .children(results.into_iter().enumerate().map(|(index, entry)| {
                let category = entry.category;
                let query = query.to_owned();
                let view = cx.weak_entity();
                frame::choice(
                    gpui::ElementId::NamedInteger("settings-result".into(), index as u64),
                    std::rc::Rc::new(move |_, cx| {
                        let _ = view.update(cx, |view, cx| view.reveal(entry, &query, cx));
                    }),
                )
                .flex()
                .items_center()
                .gap(rems(1.))
                .p(rems(0.9))
                .border_1()
                .border_color(border)
                .rounded(rems(0.4))
                .hover(move |result| result.bg(hover))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .gap(rems(0.3))
                        .child(div().text_size(rems(0.7)).text_color(muted).child(tr(category.label())))
                        .child(
                            div()
                                .text_size(rems(0.85))
                                .font_weight(gpui::FontWeight::MEDIUM)
                                .child(tr(entry.title)),
                        )
                        .child(
                            div()
                                .text_size(rems(0.75))
                                .line_height(relative(1.5))
                                .text_color(muted)
                                .child(tr(entry.detail)),
                        ),
                )
                .child(ui::icon("arrow-right").size(rems(1.)).flex_none())
            }))
            .into_any_element()
    }

    fn category(&mut self, category: Category, window: &mut Window, cx: &mut Context<Self>) -> gpui::AnyElement {
        match category {
            Category::Appearance => self.appearance_pane(cx).into_any_element(),
            Category::Terminal => self.terminal_pane(window, cx).into_any_element(),
            #[cfg(feature = "owned-core")]
            Category::Connections => self.connections_pane(window, cx).into_any_element(),
            Category::About => self.about_pane(window, cx).into_any_element(),
            #[cfg(feature = "owned-core")]
            Category::General => panes::general(&self.language, cx).into_any_element(),
            #[cfg(feature = "owned-core")]
            Category::Updates => match &self.updates {
                Some(panel) => panel.clone().into_any_element(),
                None => div().into_any_element(),
            },
            #[cfg(feature = "owned-core")]
            Category::LocalData | Category::Ai | Category::Diagnostics => match &self.tools {
                Some(tools) => tools.update(cx, |tools, cx| tools.pane(category, window, cx)),
                None => div().into_any_element(),
            },
            #[cfg(not(feature = "owned-core"))]
            _ => div().into_any_element(),
        }
    }
}

fn motion_value(values: &preferences::Values) -> &'static str {
    if values.motion.as_deref() == Some("reduced") {
        "reduced"
    } else {
        "system"
    }
}

#[cfg(feature = "owned-core")]
fn updates_need_attention(cx: &App) -> bool {
    crate::updates::needs_attention(cx)
}

#[cfg(not(feature = "owned-core"))]
fn updates_need_attention(_: &App) -> bool {
    false
}

impl Render for SettingsView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let navigating = std::mem::take(&mut self.clear_search);
        if navigating {
            self.search.update(cx, |search, cx| search.set_value("", window, cx));
        }
        self.sync_choices(window, cx);
        let current = cx.global::<Settings>().category;
        let current = if current.available() { current } else { Category::first() };
        let query = self.search.read(cx).value().trim().to_owned();
        let searching = !query.is_empty();
        let previous_pane =
            std::mem::replace(&mut self.previous_pane, (!searching).then_some(current));
        if !searching && previous_pane != Some(current) {
            self.content_scroll.set_offset(gpui::Point::default());
            // The previous category's focused control has gone away. Keep shortcuts
            // in Settings, without taking focus from someone clearing a search.
            if navigating || previous_pane.is_some() {
                self.focus.focus(window);
            }
        }
        let (title, description): (SharedString, SharedString) = if searching {
            (
                tr("Search results").into(),
                match navigation::search(&query).len() {
                    1 => tr("1 matching section").into(),
                    count => message("{0} matching sections", &[&count]).into(),
                },
            )
        } else {
            (tr(current.label()).into(), tr(current.description()).into())
        };
        let content = if searching {
            self.results(&query, cx)
        } else {
            self.category(current, window, cx)
        };
        let notice = cx.global::<Settings>().notice.clone();
        let sidebar = self.sidebar(current, searching, cx);
        #[cfg(feature = "owned-core")]
        let layer = self
            .tools
            .clone()
            .and_then(|tools| tools.update(cx, |tools, cx| tools.known_hosts_layer(window, cx)));
        #[cfg(not(feature = "owned-core"))]
        let layer: Option<gpui::AnyElement> = None;
        let theme = cx.theme();
        let header = div()
            .flex_none()
            .pt(rems(1.2))
            .px(rems(1.5))
            .pb(rems(1.))
            .border_b_1()
            .border_color(theme.border)
            .child(
                div()
                    .w_full()
                    .max_w(rems(68.))
                    .mx_auto()
                    .child(
                        div()
                            .text_size(rems(1.15))
                            .line_height(relative(1.4))
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .child(title),
                    )
                    .child(
                        div()
                            .mt(rems(0.3))
                            .text_size(rems(0.8))
                            .line_height(relative(1.5))
                            .text_color(theme.muted_foreground)
                            .child(description),
                    ),
            );
        let body = div()
            .id("settings-content")
            .flex_1()
            .min_h_0()
            .flex()
            .flex_col()
            .overflow_y_scroll()
            .track_scroll(&self.content_scroll)
            .pt(rems(1.3))
            .px(rems(1.5))
            .pb(rems(1.5))
            .child(
                // GPUI measures the scroll range from this child's bounds.
                div()
                    .flex_none()
                    .w_full()
                    .max_w(rems(68.))
                    .mx_auto()
                    .flex()
                    .flex_col()
                    .gap(rems(1.))
                    .children(notice.map(|notice| ui::alert(notice, None, cx)))
                    .child(content),
            );
        div()
            .size_full()
            .flex()
            .flex_col()
            .bg(theme.background)
            .text_color(theme.foreground)
            .key_context("Settings")
            .track_focus(&self.focus)
            .on_action(|_: &CloseSettings, window, cx| {
                if may_close(window, cx) {
                    window.remove_window();
                }
            })
            .on_action(|_: &NextControl, window, _| window.focus_next())
            .on_action(|_: &PreviousControl, window, _| window.focus_prev())
            // The strip the window's own buttons stand in on macOS.
            .when(cfg!(target_os = "macos"), |root| root.child(div().flex_none().h(px(28.))))
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .flex()
                    .child(sidebar)
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .min_h_0()
                            .flex()
                            .flex_col()
                            .child(header)
                            .child(body),
                    ),
            )
            .children(layer)
    }
}

#[cfg(feature = "owned-core")]
pub(crate) fn update_preferences(cx: &App) -> (bool, &'static str) {
    let values = &cx.global::<Settings>().document.values;
    (
        values.auto_check_updates.unwrap_or(true),
        match values.update_channel.unwrap_or_default() {
            preferences::Channel::Stable => "stable",
            preferences::Channel::Beta => "beta",
        },
    )
}

#[cfg(feature = "owned-core")]
pub(crate) fn set_auto_check(automatic: bool, cx: &mut App) -> Result<(), String> {
    preferences::change(cx, |values| values.auto_check_updates = Some(automatic))?;
    crate::updates::automatic_preference_changed(cx);
    Ok(())
}

#[cfg(feature = "owned-core")]
pub(crate) fn set_update_channel(channel: &str, cx: &mut App) -> Result<(), String> {
    let channel = match channel {
        "stable" => preferences::Channel::Stable,
        "beta" => preferences::Channel::Beta,
        _ => return Err(tr("Unknown update channel.").into()),
    };
    preferences::change(cx, |values| values.update_channel = Some(channel))
}

/// The installed product's name and version, as the About and Updates categories show them.
pub(crate) fn product_version(cx: &App) -> (String, String) {
    let settings = cx.global::<Settings>();
    (settings.product.clone(), settings.version.clone())
}

#[cfg(feature = "owned-core")]
pub(crate) fn os_preferences(cx: &App) -> (bool, bool, bool) {
    let values = &cx.global::<Settings>().document.values;
    (
        values.tray_visible.unwrap_or(true),
        values.close_to_tray.unwrap_or(false),
        values.global_hotkey.unwrap_or(false),
    )
}

#[cfg(feature = "owned-core")]
pub(crate) fn set_os_preferences(
    tray: bool,
    close: bool,
    hotkey: bool,
    cx: &mut App,
) -> Result<(), String> {
    let current = os_preferences(cx);
    preferences::change(cx, |values| {
        if current.0 != tray {
            values.tray_visible = Some(tray);
        }
        if current.1 != close {
            values.close_to_tray = Some(close);
        }
        if current.2 != hotkey {
            values.global_hotkey = Some(hotkey);
        }
    })
}

/// The AI access page of `core`, after it turned access on, allowed the first host and saved a transfer limit as the page does.
#[cfg(feature = "owned-core")]
pub(crate) fn smoke_ai_access(
    core: std::sync::Arc<lunport_service::desktop_core::DesktopCore>,
    window: &mut Window,
    cx: &mut App,
) -> gpui::AnyView {
    tools::smoke_ai_access(core, window, cx)
}

#[cfg(feature = "owned-core")]
pub(crate) fn smoke_close_workspace(on: bool, cx: &mut App) {
    preferences::change(cx, |values| values.close_workspace_on_last_tab = Some(on)).unwrap();
    let exported = preferences::transfer_json(cx).unwrap();
    assert_eq!(preferences::read_transfer(&exported).unwrap().close_workspace_on_last_tab, Some(on));
}

/// Exercise the same shortcuts and controls as a desktop user in the synthetic workspace.
#[cfg(feature = "owned-core")]
pub(crate) fn smoke(window: &mut Window, cx: &mut App) {
    let key = if cfg!(target_os = "macos") {
        "cmd-,"
    } else {
        "ctrl-,"
    };
    // Settings opens on the category it showed last; this user last chose Appearance, whose first control is the color mode.
    cx.global_mut::<Settings>().category = Category::Appearance;
    assert!(window.dispatch_keystroke(gpui::Keystroke::parse(key).unwrap(), cx));
    cx.defer(move |cx| {
        let settings = cx.global::<Settings>().window.expect("Settings opened from the workspace");
        settings.update(cx, |_, window, _| {
            window.on_next_frame(move |window, cx| {
                // The sidebar's search comes first, as its field keeps its own place in the order; then System and Light.
                for _ in 0..3 {
                    assert!(window.dispatch_keystroke(gpui::Keystroke::parse("tab").unwrap(), cx));
                }
                assert!(window.dispatch_keystroke(gpui::Keystroke::parse("enter").unwrap(), cx));
                assert_eq!(cx.global::<Settings>().prefs.mode, Mode::Light);
                assert_eq!(terminal_style(cx).background, 0xf6f7f9);
                preferences::change(cx, |v| {
                    v.color_theme = Some("nord".into());
                    v.terminal_mode = Some(preferences::TerminalMode::Dark);
                }).unwrap();
                assert_eq!(terminal_style(cx).background, 0x2e3440);
                assert_eq!(palette(cx).background, 0xf6f7f9);
                assert_eq!(cx.theme().background, gpui::Hsla::from(gpui::rgb(0xf6f7f9)));
                let transfer = preferences::read_transfer(&preferences::transfer_json(cx).unwrap()).unwrap();
                assert_eq!(transfer.terminal_mode, Some(preferences::TerminalMode::Dark));
                assert_eq!(transfer.color_theme.as_deref(), Some("nord"));
                cx.global_mut::<Settings>().category = Category::Terminal;
                assert!(window.dispatch_keystroke(gpui::Keystroke::parse(key).unwrap(), cx));
                window.on_next_frame(move |window, cx| {
                    assert!(cx.global::<Settings>().window == Some(settings), "reuse the Settings window");
                    let view = cx.global::<Settings>().view.as_ref().and_then(WeakEntity::upgrade).unwrap();
                    assert!(view.read(cx).content_scroll.max_offset().height > px(0.),
                        "The Terminal content below the viewport must be scrollable");
                    // The smoke workspace has no library. Build only the Connections controls.
                    view.update(cx, |view, cx| {
                        if view.tools.is_none() {
                            view.tools = Some(cx.new(|cx| tools::Tools::new(window, cx)));
                        }
                    });
                    window.resize(gpui::size(px(640.), px(500.)));
                    preferences::change(cx, |values| values.font_size = Some(17)).unwrap();
                    smoke_language(view, settings, 0, window, cx);
                });
            });
        }).unwrap();
    });
}

#[cfg(feature = "owned-core")]
fn smoke_language(view: Entity<SettingsView>, settings: AnyWindowHandle, step: usize, window: &mut Window, cx: &mut App) {
    let Some(language) = Language::ALL.into_iter().skip(1).chain([Language::English]).nth(step) else {
        smoke_search(view, settings, 0, window, cx);
        return;
    };
    view.read(cx).language.clone().update(cx, |select, cx| {
        select.set_selected_value(&language, window, cx);
        cx.emit(SelectEvent::Confirm(select.selected_value().copied()));
    });
    window.on_next_frame(move |window, cx| {
        assert_eq!(Language::current(), language);
        assert_eq!(view.read(cx).language.read(cx).selected_value(), Some(&language));
        let exported = preferences::transfer_json(cx).unwrap();
        assert_eq!(preferences::read_transfer(&exported).unwrap().language, Some(language));
        assert_eq!(terminal_style(cx).background, 0x2e3440);
        smoke_language(view, settings, step + 1, window, cx);
    });
}

#[cfg(feature = "owned-core")]
fn smoke_search(view: Entity<SettingsView>, settings: AnyWindowHandle, step: usize, window: &mut Window, cx: &mut App) {
    use gpui::Focusable;
    let queries = ["日本語", "known hosts", "scrollback", "Kanagawa"];
    let Some(query) = queries.get(step).copied() else {
        // Only an explicit second Enter may apply a palette.
        assert!(window.dispatch_keystroke(gpui::Keystroke::parse("enter").unwrap(), cx));
        assert_eq!(cx.global::<Settings>().document.values.color_theme.as_deref(), Some("kanagawa"));
        let close = if cfg!(target_os = "macos") { "cmd-w" } else { "ctrl-w" };
        assert!(window.dispatch_keystroke(gpui::Keystroke::parse(close).unwrap(), cx));
        cx.defer(move |cx| {
            assert!(!cx.windows().contains(&settings));
            println!("Applied Nord Dark only to terminals, focused search results and closed Settings independently.");
            cx.quit();
        });
        return;
    };
    view.read(cx).search.clone().update(cx, |search, cx| {
        search.set_value(query, window, cx);
        search.focus(window, cx);
    });
    window.on_next_frame(move |window, cx| {
        assert!(window.dispatch_keystroke(gpui::Keystroke::parse("enter").unwrap(), cx));
        window.on_next_frame(move |window, _| {
            window.refresh();
            window.on_next_frame(move |window, cx| {
                let state = cx.global::<Settings>();
                assert_eq!(state.document.values.color_theme.as_deref(), Some("nord"));
                assert!(state.jump.as_ref().is_some_and(|jump| !jump.pending), "unresolved result: {query}");
                let page = view.read(cx);
                if query == "日本語" {
                    assert!(page.language.focus_handle(cx).contains_focused(window, cx));
                }
                if query == "scrollback" {
                    assert!(page.scrollback.focus_handle(cx).contains_focused(window, cx));
                }
                if query == "Kanagawa" {
                    assert!(page.show_themes && page.content_scroll.offset().y < px(0.));
                }
                println!("Reached {query} from Settings search without changing any preferences.");
                smoke_search(view, settings, step + 1, window, cx);
            });
        });
    });
}
