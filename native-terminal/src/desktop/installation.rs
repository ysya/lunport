//! A rename of the installed macOS app bundle that this launch could not finish: what happened, and a
//! restart that tries again. Each desktop start attempts the rename before it opens anything.
use gpui::{
    AnyWindowHandle, App, Bounds, Context, FontWeight, Global, PromptLevel, TitlebarOptions,
    Window, WindowBounds, WindowOptions, div, prelude::*, px, relative, rems, size,
};
use gpui_component::{ActiveTheme, Disableable, Root, button::Button};
use lunport_service::{
    desktop_core::DesktopCore,
    macos_install::{InstallStatus, app_installation_status},
};
use std::sync::Arc;

const TITLE: &str = "Finish the Lunport rename";
const EXPLANATION: &str = "Lunport can retry the migration without reinstalling. Existing MCP commands and the launch-at-login preference are preserved. macOS may ask for installation permission.";
const QUESTION: &str = "Restart to finish renaming?";
const CONSEQUENCE: &str = "Restarting ends active SSH sessions and interrupts AI requests. Save your work first. Your hosts, keys and settings stay in this installation.";

struct Installation {
    core: Arc<DesktopCore>,
    window: Option<AnyWindowHandle>,
}
impl Global for Installation {}

/// Shows the review when the rename needs the person. A start hidden for a client waits until
/// Settings is opened.
pub(crate) fn init(core: Arc<DesktopCore>, hidden: bool, cx: &mut App) {
    cx.set_global(Installation { core, window: None });
    if !hidden && app_installation_status().needs_attention {
        open(cx);
    }
}

/// The way back to the review from Settings, while the rename still needs the person.
pub(crate) fn settings_entry(cx: &App) -> Option<impl IntoElement + use<>> {
    (cx.has_global::<Installation>() && app_installation_status().needs_attention).then(|| {
        div()
            .mt_2()
            .flex()
            .flex_col()
            .items_start()
            .gap_2()
            .child(TITLE)
            .child(
                Button::new("review-installation-rename")
                    .label("Review…")
                    .on_click(|_, _, cx| open(cx)),
            )
    })
}

fn open(cx: &mut App) {
    // Let the input event release its window before another one is raised.
    cx.defer(|cx| {
        let Some(installation) = cx.try_global::<Installation>() else {
            return;
        };
        let (core, shown) = (installation.core.clone(), installation.window);
        if let Some(handle) = shown
            && handle
                .update(cx, |_, window, _| window.activate_window())
                .is_ok()
        {
            return;
        }
        match open_review(Some(core), app_installation_status(), cx) {
            Ok(handle) => cx.global_mut::<Installation>().window = Some(handle),
            Err(error) => eprintln!("Could not open the installation review window: {error}"),
        }
    });
}

fn open_review(
    core: Option<Arc<DesktopCore>>,
    status: InstallStatus,
    cx: &mut App,
) -> Result<AnyWindowHandle, String> {
    let bounds = Bounds::centered(None, size(px(520.), px(300.)), cx);
    cx.open_window(
        WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            titlebar: Some(TitlebarOptions {
                title: Some(TITLE.into()),
                ..Default::default()
            }),
            ..crate::window_options()
        },
        |window, cx| {
            window.set_window_title(TITLE);
            crate::settings::watch_window(window);
            let review = cx.new(|_| Review {
                core,
                status,
                busy: false,
                error: None,
            });
            let weak = review.downgrade();
            window.on_window_should_close(cx, move |_, cx| {
                !weak.upgrade().is_some_and(|view| view.read(cx).busy)
            });
            cx.new(|cx| Root::new(review, window, cx))
        },
    )
    .map(Into::into)
    .map_err(|error| error.to_string())
}

struct Review {
    core: Option<Arc<DesktopCore>>,
    status: InstallStatus,
    busy: bool,
    error: Option<String>,
}

impl Review {
    fn finish(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        let answer = window.prompt(
            PromptLevel::Warning,
            QUESTION,
            Some(CONSEQUENCE),
            &["Cancel", "Restart and finish rename"],
            cx,
        );
        self.busy = true;
        self.error = None;
        cx.spawn(async move |view, cx| {
            let agreed = answer.await.ok() == Some(1);
            let _ = view.update(cx, |this, cx| {
                if agreed {
                    this.restart(cx);
                } else {
                    this.busy = false;
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    // The next start attempts the rename again before it opens anything.
    fn restart(&mut self, cx: &mut Context<Self>) {
        let Some(core) = self.core.clone() else {
            self.busy = false;
            return;
        };
        if crate::connections::workspace_is_saving(cx) {
            self.fail(
                "Wait for active queries and workspace saves to finish before restarting.".into(),
            );
            return;
        }
        if crate::updates::begin_workspace_change(cx).is_err() {
            self.fail("Finish the pending update before restarting.".into());
            return;
        }
        let task = cx
            .background_executor()
            .spawn(async move { core.restart_on_exit() });
        cx.spawn(async move |view, cx| match task.await {
            Ok(()) => {
                let _ = cx.update(|cx| cx.quit());
            }
            Err(reason) => {
                let _ = cx.update(crate::updates::cancel_workspace_change);
                let _ = view.update(cx, |this, cx| {
                    this.fail(reason);
                    cx.notify();
                });
            }
        })
        .detach();
    }

    fn fail(&mut self, reason: String) {
        self.busy = false;
        self.error = Some(reason);
    }
}

// Laid out as the web interface's section in Settings: the title over the installer's message, what finishing does, and the
// button that asks before restarting.
impl Render for Review {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme();
        let (muted, danger) = (theme.muted_foreground, theme.danger);
        div()
            .id("installation-rename")
            .size_full()
            .overflow_y_scroll()
            .pt(rems(1.3))
            .px(rems(1.5))
            .pb(rems(1.5))
            .flex()
            .flex_col()
            .items_start()
            .bg(theme.background)
            .text_color(theme.foreground)
            .child(
                div()
                    .flex_none()
                    .mb(rems(0.7))
                    .child(
                        div()
                            .text_size(rems(0.95))
                            .line_height(relative(1.5))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(TITLE),
                    )
                    .when_some(self.status.message.clone(), |heading, message| {
                        heading.child(
                            div()
                                .max_w(rems(42.))
                                .mt(rems(0.35))
                                .text_size(rems(0.8))
                                .line_height(relative(1.6))
                                .text_color(muted)
                                .child(message),
                        )
                    }),
            )
            .child(
                div()
                    .flex_none()
                    .mb(rems(0.75))
                    .text_size(rems(0.875))
                    .line_height(rems(1.25))
                    .text_color(muted)
                    .child(EXPLANATION),
            )
            .child(
                crate::ui::button(
                    "finish-rename",
                    None,
                    if self.busy { "Restarting…" } else { "Finish rename…" },
                )
                .outline()
                .disabled(self.busy)
                .on_click(cx.listener(|view, _, window, cx| view.finish(window, cx))),
            )
            .when_some(self.error.clone(), |el, error| {
                el.child(
                    div()
                        .flex_none()
                        .mt(rems(0.5))
                        .text_size(rems(0.875))
                        .line_height(rems(1.25))
                        .text_color(danger)
                        .child(error),
                )
            })
    }
}

/// The review with a synthetic unfinished rename and no owner to restart, as the preview shows it.
#[cfg(debug_assertions)]
pub(crate) fn preview(cx: &mut App) {
    match open_review(None, unfinished(), cx) {
        // In front of the library window, so that it is drawn as it changes.
        Ok(handle) => {
            let _ = handle.update(cx, |_, window, _| window.activate_window());
        }
        Err(error) => eprintln!("Could not open the installation review window: {error}"),
    }
}

/// An unfinished rename, as the installer reports one that needs the person.
#[cfg(debug_assertions)]
fn unfinished() -> InstallStatus {
    InstallStatus {
        needs_attention: true,
        message: Some("Lunport needs permission to finish renaming this installation. You can retry here without reinstalling.".into()),
        migrated: false,
    }
}

/// Opens the review with a synthetic unfinished rename and no owner to restart, draws it and closes
/// it again, which ends the run.
#[cfg(debug_assertions)]
pub(crate) fn smoke(cx: &mut App) {
    let review = open_review(None, unfinished(), cx).expect("open the installation review window");
    review
        .update(cx, |_, window, _| {
            window.on_next_frame(|window, _| {
                window.remove_window();
                println!(
                    "Rendered the unfinished installation rename review with a synthetic status."
                );
            });
            window.refresh();
        })
        .unwrap();
}
