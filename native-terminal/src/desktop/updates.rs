use crate::i18n::{message, tr};
use crate::quit::Ending;
use crate::ui;
use gpui::{
    Animation, AnimationExt, App, Context, Div, Entity, FontWeight, Global, Hsla, SharedString,
    Transformation, Window, div, percentage, prelude::*, relative, rems,
};
use gpui_component::{
    ActiveTheme, Disableable, IndexPath,
    button::ButtonVariants,
    select::{Select, SelectEvent, SelectState},
};
use std::time::{Duration, Instant};

use lunport_service::{
    app_profile::CURRENT,
    desktop_core::updates::{self, Channel, Offer, Staged},
};

/// What failed: looking for an update, or getting and installing it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Check,
    Install,
}

enum State {
    Idle,
    Checking(Channel),
    Current(Channel),
    Available(Channel, Offer),
    Downloading(Channel),
    /// Verified and waiting for Lunport to quit, however it quits.
    OnQuit(Channel, Staged),
    Failed(Stage, String),
}

struct Controller {
    state: State,
    preferences_loaded: bool,
    automatic: Option<gpui::Task<()>>,
    last_checked: Option<Instant>,
    changing_workspace: bool,
    /// Whether a preview shows the states updates have where the Development profile has none.
    preview: bool,
}
struct Updates(Entity<Controller>);
impl Global for Updates {}

fn manager(cx: &mut App) -> Entity<Controller> {
    if let Some(updates) = cx.try_global::<Updates>() {
        return updates.0.clone();
    }
    let controller = cx.new(|_| Controller {
        state: State::Idle,
        preferences_loaded: false,
        automatic: None,
        last_checked: None,
        changing_workspace: false,
        preview: false,
    });
    cx.set_global(Updates(controller.clone()));
    let weak = controller.downgrade();
    cx.on_app_quit(move |cx| {
        let _ = weak.update(cx, |controller, _| {
            if let State::OnQuit(_, update) = std::mem::replace(&mut controller.state, State::Idle)
            {
                if let Err(error) = update.install_on_exit() {
                    eprintln!("{error}");
                }
            }
        });
        async {}
    })
    .detach();
    controller
}

pub(crate) fn begin_workspace_change(cx: &mut App) -> Result<(), String> {
    manager(cx).update(cx, |controller, cx| {
        if controller.changing_workspace
            || matches!(
                controller.state,
                State::Checking(_) | State::Downloading(_) | State::OnQuit(..)
            )
        {
            return Err(
                tr("Finish the pending update before restarting for another workspace.").into(),
            );
        }
        controller.changing_workspace = true;
        cx.notify();
        Ok(())
    })
}

pub(crate) fn cancel_workspace_change(cx: &mut App) {
    manager(cx).update(cx, |controller, cx| {
        controller.changing_workspace = false;
        cx.notify();
    });
}

/// Whether a verified update waits to be installed, so that quitting installs it and opens Lunport again.
pub(crate) fn installs_on_quit(cx: &App) -> bool {
    cx.try_global::<Updates>()
        .is_some_and(|updates| matches!(updates.0.read(cx).state, State::OnQuit(..)))
}

/// Whether an update is available or under way, which the Settings window marks beside Updates.
pub(crate) fn needs_attention(cx: &App) -> bool {
    cx.try_global::<Updates>().is_some_and(|updates| {
        matches!(
            updates.0.read(cx).state,
            State::Available(..) | State::Downloading(_) | State::OnQuit(..)
        )
    })
}

/// Draws `view` again whenever the state of updates changes.
pub(crate) fn watch<V: 'static>(cx: &mut Context<V>) {
    let controller = manager(cx);
    cx.observe(&controller, |_, _, cx| cx.notify()).detach();
}

/// The Updates category in the state a preview names: `updates-available`, `update-progress`, `updates-failed`, or idle.
#[cfg(debug_assertions)]
pub(crate) fn preview(state: &str, cx: &mut App) {
    let channel = selected(cx);
    let state = match state {
        "updates-available" => State::Available(
            channel,
            Offer {
                version: "2.3.0".into(),
                notes: "## Settings\n- The Settings window is laid out as the web interface's.\n- Known hosts open in a dialog of their own.".into(),
            },
        ),
        "update-progress" => State::Downloading(channel),
        "updates-failed" => State::Failed(
            Stage::Check,
            "The release server could not be reached.".into(),
        ),
        _ => State::Idle,
    };
    manager(cx).update(cx, |controller, cx| {
        controller.preview = true;
        controller.state = state;
        cx.notify();
    });
}

fn selected(cx: &App) -> Channel {
    match crate::settings::update_preferences(cx).1 {
        "beta" => Channel::Beta,
        _ => Channel::Stable,
    }
}

impl Controller {
    fn check(&mut self, cx: &mut Context<Self>) {
        if self.changing_workspace
            || !CURRENT.allows_os_integrations()
            || matches!(
                self.state,
                State::Checking(_) | State::Downloading(_) | State::OnQuit(..)
            )
        {
            return;
        }
        let channel = selected(cx);
        self.last_checked = Some(Instant::now());
        self.state = State::Checking(channel);
        let check = cx
            .background_executor()
            .spawn(async move { updates::check(channel) });
        cx.spawn(async move |controller, cx| {
            let result = check.await;
            let _ = controller.update(cx, |this, cx| {
                this.state = if selected(cx) != channel {
                    State::Idle
                } else {
                    match result {
                        Ok(Some(offer)) => State::Available(channel, offer),
                        Ok(None) => State::Current(channel),
                        Err(reason) => State::Failed(Stage::Check, reason),
                    }
                };
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    /// Downloads and verifies the offered update, then quits to install it if that ends no more than the person `agreed` to.
    /// Otherwise the update stays ready, to be installed by the next quit: a question that opened at the end of the download
    /// could take a key typed into a terminal for its answer.
    fn download_and_restart(&mut self, agreed: Ending, cx: &mut Context<Self>) {
        if self.changing_workspace {
            return;
        }
        let State::Available(channel, offer) = &self.state else {
            return;
        };
        let channel = *channel;
        if channel != selected(cx) {
            self.check(cx);
            return;
        }
        let version = offer.version.clone();
        self.state = State::Downloading(channel);
        let download = cx
            .background_executor()
            .spawn(async move { Staged::download(channel, version) });
        cx.spawn(async move |controller, cx| {
            let result = download.await;
            let _ = controller.update(cx, |this, cx| {
                this.state = if selected(cx) != channel {
                    State::Idle
                } else {
                    match result {
                        Ok(update) => State::OnQuit(channel, update),
                        Err(reason) => State::Failed(Stage::Install, reason),
                    }
                };
                cx.notify();
            });
            // A save or a query that runs when the download ends finishes first.
            while let Ok(false) = controller.update(cx, |this, cx| {
                if !matches!(this.state, State::OnQuit(..)) {
                    return true;
                }
                if crate::connections::workspace_is_saving(cx) {
                    return false;
                }
                if crate::connections::ends_only(&agreed, cx) {
                    cx.defer(|cx| cx.quit());
                }
                true
            }) {
                cx.background_executor().timer(Duration::from_millis(200)).await;
            }
        })
        .detach();
        cx.notify();
    }
}

const INITIAL_CHECK_DELAY: Duration = Duration::from_secs(5);
const PERIODIC_CHECK_INTERVAL: Duration = Duration::from_secs(4 * 3600);
const FOCUS_CHECK_INTERVAL: Duration = Duration::from_secs(3600);

pub(crate) fn automatic_preference_changed(cx: &mut App) {
    let enabled = CURRENT.allows_os_integrations() && crate::settings::update_preferences(cx).0;
    manager(cx).update(cx, |controller, cx| {
        if !controller.preferences_loaded || !enabled {
            controller.automatic = None;
            return;
        }
        if controller.automatic.is_some() {
            return;
        }
        controller.automatic = Some(cx.spawn(async move |controller, cx| {
            let scheduled = Instant::now();
            let mut delay = INITIAL_CHECK_DELAY;
            loop {
                cx.background_executor().timer(delay).await;
                if controller
                    .update(cx, |this, cx| {
                        let initial = delay == INITIAL_CHECK_DELAY;
                        let checked_since_scheduling = this.last_checked.is_some_and(|last| last >= scheduled);
                        let install_failed = matches!(this.state, State::Failed(Stage::Install, _));
                        if !initial || (!checked_since_scheduling && !install_failed) {
                            this.check(cx);
                        }
                    })
                    .is_err()
                {
                    break;
                }
                delay = PERIODIC_CHECK_INTERVAL;
            }
        }));
    });
}

pub(crate) fn activated(cx: &mut App) {
    if !CURRENT.allows_os_integrations() {
        return;
    }
    if let Some(updates) = cx.try_global::<Updates>() {
        updates.0.clone().update(cx, |this, cx| {
            if this.automatic.is_some()
                && this.last_checked.is_none_or(|last| last.elapsed() >= FOCUS_CHECK_INTERVAL)
            {
                this.check(cx);
            }
        });
    }
}

pub(crate) fn preferences_ready(cx: &mut App) {
    let controller = manager(cx);
    controller.update(cx, |this, cx| {
        this.preferences_loaded = true;
        if std::env::var_os("LUNPORT_NATIVE_UPDATE_FAILED").is_some() {
            this.state = State::Failed(
                Stage::Install,
                tr("Installation did not complete. Check for updates to try again.").into(),
            );
            this.last_checked = Some(Instant::now());
            cx.notify();
        }
    });
    automatic_preference_changed(cx);
}

/// The Updates category of the Settings window: the installed version, the state of updates and their preferences.
pub(crate) struct UpdatePanel {
    controller: Entity<Controller>,
    channel: Entity<SelectState<Vec<&'static str>>>,
    show_notes: bool,
}

impl UpdatePanel {
    pub(crate) fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let controller = manager(cx);
        cx.observe(&controller, |_, _, cx| cx.notify()).detach();
        let current = crate::settings::update_preferences(cx).1;
        let channel = cx.new(|cx| {
            SelectState::new(
                vec!["Stable", "Beta"],
                Some(IndexPath::new(usize::from(current == "beta"))),
                window,
                cx,
            )
        });
        cx.subscribe_in(
            &channel,
            window,
            |this, _, event: &SelectEvent<Vec<&'static str>>, _, cx| {
                let SelectEvent::Confirm(Some(choice)) = event else {
                    return;
                };
                let next = if *choice == "Beta" { "beta" } else { "stable" };
                if next == crate::settings::update_preferences(cx).1 {
                    return;
                }
                let result = crate::settings::set_update_channel(next, cx);
                this.controller.update(cx, |manager, cx| {
                    manager.state = result.map_or_else(
                        |error| State::Failed(Stage::Check, error),
                        |_| State::Idle,
                    );
                    cx.notify();
                });
            },
        )
        .detach();
        Self {
            controller,
            channel,
            show_notes: false,
        }
    }

    /// The card that says where updates stand and what can be done next.
    fn status(&self, allowed: bool, cx: &mut Context<Self>) -> Div {
        let theme = cx.theme();
        let (muted, primary, success, danger) = (
            theme.muted_foreground,
            theme.primary,
            theme.success,
            theme.danger,
        );
        let channel_name = |channel: Channel| match channel {
            Channel::Stable => "Stable",
            Channel::Beta => "Beta",
        };
        let selected_channel = channel_name(selected(cx));
        let state = &self.controller.read(cx).state;
        let spinning = matches!(state, State::Checking(_) | State::Downloading(_));
        let (icon, color): (&str, Hsla) = match state {
            State::Checking(_) | State::Downloading(_) => ("loader-circle", theme.foreground),
            State::Current(_) => ("check", success),
            State::Failed(..) => ("circle-alert", danger),
            State::Available(..) => ("arrow-down-to-line", primary),
            _ => ("rotate-cw", primary),
        };
        let title: SharedString = if !allowed {
            tr("Updates are unavailable in development builds").into()
        } else {
            match state {
                State::Checking(_) => tr("Checking for updates…").into(),
                State::Current(_) => tr("You’re up to date").into(),
                State::Available(_, offer) => message("Version {0} is available", &[&offer.version]).into(),
                State::Downloading(c) => {
                    message("Downloading and verifying the {0} update…", &[&channel_label(*c)]).into()
                }
                State::OnQuit(..) => tr("Ready to install").into(),
                State::Failed(Stage::Install, _) => tr("Couldn’t install the update").into(),
                State::Failed(Stage::Check, _) => tr("Couldn’t check for updates").into(),
                State::Idle => tr("Check for a new version").into(),
            }
        };
        let description: Option<SharedString> = allowed.then(|| match state {
            State::Available(..) => {
                tr("Lunport downloads the update, then restarts to install it, which ends active SSH sessions.").into()
            }
            State::Downloading(_) => tr("Lunport keeps working while the update downloads, then restarts to install it.").into(),
            State::OnQuit(c, _) => message("The verified {0} update installs when Lunport restarts, or the next time you quit it.", &[&channel_label(*c)])
            .into(),
            State::Failed(..) => tr("Check your connection and try again.").into(),
            State::Current(c) => {
                message("No newer release is available on the {0} channel.", &[&channel_name(*c)]).into()
            }
            State::Checking(c) => {
                message("Looking for releases on the {0} channel.", &[&channel_name(*c)]).into()
            }
            _ => message("Looking for releases on the {0} channel.", &[&selected_channel]).into(),
        });
        let symbol = ui::icon(icon).size(rems(1.)).text_color(color);
        let symbol = div().mt(rems(0.125)).flex_none().child(if spinning {
            symbol
                .with_animation(
                    "update-spinner",
                    Animation::new(std::time::Duration::from_secs(1)).repeat(),
                    |icon, delta| icon.transform(Transformation::rotate(percentage(delta))),
                )
                .into_any_element()
        } else {
            symbol.into_any_element()
        });
        let mut inner = div()
            .flex()
            .flex_col()
            .gap(rems(0.75))
            .p(rems(1.))
            .child(
                div()
                    .flex()
                    .items_start()
                    .gap(rems(0.625))
                    .child(symbol)
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(
                                div()
                                    .text_size(rems(0.875))
                                    .line_height(relative(1.375))
                                    .font_weight(FontWeight::MEDIUM)
                                    .child(title),
                            )
                            .children(description.map(|description| {
                                div()
                                    .mt(rems(0.25))
                                    .text_size(rems(0.75))
                                    .line_height(relative(1.625))
                                    .text_color(muted)
                                    .child(description)
                            })),
                    ),
            );
        if allowed && matches!(state, State::Downloading(_)) {
            // The download reports no figures, so the bar shows a part of its length while it lasts.
            inner = inner.child(
                div()
                    .mt(rems(0.25))
                    .h(rems(0.25))
                    .w_full()
                    .overflow_hidden()
                    .rounded_full()
                    .bg(theme.foreground.opacity(0.15))
                    .child(
                        div()
                            .h_full()
                            .w(relative(0.35))
                            .rounded_full()
                            .bg(primary)
                            .with_animation(
                                "update-progress",
                                Animation::new(std::time::Duration::from_millis(2000)).repeat(),
                                |bar, delta| bar.opacity(0.5 + 0.5 * (delta * std::f32::consts::TAU).cos().abs()),
                            ),
                    ),
            );
        }
        if let State::Failed(_, reason) = state {
            inner = inner.child(
                div()
                    .p(rems(0.625))
                    .rounded(rems(0.4))
                    .bg(danger.opacity(0.05))
                    .text_size(rems(0.75))
                    .line_height(relative(1.625))
                    .text_color(danger)
                    .child(reason.clone()),
            );
        }
        if allowed {
            let mut buttons = div().flex().flex_wrap().items_center().gap(rems(0.5));
            match state {
                State::OnQuit(..) => {
                    buttons = buttons
                        .child(
                            ui::small_button("restart-update", None, tr("Restart and update"))
                                .primary()
                                .on_click(cx.listener(|_, _, _, cx| crate::connections::request_quit(cx))),
                        )
                        .child(
                            ui::small_button("cancel-update", None, tr("Cancel installation"))
                                .outline()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.controller.update(cx, |manager, cx| {
                                        manager.state = State::Idle;
                                        cx.notify();
                                    });
                                })),
                        );
                }
                State::Downloading(_) => {}
                _ => {
                    let available = matches!(state, State::Available(..));
                    if available {
                        buttons = buttons.child(
                            ui::small_button("prepare-update", None, tr("Update and restart"))
                                .primary()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let manager = this.controller.clone();
                                    crate::connections::agree_to_update(
                                        move |agreed, cx| manager.update(cx, |manager, cx| manager.download_and_restart(agreed, cx)),
                                        cx,
                                    );
                                })),
                        );
                    }
                    let checking = matches!(state, State::Checking(_));
                    let check = ui::small_button(
                        "check-updates",
                        None,
                        if checking {
                            tr("Checking…")
                        } else if matches!(state, State::Failed(..)) {
                            tr("Try again")
                        } else {
                            tr("Check for updates")
                        },
                    )
                    .disabled(checking)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.controller.update(cx, |manager, cx| manager.check(cx))
                    }));
                    buttons = buttons.child(check.outline());
                }
            }
            inner = inner.child(buttons);
        }
        let notes = match state {
            State::Available(_, offer) if allowed && !offer.notes.trim().is_empty() => {
                Some((offer.version.clone(), offer.notes.clone()))
            }
            _ => None,
        };
        let show_notes = self.show_notes;
        let view = cx.weak_entity();
        // A notice's box, with its parts reaching its edges.
        div()
            .flex()
            .flex_col()
            .border_1()
            .border_color(theme.border)
            .rounded(rems(0.6))
            .bg(ui::mix(theme.muted, theme.group_box, 0.35))
            .text_size(rems(0.85))
            .line_height(relative(1.6))
            .overflow_hidden()
            .child(inner)
            .children(notes.map(|(version, notes)| {
                let foreground = theme.foreground;
                div()
                    .px(rems(1.))
                    .py(rems(0.75))
                    .border_t_1()
                    .border_color(theme.border)
                    .text_size(rems(0.75))
                    .child(
                        div()
                            .id("update-notes")
                            .cursor_pointer()
                            .flex()
                            .items_center()
                            .gap(rems(0.25))
                            .font_weight(FontWeight::MEDIUM)
                            .child(
                                ui::icon(if show_notes { "chevron-down" } else { "chevron-right" })
                                    .size(rems(0.75)),
                            )
                            .child(message("What’s new in {0}", &[&version]))
                            .on_click(move |_, _, cx| {
                                let _ = view.update(cx, |view, cx| {
                                    view.show_notes = !view.show_notes;
                                    cx.notify();
                                });
                            }),
                    )
                    .when(show_notes, |details| {
                        details.child(
                            div()
                                .mt(rems(0.75))
                                .flex()
                                .flex_col()
                                .gap(rems(0.5))
                                .line_height(relative(1.625))
                                .text_color(muted)
                                .children(notes.lines().filter(|line| !line.trim().is_empty()).map(
                                    move |line| {
                                        let heading = line.trim_start().starts_with('#');
                                        let text = line.trim_start_matches('#').trim_start();
                                        let text = match text.strip_prefix("- ").or_else(|| text.strip_prefix("* ")) {
                                            Some(item) => format!("• {item}"),
                                            None => text.to_owned(),
                                        };
                                        div()
                                            .when(heading, |line| {
                                                line.pt(rems(0.25))
                                                    .font_weight(FontWeight::MEDIUM)
                                                    .text_color(foreground)
                                            })
                                            .child(text)
                                    },
                                )),
                        )
                    })
            }))
    }
}

impl Render for UpdatePanel {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let preview = self.controller.read(cx).preview;
        let allowed = CURRENT.allows_os_integrations() || preview;
        let (automatic, channel_name) = crate::settings::update_preferences(cx);
        let shown = if channel_name == "beta" { "Beta" } else { "Stable" };
        if self.channel.read(cx).selected_value() != Some(&shown) {
            self.channel
                .update(cx, |state, cx| state.set_selected_value(&shown, window, cx));
        }
        let busy = matches!(
            self.controller.read(cx).state,
            State::Checking(_) | State::Downloading(_) | State::OnQuit(..)
        );
        let (name, version) = crate::settings::product_version(cx);
        let muted = cx.theme().muted_foreground;
        let header = div()
            .flex()
            .items_center()
            .gap(rems(0.75))
            .child(crate::settings::symbol("lunport", cx))
            .child(
                div()
                    .child(
                        div()
                            .text_size(rems(1.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(name),
                    )
                    .child(
                        div()
                            .text_size(rems(0.75))
                            .text_color(muted)
                            .child(message("Installed version {0}", &[&version])),
                    ),
            );
        let status = self.status(allowed, cx).relative().children(crate::settings::search_marker("Software update", false, cx));
        let controller = self.controller.clone();
        let preferences = crate::settings::section(tr("Update preferences"), None, false, cx)
            .child(crate::settings::group(
                [
                    crate::settings::row(
                        tr("Release channel"),
                        None,
                        Select::new(&self.channel)
                            .w(rems(6.))
                            .h(rems(2.))
                            .text_size(rems(0.875))
                            .disabled(!allowed || busy),
                        cx,
                    ),
                    crate::settings::row(
                        tr("Check automatically"),
                        Some(tr("Check at launch and while Lunport is running.").into()),
                        crate::settings::switch(
                            "set-auto-update",
                            allowed && automatic,
                            !allowed,
                            move |_, cx| {
                                if let Err(error) = crate::settings::set_auto_check(!automatic, cx) {
                                    controller.update(cx, |manager, cx| {
                                        manager.state = State::Failed(Stage::Check, error);
                                        cx.notify();
                                    });
                                }
                                cx.refresh_windows();
                            },
                            cx,
                        ),
                        cx,
                    ),
                ],
                cx,
            ))
            .child(
                crate::settings::footnote(
                    tr("Beta includes preview releases. Switching to Stable keeps your installed version until a newer stable release is available."),
                    cx,
                )
                .mt(rems(0.5)),
            );
        div()
            .flex()
            .flex_col()
            .gap(rems(1.25))
            .child(header)
            .child(status)
            .child(preferences)
    }
}

fn channel_label(channel: Channel) -> &'static str {
    match channel {
        Channel::Stable => "stable",
        Channel::Beta => "beta",
    }
}
