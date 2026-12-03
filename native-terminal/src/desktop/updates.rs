use gpui::{App, Context, Entity, Global, Window, div, prelude::*};
use gpui_component::button::Button;
use lunport_service::{
    app_profile::CURRENT,
    desktop_core::updates::{self, Channel, Offer, Staged},
};

enum State {
    Idle,
    Checking(Channel),
    Current(Channel),
    Available(Channel, Offer),
    Downloading(Channel),
    OnQuit(Channel, Staged),
    Failed(String),
}

struct Controller {
    state: State,
    changing_workspace: bool,
}
struct Updates(Entity<Controller>);
impl Global for Updates {}

fn manager(cx: &mut App) -> Entity<Controller> {
    if let Some(updates) = cx.try_global::<Updates>() {
        return updates.0.clone();
    }
    let controller = cx.new(|_| Controller {
        state: State::Idle,
        changing_workspace: false,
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
                "Finish the pending update before restarting for another workspace.".into(),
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
                        Err(reason) => State::Failed(reason),
                    }
                };
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn download(&mut self, cx: &mut Context<Self>) {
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
                        Err(reason) => State::Failed(reason),
                    }
                };
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }
}

pub(crate) fn preferences_ready(cx: &mut App) {
    let controller = manager(cx);
    if std::env::var_os("LUNPORT_NATIVE_UPDATE_FAILED").is_some() {
        controller.update(cx, |this, cx| {
            this.state = State::Failed(
                "Installation did not complete. Check for updates to try again.".into(),
            );
            cx.notify();
        });
    } else if CURRENT.allows_os_integrations() && crate::settings::update_preferences(cx).0 {
        controller.update(cx, |this, cx| this.check(cx));
    }
}

pub(crate) struct UpdatePanel {
    controller: Entity<Controller>,
}
impl UpdatePanel {
    pub(crate) fn new(cx: &mut Context<Self>) -> Self {
        let controller = manager(cx);
        cx.observe(&controller, |_, _, cx| cx.notify()).detach();
        Self { controller }
    }
}

impl Render for UpdatePanel {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let mut panel = div().flex().flex_col().items_start().gap_2();
        if !CURRENT.allows_os_integrations() {
            return panel.child("Software updates are disabled in the Development profile.");
        }
        let (automatic, channel_name) = crate::settings::update_preferences(cx);
        let channel = selected(cx);
        let state = &self.controller.read(cx).state;
        let busy = matches!(
            state,
            State::Checking(_) | State::Downloading(_) | State::OnQuit(..)
        );
        let mut controls = div().flex().flex_wrap().gap_2();
        if !busy {
            let next = if channel_name == "beta" {
                "stable"
            } else {
                "beta"
            };
            controls = controls.child(
                Button::new("change-channel")
                    .label(format!("Switch to {next}"))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        let result = crate::settings::set_update_channel(next, cx);
                        this.controller.update(cx, |manager, cx| {
                            manager.state = result.map_or_else(State::Failed, |_| State::Idle);
                            cx.notify();
                        });
                    })),
            );
        }
        controls = controls.child(
            Button::new("automatic-updates")
                .label(if automatic {
                    "Turn off automatic checks"
                } else {
                    "Turn on automatic checks"
                })
                .on_click(cx.listener(move |this, _, _, cx| {
                    if let Err(error) = crate::settings::set_auto_check(!automatic, cx) {
                        this.controller.update(cx, |manager, cx| {
                            manager.state = State::Failed(error);
                            cx.notify();
                        });
                    }
                    cx.notify();
                })),
        );
        panel = panel
            .child(format!("Update channel · {channel_name}"))
            .child(controls);
        match state {
            State::Checking(c) => panel = panel.child(format!("Checking {}…", channel_label(*c))),
            State::Current(c) if *c == channel => panel = panel.child("You're up to date."),
            State::Available(c, offer) if *c == channel => {
                panel = panel
                    .child(format!("Version {} is available", offer.version))
                    .child(offer.notes.clone())
                    .child(
                        Button::new("prepare-update")
                            .label("Download and install on quit")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.controller
                                    .update(cx, |manager, cx| manager.download(cx))
                            })),
                    );
            }
            State::Downloading(c) => {
                panel = panel.child(format!(
                    "Downloading and verifying the {} update…",
                    channel_label(*c)
                ))
            }
            State::OnQuit(c, _) => {
                panel = panel
                    .child(format!(
                        "The verified {} update will install and reopen Lunport when you quit.",
                        channel_label(*c)
                    ))
                    .child(
                        Button::new("cancel-update")
                            .label("Cancel installation")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.controller.update(cx, |manager, cx| {
                                    manager.state = State::Idle;
                                    cx.notify();
                                });
                            })),
                    )
            }
            State::Failed(reason) => panel = panel.child(reason.clone()),
            _ => {}
        }
        if !busy {
            panel = panel.child(
                Button::new("check-updates")
                    .label("Check for updates")
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.controller.update(cx, |manager, cx| manager.check(cx))
                    })),
            );
        }
        panel
    }
}

fn channel_label(channel: Channel) -> &'static str {
    match channel {
        Channel::Stable => "stable",
        Channel::Beta => "beta",
    }
}
