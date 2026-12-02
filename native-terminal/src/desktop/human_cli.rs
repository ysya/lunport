//! Human CLI approvals belong to their requesting terminal, even with several clients open.
use crate::{approval::ApprovalView, connections, settings};
use gpui::{
    AnyWindowHandle, App, Bounds, Global, TitlebarOptions, WindowBounds, WindowOptions, prelude::*,
    px, size,
};
use lunport_service::desktop_core::{
    DesktopCore,
    human_cli::{Clients, Event},
    terminal::Prompt,
};
use std::{collections::BTreeMap, sync::Arc};

struct Host {
    clients: Arc<Clients>,
    background: bool,
    approvals: BTreeMap<u64, AnyWindowHandle>,
}
impl Global for Host {}

pub(crate) struct Listener {
    clients: Arc<Clients>,
    events: async_channel::Receiver<Event>,
}

impl Listener {
    pub(crate) fn start(core: &Arc<DesktopCore>) -> Result<Self, String> {
        let (send, events) = async_channel::unbounded();
        let clients = core.serve_human_cli(Arc::new(move |event| {
            let _ = send.try_send(event);
        }))?;
        Ok(Self { clients, events })
    }

    pub(crate) fn attach(self, background: bool, cx: &mut App) {
        let clients = self.clients.clone();
        cx.on_app_quit(move |_| {
            clients.quit();
            std::future::ready(())
        })
        .detach();
        cx.set_global(Host {
            clients: self.clients,
            background,
            approvals: BTreeMap::new(),
        });
        cx.spawn(async move |cx| {
            while let Ok(event) = self.events.recv().await {
                if cx
                    .update(|cx| match event {
                        Event::Activate => connections::open(None, cx),
                        Event::Prompt(id, prompt) => display(id, prompt, cx),
                        Event::Disconnected(id) => {
                            display(id, None, cx);
                            if cx.windows().is_empty() && should_quit(cx) {
                                cx.quit();
                            }
                        }
                    })
                    .is_err()
                {
                    break;
                }
            }
        })
        .detach();
    }
}

pub(crate) fn should_quit(cx: &App) -> bool {
    cx.try_global::<Host>()
        .is_none_or(|host| !host.background && !host.clients.active())
}

fn display(id: u64, prompt: Option<Prompt>, cx: &mut App) {
    if let Some(handle) = cx.global_mut::<Host>().approvals.remove(&id) {
        let _ = handle.update(cx, |_, w, _| w.remove_window());
    }
    let Some(prompt) = prompt else { return };
    let clients = cx.global::<Host>().clients.clone();
    let on_error = (clients.clone(), prompt.clone());
    let bounds = Bounds::centered(None, size(px(560.), px(430.)), cx);
    let result = cx.open_window(
        WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            window_min_size: Some(size(px(400.), px(300.))),
            titlebar: Some(TitlebarOptions {
                title: Some("Terminal verification".into()),
                ..Default::default()
            }),
            ..crate::window_options()
        },
        move |window, cx| {
            settings::watch_window(window);
            let (dismiss, current) = (clients.clone(), prompt.clone());
            window.on_window_should_close(cx, move |_, _| {
                let _ = dismiss.answer(id, &current, None);
                true
            });
            let view = cx.new(|_| {
                ApprovalView::new(prompt, move |prompt, value| {
                    clients.answer(id, prompt, value)
                })
            });
            cx.new(|cx| gpui_component::Root::new(view, window, cx))
        },
    );
    match result {
        Ok(handle) => {
            cx.global_mut::<Host>().approvals.insert(id, handle.into());
            cx.activate(true);
        }
        Err(_) => {
            let _ = on_error.0.answer(id, &on_error.1, None);
        }
    }
}
