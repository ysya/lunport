//! The owner's clients: a terminal's or an AI request's questions belong to the client that asked, even with several open.
use crate::connections;
use gpui::{AnyWindowHandle, App, Global};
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
                        Event::Requests => crate::ai_request::sync(cx),
                        Event::Disconnected(id) => {
                            display(id, None, cx);
                            if crate::system::only_kept_windows(cx) && should_quit(cx) {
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
    let asked_by_ai = match &prompt {
        Prompt::HostKey(request) => request.ai.is_some(),
        Prompt::Authentication(request) => request.ai.is_some(),
    };
    if let Ok(handle) = crate::approval::open_window(
        if asked_by_ai {
            "AI request verification"
        } else {
            "Terminal verification"
        },
        None,
        prompt,
        move |p, value| clients.answer(id, p, value),
        cx,
    ) {
        cx.global_mut::<Host>().approvals.insert(id, handle);
    }
}
