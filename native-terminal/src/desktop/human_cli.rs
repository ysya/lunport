//! The owner's clients: a terminal's or an AI request's questions belong to the client that asked, even with several open.
use crate::connections;
use gpui::{AnyWindowHandle, App, Global};
use lunport_service::desktop_core::{
    DesktopCore,
    human_cli::{Clients, ConnectRequest, Event},
    terminal::Prompt,
};
use std::{collections::BTreeMap, sync::Arc};

struct Host {
    clients: Arc<Clients>,
    background: bool,
    approvals: BTreeMap<u64, AnyWindowHandle>,
    /// The windows that ask whether a client's terminal may connect.
    admissions: BTreeMap<u64, AnyWindowHandle>,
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
            admissions: BTreeMap::new(),
        });
        cx.spawn(async move |cx| {
            while let Ok(event) = self.events.recv().await {
                if cx
                    .update(|cx| match event {
                        Event::Activate => connections::open(None, cx),
                        Event::Prompt(id, prompt) => display(id, prompt, cx),
                        Event::Admission(id, request) => admission(id, request, cx),
                        Event::Requests => crate::ai_request::sync(cx),
                        // A host an AI client saved may have been allowed with the same answer, after the library changed.
                        Event::HostSaved => connections::reread(cx),
                        Event::Disconnected(id) => {
                            display(id, None, cx);
                            admission(id, None, cx);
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
    // The connection belongs to a client outside Lunport, an AI client's or a terminal's.
    if let Ok(handle) = crate::approval::open_outside(prompt, move |p, value| clients.answer(id, p, value), cx) {
        cx.global_mut::<Host>().approvals.insert(id, handle);
    }
}

/// Shows what the terminal of client `id` waits to be allowed, in place of what was shown for it before; `None` closes the window.
fn admission(id: u64, request: Option<ConnectRequest>, cx: &mut App) {
    if let Some(handle) = cx.global_mut::<Host>().admissions.remove(&id) {
        let _ = handle.update(cx, |_, window, _| window.remove_window());
    }
    let Some(request) = request else { return };
    let clients = cx.global::<Host>().clients.clone();
    let question = request.id.clone();
    let answer = move |answer| clients.answer_admission(id, &question, answer);
    if let Ok(handle) = crate::connect_request::open_window(request, answer, cx) {
        cx.global_mut::<Host>().admissions.insert(id, handle);
    }
}
