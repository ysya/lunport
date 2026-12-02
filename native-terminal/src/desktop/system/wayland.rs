//! Wayland compositors mediate global shortcuts through the desktop portal.
use super::Event;
use ashpd::desktop::global_shortcuts::{GlobalShortcuts, NewShortcut};
use async_channel::{Receiver, Sender};
use futures_util::{FutureExt, StreamExt, pin_mut, select_biased};

const ID: &str = "quick-connect";

pub(super) async fn listen(generation: u64, events: Sender<Event>, stop: Receiver<()>) {
    let result = register(generation, &events, stop).await;
    let _ = events.try_send(Event::PortalState(generation, result.map(|_| false)));
}

async fn register(
    generation: u64,
    events: &Sender<Event>,
    stop: Receiver<()>,
) -> Result<(), String> {
    let portal = GlobalShortcuts::new().await.map_err(|e| e.to_string())?;
    let session = portal.create_session().await.map_err(|e| e.to_string())?;
    // ashpd serializes Session as its D-Bus object path, the ID in Activated.
    let session_id = serde_json::to_value(&session).map_err(|e| e.to_string())?;
    let stop = stop.recv().fuse();
    let activity = async {
        let mut activated = portal.receive_activated().await.map_err(|e| e.to_string())?;
        let mut closed = session.receive_closed().await.map_err(|e| e.to_string())?;
        let bindings = portal.list_shortcuts(&session).await.map_err(|e| e.to_string())?.response().map_err(|e| e.to_string())?;
        if !bindings.shortcuts().iter().any(|s| s.id() == ID) {
            let shortcut = NewShortcut::new(ID, "Open Lunport Connections").preferred_trigger("CTRL+ALT+k");
            let bound = portal.bind_shortcuts(&session, &[shortcut], None).await.map_err(|e| e.to_string())?.response().map_err(|e| e.to_string())?;
            if !bound.shortcuts().iter().any(|s| s.id() == ID) {
                return Err("The desktop did not assign a quick-connect shortcut.".into());
            }
        }
        events.try_send(Event::PortalState(generation, Ok(true))).map_err(|_| "The desktop closed.")?;
        loop {
            select_biased! {
                _ = closed.next().fuse() => return Err("The global shortcut session closed.".into()),
                signal = activated.next().fuse() => {
                    let signal = signal.ok_or("The global shortcut service closed.")?;
                    if signal.shortcut_id() == ID && session_id.as_str() == Some(signal.session_handle().as_str()) {
                        events.try_send(Event::PortalActivated(generation)).map_err(|_| "The desktop closed.")?;
                    }
                }
            }
        }
    }.fuse();
    pin_mut!(stop, activity);
    let result = select_biased! { _ = stop => Ok(()), result = activity => result };
    let _ = session.close().await;
    result
}
