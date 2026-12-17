//! Wayland compositors mediate global shortcuts through the desktop portal.
use super::Event;
use ashpd::desktop::global_shortcuts::{GlobalShortcuts, NewShortcut, Shortcut};
use async_channel::{Receiver, Sender};
use futures_util::{FutureExt, StreamExt, pin_mut, select_biased};

pub(super) mod activation;
const ID: &str = "quick-connect";

// GPUI reads portal preferences when creating its platform. Register the shared
// ashpd connection first so the compositor can retain bindings for this profile.
pub(crate) fn register_portal_identity() {
    if std::env::var_os("WAYLAND_DISPLAY").is_none() {
        return;
    }
    let profile = lunport_service::identity::current();
    if gtk::gio::DesktopAppInfo::new(&format!("{}.desktop", profile.app_id)).is_none() {
        return;
    }
    let Ok(id) = profile.app_id.parse() else {
        return;
    };
    // GPUI runs ashpd on its foreground/background executors. Initialize its
    // shared bus there or with async-io, outside of a temporary Tokio runtime.
    async_io::block_on(async {
        select_biased! {
            _ = ashpd::register_host_app(id).fuse() => {},
            _ = FutureExt::fuse(async_io::Timer::after(std::time::Duration::from_secs(1))) => {},
        }
    });
}

pub(super) async fn listen(generation: u64, events: Sender<Event>, stop: Receiver<()>) {
    let result = register(generation, &events, stop).await;
    let _ = events.try_send(Event::PortalState(generation, result.map(|_| None)));
}

fn binding(shortcuts: &[Shortcut]) -> Result<Option<String>, String> {
    shortcuts
        .iter()
        .find(|s| s.id() == ID)
        .map(|s| s.trigger_description().trim())
        .filter(|trigger| !trigger.is_empty())
        .map(|trigger| Some(trigger.to_owned()))
        .ok_or_else(|| crate::i18n::tr("Assign Quick Connect in your desktop shortcut settings.").into())
}

async fn register(
    generation: u64,
    events: &Sender<Event>,
    stop: Receiver<()>,
) -> Result<(), String> {
    let message = |error: ashpd::Error| error.to_string();
    let portal = GlobalShortcuts::new().await.map_err(message)?;
    let session = portal.create_session().await.map_err(message)?;
    // ashpd serializes the session as its D-Bus object path.
    let session_id = serde_json::to_value(&session).map_err(|e| e.to_string())?;
    let publish = |event| events.try_send(event).map_err(|_| crate::i18n::tr("The desktop closed."));
    let stop = stop.recv().fuse();
    let activity = async {
        let mut activated = portal.receive_activated().await.map_err(message)?;
        let mut changed = portal.receive_shortcuts_changed().await.map_err(message)?;
        let mut closed = session.receive_closed().await.map_err(message)?;
        let listed = portal.list_shortcuts(&session).await.map_err(message)?.response().map_err(message)?;
        let assigned = if listed.shortcuts().iter().any(|s| s.id() == ID) {
            binding(listed.shortcuts())
        } else {
            let shortcut = NewShortcut::new(ID, crate::i18n::tr("Open Lunport Connections")).preferred_trigger("CTRL+ALT+k");
            let bound = portal.bind_shortcuts(&session, &[shortcut], None).await.map_err(message)?.response().map_err(message)?;
            binding(bound.shortcuts())
        };
        publish(Event::PortalState(generation, assigned))?;
        loop {
            select_biased! {
                _ = closed.next().fuse() => return Err("The global shortcut session closed.".into()),
                signal = changed.next().fuse() => {
                    let signal = signal.ok_or("The global shortcut service closed.")?;
                    if session_id.as_str() == Some(signal.session_handle().as_str()) {
                        publish(Event::PortalState(generation, binding(signal.shortcuts())))?;
                    }
                }
                signal = activated.next().fuse() => {
                    let signal = signal.ok_or("The global shortcut service closed.")?;
                    if signal.shortcut_id() == ID && session_id.as_str() == Some(signal.session_handle().as_str()) {
                        let token = signal.options().get("activation_token")
                            .and_then(|v| <&str>::try_from(v).ok())
                            .filter(|s| !s.is_empty()).map(str::to_owned);
                        publish(Event::PortalActivated(generation, token))?;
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
