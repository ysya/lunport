//! An AppIndicator can be created even when no desktop panel displays it.
use gtk::gio::{self, prelude::*};
use x11rb::{
    connection::Connection, protocol::xproto::ConnectionExt, rust_connection::RustConnection,
};

pub(super) struct Panel {
    watcher: Option<gio::DBusProxy>,
    xembed: Option<(RustConnection, u32)>,
}

impl Panel {
    pub fn new() -> Self {
        let watcher = gio::DBusProxy::for_bus_sync(
            gio::BusType::Session,
            gio::DBusProxyFlags::DO_NOT_AUTO_START,
            None,
            "org.kde.StatusNotifierWatcher",
            "/StatusNotifierWatcher",
            "org.kde.StatusNotifierWatcher",
            gio::Cancellable::NONE,
        )
        .ok();
        let xembed = x11rb::connect(None).ok().and_then(|(conn, screen)| {
            let name = format!("_NET_SYSTEM_TRAY_S{screen}");
            let atom = conn
                .intern_atom(false, name.as_bytes())
                .ok()?
                .reply()
                .ok()?
                .atom;
            Some((conn, atom))
        });
        Self { watcher, xembed }
    }

    pub fn present(&self) -> bool {
        self.watcher.as_ref().is_some_and(|w| {
            w.name_owner().is_some()
                && w.cached_property("IsStatusNotifierHostRegistered")
                    .and_then(|v| v.get::<bool>())
                    == Some(true)
        }) || self.xembed.as_ref().is_some_and(|(conn, atom)| {
            conn.get_selection_owner(*atom)
                .ok()
                .and_then(|cookie| cookie.reply().ok())
                .is_some_and(|reply| reply.owner != 0)
        })
    }
}
