//! Apply the compositor-issued shortcut token to GPUI's own surface.
use gpui::Window;
use raw_window_handle::{HasDisplayHandle, HasWindowHandle, RawDisplayHandle, RawWindowHandle};
use wayland_client::{
    Connection, Dispatch, EventQueue, Proxy, QueueHandle,
    backend::{Backend, ObjectId},
    globals::{GlobalListContents, registry_queue_init},
    protocol::{wl_registry, wl_surface::WlSurface},
};
use wayland_protocols::xdg::activation::v1::client::xdg_activation_v1::XdgActivationV1;

struct State;
impl Dispatch<wl_registry::WlRegistry, GlobalListContents> for State {
    fn event(
        _: &mut Self,
        _: &wl_registry::WlRegistry,
        _: wl_registry::Event,
        _: &GlobalListContents,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}
wayland_client::delegate_noop!(State: ignore XdgActivationV1);

pub(in crate::system) struct Activation {
    connection: Connection,
    queue: EventQueue<State>,
    protocol: XdgActivationV1,
}
impl Activation {
    pub(in crate::system) fn new(window: &Window) -> Option<Self> {
        let RawDisplayHandle::Wayland(display) = window.display_handle().ok()?.as_raw() else {
            return None;
        };
        // GPUI owns this display throughout the event loop. System releases the guest
        // connection at application quit, before GPUI tears down the platform.
        let backend = unsafe { Backend::from_foreign_display(display.display.as_ptr().cast()) };
        let connection = Connection::from_backend(backend);
        let (globals, queue) = registry_queue_init::<State>(&connection).ok()?;
        let protocol = globals.bind(&queue.handle(), 1..=1, ()).ok()?;
        Some(Self {
            connection,
            queue,
            protocol,
        })
    }

    pub(in crate::system) fn raise(&mut self, token: String, window: &Window) {
        let Ok(handle) = HasWindowHandle::window_handle(window) else {
            return;
        };
        let RawWindowHandle::Wayland(native) = handle.as_raw() else {
            return;
        };
        let Ok(display) = window.display_handle() else {
            return;
        };
        let RawDisplayHandle::Wayland(display) = display.as_raw() else {
            return;
        };
        if self.connection.backend().display_ptr().cast() != display.display.as_ptr() {
            return;
        }
        // The borrowed surface belongs to this live window and is only used in this call.
        let id =
            unsafe { ObjectId::from_ptr(WlSurface::interface(), native.surface.as_ptr().cast()) };
        if let Ok(surface) = id.and_then(|id| WlSurface::from_id(&self.connection, id)) {
            let _ = self.queue.dispatch_pending(&mut State);
            self.protocol.activate(token, &surface);
            let _ = self.connection.flush();
        }
    }
}
impl Drop for Activation {
    fn drop(&mut self) {
        self.protocol.destroy();
        let _ = self.connection.flush();
    }
}
