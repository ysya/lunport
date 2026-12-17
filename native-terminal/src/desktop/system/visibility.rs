use gpui::Window;
#[cfg(not(target_os = "linux"))]
use raw_window_handle::{HasWindowHandle, RawWindowHandle};

/// A backgrounded Workspace retains its terminals, window handle and input state.
#[cfg(not(target_os = "linux"))]
fn set_visible(window: &mut Window, visible: bool) -> bool {
    let Ok(raw) = HasWindowHandle::window_handle(window) else {
        return false;
    };
    match raw.as_raw() {
        #[cfg(target_os = "macos")]
        RawWindowHandle::AppKit(handle) => {
            use objc2::{msg_send, runtime::AnyObject};
            // GPUI lends this NSView on the AppKit thread for the duration of the call.
            unsafe {
                let view = handle.ns_view.as_ptr().cast::<AnyObject>();
                let native: *mut AnyObject = msg_send![view, window];
                if native.is_null() {
                    return false;
                }
                let sender = std::ptr::null_mut::<AnyObject>();
                if visible {
                    let _: () = msg_send![native,makeKeyAndOrderFront:sender];
                } else {
                    let _: () = msg_send![native,orderOut:sender];
                }
            }
        }
        #[cfg(windows)]
        RawWindowHandle::Win32(handle) => {
            use windows_sys::Win32::UI::WindowsAndMessaging::{SW_HIDE, SW_RESTORE, ShowWindow};
            unsafe {
                ShowWindow(
                    handle.hwnd.get() as _,
                    if visible { SW_RESTORE } else { SW_HIDE },
                );
            }
        }
        _ => return false,
    };
    true
}

pub(super) struct Hidden {
    pub handle: gpui::AnyWindowHandle,
    /// Hidden only because closing it would have ended an owner that still had to serve.
    pub kept: bool,
    #[cfg(target_os = "linux")]
    x11_id: Option<u32>,
}

impl Hidden {
    pub fn hide(window: &mut Window, cx: &gpui::App) -> Option<Self> {
        let handle = Window::window_handle(window);
        #[cfg(target_os = "linux")]
        {
            let x11_id = if cx.compositor_name() == "X11" {
                let title = crate::connections::window_title(handle, cx)?;
                let id = x11::hide(title).ok()?;
                Some(id)
            } else {
                window.minimize_window();
                None
            };
            Some(Self {
                handle,
                kept: false,
                x11_id,
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = cx;
            set_visible(window, false).then_some(Self {
                handle,
                kept: false,
            })
        }
    }
    pub fn show(&self, window: &mut Window) -> bool {
        #[cfg(target_os = "linux")]
        {
            if let Some(id) = self.x11_id {
                return x11::show(id).is_ok();
            }
            window.activate_window();
            true
        }
        #[cfg(not(target_os = "linux"))]
        set_visible(window, true)
    }
}

#[cfg(target_os = "linux")]
mod x11 {
    use x11rb::{
        connection::Connection,
        protocol::xproto::{AtomEnum, ConnectionExt, Window},
    };
    type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
    x11rb::atom_manager! {
        Atoms: Cookie {
            _NET_CLIENT_LIST,
            _NET_WM_PID,
            _NET_WM_NAME,
            UTF8_STRING,
        }
    }

    // GPUI 0.2's X11 window does not implement raw-window-handle. Match the
    // single Connections or Workspace belonging to this process on this display.
    pub(super) fn hide(title: &str) -> Result<u32> {
        let (connection, screen) = x11rb::connect(None)?;
        let root = connection.setup().roots[screen].root;
        let atoms = Atoms::new(&connection)?.reply()?;
        let clients = connection
            .get_property(
                false,
                root,
                atoms._NET_CLIENT_LIST,
                AtomEnum::WINDOW,
                0,
                65536,
            )?
            .reply()?;
        let mut found = None;
        for id in clients.value32().into_iter().flatten() {
            if owner(&connection, id, &atoms).ok() != Some(std::process::id()) {
                continue;
            }
            let name = connection
                .get_property(false, id, atoms._NET_WM_NAME, atoms.UTF8_STRING, 0, 64)?
                .reply()?;
            // GPUI sets WM_NAME at creation and _NET_WM_NAME when a title changes.
            let name = if name.type_ == 0 {
                connection
                    .get_property(false, id, AtomEnum::WM_NAME, AtomEnum::STRING, 0, 64)?
                    .reply()?
            } else {
                name
            };
            if name.value == title.as_bytes() && found.replace(id).is_some() {
                return Err(crate::i18n::tr("More than one desktop window matches.").into());
            }
        }
        let id = found.ok_or(crate::i18n::tr("The desktop window is not mapped."))?;
        connection.unmap_window(id)?.check()?;
        Ok(id)
    }
    pub(super) fn show(id: Window) -> Result<()> {
        let (connection, _) = x11rb::connect(None)?;
        let atoms = Atoms::new(&connection)?.reply()?;
        if owner(&connection, id, &atoms)? != std::process::id() {
            return Err(crate::i18n::tr("The hidden desktop window changed.").into());
        }
        connection.map_window(id)?.check()?;
        Ok(())
    }
    fn owner(connection: &impl Connection, id: Window, atoms: &Atoms) -> Result<u32> {
        let property = connection
            .get_property(false, id, atoms._NET_WM_PID, AtomEnum::CARDINAL, 0, 1)?
            .reply()?;
        Ok(property
            .value32()
            .and_then(|mut values| values.next())
            .ok_or(crate::i18n::tr("Missing owner"))?)
    }
}
