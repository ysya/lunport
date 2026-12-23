//! Windows that ask the person something for a program outside Lunport: an AI client's request, a question of its connection
//! and a terminal's `lunport connect`. The person is working in another application when one of them opens.
use gpui::{AnyWindowHandle, App, WindowKind};

/// What such a window is opened as. On macOS it is a panel, which takes the keyboard without making Lunport the application
/// in front: Lunport's other windows stay where they are, and the application the person was working in is still in front
/// when the question has been answered.
pub(crate) fn kind() -> WindowKind {
    if cfg!(target_os = "macos") {
        WindowKind::PopUp
    } else {
        WindowKind::Normal
    }
}

/// Puts an opened question in front of the person.
pub(crate) fn present(handle: AnyWindowHandle, cx: &mut App) {
    #[cfg(target_os = "macos")]
    if mac::present(handle, cx) {
        return;
    }
    let _ = handle;
    cx.activate(true);
}

#[cfg(target_os = "macos")]
mod mac {
    use gpui::{AnyWindowHandle, App, Global, Window};
    use objc2::{class, msg_send, runtime::AnyObject};
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use std::time::Duration;

    /// Above every application's ordinary and floating windows, and under the menu bar and the system's own panels.
    const MODAL_PANEL_LEVEL: isize = 8;
    /// How long after the last question closed its successor may open, before what was put away for it comes back. One
    /// connection can ask for a command, a server key and a password in a row.
    const BETWEEN_QUESTIONS: Duration = Duration::from_millis(400);

    /// The questions on screen, and what was put away for them.
    #[derive(Default)]
    struct Asked {
        open: Vec<AnyWindowHandle>,
        /// Lunport was hidden when the first question opened. A panel that takes the keyboard makes the system show a hidden
        /// application again, so its other windows were taken off the screen first; they go back, and Lunport is hidden
        /// again, once the last question is closed.
        parked: Option<Vec<AnyWindowHandle>>,
    }
    impl Global for Asked {}

    /// GPUI lends the window's NSView on the AppKit thread for the duration of the call.
    fn native(window: &mut Window) -> Option<*mut AnyObject> {
        let raw = HasWindowHandle::window_handle(window).ok()?;
        let RawWindowHandle::AppKit(handle) = raw.as_raw() else {
            return None;
        };
        let view = handle.ns_view.as_ptr().cast::<AnyObject>();
        let native: *mut AnyObject = unsafe { msg_send![view, window] };
        (!native.is_null()).then_some(native)
    }

    fn application() -> *mut AnyObject {
        unsafe { msg_send![class!(NSApplication), sharedApplication] }
    }

    fn hidden() -> bool {
        unsafe { msg_send![application(), isHidden] }
    }

    /// Whether Lunport is the application in front. A panel that has the keyboard does not make it so.
    fn in_front() -> bool {
        unsafe {
            let workspace: *mut AnyObject = msg_send![class!(NSWorkspace), sharedWorkspace];
            let front: *mut AnyObject = msg_send![workspace, frontmostApplication];
            if front.is_null() {
                return false;
            }
            let pid: i32 = msg_send![front, processIdentifier];
            pid as u32 == std::process::id()
        }
    }

    pub(super) fn present(handle: AnyWindowHandle, cx: &mut App) -> bool {
        if !cx.has_global::<Asked>() {
            cx.set_global(Asked::default());
            cx.on_window_closed(settle).detach();
        }
        if hidden() && cx.global::<Asked>().parked.is_none() {
            let parked = park(handle, cx);
            cx.global_mut::<Asked>().parked = Some(parked);
        }
        let raised = handle
            .update(cx, |_, window, _| {
                let Some(panel) = native(window) else {
                    return false;
                };
                unsafe {
                    // A panel leaves the screen when its application is not the active one, and with it when it is hidden.
                    // This one is for a person who works elsewhere.
                    let _: () = msg_send![panel, setHidesOnDeactivate: false];
                    let _: () = msg_send![panel, setCanHide: false];
                    let _: () = msg_send![panel, setLevel: MODAL_PANEL_LEVEL];
                    let _: () = msg_send![panel, orderFrontRegardless];
                    let _: () = msg_send![panel, makeKeyWindow];
                }
                true
            })
            .unwrap_or(false);
        if raised {
            cx.global_mut::<Asked>().open.push(handle);
        } else if let Some(parked) = cx.global_mut::<Asked>().parked.take() {
            // The question comes forward with the whole application instead, and so do the windows put away for it.
            restore(parked, true, cx);
        }
        raised
    }

    /// Takes Lunport's other windows off the screen before the system shows the hidden application again. A window in the
    /// Dock stays there, and one that was closed to the tray is off the screen already and stays off.
    fn park(question: AnyWindowHandle, cx: &mut App) -> Vec<AnyWindowHandle> {
        let kept: Vec<_> = cx
            .try_global::<super::super::System>()
            .map(|system| system.hidden.iter().map(|hidden| hidden.handle).collect())
            .unwrap_or_default();
        let asked = cx.global::<Asked>().open.clone();
        let mut parked = Vec::new();
        for other in cx.windows() {
            if other == question || asked.contains(&other) || kept.contains(&other) {
                continue;
            }
            let put_away = other.update(cx, |_, window, _| {
                let Some(native) = native(window) else {
                    return false;
                };
                unsafe {
                    let miniaturized: bool = msg_send![native, isMiniaturized];
                    if miniaturized {
                        return false;
                    }
                    let sender = std::ptr::null_mut::<AnyObject>();
                    let _: () = msg_send![native, orderOut: sender];
                }
                true
            });
            if put_away.unwrap_or(false) {
                parked.push(other);
            }
        }
        parked
    }

    /// Once no question is left, what was put away for the questions returns to where it was.
    fn settle(cx: &mut App) {
        let windows = cx.windows();
        let asked = cx.global_mut::<Asked>();
        asked.open.retain(|handle| windows.contains(handle));
        if !asked.open.is_empty() || asked.parked.is_none() {
            return;
        }
        cx.spawn(async move |cx| {
            cx.background_executor().timer(BETWEEN_QUESTIONS).await;
            let _ = cx.update(|cx| {
                if !cx.global::<Asked>().open.is_empty() {
                    return;
                }
                if let Some(parked) = cx.global_mut::<Asked>().parked.take() {
                    // The person brought Lunport forward meanwhile: its windows are wanted, and it stays.
                    let wanted = in_front();
                    restore(parked, wanted, cx);
                }
            });
        })
        .detach();
    }

    /// Returns the windows that were put away: in front when the person wants Lunport, and otherwise behind every other
    /// window for the moment it takes to hide Lunport with them, as it was hidden before.
    fn restore(parked: Vec<AnyWindowHandle>, wanted: bool, cx: &mut App) {
        for window in parked {
            let _ = window.update(cx, |_, window, _| {
                let Some(native) = native(window) else {
                    return;
                };
                let sender = std::ptr::null_mut::<AnyObject>();
                unsafe {
                    if wanted {
                        let _: () = msg_send![native, orderFront: sender];
                    } else {
                        let _: () = msg_send![native, orderBack: sender];
                    }
                }
            });
        }
        if !wanted {
            let sender = std::ptr::null_mut::<AnyObject>();
            unsafe {
                let _: () = msg_send![application(), hide: sender];
            }
        }
    }
}

/// How long a preview waits before it opens its question as the running application does, when it was started to check what
/// comes to the front: with `LUNPORT_PREVIEW_QUESTION_AFTER_MS` set, there is time to bring another application forward
/// first. Without it a preview opens its question at once, beside other work, and leaves the keyboard where it is.
#[cfg(debug_assertions)]
pub(crate) fn preview_delay() -> Option<std::time::Duration> {
    let delay = std::env::var("LUNPORT_PREVIEW_QUESTION_AFTER_MS").ok()?;
    delay.trim().parse().ok().map(std::time::Duration::from_millis)
}
