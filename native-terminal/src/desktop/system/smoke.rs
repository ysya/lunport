use super::*;
use std::time::{Duration, Instant};

/// A real native tray, backed by a disposable library and in-memory preferences.
pub(crate) fn run(mode: &std::ffi::OsStr, cx: &mut App) {
    let unbound = mode == "--smoke-system-unbound";
    let test_hotkey = unbound || mode == "--smoke-system-hotkey";
    let (core, temp) = lunport_service::desktop_core::sync_ui::isolated_sync_smoke().unwrap();
    init(core, cx);
    let wayland = cx.compositor_name() == "Wayland";
    let requires_tray = !wayland || !test_hotkey;
    route_event(Event::Menu("connections".into()), cx);
    cx.spawn(async move |cx| {
        let deadline = Instant::now() + Duration::from_secs(if wayland { 45 } else { 20 });
        let handle = loop {
            let ready = cx.update(|cx| {
                let system = cx.global::<System>();
                assert!(!requires_tray || system.tray_error.is_none(), "The native tray failed to initialize.");
                if !requires_tray || system.tray_active {
                    cx.windows().first().copied()
                } else {
                    None
                }
            }).unwrap();
            if let Some(handle) = ready { break handle; }
            assert!(Instant::now() < deadline, "The native tray did not become available.");
            cx.background_executor().timer(Duration::from_millis(25)).await;
        };
        cx.update(|cx| {
            settings::set_os_preferences(requires_tray, true, test_hotkey, cx).unwrap();
        }).unwrap();
        if test_hotkey {
            loop {
                let (active, error) = cx.update(|cx| {
                    let system = cx.global::<System>();
                    (system.shortcut_active, system.shortcut_error.clone())
                }).unwrap();
                if unbound && let Some(error) = error.as_ref() {
                    assert!(wayland && error.contains("Assign Quick Connect"), "{error}");
                    cx.update(|cx| {
                        assert!(!active);
                        handle.update(cx, |_, w, cx| {
                            assert!(!background(w, cx));
                            #[cfg(target_os = "linux")]
                            assert!(wayland::activation::Activation::new(w).is_some());
                        }).unwrap();
                        println!("Verified an unassigned Wayland shortcut keeps Connections accessible.");
                        route_event(Event::Menu("quit".into()), cx);
                    }).unwrap();
                    return;
                }
                assert!(error.is_none(), "{error:?}");
                if active { assert!(!unbound); break; }
                assert!(Instant::now() < deadline, "Global shortcut registration did not finish.");
                cx.background_executor().timer(Duration::from_millis(25)).await;
            }
        }
        cx.update(|cx| {
            #[cfg(target_os = "linux")]
            if wayland { connections::smoke_launcher(cx, Some("web-1")).unwrap(); }
            handle.update(cx, |_, window, cx| {
                assert!(background(window, cx));
                #[cfg(target_os = "macos")]
                assert!(!mac_visible(window));
                #[cfg(windows)]
                assert!(!windows_visible(window));
            }).unwrap();
            assert!(cx.global::<System>().hidden.iter().any(|h| h.handle == handle));
            if test_hotkey {
                println!("Waiting for the global quick-connect shortcut.");
            } else {
                #[cfg(not(target_os = "macos"))]
                route_event(Event::Menu("connections".into()), cx);
            }
        }).unwrap();
        #[cfg(target_os = "macos")]
        {
            // Exercise the AppKit delegate outside a GPUI update, as the Dock does.
            choose_dock_item(1);
            cx.update(|cx| {
                assert_eq!(cx.windows().len(), 2);
                assert!(cx.global::<System>().hidden.iter().any(|h| h.handle == handle));
            }).unwrap();
            choose_dock_item(1);
            choose_dock_item(0);
            cx.update(|cx| {
                assert_eq!(cx.windows().len(), 2);
                assert!(!cx.global::<System>().hidden.iter().any(|h| h.handle == handle));
                handle.update(cx, |_, w, cx| assert!(background(w, cx))).unwrap();
                route_event(Event::Menu("connections".into()), cx);
            }).unwrap();
            println!("Opened Workspace from the Dock, reused it and restored Connections.");
        }
        let deadline = Instant::now() + Duration::from_secs(if wayland { 45 } else { 20 });
        if test_hotkey {
            loop {
                let opened = cx.update(|cx| {
                    connections::smoke_quick_connect(cx).is_some_and(|workspace| {
                        !wayland || workspace.update(cx, |_, window, _| window.is_window_active()).unwrap_or(false)
                    })
                }).unwrap();
                if opened {
                    break;
                }
                assert!(Instant::now() < deadline, "The shortcut did not open Quick connect in Workspace.");
                cx.background_executor().timer(Duration::from_millis(25)).await;
            }
            cx.update(|cx| {
                assert!(cx.global::<System>().hidden.iter().any(|h| h.handle == handle));
                println!("Verified the global shortcut opened Quick connect in Workspace.");
                route_event(Event::Menu("connections".into()), cx);
            }).unwrap();
        }
        let handle = loop {
            let ready = cx.update(|cx| {
                #[cfg(target_os = "linux")]
                let handle = if wayland {
                    let (handle, search) = connections::smoke_launcher(cx, None)?;
                    assert_eq!(search.as_ref(), "web-1");
                    handle
                } else { handle };
                let restored = cx.windows().contains(&handle) && !cx.global::<System>().hidden.iter().any(|h| h.handle == handle);
                restored.then_some(handle)
            }).unwrap();
            if let Some(handle) = ready { break handle; }
            assert!(Instant::now() < deadline, "The desktop did not restore Connections.");
            cx.background_executor().timer(Duration::from_millis(25)).await;
        };
        cx.update(|cx| {
            #[cfg(target_os = "macos")]
            handle.update(cx, |_, window, _| assert!(mac_visible(window))).unwrap();
            #[cfg(windows)]
            handle.update(cx, |_, window, _| assert!(windows_visible(window))).unwrap();
            settings::set_os_preferences(false, false, false, cx).unwrap();
            handle.update(cx, |_, window, cx| assert!(!background(window, cx))).unwrap();
            if requires_tray {
                println!("Verified native tray creation, backgrounding and reopening the same Connections window.");
            } else {
                println!("Verified the Wayland shortcut focused Quick connect and the saved Connections search was preserved.");
            }
            route_event(Event::Menu("quit".into()), cx);
        }).unwrap();
        drop(temp);
    }).detach();
}

#[cfg(windows)]
fn windows_visible(window: &Window) -> bool {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    let RawWindowHandle::Win32(native) = HasWindowHandle::window_handle(window).unwrap().as_raw()
    else {
        panic!("Expected a Windows handle");
    };
    unsafe {
        windows_sys::Win32::UI::WindowsAndMessaging::IsWindowVisible(native.hwnd.get() as _) != 0
    }
}

#[cfg(target_os = "macos")]
fn choose_dock_item(index: isize) {
    use objc2::{class, msg_send, runtime::AnyObject};
    unsafe {
        let app: *mut AnyObject = msg_send![class!(NSApplication), sharedApplication];
        let delegate: *mut AnyObject = msg_send![app, delegate];
        let menu: *mut AnyObject = msg_send![delegate, applicationDockMenu: app];
        assert!(!menu.is_null());
        let count: isize = msg_send![menu, numberOfItems];
        assert_eq!(count, 2);
        let _: () = msg_send![menu, performActionForItemAtIndex: index];
    }
}

#[cfg(target_os = "macos")]
fn mac_visible(window: &Window) -> bool {
    use objc2::{
        msg_send,
        runtime::{AnyObject, Bool},
    };
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    let RawWindowHandle::AppKit(h) = HasWindowHandle::window_handle(window).unwrap().as_raw()
    else {
        panic!("Expected an AppKit window");
    };
    unsafe {
        let native: *mut AnyObject = msg_send![h.ns_view.as_ptr().cast::<AnyObject>(), window];
        let visible: Bool = msg_send![native, isVisible];
        visible.as_bool()
    }
}
