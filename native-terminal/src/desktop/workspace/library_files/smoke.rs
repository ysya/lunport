//! Render a preview of a chosen synthetic OpenSSH configuration without touching user files.
use super::*;
use std::time::{Duration, Instant};

pub(in super::super) fn smoke(window: &mut Window, cx: &mut App) {
    let (core, directory) = lunport_service::desktop_core::sync_ui::isolated_sync_smoke().unwrap();
    let path = directory.path().join("config");
    std::fs::write(
        &path,
        b"Host web-1\n  HostName web-1.example.com\n  Port 2222\n",
    )
    .unwrap();
    let document = cx.new(|cx| LibraryFiles::new(core, window, cx));
    window.replace_root(cx, |window, cx| {
        gpui_component::Root::new(document.clone(), window, cx)
    });
    window.on_next_frame(move |window, cx| {
        window.spawn(cx, async move |cx| {
            let deadline = Instant::now() + Duration::from_secs(10);
            let mut selected = Some(path);
            loop {
                assert!(Instant::now() < deadline, "Settings preview did not finish");
                let done = document.update(cx, |view, cx| {
                    if view.busy { return false; }
                    if let Some(path) = selected.take() {
                        view.preview(async move { Ok(Some(path)) }, cx);
                        return false;
                    }
                    let review = view.review.as_ref().expect("The synthetic configuration should produce a preview");
                    assert_eq!(review.preview().candidates.len(), 1);
                    let host = &review.preview().candidates[0].payload;
                    assert_eq!(host.alias, "web-1");
                    assert_eq!(host.port, 2222);
                    assert!(view.copies.is_empty());
                    true
                }).unwrap();
                if done { break; }
                cx.background_executor().timer(Duration::from_millis(12)).await;
            }
            cx.update(|window, cx| {
                window.on_next_frame(move |window, cx| {
                    drop(directory);
                    println!("Rendered a settings import preview with the synthetic host and its SSH port.");
                    crate::migration::smoke(window, cx);
                });
                window.refresh();
            }).unwrap();
        }).detach();
    });
}
