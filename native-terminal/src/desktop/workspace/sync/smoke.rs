//! Exercise the rendered Sync document with an isolated local owner and no external services.
use super::*;

pub(in super::super) fn smoke(window: &mut Window, cx: &mut App) {
    let (core, directory) = lunport_service::desktop_core::sync_ui::isolated_sync_smoke().unwrap();
    let document = cx.new(|cx| SyncDocument::new(core.clone(), window, cx));
    document.update(cx, |view, cx| {
        view.apply_status(Err("Example sync status read failure".into()), cx);
        assert!(view.refresh_failed);
        assert!(view.error.is_none());
    });
    window.replace_root(cx, |window, cx| {
        gpui_component::Root::new(document.clone(), window, cx)
    });
    window.on_next_frame(move |window, cx| {
        window.spawn(cx, async move |cx| {
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            let mut submitted = false;
            loop {
                assert!(std::time::Instant::now() < deadline, "Sync document did not report its local status and validation error");
                let done = document.update(cx, |view, cx| {
                    let Some(status) = view.status.clone() else { return false };
                    assert!(!status.configured && !status.login_pending);
                    assert!(!view.refresh_failed);
                    if !submitted {
                        view.run(status, SyncAction::Discover("invalid origin".into()), cx);
                        submitted = true;
                    } else if !view.busy() {
                        assert!(view.error.as_deref().is_some_and(|s| s.contains("HTTPS origin")));
                        return true;
                    }
                    false
                }).unwrap();
                if done { break; }
                cx.background_executor().timer(Duration::from_millis(12)).await;
            }
            println!("Rendered native Sync, read the isolated workspace and rejected an invalid server without contacting it.");
            drop(directory);
            cx.update(super::super::library_files::smoke).unwrap();
        }).detach();
    });
}
