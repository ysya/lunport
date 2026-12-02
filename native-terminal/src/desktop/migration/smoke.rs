//! Check the read-only startup landing before handing off to the settings smoke.
use super::*;
use std::time::{Duration, Instant};

pub(crate) fn smoke(window: &mut Window, cx: &mut App) {
    let (gate, directory, confined) =
        lunport_service::desktop_core::startup::isolated_migration_smoke().unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let source = directory.path().join("sync-state.json");
    let original = std::fs::read(&source).unwrap();
    let view = cx.new(|cx| Migration::new(gate, runtime.handle().clone(), false, window, cx));
    window.replace_root(cx, |window, cx| {
        gpui_component::Root::new(view.clone(), window, cx)
    });
    window.on_next_frame(move |window,cx| {
        window.spawn(cx,async move |cx| {
            let deadline = Instant::now() + Duration::from_secs(10);
            let mut refreshed = false;
            loop {
                assert!(Instant::now() < deadline,"The startup review failed to reload the saved workspace");
                let ready = view.update_in(cx,|v,window,cx| {
                    if v.busy {return false;}
                    let status = v.status.as_ref().expect("The Legacy workspace should be recognized");
                    assert!(!status.ready());
                    if refreshed && confined {
                        assert!(!status.can_preview());
                        assert!(status.reason.as_deref().is_some_and(|reason| reason.contains("outside this profile")));
                    } else {
                        assert!(status.can_preview());
                    }
                    assert!(!v.compatible && v.review.is_none() && v.code.is_none());
                    if refreshed {return true;}
                    refreshed = true;
                    v.start(Job::Refresh,window,cx);
                    false
                }).unwrap();
                if ready {break;}
                cx.background_executor().timer(Duration::from_millis(12)).await;
            }
            assert_eq!(std::fs::read(&source).unwrap(),original);
            println!("Rendered and refreshed the Legacy workspace review without changing its saved state.");
            drop(runtime);
            drop(directory);
            cx.update(crate::ai_request::smoke).unwrap();
        }).detach();
    });
}
