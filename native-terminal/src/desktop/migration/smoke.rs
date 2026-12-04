//! Check the read-only startup landing before handing off to the settings smoke.
use super::*;
use std::time::{Duration, Instant};

pub(super) fn pending_fixture() -> Status {
    Status {
        legacy: true,
        reason: None,
        pending: vec![PendingMigration {
            migration_id: "1".repeat(32),
            phase: "preparing".into(),
            host_count: 2,
            key_count: 1,
        }],
    }
}

pub(crate) fn smoke(window: &mut Window, cx: &mut App) {
    let (gate, directory, confined) =
        lunport_service::desktop_core::startup::isolated_migration_smoke().unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let source = directory.path().join("sync-state.json");
    let original = std::fs::read(&source).unwrap();
    let view = cx.new(|cx| Migration::new(gate, runtime.handle().clone(), false, None, window, cx));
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
            let input = view.update_in(cx, |view, window, cx| {
                if !view.status.as_ref().is_some_and(Status::can_preview) {
                    return None;
                }
                view.panel = true;
                let input = view.code_input(window, cx);
                input.update(cx, |input, cx| {
                    input.focus(window, cx);
                    input.insert("example recovery text", window, cx);
                });
                cx.notify();
                Some(input)
            }).unwrap();
            if let Some(input) = input {
                let (send, receive) = async_channel::bounded(1);
                cx.on_next_frame(move |_, _| { let _ = send.try_send(()); });
                receive.recv().await.unwrap();
                cx.update(|window, cx| {
                    assert!(window.dispatch_keystroke(gpui::Keystroke::parse("enter").unwrap(), cx));
                    input.update(cx, |input, cx| input.insert("another line", window, cx));
                }).unwrap();
                view.update(cx, |view, cx| {
                    assert!(!view.busy && view.review.is_none());
                    assert_eq!(view.take_code(cx).unwrap().as_str(), "example recovery text\nanother line");
                    assert!(view.code.is_none());
                }).unwrap();
                println!("Verified that Enter inserts a new line in the recovery field and that taking the code clears the field.");
            }
            view.update_in(cx, |view, window, cx| {
                let status = pending_fixture();
                assert!(!status.can_preview());
                let journal = status.pending[0].clone();
                view.status = Some(status);
                view.panel = true;
                view.preview = true;
                let input = view.code_input(window, cx);
                input.update(cx, |input, cx| input.set_value("example recovery text\nanother line", window, cx));
                view.resume(journal, window, cx);
                assert!(!view.busy && view.receipt.is_none());
                assert_eq!(view.take_code(cx).unwrap().as_str(), "example recovery text\nanother line");
                cx.notify();
            }).unwrap();
            assert_eq!(std::fs::read(&source).unwrap(),original);
            println!("Rendered and refreshed the Legacy workspace review without changing its saved state.");
            drop(runtime);
            drop(directory);
            cx.update(crate::ai_request::smoke).unwrap();
        }).detach();
    });
}
