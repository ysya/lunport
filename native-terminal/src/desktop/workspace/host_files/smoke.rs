//! Render a synthetic remote folder and a running upload on an isolated library without opening SSH.
use super::*;

pub(in super::super) fn smoke(window: &mut Window, cx: &mut App) {
    let (core, directory) = lunport_service::desktop_core::sync_ui::isolated_sync_smoke().unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let entry = |name: &str, kind, size| RemoteEntry {
        name: name.into(),
        kind,
        size,
    };
    let folder = RemoteFolder {
        path: "/srv/files".into(),
        entries: vec![
            entry("logs", EntryKind::Folder, 0),
            entry("report.txt", EntryKind::File, 1536),
            entry("current", EntryKind::Link, 0),
            entry("agent.sock", EntryKind::Other, 0),
        ],
    };
    let handle = runtime.handle().clone();
    let workspace = cx.new(|cx| Workspace::new(Source::Smoke, window, cx));
    workspace.update(cx, |workspace, cx| {
        use super::super::Library;
        workspace.open_shell("web-1", window, cx);
        let first = workspace.layout.active;
        workspace.open_shell("web-1", window, cx);
        let second = workspace.layout.active;
        assert_ne!(first, second);
        workspace.smoke_open_shells(window, cx);
        workspace.smoke_key_repair(first, second, window, cx);

        // The owned profile is empty, so its Files operation cannot reach a real server.
        workspace.source = Source::Owned {
            core: core.clone(),
            runtime: handle.clone(),
        };
        workspace.open_shell_files(first, window, cx);
        let files = workspace.layout.active;
        let Content::HostFiles(view) = &workspace.tab(files).unwrap().content else {
            panic!("expected a host Files tab");
        };
        assert_eq!(view.read(cx).host_id, "web-1");
        workspace.open_shell_files(second, window, cx);
        assert_eq!(workspace.layout.active, files);
        assert_eq!(workspace.tabs.len(), 3);

        workspace.close(first, window, cx);
        workspace.close(files, window, cx);
        workspace.open_shell_files(first, window, cx);
        assert_eq!(workspace.tabs.len(), 1);
        workspace.library = Library::Ready(Default::default());
        workspace.open_shell_files(second, window, cx);
        assert_eq!(workspace.tabs.len(), 1);
    });
    let document = cx.new(|_| {
        let mut view = HostFiles::idle(core, handle, "00000000000000d1".into(), "web-1".into());
        view.path = folder.path.clone();
        view.folder = Some(folder);
        view
    });
    window.replace_root(cx, |window, cx| {
        gpui_component::Root::new(document.clone(), window, cx)
    });
    window.on_next_frame(move |window, cx| {
        let local = directory.path().to_path_buf();
        document.update(cx, |view, cx| {
            assert_eq!(view.limit_mib, Some(1024));
            view.dropped(&[local.join("notes.txt"), local.join("report.txt")], window, cx);
            assert_eq!(view.error.as_deref(), Some("Choose one file at a time"));
            view.dropped(&[local.join("logs")], window, cx);
            assert_eq!(
                view.error.as_deref(),
                Some("A remote folder or link already has this name.")
            );
            assert!(view.running.is_none() && !view.transferring());
            view.error = None;
            view.active = Some(Active {
                direction: TransferDirection::Upload,
                name: "notes.txt".into(),
                progress: TransferProgress {
                    bytes: 512,
                    total: Some(2048),
                },
            });
            view.navigate("/srv".into(), cx);
            assert_eq!(view.path, "/srv/files");
            assert!(view.transferring() && !view.loading);
            cx.notify();
        });
        window.on_next_frame(move |window, cx| {
            println!(
                "Verified explicit key repair retry, opening and reusing Files from two terminal tabs, stale targets, remote folder rendering, and upload validation."
            );
            crate::workspace::cloud::smoke(window, cx);
            drop((directory, runtime));
        });
    });
}
