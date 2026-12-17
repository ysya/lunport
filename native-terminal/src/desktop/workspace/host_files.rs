//! Browse a saved host's folders and move one file at a time. A transfer ends with its tab.
use crate::i18n::{message, tr};
mod render;
mod smoke;
pub(super) use smoke::smoke;

use super::{Content, Source, Tab, Workspace};
use crate::approval::ApprovalView;
use gpui::{
    App, Context, Entity, PathPromptOptions, PromptLevel, SharedString, Window, div, prelude::*,
};
use lunport_service::desktop_core::{
    DesktopCore,
    host_files::{
        EntryKind, FileOperation, FileTransfer, RemoteEntry, RemoteFolder, TransferDirection,
        TransferProgress,
    },
    terminal::Prompt,
};
use std::{path::PathBuf, sync::Arc, time::Duration};

const HOME: &str = ".";

struct Active {
    direction: TransferDirection,
    name: String,
    progress: TransferProgress,
}

pub(super) struct HostFiles {
    core: Arc<DesktopCore>,
    runtime: tokio::runtime::Handle,
    host_id: String,
    alias: String,
    /// The folder that was last requested. `folder` is what the server returned for it.
    path: String,
    folder: Option<RemoteFolder>,
    loading: bool,
    /// A file dialog or a replacement question is open.
    choosing: bool,
    active: Option<Active>,
    running: Option<FileOperation>,
    prompt: Option<(String, Entity<ApprovalView>)>,
    sequence: u64,
    limit_mib: Option<u32>,
    message: Option<String>,
    error: Option<String>,
}

impl Drop for HostFiles {
    fn drop(&mut self) {
        if let Some(operation) = &self.running {
            operation.cancel();
        }
    }
}

fn exceeds_limit(bytes: u64, mib: u32) -> bool {
    bytes > u64::from(mib) * 1024 * 1024
}

fn child(parent: &str, name: &str) -> String {
    format!("{}/{name}", parent.trim_end_matches('/'))
}

impl HostFiles {
    fn new(
        core: Arc<DesktopCore>,
        runtime: tokio::runtime::Handle,
        host_id: String,
        alias: String,
        cx: &mut Context<Self>,
    ) -> Self {
        let mut view = Self::idle(core, runtime, host_id, alias);
        view.load(cx);
        view
    }

    fn idle(
        core: Arc<DesktopCore>,
        runtime: tokio::runtime::Handle,
        host_id: String,
        alias: String,
    ) -> Self {
        Self {
            limit_mib: core.file_transfer_limit_mib().ok(),
            core,
            runtime,
            host_id,
            alias,
            path: HOME.into(),
            folder: None,
            loading: false,
            choosing: false,
            active: None,
            running: None,
            prompt: None,
            sequence: 0,
            message: None,
            error: None,
        }
    }

    /// A browser of `folder` on the host, as the preview shows it without a connection.
    #[cfg(debug_assertions)]
    pub(super) fn preview(
        core: Arc<DesktopCore>,
        runtime: tokio::runtime::Handle,
        host_id: &str,
        alias: &str,
        folder: RemoteFolder,
        cx: &mut App,
    ) -> Entity<Self> {
        cx.new(|_| {
            let mut view = Self::idle(core, runtime, host_id.into(), alias.into());
            view.path = folder.path.clone();
            view.folder = Some(folder);
            view
        })
    }

    pub(super) fn transferring(&self) -> bool {
        self.active.is_some()
    }

    fn occupied(&self) -> bool {
        self.loading || self.choosing || self.active.is_some()
    }

    /// Starts the only running operation and mirrors its questions and progress until it ends.
    fn begin(&mut self, cx: &mut Context<Self>) -> (FileOperation, u64) {
        if let Some(previous) = self.running.take() {
            previous.cancel();
        }
        let operation = FileOperation::new();
        self.running = Some(operation.clone());
        self.prompt = None;
        self.sequence += 1;
        let sequence = self.sequence;
        cx.spawn(async move |view, cx| {
            loop {
                let live = view
                    .update(cx, |view, cx| view.observe(sequence, cx))
                    .unwrap_or(false);
                if !live {
                    break;
                }
                cx.background_executor()
                    .timer(Duration::from_millis(60))
                    .await;
            }
        })
        .detach();
        (operation, sequence)
    }

    fn observe(&mut self, sequence: u64, cx: &mut Context<Self>) -> bool {
        let Some(operation) = self.running.as_ref().filter(|_| sequence == self.sequence) else {
            return false;
        };
        if let Some(prompt) = operation.prompt() {
            let id = match &prompt {
                Prompt::HostKey(request) => request.id.clone(),
                Prompt::Authentication(request) => request.id.clone(),
            };
            if !self.prompt.as_ref().is_some_and(|shown| shown.0 == id) {
                let operation = operation.clone();
                let view = cx.new(|_| {
                    ApprovalView::new(prompt, move |prompt, answer| {
                        operation.answer(prompt, answer)
                    })
                });
                self.prompt = Some((id, view));
                cx.notify();
            }
        } else if self.prompt.take().is_some() {
            cx.notify();
        }
        if let (Some(active), Some(progress)) = (self.active.as_mut(), operation.progress())
            && active.progress != progress
        {
            active.progress = progress;
            cx.notify();
        }
        true
    }

    fn finish(&mut self, sequence: u64) -> bool {
        if sequence != self.sequence {
            return false;
        }
        self.running = None;
        self.prompt = None;
        true
    }

    fn load(&mut self, cx: &mut Context<Self>) {
        let (operation, sequence) = self.begin(cx);
        self.loading = true;
        self.error = None;
        let (core, host, path) = (self.core.clone(), self.host_id.clone(), self.path.clone());
        let job = self
            .runtime
            .spawn_blocking(move || core.list_host_files(&host, &path, &operation));
        cx.spawn(async move |view, cx| {
            let result = job.await.map_err(|e| e.to_string()).and_then(|r| r);
            let _ = view.update(cx, |view, cx| {
                if !view.finish(sequence) {
                    return;
                }
                view.loading = false;
                match result {
                    Ok(folder) => view.folder = Some(folder),
                    Err(error) => {
                        view.folder = None;
                        view.error = Some(error);
                    }
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn navigate(&mut self, next: String, cx: &mut Context<Self>) {
        if self.occupied() || self.folder.as_ref().is_some_and(|f| f.path == next) {
            return;
        }
        self.path = next;
        self.message = None;
        self.load(cx);
    }

    fn refresh(&mut self, home: bool, cx: &mut Context<Self>) {
        if self.occupied() {
            return;
        }
        if home {
            self.path = HOME.into();
        }
        self.message = None;
        self.load(cx);
    }

    fn transfer(
        &mut self,
        request: FileTransfer,
        name: String,
        total: Option<u64>,
        cx: &mut Context<Self>,
    ) {
        if self.active.is_some() {
            return;
        }
        let (operation, sequence) = self.begin(cx);
        self.error = None;
        self.message = None;
        let direction = request.direction;
        self.active = Some(Active {
            direction,
            name: name.clone(),
            progress: TransferProgress { bytes: 0, total },
        });
        let (core, host) = (self.core.clone(), self.host_id.clone());
        let job = self
            .runtime
            .spawn_blocking(move || core.transfer_host_file(&host, &request, &operation));
        cx.spawn(async move |view, cx| {
            let result = job.await.map_err(|e| e.to_string()).and_then(|r| r);
            let _ = view.update(cx, |view, cx| {
                if !view.finish(sequence) {
                    return;
                }
                view.active = None;
                match result {
                    Ok(_) => {
                        let done = match direction {
                            TransferDirection::Upload => tr("File uploaded"),
                            TransferDirection::Download => tr("File downloaded"),
                        };
                        view.message = Some(format!("{done} · {name}"));
                        view.load(cx);
                    }
                    Err(error) => view.error = Some(error),
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn cancel_transfer(&mut self) {
        if let Some(operation) = self.running.as_ref().filter(|_| self.active.is_some()) {
            operation.cancel();
        }
    }

    fn fail(&mut self, error: &str, cx: &mut Context<Self>) {
        self.error = Some(error.into());
        cx.notify();
    }

    fn dropped(&mut self, paths: &[PathBuf], window: &mut Window, cx: &mut Context<Self>) {
        match paths {
            [path] => self.upload(path.clone(), window, cx),
            _ => self.fail(tr("Choose one file at a time"), cx),
        }
    }

    fn upload(&mut self, local: PathBuf, window: &mut Window, cx: &mut Context<Self>) {
        let Some(folder) = self.folder.as_ref().filter(|_| !self.loading) else {
            return self.fail(
                tr("Wait for the remote folder to load, then drop the file again."),
                cx,
            );
        };
        if self.active.is_some() || self.choosing {
            return self.fail(
                tr("Finish the current transfer before uploading another file."),
                cx,
            );
        }
        let Some(name) = local
            .file_name()
            .and_then(|name| name.to_str())
            .map(str::to_owned)
        else {
            return self.fail(tr("Choose a file with a name."), cx);
        };
        let existing = folder.entries.iter().find(|entry| entry.name == name);
        if existing.is_some_and(|entry| entry.kind != EntryKind::File) {
            return self.fail(tr("A remote folder or link already has this name."), cx);
        }
        let mut request = FileTransfer {
            direction: TransferDirection::Upload,
            local_path: local,
            remote_path: child(&folder.path, &name),
            overwrite: false,
        };
        if existing.is_none() {
            return self.transfer(request, name, None, cx);
        }
        request.overwrite = true;
        self.choosing = true;
        let answer = window.prompt(
            PromptLevel::Warning,
            &message("Replace {0} on {1}?", &[&name, &self.alias]),
            None,
            &[tr("Cancel"), tr("Replace")],
            cx,
        );
        cx.spawn(async move |view, cx| {
            let replace = answer.await.ok() == Some(1);
            let _ = view.update(cx, |view, cx| {
                view.choosing = false;
                if replace {
                    view.transfer(request, name, None, cx);
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn pick_upload(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.folder.is_none() || self.occupied() {
            return;
        }
        self.choosing = true;
        let chosen = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(tr("Upload").into()),
        });
        cx.spawn_in(window, async move |view, cx| {
            let chosen = chosen.await;
            let _ = view.update_in(cx, |view, window, cx| {
                view.choosing = false;
                match chosen {
                    Ok(Ok(Some(mut paths))) if paths.len() == 1 => {
                        view.upload(paths.remove(0), window, cx)
                    }
                    Ok(Ok(_)) => {}
                    _ => view.error = Some(tr("Could not open the file picker.").into()),
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn download(&mut self, entry: &RemoteEntry, cx: &mut Context<Self>) {
        let Some(folder) = self.folder.as_ref().filter(|_| !self.occupied()) else {
            return;
        };
        let (name, size) = (entry.name.clone(), entry.size);
        let remote_path = child(&folder.path, &name);
        self.choosing = true;
        let directory = std::env::home_dir().unwrap_or_else(|| ".".into());
        let destination = cx.prompt_for_new_path(&directory, Some(&name));
        cx.spawn(async move |view, cx| {
            let chosen = destination
                .await
                .map_err(|e| e.to_string())
                .and_then(|r| r.map_err(|e| e.to_string()));
            let _ = view.update(cx, |view, cx| {
                view.choosing = false;
                match chosen {
                    Ok(Some(local_path)) => {
                        let request = FileTransfer {
                            direction: TransferDirection::Download,
                            local_path,
                            remote_path,
                            overwrite: false,
                        };
                        view.transfer(request, name, Some(size), cx);
                    }
                    Ok(None) => {}
                    Err(error) => view.error = Some(error),
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }
}

impl Workspace {
    pub(super) fn open_shell_files(&mut self, tab: usize, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(host_id) = self.shell(tab).map(|shell| shell.host_id.clone()) {
            self.open_host_files(&host_id, window, cx);
        }
    }

    pub(super) fn open_host_files(
        &mut self,
        host_id: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let existing = self.tabs.iter().find(
            |tab| matches!(&tab.content, Content::HostFiles(view) if view.read(cx).host_id == host_id),
        );
        if let Some(id) = existing.map(|tab| tab.id) {
            self.select(id, window, cx);
            return;
        }
        let Source::Owned { core, runtime } = &self.source else {
            return;
        };
        let Some(host) = self.library.hosts().iter().find(|host| host.id == host_id) else {
            return;
        };
        let (core, runtime, alias) = (core.clone(), runtime.clone(), host.name.clone());
        let view = cx.new(|cx| HostFiles::new(core, runtime, host_id.to_owned(), alias, cx));
        let id = self.next_id;
        self.next_id += 1;
        self.notice = None;
        self.tabs.push(Tab {
            id,
            name: message("{0} · Files", &[&host.name]),
            content: Content::HostFiles(view),
        });
        self.select(id, window, cx);
    }
}

#[cfg(test)]
mod tests {
    use super::{child, render::*};

    #[test]
    fn the_transfer_limit_includes_the_last_byte() {
        assert!(!super::exceeds_limit(1024 * 1024, 1));
        assert!(super::exceeds_limit(1024 * 1024 + 1, 1));
        assert!(!super::exceeds_limit(10_u64 << 30, 10240));
    }

    #[test]
    fn remote_paths_and_sizes_read_like_the_server_folder() {
        assert_eq!(child("/", "etc"), "/etc");
        assert_eq!(child("/srv/files/", "report.txt"), "/srv/files/report.txt");
        let names = |path| {
            breadcrumbs(path)
                .into_iter()
                .map(|crumb| (crumb.name, crumb.path))
                .collect::<Vec<_>>()
        };
        assert_eq!(names("/"), [("/".to_owned(), "/".to_owned())]);
        assert_eq!(
            names("/srv/files"),
            [
                ("/".to_owned(), "/".to_owned()),
                ("srv".to_owned(), "/srv".to_owned()),
                ("files".to_owned(), "/srv/files".to_owned()),
            ]
        );
        assert_eq!(
            names("C:/Users/frank"),
            [
                ("C:/".to_owned(), "C:/".to_owned()),
                ("Users".to_owned(), "C:/Users".to_owned()),
                ("frank".to_owned(), "C:/Users/frank".to_owned()),
            ]
        );
        assert_eq!(size_label(1023), "1023 B");
        assert_eq!(size_label(1536), "1.5 KiB");
        assert_eq!(size_label(5 * 1024 * 1024), "5.0 MiB");
    }
}
