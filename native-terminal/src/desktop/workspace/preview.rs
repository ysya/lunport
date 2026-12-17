//! The Workspace's terminals in the states the preview documents name, built from synthetic sessions: no terminal, tmux client
//! or file browser here ever opens a connection.
use super::*;
use lunport_service::desktop_core::{
    host_files::{EntryKind, RemoteEntry, RemoteFolder},
    terminal::{HostKeyRequest, Prompt},
};

const WEB_1: &str = "00000000000000a1";
const WEB_2: &str = "00000000000000a2";
const ORDERS: &str = "00000000000000d1";

/// What web-1's shell printed before the preview's moment.
const SESSION: &str = "Last login: Thu Dec  4 09:12:44 2026 on ttys001\r\n\
frank@web-1:~$ uptime\r\n 09:14:02 up 12 days,  3:41,  1 user,  load average: 0.08, 0.11, 0.09\r\n\
frank@web-1:~$ ls /srv\r\napp  backups  releases\r\n\
frank@web-1:~$ systemctl status app --no-pager | head -3\r\n\
\x1b[32m●\x1b[0m app.service - Application server\r\n     Loaded: loaded (/etc/systemd/system/app.service; enabled)\r\n     \
Active: \x1b[32mactive (running)\x1b[0m since Mon 2026-11-24 05:33:10 UTC\r\nfrank@web-1:~$ ";
/// A prompt of coloured segments with Powerline separators, and a listing with Nerd Font icons.
const PROMPT: &str = "\x1b[44;30m \u{f015} /srv/app \x1b[42;34m\u{e0b0}\x1b[30m \u{e0a0} main \x1b[0;32m\u{e0b0}\x1b[0m ls\r\n\
\x1b[34m\u{f07b} releases  \u{f07b} shared\x1b[0m  \u{e73c} app.py  \u{e718} package.json  \u{f48a} README.md\r\n\r\n\
\x1b[34m\u{e0b6}\x1b[44;30m web-1 \x1b[0;34m\u{e0b4}\x1b[0m \x1b[33m\u{e0b2}\x1b[43;30m \u{f017} 09:14 \x1b[0m\r\n\
one \u{e0b1} two \u{e0b3} three \u{e0b5} four \u{e0b7} \x1b[41m a \x1b[0;31m\u{e0bc}\x1b[0m \x1b[31m\u{e0ba}\x1b[41;37m b \x1b[0;31m\u{e0b8}\x1b[0m \
\x1b[35m\u{e0c0}\u{e0c8}\u{e0d2}\u{e0d4}\x1b[0m \x1b[4m\u{e0a0} under\x1b[0m\u{f07b}x\u{f07b}\u{f07b}\r\n\r\n\
\x1b[44;30m \u{f015} /srv/app \x1b[42;34m\u{e0b0}\x1b[30m \u{e0a0} main \x1b[0;32m\u{e0b0}\x1b[0m ";

impl Workspace {
    /// Shows the state named after `workspace-`. Returns whether the name is one of the terminals' states.
    pub(super) fn preview_terminals(&mut self, state: &str, window: &mut Window, cx: &mut Context<Self>) -> bool {
        const STATES: [&str; 28] = [
            "tabs", "prompt", "terminal-options", "latency", "not-responding", "input-warning", "connecting", "reconnecting", "reconnect-attempt", "disconnected", "failed", "missing-key", "hostkey", "split", "tmux", "tmux-not-responding", "tmux-reconnecting", "tmux-picker", "tmux-picker-stale", "tmux-resume-stale", "files",
            "palette", "palette-search", "palette-tmux", "palette-fuzzy", "palette-environments", "palette-database", "palette-empty",
        ];
        if !STATES.contains(&state) {
            return false;
        }
        // Shells opened from here on are fixtures that never connect.
        self.previewing = true;
        match state {
            "tabs" => {
                let web_1 = self.preview_shell(WEB_1, "web-1", Some(SESSION), window, cx);
                self.preview_shell(WEB_2, "web-2", Some("frank@web-2:~$ "), window, cx);
                self.select(web_1, window, cx);
            }
            "prompt" => {
                self.preview_shell(WEB_1, "web-1", Some(PROMPT), window, cx);
            }
            "terminal-options" => {
                let shell = self.preview_shell(WEB_1, "web-1", Some(SESSION), window, cx);
                self.select(shell, window, cx);
                self.preview_terminal_options = true;
                cx.on_next_frame(window, |_, _, cx| cx.notify());
            }
            "latency" | "not-responding" | "input-warning" => {
                self.preview_shell(WEB_2, "web-2", Some("frank@web-2:~$ "), window, cx);
                let id = self.preview_shell(WEB_1, "web-1", Some(SESSION), window, cx);
                self.receive(id, 0, Event::Link(crate::link::Link::preview(state == "not-responding")), cx);
                if state == "input-warning" {
                    let warning = "What you typed did not reach web-1 in time: the connection is not responding.";
                    self.receive(id, 0, Event::Status(warning.into()), cx);
                }
            }
            "connecting" => {
                self.preview_shell(WEB_2, "web-2", Some("frank@web-2:~$ "), window, cx);
                self.preview_shell(WEB_1, "web-1", None, window, cx);
            }
            "reconnecting" | "reconnect-attempt" => {
                let id = self.preview_shell(WEB_1, "web-1", Some(SESSION), window, cx);
                self.receive(id, 0, Event::Output(b"\r\n".to_vec()), cx);
                if let Some(shell) = self.shell_mut_for_preview(id) {
                    shell.preview_waiting(cx);
                }
                if state == "reconnect-attempt" {
                    self.restart_shell(id, true, window, cx);
                }
            }
            "disconnected" => {
                let id = self.preview_shell(WEB_1, "web-1", Some(SESSION), window, cx);
                self.receive(id, 0, Event::Ended("Connection to web-1 closed by the remote host.".into()), cx);
            }
            "failed" => {
                let id = self.preview_shell(WEB_1, "web-1", None, window, cx);
                self.receive(id, 0, Event::Lost("Connection refused (os error 61)".into()), cx);
            }
            "missing-key" => {
                let id = self.preview_shell(WEB_1, "web-1", None, window, cx);
                self.receive(
                    id,
                    0,
                    Event::Ended("web-1 needs key 0123456789abcdef0123456789abcdef on this device.".into()),
                    cx,
                );
            }
            "hostkey" => {
                let id = self.preview_shell(WEB_1, "web-1", None, window, cx);
                let prompt = Prompt::HostKey(HostKeyRequest {
                    user: "frank".into(),
                    id: "preview".into(),
                    alias: "web-1".into(),
                    hostname: "web-1".into(),
                    port: 22,
                    algorithm: "ssh-ed25519".into(),
                    fingerprint: "SHA256:Zm9yIHByZXZpZXcgb25seSwgbm90IGEgcmVhbCBrZXk".into(),
                    changed: None,
                    saved: None,
                    ai: None,
                });
                self.receive(id, 0, Event::Prompt(Some(Box::new(prompt))), cx);
            }
            "split" => {
                let database = self.next_id;
                self.next_id += 1;
                self.tabs.push(Tab {
                    id: database,
                    name: "Orders".into(),
                    content: Content::Database(ORDERS.into()),
                });
                self.select(database, window, cx);
                let shell = self.preview_shell(WEB_1, "web-1", Some(SESSION), window, cx);
                self.dock(shell, window, cx);
            }
            "tmux" | "tmux-not-responding" | "tmux-reconnecting" | "tmux-picker" | "tmux-picker-stale" | "tmux-resume-stale" => {
                let view = cx.new(|cx| {
                    let mut view = crate::tmux_view::TmuxView::preview(WEB_1, cx);
                    if state == "tmux-reconnecting" {
                        view.preview_waiting(cx);
                    } else if matches!(state, "tmux" | "tmux-not-responding") {
                        view.preview_link(state == "tmux-not-responding");
                    } else {
                        view.preview_picker(state);
                    }
                    view
                });
                let id = self.next_id;
                self.next_id += 1;
                self.tabs.push(Tab {
                    id,
                    name: "web-1 · tmux".into(),
                    content: Content::Tmux(view),
                });
                self.preview_shell(WEB_2, "web-2", Some("frank@web-2:~$ "), window, cx);
                self.select(id, window, cx);
            }
            "files" => {
                let Source::Owned { core, runtime } = &self.source else {
                    return true;
                };
                let entry = |name: &str, kind, size| RemoteEntry { name: name.into(), kind, size };
                let folder = RemoteFolder {
                    path: "/home/frank".into(),
                    entries: vec![
                        entry("backups", EntryKind::Folder, 0),
                        entry("releases", EntryKind::Folder, 0),
                        entry(".bashrc", EntryKind::File, 3771),
                        entry("deploy.log", EntryKind::File, 148_224),
                        entry("dump-2026-12-01.sql.gz", EntryKind::File, 52_428_800),
                        entry("archive.tar", EntryKind::File, 2_u64 << 30),
                        entry("current", EntryKind::Link, 0),
                    ],
                };
                let view = host_files::HostFiles::preview(core.clone(), runtime.clone(), WEB_1, "web-1", folder, cx);
                let id = self.next_id;
                self.next_id += 1;
                self.tabs.push(Tab {
                    id,
                    name: "web-1 · Files".into(),
                    content: Content::HostFiles(view),
                });
                self.preview_shell(WEB_1, "web-1", Some(SESSION), window, cx);
                self.select(id, window, cx);
            }
            // Quick connect over the Workspace, with web-2 connected to last.
            "palette-tmux" => {
                use lunport_service::desktop_core::recent::{TmuxIdentity, TmuxWorkspace};
                self.preview_palette("tmux", &[], window, cx);
                self.preview_recent_tmux(WEB_1, TmuxWorkspace {
                    session: TmuxIdentity { id: "$0".into(), name: "main".into(), created: "1".into(), server: "1:1".into() },
                    window_id: "@0".into(), pane_id: "%1".into(), updated_at: 1,
                }, cx);
            }
            "palette" | "palette-search" | "palette-fuzzy" => {
                self.preview_shell(WEB_1, "web-1", Some(SESSION), window, cx);
                let query = match state {
                    "palette-search" => "web",
                    "palette-fuzzy" => "wb1",
                    _ => "",
                };
                self.preview_palette(query, &[(WEB_2, 2_000)], window, cx);
            }
            "palette-environments" => self.preview_palette("orders", &[], window, cx),
            // With a database in front, a host can open below it.
            "palette-database" => {
                let database = self.next_id;
                self.next_id += 1;
                self.tabs.push(Tab {
                    id: database,
                    name: "Orders".into(),
                    content: Content::Database(ORDERS.into()),
                });
                self.select(database, window, cx);
                self.preview_palette("web-1", &[], window, cx);
            }
            // Nothing open yet, and nothing matches what was typed.
            "palette-empty" => self.preview_palette("acme-qa", &[], window, cx),
            _ => unreachable!("every state is listed above"),
        }
        cx.notify();
        true
    }

    /// A shell tab on `host` that has printed `output`, or that is still connecting when there is none.
    fn preview_shell(
        &mut self,
        host: &str,
        name: &str,
        output: Option<&str>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> usize {
        let id = self.next_id;
        let shell = self
            .start_shell(id, host, 0, None, window, cx)
            .expect("a preview shell has no connection to fail");
        self.next_id += 1;
        self.tabs.push(Tab {
            id,
            name: name.into(),
            content: Content::Shell(shell),
        });
        self.select(id, window, cx);
        if let Some(output) = output {
            self.receive(id, 0, Event::Opened, cx);
            self.receive(id, 0, Event::Output(output.as_bytes().to_vec()), cx);
        }
        id
    }

    fn shell_mut_for_preview(&mut self, id: usize) -> Option<&mut Shell> {
        match &mut self.tabs.iter_mut().find(|tab| tab.id == id)?.content {
            Content::Shell(shell) => Some(shell),
            _ => None,
        }
    }
}
