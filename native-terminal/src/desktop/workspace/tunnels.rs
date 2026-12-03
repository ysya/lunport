//! The human-operated SSH tunnels document. Dropping a tab leaves its running tunnels in the owner.
use super::{Content, Source, Tab, Workspace};
use crate::approval::ApprovalView;
use gpui::{
    App, Context, Entity, PromptLevel, SharedString, Task, Window, div, prelude::*, px, rgb,
};
use gpui_component::{
    Disableable,
    button::{Button, ButtonVariants},
};
use lunport_service::desktop_core::{DesktopCore, terminal::Prompt, tunnels::*};
use std::{collections::HashMap, sync::Arc, time::Duration};
mod form;
mod smoke;
use form::Form;

pub(super) use smoke::smoke;

enum Change {
    Save(Option<TunnelRule>, TunnelRule),
    Delete(TunnelRule),
    Start(TunnelRule),
    Stop(TunnelRow),
}

impl Change {
    fn run(self, core: &Arc<DesktopCore>) -> Result<(), String> {
        match self {
            Self::Save(original, rule) => core.save_tunnel(original.as_ref(), rule),
            Self::Delete(rule) => core.delete_tunnel(&rule),
            Self::Start(rule) => core.start_tunnel(&rule),
            Self::Stop(row) => core.stop_tunnel(&row),
        }
    }
}

pub(super) struct TunnelDocument {
    core: Arc<DesktopCore>,
    catalog: Option<TunnelCatalog>,
    form: Option<Form>,
    _kind: Option<gpui::Subscription>,
    approvals: HashMap<String, Entity<ApprovalView>>,
    busy: bool,
    revision: u64,
    error: Option<String>,
    load_error: Option<String>,
    _poll: Task<()>,
}

impl TunnelDocument {
    fn new(core: Arc<DesktopCore>, cx: &mut Context<Self>) -> Self {
        let poll_core = core.clone();
        let poll = cx.spawn(async move |view, cx| {
            loop {
                let Ok(revision) = view.update(cx, |view, _| view.revision) else {
                    break;
                };
                let core = poll_core.clone();
                let result = cx
                    .background_executor()
                    .spawn(async move { core.tunnel_catalog() })
                    .await;
                if view
                    .update(cx, |view, cx| {
                        if !view.busy && view.revision == revision {
                            view.loaded(result, cx);
                        }
                    })
                    .is_err()
                {
                    break;
                }
                cx.background_executor()
                    .timer(Duration::from_millis(800))
                    .await;
            }
        });
        Self {
            core,
            catalog: None,
            form: None,
            _kind: None,
            approvals: Default::default(),
            busy: false,
            revision: 0,
            error: None,
            load_error: None,
            _poll: poll,
        }
    }
    pub(super) fn saving(&self) -> bool {
        self.busy
    }
    fn loaded(&mut self, result: Result<TunnelCatalog, String>, cx: &mut Context<Self>) {
        match result {
            Ok(catalog) => {
                self.load_error = None;
                let old = std::mem::take(&mut self.approvals);
                let mut prior = old;
                for row in &catalog.rows {
                    let Some(prompt) = row.prompt.clone() else {
                        continue;
                    };
                    let key = prompt_id(&prompt).to_owned();
                    let surface = prior.remove(&key).unwrap_or_else(|| {
                        let core = self.core.clone();
                        let row = row.clone();
                        cx.new(|_| {
                            ApprovalView::new(prompt, move |p, answer| {
                                core.answer_tunnel(&row, p, answer)
                            })
                        })
                    });
                    self.approvals.insert(key, surface);
                }
                self.catalog = Some(catalog);
            }
            Err(error) => {
                self.catalog = None;
                self.load_error = Some(error);
                self.approvals.clear();
            }
        }
        cx.notify();
    }
    fn edit(&mut self, original: Option<TunnelRule>, window: &mut Window, cx: &mut Context<Self>) {
        let Some(catalog) = &self.catalog else { return };
        if self.busy || !catalog.editable {
            return;
        }
        let f = Form::new(original, &catalog.hosts, window, cx);
        self._kind = Some(f.watch_kind(cx));
        self.form = Some(f);
        self.error = None;
        cx.notify();
    }
    fn run(&mut self, change: Change, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        self.busy = true;
        self.revision += 1;
        self.error = None;
        let editing = matches!(&change, Change::Save(..));
        let core = self.core.clone();
        let job = cx.background_executor().spawn(async move {
            let result = change.run(&core);
            (result, core.tunnel_catalog())
        });
        cx.spawn(async move |view, cx| {
            let (result, rows) = job.await;
            let _ = view.update(cx, |view, cx| {
                view.busy = false;
                view.revision += 1;
                match result {
                    Ok(()) if editing => {
                        view.form = None;
                        view._kind = None;
                    }
                    Ok(()) => {}
                    Err(error) => view.error = Some(error),
                }
                view.loaded(rows, cx);
            });
        })
        .detach();
        cx.notify();
    }
    fn submit(&mut self, cx: &mut Context<Self>) {
        let Some(form) = &self.form else { return };
        match form.read(cx) {
            Ok(rule) => self.run(Change::Save(form.original.clone(), rule), cx),
            Err(error) => {
                self.error = Some(error);
                cx.notify();
            }
        }
    }
    fn confirm_delete(&mut self, rule: TunnelRule, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        self.busy = true;
        let answer=window.prompt(PromptLevel::Warning,"Delete this saved tunnel?",Some("This removes the rule from its library. Already-running tunnels on other devices can be stopped there."),&["Cancel","Delete tunnel"],cx);
        cx.spawn_in(window, async move |view, cx| {
            let confirmed = answer.await.ok() == Some(1);
            let _ = view.update(cx, |v, cx| {
                v.busy = false;
                if confirmed {
                    v.run(Change::Delete(rule), cx);
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }
    fn row(&self, row: &TunnelRow, catalog: &TunnelCatalog, cx: &mut Context<Self>) -> gpui::Div {
        let colors = crate::settings::palette(cx);
        let rule = &row.view.rule;
        let f = &rule.forward;
        let active = matches!(
            row.view.live.phase,
            TunnelPhase::Running | TunnelPhase::Stopping | TunnelPhase::Connecting
        );
        let running = matches!(row.view.live.phase, TunnelPhase::Running);
        let stopping = matches!(row.view.live.phase, TunnelPhase::Stopping);
        let host = catalog.hosts.iter().find(|h| h.0 == rule.host_id);
        let phase = match row.view.live.phase {
            TunnelPhase::Running => "Running",
            TunnelPhase::Connecting => "Connecting",
            TunnelPhase::Stopping => "Stopping",
            TunnelPhase::Stopped => "Stopped",
            TunnelPhase::Error => "Failed",
        };
        let destination = if f.kind == ForwardKind::Dynamic {
            "SOCKS5".to_owned()
        } else {
            endpoint(&f.target_host, f.target_port)
        };
        let port = if running {
            row.view.live.forwarding.port
        } else {
            f.port
        };
        let busy = self.busy || row.view.blocked || !catalog.editable;
        let mut line = div()
            .flex()
            .items_center()
            .flex_wrap()
            .gap_2()
            .child(div().flex_1().min_w_0().child(rule.name.clone()))
            .child(div().text_sm().child(phase));
        let id = rule.id.clone();
        if active {
            let current = row.clone();
            line = line.child(
                Button::new(SharedString::from(format!("stop-{id}")))
                    .label("Stop")
                    .disabled(self.busy || stopping)
                    .on_click(
                        cx.listener(move |v, _, _, cx| v.run(Change::Stop(current.clone()), cx)),
                    ),
            );
        } else {
            let start = rule.clone();
            let edit = rule.clone();
            let delete = rule.clone();
            line = line
                .child(
                    Button::new(SharedString::from(format!("start-{id}")))
                        .label("Start")
                        .disabled(busy || host.is_none())
                        .on_click(
                            cx.listener(move |v, _, _, cx| v.run(Change::Start(start.clone()), cx)),
                        ),
                )
                .child(
                    Button::new(SharedString::from(format!("edit-{id}")))
                        .label("Edit")
                        .disabled(busy)
                        .on_click(
                            cx.listener(move |v, _, w, cx| v.edit(Some(edit.clone()), w, cx)),
                        ),
                )
                .child(
                    Button::new(SharedString::from(format!("delete-{id}")))
                        .label("Delete")
                        .disabled(busy)
                        .on_click(
                            cx.listener(move |v, _, w, cx| v.confirm_delete(delete.clone(), w, cx)),
                        ),
                );
        }
        let kind = match f.kind {
            ForwardKind::Local => "Local",
            ForwardKind::Remote => "Remote",
            ForwardKind::Dynamic => "Dynamic",
        };
        let route = format!(
            "{kind} · {} · {} → {destination}",
            host.map_or("Unavailable host", |h| h.1.as_str()),
            endpoint(&f.bind_address, port)
        );
        let mut panel = div()
            .flex()
            .flex_col()
            .gap_1()
            .border_b_1()
            .border_color(rgb(colors.border))
            .pb_3()
            .child(line)
            .child(div().text_sm().child(route));
        if running {
            panel = panel.child(format!(
                "{} active connections",
                row.view.live.forwarding.connections
            ));
        }
        if row.view.changed {
            panel = panel.child("The running tunnel uses an earlier saved rule.");
        }
        if row.view.removed {
            panel = panel.child("The saved rule was removed while this tunnel was running.");
        }
        if let Some(error) = &row.view.live.forwarding.error {
            panel = panel.child(div().text_color(rgb(colors.error)).child(error.clone()));
        }
        if let Some(view) = row
            .prompt
            .as_ref()
            .and_then(|p| self.approvals.get(prompt_id(p)))
        {
            panel = panel.child(view.clone());
        }
        panel
    }
}

fn prompt_id(p: &Prompt) -> &str {
    match p {
        Prompt::HostKey(p) => &p.id,
        Prompt::Authentication(p) => &p.id,
    }
}
fn endpoint(host: &str, port: u16) -> String {
    let port = if port == 0 {
        "auto".into()
    } else {
        port.to_string()
    };
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

impl Render for TunnelDocument {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let colors = crate::settings::palette(cx);
        let mut panel = div()
            .id("tunnels-panel")
            .size_full()
            .overflow_y_scroll()
            .p_4();
        let mut body = div()
            .flex()
            .flex_col()
            .gap_3()
            .max_w(px(780.))
            .child(div().text_lg().child("SSH tunnels"));
        if let Some(form) = &self.form {
            body = body.child(form.render(self.busy, cx)).child(
                div()
                    .flex()
                    .gap_2()
                    .child(
                        Button::new("save-tunnel")
                            .primary()
                            .label("Save tunnel")
                            .disabled(
                                self.busy || !self.catalog.as_ref().is_some_and(|c| c.editable),
                            )
                            .on_click(cx.listener(|v, _, _, cx| v.submit(cx))),
                    )
                    .child(
                        Button::new("cancel-tunnel")
                            .label("Cancel")
                            .disabled(self.busy)
                            .on_click(cx.listener(|v, _, _, cx| {
                                v.form = None;
                                v._kind = None;
                                v.error = None;
                                cx.notify();
                            })),
                    ),
            );
        } else if let Some(catalog) = &self.catalog {
            if catalog.editable {
                body = body.child(
                    Button::new("new-tunnel")
                        .label("Add tunnel")
                        .disabled(self.busy || catalog.hosts.is_empty())
                        .on_click(cx.listener(|v, _, w, cx| v.edit(None, w, cx))),
                );
            }
            if catalog.rows.is_empty() {
                body = body.child(if catalog.hosts.is_empty() {
                    "Save an SSH host to create a tunnel."
                } else {
                    "No saved tunnels."
                });
            }
            for row in &catalog.rows {
                body = body.child(self.row(row, catalog, cx));
            }
        } else if self.load_error.is_none() {
            body = body.child("Loading tunnels…");
        }
        for error in self.load_error.iter().chain(&self.error) {
            body = body.child(div().text_color(rgb(colors.error)).child(error.clone()));
        }
        panel = panel.child(body);
        panel
    }
}

impl Workspace {
    pub(super) fn open_tunnels(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(id) = self
            .tabs
            .iter()
            .find(|tab| matches!(tab.content, Content::Tunnels(_)))
            .map(|t| t.id)
        {
            self.select(id, window, cx);
            return;
        }
        let Source::Owned { core, .. } = &self.source else {
            return;
        };
        let doc = cx.new(|cx| TunnelDocument::new(core.clone(), cx));
        let id = self.next_id;
        self.next_id += 1;
        self.tabs.push(Tab {
            id,
            name: "SSH tunnels".into(),
            content: Content::Tunnels(doc),
        });
        self.select(id, window, cx);
    }
}
