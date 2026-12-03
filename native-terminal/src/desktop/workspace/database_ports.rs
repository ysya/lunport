//! The desktop owns Cloud SQL listeners. The panel owns its outstanding human prompts.
use super::{Content, Source, Tab, Workspace};
use gpui::{
    AnyWindowHandle, App, ClipboardItem, Context, PromptLevel, SharedString, Task, Window, div,
    prelude::*,
};
use gpui_component::{Disableable, Sizable, button::Button};
use lunport_service::desktop_core::{
    DesktopCore,
    sql::{
        SqlApprovals,
        ports::{DatabaseEnvironment, DatabasePhase, PortPanel, PortRow, PortUnlock},
    },
    terminal::Prompt,
};
use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Copy, PartialEq)]
enum Action {
    Start,
    Stop,
    Url,
    Jdbc,
    Password,
    Rotate,
    Unlock,
    Lock,
    Reconnect,
}
enum Work {
    Plain(Action),
    Unlock(PortUnlock),
    Start(lunport_service::desktop_core::sql::SqlRoutes),
}
enum Outcome {
    Notice(String),
    Copy(String, &'static str),
}

struct Pending {
    db: String,
    approval: Arc<SqlApprovals>,
    prompt: Prompt,
    window: AnyWindowHandle,
}
impl Pending {
    fn open(
        db: &str,
        approval: &Arc<SqlApprovals>,
        prompt: Prompt,
        panel: Option<PortPanel>,
        cx: &mut App,
    ) -> Option<Self> {
        let Some(target) = approval.target() else {
            let _ = approval.answer(&prompt, None);
            return None;
        };
        let respond = approval.clone();
        let window = crate::approval::open_window(
            "Cloud SQL port verification",
            Some(target),
            prompt.clone(),
            move |p, value| match &panel {
                Some(panel) => panel.answer(&respond, p, value),
                None => respond.answer(p, value),
            },
            cx,
        )
        .ok()?;
        Some(Self {
            db: db.to_owned(),
            approval: approval.clone(),
            prompt,
            window,
        })
    }

    fn close_window(self, cx: &mut App) {
        let _ = self.window.update(cx, |_, w, _| w.remove_window());
    }

    fn dismiss(self, cx: &mut App) {
        let _ = self.approval.answer(&self.prompt, None);
        let _ = self.window.update(cx, |_, w, _| w.remove_window());
    }
}

pub(super) struct PortsDocument {
    core: Arc<DesktopCore>,
    panel: PortPanel,
    rows: Vec<PortRow>,
    load_error: Option<String>,
    notice: Option<String>,
    busy: usize,
    prompts: HashMap<usize, Pending>,
    next_prompt: usize,
    _poll: Task<()>,
}

impl PortsDocument {
    fn new(core: Arc<DesktopCore>, cx: &mut Context<Self>) -> Self {
        cx.on_release(|this, cx| {
            this.panel.close();
            for (_, pending) in this.prompts.drain() {
                pending.dismiss(cx);
            }
        })
        .detach();
        let querying = core.clone();
        let poll = cx.spawn(async move |view, cx| {
            loop {
                let reading = querying.clone();
                let rows = cx
                    .background_executor()
                    .spawn(async move { reading.sql().port_rows() })
                    .await;
                if view
                    .update(cx, |v, cx| {
                        match rows {
                            Ok(rows) => {
                                v.rows = rows;
                                v.load_error = None;
                            }
                            Err(e) => {
                                v.rows.clear();
                                v.load_error = Some(e);
                            }
                        }
                        cx.notify();
                    })
                    .is_err()
                {
                    break;
                }
                cx.background_executor()
                    .timer(Duration::from_millis(700))
                    .await;
            }
        });
        Self {
            core,
            panel: Default::default(),
            rows: vec![],
            load_error: None,
            notice: None,
            busy: 0,
            prompts: Default::default(),
            next_prompt: 0,
            _poll: poll,
        }
    }

    fn routes(
        &mut self,
        id: String,
        cx: &mut Context<Self>,
    ) -> lunport_service::desktop_core::sql::SqlRoutes {
        let ticket = self.next_prompt;
        self.next_prompt += 1;
        let origin = self.panel.clone();
        let core = Arc::downgrade(&self.core);
        let (send, events) = async_channel::unbounded();
        let (approval, routes) = self.core.sql_routes(Arc::new(move |p| {
            let _ = send.try_send((origin.is_open(), p));
        }));
        let approval = Arc::new(approval);
        cx.spawn(async move |view, cx| {
            let mut independent: Option<Pending> = None;
            while let Ok((issued_in_panel, prompt)) = events.recv().await {
                let Ok(()) = cx.update(|cx| {
                    if let Some(last) = independent.take() {
                        last.close_window(cx);
                    }
                    if let Some(view) = view.upgrade() {
                        view.update(cx, |v, cx| {
                            if let Some(last) = v.prompts.remove(&ticket) {
                                last.close_window(cx);
                            }
                            if let Some(p) = prompt {
                                if let Some(pending) =
                                    Pending::open(&id, &approval, p, Some(v.panel.clone()), cx)
                                {
                                    v.prompts.insert(ticket, pending);
                                }
                            }
                        });
                    } else if let Some(p) = prompt {
                        // Only a new request from a client of an already-running listener may outlive its originating panel.
                        if !issued_in_panel
                            && core
                                .upgrade()
                                .is_some_and(|core| core.sql().port_is_ready(&id))
                        {
                            independent = Pending::open(&id, &approval, p, None, cx);
                        } else {
                            let _ = approval.answer(&p, None);
                        }
                    }
                }) else {
                    break;
                };
            }
            let _ = cx.update(|cx| {
                if let Some(last) = independent {
                    last.dismiss(cx);
                }
                let _ = view.update(cx, |v, cx| {
                    if let Some(last) = v.prompts.remove(&ticket) {
                        last.dismiss(cx);
                    }
                });
            });
        })
        .detach();
        routes
    }

    fn action(
        &mut self,
        action: Action,
        row: PortRow,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.busy > 0 && !matches!(action, Action::Stop | Action::Lock) {
            return;
        }
        let db = &row.view.database;
        let (work, question) = match action {
            Action::Start => (Work::Start(self.routes(db.id.clone(), cx)), None),
            Action::Stop => {
                self.prompts.retain(|_, p| {
                    if p.db != db.id {
                        return true;
                    }
                    let _ = p.approval.answer(&p.prompt, None);
                    let _ = p.window.update(cx, |_, w, _| w.remove_window());
                    false
                });
                (Work::Plain(action), None)
            }
            Action::Unlock => {
                self.begin_unlock(row, window, cx);
                return;
            }
            Action::Rotate => (
                Work::Plain(action),
                Some((
                    "Rotate the local port password?",
                    "Existing connections stay open. The replacement password will be copied for new connections.",
                    "Rotate and copy",
                )),
            ),
            _ => (Work::Plain(action), None),
        };
        if let Some((title, details, accept)) = question {
            let detail = format!("{} · {details}", db.name.escape_debug());
            let answer = window.prompt(
                PromptLevel::Warning,
                title,
                Some(&detail),
                &["Cancel", accept],
                cx,
            );
            self.busy += 1;
            cx.spawn_in(window, async move |view, cx| {
                let yes = answer.await.ok() == Some(1);
                let _ = view.update(cx, |v, cx| {
                    v.busy -= 1;
                    if yes {
                        v.run(work, row, true, cx);
                    }
                    cx.notify();
                });
            })
            .detach();
        } else {
            self.run(work, row, false, cx);
        }
        cx.notify();
    }

    fn begin_unlock(&mut self, row: PortRow, window: &mut Window, cx: &mut Context<Self>) {
        self.busy += 1;
        cx.notify();
        let core = self.core.clone();
        let expected = row.clone();
        let review = cx
            .background_executor()
            .spawn(async move { core.sql().review_port_unlock(&expected) });
        cx.spawn_in(window, async move |view, cx| {
            let review = match review.await {
                Ok(review) => review,
                Err(e) => {
                    let _ = view.update(cx, |v, cx| {
                        v.busy -= 1;
                        v.notice = Some(e);
                        cx.notify();
                    });
                    return;
                }
            };
            let mut confirmed = false;
            if review.needs_dialog() {
                let question = cx.update(|window, cx| {
                    view.upgrade()?;
                    let target = format!(
                        "{} · {}. New connections can write for 15 minutes.",
                        row.view.database.name.escape_debug(),
                        row.view.database.connection_name().escape_debug()
                    );
                    Some(window.prompt(
                        PromptLevel::Warning,
                        "Unlock production writes?",
                        Some(&target),
                        &["Cancel", "Unlock writes"],
                        cx,
                    ))
                });
                let Ok(Some(answer)) = question else { return };
                confirmed = answer.await.ok() == Some(1);
            }
            let _ = view.update(cx, |v, cx| {
                v.busy -= 1;
                if !review.needs_dialog() || confirmed {
                    v.run(Work::Unlock(review), row, confirmed, cx);
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn run(&mut self, work: Work, row: PortRow, confirmed: bool, cx: &mut Context<Self>) {
        self.busy += 1;
        self.notice = None;
        let core = self.core.clone();
        let panel = self.panel.clone();
        let job = cx.background_executor().spawn(async move {
            if !panel.is_open() {
                return Err("The port panel closed.".into());
            }
            let sql = core.sql();
            let message = match work {
                Work::Start(routes) => {
                    core.start_database_port(&row, routes, &panel)?;
                    "Starting local port.".into()
                }
                Work::Unlock(review) => {
                    sql.unlock_port(review, confirmed, &panel)?;
                    "Production writes unlocked for 15 minutes.".into()
                }
                Work::Plain(action) => match action {
                    Action::Stop => {
                        sql.stop_port(&row)?;
                        "Stopping local port.".into()
                    }
                    Action::Lock => {
                        sql.lock_port(&row)?;
                        "Production writes locked.".into()
                    }
                    Action::Reconnect => format!(
                        "Closed {} idle read-only connections.",
                        sql.reconnect_locked_port(&row)?
                    ),
                    Action::Url | Action::Jdbc => {
                        return Ok(Outcome::Copy(
                            row.connection_url(action == Action::Jdbc)?,
                            "Connection URL copied.",
                        ));
                    }
                    Action::Password => {
                        return Ok(Outcome::Copy(
                            core.copy_database_port_password(&row)?,
                            "Local password copied.",
                        ));
                    }
                    Action::Rotate => {
                        return Ok(Outcome::Copy(
                            core.rotate_database_port_password(&row)?,
                            "Local password rotated and copied.",
                        ));
                    }
                    Action::Start | Action::Unlock => unreachable!(),
                },
            };
            Ok::<_, String>(Outcome::Notice(message))
        });
        cx.spawn(async move |view, cx| {
            let result = job.await;
            let _ = view.update(cx, |v, cx| {
                v.busy -= 1;
                v.notice = Some(match result {
                    Err(e) | Ok(Outcome::Notice(e)) => e,
                    Ok(Outcome::Copy(text, reason)) => {
                        cx.write_to_clipboard(ClipboardItem::new_string(text));
                        reason.into()
                    }
                });
                cx.notify();
            });
        })
        .detach();
    }

    fn button(
        &self,
        row: &PortRow,
        label: &'static str,
        action: Action,
        cx: &Context<Self>,
    ) -> Button {
        let row = row.clone();
        Button::new(SharedString::from(format!(
            "{label}-{}",
            row.view.database.id
        )))
        .small()
        .label(label)
        .disabled(self.busy > 0 && !matches!(action, Action::Stop | Action::Lock))
        .on_click(cx.listener(move |v, _, w, cx| v.action(action, row.clone(), w, cx)))
    }
}

impl Render for PortsDocument {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let mut list = div()
            .id("database-port-list")
            .size_full()
            .overflow_y_scroll()
            .p_4()
            .flex()
            .flex_col()
            .gap_3()
            .child(div().text_lg().child("Cloud SQL local ports"));
        if let Some(error) = &self.load_error {
            list = list.child(error.clone());
        }
        if let Some(message) = &self.notice {
            list = list.child(message.clone());
        }
        if self.rows.is_empty() && self.load_error.is_none() {
            list = list
                .child("Enable a local port in a saved Cloud SQL database to connect other apps.");
        }
        for row in &self.rows {
            let view = &row.view;
            let live = &view.live;
            let busy = matches!(
                live.phase,
                DatabasePhase::Starting | DatabasePhase::Running | DatabasePhase::Stopping
            );
            let mut card = div()
                .flex()
                .flex_col()
                .gap_1()
                .p_3()
                .border_1()
                .rounded_md()
                .border_color(gpui::rgb(crate::settings::palette(cx).border))
                .child(format!(
                    "{} · {:?}",
                    view.database.name.escape_debug(),
                    view.environment
                ))
                .child(format!(
                    "{} · {:?} · {} connected",
                    row.address()
                        .map(|p| format!("127.0.0.1:{p}"))
                        .unwrap_or_default(),
                    live.phase,
                    live.connections
                ));
            if let Some(target) = &row.running_target {
                card = card.child(target.clone());
            } else if view.database.is_cloud_sql() {
                card = card.child(view.database.connection_name().escape_debug().to_string());
            }
            if let Some(step) = live.step {
                card = card.child(format!("Connection step · {step:?}"));
            }
            if let Some(addr) = &live.address {
                card = card.child(format!("Instance · {}", addr.escape_debug()));
            }
            if let Some(error) = &live.error {
                card = card.child(error.clone());
            }
            if let Some(reason) = &row.library_error {
                card = card.child(format!(
                    "Library unavailable. The local port can still be stopped. {reason}"
                ));
            } else if view.removed {
                card = card.child("Removed from the library. Stop the remaining local port.");
            } else if !view.database.is_cloud_sql() {
                card = card.child("The saved record is no longer a Cloud SQL instance. Stop its existing local port.");
            } else if view.changed {
                card = card
                    .child("The saved target changed. Stop and restart to use the new settings.");
            }
            let mut buttons = div().flex().flex_wrap().gap_1();
            if busy {
                if live.phase != DatabasePhase::Stopping {
                    buttons = buttons.child(self.button(row, "Stop", Action::Stop, cx));
                }
            } else if !view.removed {
                buttons = buttons.child(self.button(row, "Start", Action::Start, cx));
            }
            if !view.removed && view.database.is_cloud_sql() {
                for (label, action) in [
                    ("Copy URL", Action::Url),
                    ("Copy JDBC URL", Action::Jdbc),
                    ("Copy local password", Action::Password),
                    ("Rotate password", Action::Rotate),
                ] {
                    buttons = buttons.child(self.button(row, label, action, cx));
                }
            }
            if view.environment == DatabaseEnvironment::Prod && live.phase == DatabasePhase::Running
            {
                if let Some(until) = live.writable_until_ms {
                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_millis() as u64;
                    card = card.child(format!(
                        "Writes unlocked · {} seconds remaining",
                        until.saturating_sub(now).div_ceil(1000)
                    ));
                    buttons = buttons
                        .child(self.button(row, "Lock writes", Action::Lock, cx))
                        .child(self.button(
                            row,
                            "Reconnect idle read-only clients",
                            Action::Reconnect,
                            cx,
                        ));
                } else {
                    card = card.child("Writes locked");
                    if !view.removed && !view.changed {
                        buttons = buttons.child(self.button(
                            row,
                            "Unlock writes for 15 minutes",
                            Action::Unlock,
                            cx,
                        ));
                    }
                }
            }
            list = list.child(card.child(buttons));
        }
        list
    }
}

impl Workspace {
    pub(super) fn open_database_ports(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(id) = self
            .tabs
            .iter()
            .find(|t| matches!(t.content, Content::DatabasePorts(_)))
            .map(|t| t.id)
        {
            self.select(id, window, cx);
            return;
        }
        let Source::Owned { core, .. } = &self.source else {
            return;
        };
        let doc = cx.new(|cx| PortsDocument::new(core.clone(), cx));
        let id = self.next_id;
        self.next_id += 1;
        self.tabs.push(Tab {
            id,
            name: "Cloud SQL ports".into(),
            content: Content::DatabasePorts(doc),
        });
        self.select(id, window, cx);
    }
}
