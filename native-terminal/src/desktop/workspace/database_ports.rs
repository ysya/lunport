//! The desktop owns Cloud SQL listeners. The panel owns its outstanding human prompts, and reads what the Databases page lists:
//! every saved database with what its port is doing here.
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
        ports::{DatabaseEnvironment, DatabasePhase, DatabaseView, PortPanel, PortRow, PortUnlock},
    },
    terminal::Prompt,
};
use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Action {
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
    Notice(Option<String>),
    Copy(String, String),
}

/// The titles of the windows that put a start's questions, and a grant request's, to the person.
const PORT_WINDOW: &str = "Cloud SQL port verification";
const GRANT_WINDOW: &str = "Database grant verification";

/// What the clipboard is left holding once a password was copied, as the web interface's toasts say.
const CLEAR_CLIPBOARD: &str = "clear your clipboard when done";

struct Pending {
    db: String,
    approval: Arc<SqlApprovals>,
    prompt: Prompt,
    window: AnyWindowHandle,
}
impl Pending {
    fn open(
        title: &'static str,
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
            title,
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

pub(crate) struct PortsDocument {
    core: Arc<DesktopCore>,
    panel: PortPanel,
    rows: Vec<PortRow>,
    load_error: Option<String>,
    /// Every saved database and what its port does, or why they could not be read; none before the first read.
    views: Option<Result<Vec<DatabaseView>, String>>,
    /// Whether the library syncs with an account.
    connected: bool,
    /// The database whose connection URL is read with the rows, since the details of one database are shown at a time, and
    /// that URL as it was read.
    focus: Option<String>,
    url: Option<(String, Result<String, String>)>,
    notice: Option<String>,
    /// Whether the notice says that something failed.
    failed: bool,
    busy: usize,
    /// Databases whose stop was confirmed although clients are still connected.
    stopping: Vec<String>,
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
                let Ok(focus) = view.update(cx, |v, _| v.focus.clone()) else {
                    break;
                };
                let (rows, views, connected, url) = cx
                    .background_executor()
                    .spawn(async move {
                        let rows = reading.sql().port_rows();
                        let url = focus.and_then(|id| {
                            let rows = rows.as_ref().ok()?;
                            let row = rows.iter().find(|row| row.view.database.id == id)?;
                            Some((id, row.connection_url(false)))
                        });
                        let connected = reading
                            .sync_status()
                            .is_ok_and(|status| status.available && status.configured);
                        (rows, reading.sql().database_views(), connected, url)
                    })
                    .await;
                if view
                    .update(cx, |v, cx| {
                        v.views = Some(views);
                        v.connected = connected;
                        v.url = url;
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
            views: None,
            connected: false,
            focus: None,
            url: None,
            notice: None,
            failed: false,
            busy: 0,
            stopping: vec![],
            prompts: Default::default(),
            next_prompt: 0,
            _poll: poll,
        }
    }

    /// The port panel the Databases page reads its list from and runs its port actions through.
    pub(crate) fn for_page(core: Arc<DesktopCore>, cx: &mut Context<Self>) -> Self {
        Self::new(core, cx)
    }

    pub(crate) fn views(&self) -> Option<&Result<Vec<DatabaseView>, String>> {
        self.views.as_ref()
    }

    pub(crate) fn connected(&self) -> bool {
        self.connected
    }

    /// The port of the database `id`, while it has one or runs.
    pub(crate) fn row(&self, id: &str) -> Option<&PortRow> {
        self.rows.iter().find(|row| row.view.database.id == id)
    }

    pub(crate) fn busy(&self) -> bool {
        self.busy > 0
    }

    /// What the last action said, and whether it failed.
    pub(crate) fn notice(&self) -> Option<(&str, bool)> {
        self.notice.as_deref().map(|notice| (notice, self.failed))
    }

    pub(crate) fn clear_notice(&mut self) {
        self.notice = None;
    }

    /// The database whose details are shown, whose connection URL is read with the rows.
    pub(crate) fn set_focus(&mut self, id: Option<String>) {
        if self.focus != id {
            self.url = None;
            self.focus = id;
        }
    }

    /// The connection URL of the database `id`, once it was read.
    pub(crate) fn url(&self, id: &str) -> Option<&Result<String, String>> {
        self.url.as_ref().filter(|(of, _)| of == id).map(|(_, url)| url)
    }

    /// Runs `action` on the port of the database `id`.
    pub(crate) fn act(&mut self, action: Action, id: &str, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(row) = self.row(id).cloned() {
            self.action(action, row, window, cx);
        }
    }

    /// Asks for a grant database `id` needs, its own or with `route` that of the host it is reached through, with the
    /// Request-a-grant window this panel owns. The task ends once the grant is active, or with the sentence of why not.
    pub(crate) fn request_grant(
        &mut self,
        id: &str,
        route: bool,
        cx: &mut Context<Self>,
    ) -> Task<Result<(), String>> {
        let routes = self.routes(id.to_owned(), GRANT_WINDOW, cx);
        let (core, id) = (self.core.clone(), id.to_owned());
        cx.background_executor()
            .spawn(async move { core.request_database_grant(&id, route, &routes) })
    }

    fn routes(
        &mut self,
        id: String,
        title: &'static str,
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
                                    Pending::open(title, &id, &approval, p, Some(v.panel.clone()), cx)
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
                            independent = Pending::open(title, &id, &approval, p, None, cx);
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
        let name = db.name.escape_debug().to_string();
        let (work, question) = match action {
            Action::Start => (Work::Start(self.routes(db.id.clone(), PORT_WINDOW, cx)), None),
            Action::Stop => {
                let connections = row.view.live.connections;
                if connections > 0 && !self.stopping.contains(&db.id) {
                    // Closing the open connections is asked first, as the web interface does; the answer comes back here.
                    let answer = window.prompt(
                        PromptLevel::Warning,
                        &format!("Stop {name}?"),
                        Some(&format!(
                            "{connections} active connection{} will close.",
                            if connections == 1 { "" } else { "s" }
                        )),
                        &["Cancel", "Stop database"],
                        cx,
                    );
                    let id = db.id.clone();
                    cx.spawn_in(window, async move |view, cx| {
                        if answer.await.ok() == Some(1) {
                            let _ = view.update_in(cx, |v, window, cx| {
                                v.stopping.push(id.clone());
                                v.action(Action::Stop, row, window, cx);
                                v.stopping.retain(|of| of != &id);
                            });
                        }
                    })
                    .detach();
                    return;
                }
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
                    format!("Rotate the password of {name}?"),
                    "New connections need the new password. Open connections keep running.",
                    "Rotate password",
                )),
            ),
            _ => (Work::Plain(action), None),
        };
        if let Some((title, detail, accept)) = question {
            let answer = window.prompt(
                PromptLevel::Warning,
                &title,
                Some(detail),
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
                        v.failed = true;
                        cx.notify();
                    });
                    return;
                }
            };
            let mut confirmed = false;
            if review.needs_dialog() {
                let question = cx.update(|window, cx| {
                    view.upgrade()?;
                    let title = format!(
                        "Unlock writes on {}?",
                        row.view.database.name.escape_debug()
                    );
                    Some(window.prompt(
                        PromptLevel::Warning,
                        &title,
                        Some("Writes stay on for 15 minutes or until you lock again."),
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
            // Starting, stopping, locking and unlocking show in the row itself, so only copies and closed clients say more.
            let message = match work {
                Work::Start(routes) => {
                    core.start_database_port(&row, routes, &panel)?;
                    None
                }
                Work::Unlock(review) => {
                    sql.unlock_port(review, confirmed, &panel)?;
                    None
                }
                Work::Plain(action) => match action {
                    Action::Stop => {
                        sql.stop_port(&row)?;
                        None
                    }
                    Action::Lock => {
                        sql.lock_port(&row)?;
                        None
                    }
                    Action::Reconnect => Some(match sql.reconnect_locked_port(&row)? {
                        0 => "No idle read-only connections to close.".to_owned(),
                        1 => "Closed 1 idle read-only connection.".to_owned(),
                        n => format!("Closed {n} idle read-only connections."),
                    }),
                    Action::Url | Action::Jdbc => {
                        let jdbc = action == Action::Jdbc;
                        return Ok(Outcome::Copy(
                            row.connection_url(jdbc)?,
                            if jdbc { "JDBC URL copied." } else { "URL copied." }.into(),
                        ));
                    }
                    Action::Password => {
                        return Ok(Outcome::Copy(
                            core.copy_database_port_password(&row)?,
                            format!("Password copied — {CLEAR_CLIPBOARD}"),
                        ));
                    }
                    Action::Rotate => {
                        return Ok(Outcome::Copy(
                            core.rotate_database_port_password(&row)?,
                            format!("New password copied — {CLEAR_CLIPBOARD}"),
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
                v.failed = result.is_err();
                v.notice = match result {
                    Err(e) => Some(e),
                    Ok(Outcome::Notice(notice)) => notice,
                    Ok(Outcome::Copy(text, reason)) => {
                        cx.write_to_clipboard(ClipboardItem::new_string(text));
                        Some(reason)
                    }
                };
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
