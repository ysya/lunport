//! This device's AI access: whether local AI tools may use Lunport, how their requests are reviewed, what they may reach and how
//! a tool is connected.
use super::Settings;
use gpui::{ClipboardItem, Context, ElementId, Entity, Window, div, prelude::*, rgb};
use gpui_component::{
    Disableable,
    button::Button,
    input::{Input, InputState},
};
use lunport_service::desktop_core::{
    DesktopCore,
    ai::{
        self, AccessRows, ApprovalMode, ClientAdded, McpStatus, SetupClient, SetupFormat,
        SetupOverview,
    },
};
use std::{sync::Arc, time::Duration};

/// How often an open page reads the status again.
const REFRESH: Duration = Duration::from_secs(2);
const CLIENTS: [SetupClient; 5] = [
    SetupClient::Codex,
    SetupClient::ClaudeCode,
    SetupClient::ClaudeDesktop,
    SetupClient::Cursor,
    SetupClient::Vscode,
];
const FORMATS: [(SetupFormat, &str); 3] = [
    (SetupFormat::Json, "JSON · Most agents"),
    (SetupFormat::Toml, "TOML · Codex"),
    (SetupFormat::Vscode, "JSON · VS Code"),
];

fn next_step(client: SetupClient) -> &'static str {
    match client {
        SetupClient::Codex => "Start a new chat in Codex to load Lunport. The desktop app, CLI and IDE extension share this setup.",
        SetupClient::ClaudeCode => "Start a new Claude Code session to load Lunport across your projects.",
        SetupClient::ClaudeDesktop => "Quit and reopen Claude Desktop to load Lunport.",
        SetupClient::Cursor => "Review the installation in Cursor, then enable Lunport in your agent’s tools.",
        SetupClient::Vscode => "Review the installation in VS Code and confirm that you trust Lunport when asked.",
    }
}

fn state_label(state: &str) -> &'static str {
    match state {
        "configured" => "Configured",
        "needs_repair" => "Needs repair",
        "disabled" => "Disabled",
        "unavailable" => "Manual setup",
        "external" => "Open in app",
        _ => "Not added",
    }
}

fn add_label(state: &str, client: SetupClient) -> String {
    match state {
        "configured" => "Configured".into(),
        "disabled" => "Enable in this tool".into(),
        "needs_repair" => "Repair setup".into(),
        _ => format!("Add to {}", client.name()),
    }
}

/// Text from the library or a client on one line, with anything that could hide in it written out.
fn shown(text: &str) -> String {
    text.escape_debug().to_string()
}

pub(super) struct AiAccess {
    core: Arc<DesktopCore>,
    polling: bool,
    busy: bool,
    status: Option<McpStatus>,
    rows: Option<AccessRows>,
    setup: Option<SetupOverview>,
    error: Option<String>,
    notice: Option<String>,
    /// The person is reading what Auto-log allows, and has ticked that they understand it or not.
    risk: Option<bool>,
    limit: Entity<InputState>,
    limit_shown: Option<u32>,
    client: SetupClient,
    format: usize,
    manual: bool,
}

impl AiAccess {
    /// The page, when this desktop owns a library.
    pub(super) fn new_entity<T>(window: &mut Window, cx: &mut Context<T>) -> Option<Entity<Self>> {
        let core = cx.global::<Settings>().owner.clone()?;
        Some(cx.new(|cx| Self::new(core, window, cx)))
    }

    fn new(core: Arc<DesktopCore>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let mut page = Self {
            core,
            polling: false,
            busy: false,
            status: None,
            rows: None,
            setup: None,
            error: None,
            notice: None,
            risk: None,
            limit: cx.new(|cx| InputState::new(window, cx).placeholder("MiB")),
            limit_shown: None,
            client: SetupClient::Codex,
            format: 0,
            manual: false,
        };
        page.reload(window, cx);
        page.inspect_clients(cx);
        page
    }

    /// The page after the changes a person makes on it: access on, the first host allowed, a limit typed and saved, and the Auto-log
    /// review and manual setup open.
    pub(super) fn smoke(core: Arc<DesktopCore>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let mut page = Self::new(core, window, cx);
        page.polling = true;
        page.change(|core| core.set_ai_enabled(true), window, cx);
        let host = page.rows.as_ref().unwrap().hosts[0].id.clone();
        page.change(move |core| core.set_ai_host_allowed(&host, true), window, cx);
        page.limit.update(cx, |input, cx| input.set_value("64", window, cx));
        page.save_limit(window, cx);
        assert!(page.error.is_none(), "{:?}", page.error);
        // Auto-log is refused until its risk is acknowledged.
        page.change(|core| core.set_ai_approval_mode(ApprovalMode::AutoLog, false), window, cx);
        assert!(page.error.take().is_some());
        page.risk = Some(false);
        page.manual = true;
        page
    }

    fn reload(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        match self.core.ai_status() {
            Ok(status) => {
                // The field follows the saved limit until the person types another.
                if self.limit_shown != Some(status.max_transfer_mib) {
                    self.limit_shown = Some(status.max_transfer_mib);
                    let text = status.max_transfer_mib.to_string();
                    self.limit
                        .update(cx, |input, cx| input.set_value(text, window, cx));
                }
                self.status = Some(status);
                self.rows = self.core.ai_access_rows().ok();
            }
            Err(error) => {
                self.status = None;
                self.rows = None;
                self.error = Some(error);
            }
        }
        cx.notify();
    }

    fn inspect_clients(&mut self, cx: &mut Context<Self>) {
        let read = cx.background_executor().spawn(async { ai::client_setup() });
        cx.spawn(async move |view, cx| {
            let setup = read.await;
            let _ = view.update(cx, |this, cx| {
                match setup {
                    Ok(setup) => this.setup = Some(setup),
                    Err(error) => this.error = Some(error),
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Applies one change to the policy and shows the status it leaves.
    fn change(
        &mut self,
        change: impl FnOnce(&DesktopCore) -> Result<(), String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.notice = None;
        self.error = change(&self.core).err();
        self.reload(window, cx);
        // A request the change withdrew leaves its window.
        cx.defer(crate::ai_request::sync);
    }

    fn save_limit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let text = self.limit.read(cx).value().trim().to_string();
        let Some(limit) = text.parse::<u32>().ok().filter(|n| (1..=10_240).contains(n)) else {
            self.error = Some("Choose a transfer limit from 1 to 10240 MiB.".into());
            cx.notify();
            return;
        };
        self.change(move |core| core.set_ai_transfer_limit(limit), window, cx);
    }

    fn add_client(&mut self, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        self.busy = true;
        self.notice = None;
        self.error = None;
        let client = self.client;
        let adding = cx
            .background_executor()
            .spawn(async move { ai::add_client(client) });
        cx.spawn(async move |view, cx| {
            let added = adding.await;
            let _ = view.update(cx, |this, cx| {
                this.busy = false;
                match added {
                    Ok(ClientAdded::OpenLink(link)) => {
                        cx.open_url(&link);
                        this.notice = Some(format!("Continue in {}. {}", client.name(), next_step(client)));
                    }
                    Ok(ClientAdded::Saved(result)) => {
                        let backup = result
                            .backup_path
                            .map(|path| format!(" Original settings backed up to {}.", shown(&path)))
                            .unwrap_or_default();
                        this.notice = Some(format!("{} setup saved. {}{backup}", client.name(), next_step(client)));
                    }
                    Err(error) => this.error = Some(error),
                }
                this.inspect_clients(cx);
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn resources(&self, cx: &mut Context<Self>) -> gpui::Div {
        let mut list = div().flex().flex_col().gap_1().child("Resources");
        let Some(rows) = &self.rows else {
            return list.child("The library is unavailable.");
        };
        list = list.child(div().text_sm().child(
            "Allow each host on its own, or a Group with its current and future members. A database's Direct SQL is granted on its own.",
        ));
        let toggle = |id: ElementId, allowed: bool| {
            Button::new(id).label(if allowed { "● Allowed" } else { "Not allowed" })
        };
        if !rows.groups.is_empty() {
            list = list.child("Groups");
        }
        for (index, group) in rows.groups.iter().enumerate() {
            let (row, generation, allowed) = (group.clone(), rows.generation.clone(), group.allowed);
            list = list.child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(shown(&group.name))
                    .child(
                        toggle(ElementId::NamedInteger("ai-group".into(), index as u64), allowed).on_click(
                            cx.listener(move |this, _, window, cx| {
                                let (row, generation) = (row.clone(), generation.clone());
                                this.change(
                                    move |core| core.set_ai_group_allowed(&row, &generation, !allowed),
                                    window,
                                    cx,
                                );
                            }),
                        ),
                    ),
            );
        }
        list = list.child("Hosts");
        if rows.hosts.is_empty() {
            list = list.child("No saved hosts.");
        }
        for (index, host) in rows.hosts.iter().enumerate() {
            let (id, allowed) = (host.id.clone(), host.allowed);
            let name = if host.inherited {
                format!("{} · allowed through its Group", shown(&host.name))
            } else {
                shown(&host.name)
            };
            list = list.child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(name)
                    .child(
                        toggle(ElementId::NamedInteger("ai-host".into(), index as u64), allowed).on_click(
                            cx.listener(move |this, _, window, cx| {
                                let id = id.clone();
                                this.change(move |core| core.set_ai_host_allowed(&id, !allowed), window, cx);
                            }),
                        ),
                    ),
            );
        }
        if !rows.databases.is_empty() {
            list = list.child("Databases · Direct SQL");
        }
        for (index, database) in rows.databases.iter().enumerate() {
            let (id, allowed) = (database.id.clone(), database.allowed);
            list = list.child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(shown(&database.name))
                    .child(
                        toggle(ElementId::NamedInteger("ai-database".into(), index as u64), allowed).on_click(
                            cx.listener(move |this, _, window, cx| {
                                let id = id.clone();
                                this.change(move |core| core.set_ai_database_allowed(&id, !allowed), window, cx);
                            }),
                        ),
                    ),
            );
        }
        list
    }

    fn approvals(&self, status: &McpStatus, cx: &mut Context<Self>) -> gpui::Div {
        let auto = status.approval_mode == ApprovalMode::AutoLog;
        let mut section = div()
            .flex()
            .flex_col()
            .gap_1()
            .child("AI operation approval")
            .child(div().text_sm().child(
                "Choose how this device reviews requests from its AI tools. Switching mode cancels active requests.",
            ))
            .child(
                div()
                    .flex()
                    .gap_2()
                    .child(
                        Button::new("ai-mode-ask")
                            .label(if auto { "Ask" } else { "● Ask" })
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.risk = None;
                                this.change(|core| core.set_ai_approval_mode(ApprovalMode::Ask, false), window, cx);
                            })),
                    )
                    .child(
                        Button::new("ai-mode-auto")
                            .label(if auto { "● Auto-log" } else { "Auto-log" })
                            .disabled(auto)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.risk = Some(false);
                                cx.notify();
                            })),
                    ),
            );
        if let Some(acknowledged) = self.risk {
            section = section
                .child("Allow AI operations without review?")
                .child(div().text_sm().child(
                    "Auto-log lets local MCP clients execute ordinary shell commands and transfer files on allowed hosts, including current and future Group members. It also lets them start tunnels or databases and run direct SQL reads on allowed databases without asking you first. The dedicated sudo tool still asks each time, but ordinary commands can also use sudo if the remote account permits it. Commands can delete files or change services, and transfers can replace remote files or copy files to this computer. The audit records public metadata, not command output or file contents; logging cannot undo an action.",
                ))
                .child(
                    Button::new("ai-risk-understood")
                        .label(if acknowledged {
                            "● I understand that Auto-log can change or expose data without per-operation review."
                        } else {
                            "I understand that Auto-log can change or expose data without per-operation review."
                        })
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.risk = Some(!acknowledged);
                            cx.notify();
                        })),
                )
                .child(
                    div()
                        .flex()
                        .gap_2()
                        .child(Button::new("ai-risk-cancel").label("Cancel").on_click(cx.listener(
                            |this, _, _, cx| {
                                this.risk = None;
                                cx.notify();
                            },
                        )))
                        .child(
                            Button::new("ai-risk-enable")
                                .label("Enable Auto-log")
                                .disabled(!acknowledged)
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    this.risk = None;
                                    this.change(
                                        move |core| core.set_ai_approval_mode(ApprovalMode::AutoLog, acknowledged),
                                        window,
                                        cx,
                                    );
                                })),
                        ),
                );
        }
        section
            .child(div().text_sm().child("Follows the selected mode: Ask shows the command, paths or SQL before it runs. Auto-log runs ordinary SSH commands, transfers, direct SQL reads and tunnel or database starts without per-operation review."))
            .child(div().text_sm().child("Always asks: Direct SQL writes, dedicated sudo commands and changes to saved connection records require approval. Production SQL writes also request system authorization where available."))
            .child(div().text_sm().child("Connection prompts: Lunport may ask for credentials, 2FA, server identity verification or a PAM grant in either mode."))
            .child(div().text_sm().child(status.noninteractive_credentials_notice.clone()))
    }

    fn clients(&self, status: &McpStatus, cx: &mut Context<Self>) -> gpui::Div {
        let mut section = div()
            .flex()
            .flex_col()
            .gap_1()
            .child("Connect an AI tool")
            .child(div().text_sm().child(
                "Add Lunport to a local AI tool. Its shared policy is the access and approval mode above.",
            ));
        let Some(setup) = &self.setup else {
            return section.child("Checking…");
        };
        if setup.sandbox {
            section = section.child(div().text_sm().child(
                "Development preview uses sandbox client settings. External app installation is disabled.",
            ));
        }
        let mut tools = div().flex().flex_wrap().gap_1();
        for (index, client) in CLIENTS.into_iter().enumerate() {
            let state = setup.clients.iter().find(|row| row.client == client).map(|row| row.state.as_str()).unwrap_or("");
            let chosen = self.client == client;
            tools = tools.child(
                Button::new(ElementId::NamedInteger("ai-client".into(), index as u64))
                    .label(format!("{}{} · {}", if chosen { "● " } else { "" }, client.name(), state_label(state)))
                    .disabled(self.busy)
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.client = client;
                        this.notice = None;
                        cx.notify();
                    })),
            );
        }
        section = section.child(tools);
        let chosen = setup.clients.iter().find(|row| row.client == self.client);
        let state = chosen.map(|row| row.state.as_str()).unwrap_or("");
        if state == "configured" {
            section = section.child(div().text_sm().child(next_step(self.client)));
        }
        if let Some(message) = chosen.and_then(|row| row.message.as_ref()) {
            section = section.child(div().text_sm().child(shown(message)));
        }
        let external = matches!(self.client, SetupClient::Cursor | SetupClient::Vscode);
        section = section
            .child(
                div()
                    .flex()
                    .gap_2()
                    .child(
                        Button::new("ai-client-add")
                            .label(if self.busy { "Adding…".to_owned() } else { add_label(state, self.client) })
                            .disabled(self.busy || matches!(state, "configured" | "unavailable") || (external && setup.sandbox))
                            .on_click(cx.listener(|this, _, _, cx| this.add_client(cx))),
                    )
                    .child(Button::new("ai-client-refresh").label("Refresh status").disabled(self.busy).on_click(
                        cx.listener(|this, _, _, cx| this.inspect_clients(cx)),
                    )),
            )
            .child(div().text_sm().child(
                "Configured means the settings are saved. Open your AI tool to load Lunport; resource access and approvals are managed above.",
            ))
            .child(div().text_sm().child(if !status.enabled {
                "AI access is off. Turn it on when you’re ready to use connected tools.".to_owned()
            } else if !status.bridge_active {
                "The local AI service is unavailable.".to_owned()
            } else if status.last_client_at_ms.is_some() {
                "An AI tool has used Lunport since it started.".to_owned()
            } else {
                "Ready for a local AI tool to connect.".to_owned()
            }))
            .child(
                Button::new("ai-client-manual")
                    .label(if self.manual { "Hide manual setup" } else { "Manual setup & other agents" })
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.manual = !this.manual;
                        cx.notify();
                    })),
            );
        if self.manual {
            let (format, label) = FORMATS[self.format];
            let colors = crate::settings::palette(cx);
            section = section
                .child(div().text_sm().child(
                    "For agents that support local MCP (stdio) on this computer. No Lunport API key is needed. New server name: lunport.",
                ))
                .child(
                    div()
                        .flex()
                        .gap_2()
                        .child(Button::new("ai-client-format").label(format!("Format: {label}")).on_click(cx.listener(
                            |this, _, _, cx| {
                                this.format = (this.format + 1) % FORMATS.len();
                                cx.notify();
                            },
                        )))
                        .child(Button::new("ai-client-copy").label("Copy configuration").on_click(cx.listener(
                            move |this, _, _, cx| {
                                match ai::client_configuration(format) {
                                    Ok((_, text)) => {
                                        cx.write_to_clipboard(ClipboardItem::new_string(text));
                                        this.notice = Some("Configuration copied.".into());
                                    }
                                    Err(error) => this.error = Some(error),
                                }
                                cx.notify();
                            },
                        ))),
                );
            if let Ok((_, text)) = ai::client_configuration(format) {
                section = section.child(
                    div()
                        .p_2()
                        .border_1()
                        .border_color(rgb(colors.border))
                        .font_family("monospace")
                        .text_sm()
                        .children(text.lines().map(|line| div().child(line.to_owned()))),
                );
            }
            section = section.child(div().text_sm().child(format!("Command: {} --mcp", shown(&setup.executable))));
            if let Some(path) = chosen.and_then(|row| row.config_path.as_ref()) {
                section = section.child(div().text_sm().child(format!("Settings file: {}", shown(path))));
            }
        }
        section
    }
}

impl Render for AiAccess {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if !self.polling {
            self.polling = true;
            cx.spawn(async move |view, cx| {
                loop {
                    cx.background_executor().timer(REFRESH).await;
                    let Some(window) = cx.update(|cx| cx.global::<Settings>().window).ok().flatten() else {
                        break;
                    };
                    if window
                        .update(cx, |_, window, cx| view.update(cx, |this, cx| this.reload(window, cx)))
                        .is_err()
                    {
                        break;
                    }
                }
            })
            .detach();
        }
        let colors = crate::settings::palette(cx);
        let mut page = div().flex().flex_col().gap_3().child("AI access");
        if let Some(error) = &self.error {
            page = page.child(div().text_color(rgb(colors.error)).child(shown(error)));
        }
        if let Some(notice) = &self.notice {
            page = page.child(div().text_sm().child(notice.clone()));
        }
        let Some(status) = self.status.clone() else {
            return page.child("AI access status is unavailable.");
        };
        let enabled = status.enabled;
        page = page
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .child("Enable AI access")
                            .child(div().text_sm().child(
                                "Controls local MCP requests on this device. Turning it off cancels pending requests and keeps your saved rules.",
                            )),
                    )
                    .child(Button::new("ai-enabled").label(if enabled { "● On" } else { "Off" }).on_click(
                        cx.listener(move |this, _, window, cx| {
                            this.change(move |core| core.set_ai_enabled(!enabled), window, cx);
                        }),
                    )),
            )
            .when(enabled && !status.bridge_active, |page| {
                page.child(
                    div()
                        .text_color(rgb(colors.error))
                        .child("The local AI service is unavailable. Restart Lunport to connect tools."),
                )
            })
            .child(self.resources(cx))
            .child(self.approvals(&status, cx))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child("File transfers")
                    .child(div().text_sm().child(
                        "The largest single file you or an AI client can upload or download through Lunport SCP on this device: 1–10,240 MiB. Changing the limit cancels active AI transfers.",
                    ))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(div().w_24().child(Input::new(&self.limit)))
                            .child("MiB")
                            .child(Button::new("ai-limit-save").label("Save limit").on_click(cx.listener(
                                |this, _, window, cx| this.save_limit(window, cx),
                            ))),
                    ),
            )
            .child(self.clients(&status, cx));
        if let Some(error) = &status.audit_error {
            page = page.child(div().text_color(rgb(colors.error)).child(format!(
                "Audit persistence error: {}. Completed commands are not retried.",
                shown(error)
            )));
        }
        page
    }
}
