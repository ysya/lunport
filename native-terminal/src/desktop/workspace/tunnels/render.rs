//! The Tunnels page as the web interface lays it out: its header, the search over its table of rules, and the editor in a dialog.
use crate::i18n::{message, tr};
use super::*;
use crate::ui;
use gpui::{AnyElement, ElementId, FontWeight, SharedString, div, rems};
use gpui_component::{
    ActiveTheme, Disableable,
    button::ButtonVariants,
    menu::{DropdownMenu, PopupMenu, PopupMenuItem},
    input::InputEvent,
};

/// The share of the table's width each column takes: the tunnel, its route, its state, its actions.
const TUNNEL: f32 = 0.3;
const ROUTE: f32 = 0.34;
const STATE: f32 = 0.16;

impl TunnelDocument {
    fn row(
        &self,
        index: usize,
        last: bool,
        row: &TunnelRow,
        catalog: &TunnelCatalog,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let theme = cx.theme();
        let (muted, primary, success, danger, warning) = (
            theme.muted_foreground,
            theme.primary,
            theme.success,
            theme.danger,
            theme.warning,
        );
        let view = &row.view;
        let rule = &view.rule;
        let forward = &rule.forward;
        let phase = &view.live.phase;
        let active = matches!(
            phase,
            TunnelPhase::Running | TunnelPhase::Stopping | TunnelPhase::Connecting
        );
        let changing = matches!(phase, TunnelPhase::Connecting | TunnelPhase::Stopping);
        let host = catalog.hosts.iter().find(|host| host.0 == rule.host_id);
        let port = if active && view.live.forwarding.port != 0 {
            view.live.forwarding.port
        } else {
            forward.port
        };
        let route = format!(
            "{} → {}",
            endpoint(&forward.bind_address, port),
            if forward.kind == ForwardKind::Dynamic {
                "SOCKS5".to_owned()
            } else {
                endpoint(&forward.target_host, forward.target_port)
            }
        );
        let kind = match forward.kind {
            ForwardKind::Local => tr("Local"),
            ForwardKind::Remote => tr("Remote"),
            ForwardKind::Dynamic => "SOCKS5",
        };
        let warning_text: Option<SharedString> = if view.removed {
            Some(tr("Deleted on another device. Stop this running tunnel to remove it here.").into())
        } else if view.changed {
            Some(tr("The rule changed on another device. Stop and start again to apply it.").into())
        } else {
            view.live.forwarding.error.clone().map(Into::into)
        };
        let locked = self.busy || view.blocked || !catalog.editable;
        let id = |name: &'static str| ElementId::NamedInteger(name.into(), index as u64);
        // The rule's name opens its editor while the tunnel is not running.
        let label = rule.name.clone();
        let name = div()
            .id(id("tunnel-name"))
            .truncate()
            .font_weight(FontWeight::MEDIUM)
            .group(ui::HOVER)
            .child(ui::hover_tint((!active && !locked).then_some(primary), move || label.clone()))
            .when(!active && !locked, |name| {
                let rule = rule.clone();
                name.cursor_pointer()
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.edit(Some(rule.clone()), window, cx)
                    }))
            });
        let mut tunnel = ui::cell().w(gpui::relative(TUNNEL)).child(name).child(ui::detail(
            format!("{kind} · {}", host.map_or(tr("Host unavailable"), |host| host.1.as_str())),
            cx,
        ));
        if active && view.live.started_by.is_some() {
            tunnel = tunnel.child(
                div()
                    .mt(rems(0.25))
                    .flex()
                    .items_center()
                    .gap(rems(0.25))
                    .text_size(rems(0.75))
                    .text_color(muted)
                    .child(ui::icon("bot").size(rems(0.75)).text_color(muted))
                    .child(tr("Started by an AI client")),
            );
        }
        let route = ui::cell()
            .w(gpui::relative(ROUTE))
            .child(
                div()
                    .truncate()
                    .font_family(ui::mono(cx))
                    .text_size(rems(0.75))
                    .child(route),
            )
            .child(ui::detail(
                if view.removed {
                    tr("Removed elsewhere")
                } else if view.synced {
                    tr("Synced rule")
                } else {
                    tr("On this computer")
                },
                cx,
            ));
        let mut label = div().flex().items_center().gap(rems(0.375));
        label = if changing {
            label.child(ui::icon("loader-circle").size(rems(0.75)))
        } else {
            label.child(ui::dot(match phase {
                TunnelPhase::Running => success,
                TunnelPhase::Error => danger,
                _ => ui::mix(muted, gpui::transparent_black(), 0.5),
            }))
        };
        label = label.child(match phase {
            TunnelPhase::Running => tr("Running"),
            TunnelPhase::Connecting => tr("Connecting"),
            TunnelPhase::Stopping => tr("Stopping"),
            TunnelPhase::Stopped => tr("Stopped"),
            TunnelPhase::Error => tr("Failed"),
        });
        if warning_text.is_some() {
            label = label.child(ui::icon("circle-alert").size(rems(0.75)).text_color(warning));
        }
        let connections = view.live.forwarding.connections;
        let state = ui::cell().w(gpui::relative(STATE)).child(label).child(ui::detail(
            if view.removed {
                tr("Stop to remove here").to_owned()
            } else if view.changed {
                tr("Restart to apply changes").to_owned()
            } else if matches!(phase, TunnelPhase::Running) {
                message(if connections == 1 { "{0} active connection" } else { "{0} active connections" }, &[&connections])
            } else if view.blocked {
                tr("Sync review needed").to_owned()
            } else {
                "\u{a0}".to_owned()
            },
            cx,
        ));
        let toggle = if active {
            let current = row.clone();
            ui::small_button(
                id("tunnel-stop"),
                Some("square"),
                if matches!(phase, TunnelPhase::Connecting) { tr("Cancel") } else { tr("Stop") },
            )
            .outline()
            .disabled(self.busy || matches!(phase, TunnelPhase::Stopping))
            .on_click(cx.listener(move |this, _, _, cx| this.run(Change::Stop(current.clone()), cx)))
        } else {
            let start = rule.clone();
            ui::small_button(
                id("tunnel-start"),
                Some("play"),
                if matches!(phase, TunnelPhase::Error) { tr("Retry") } else { tr("Start") },
            )
            .disabled(locked || host.is_none())
            .on_click(cx.listener(move |this, _, _, cx| this.run(Change::Start(start.clone()), cx)))
        };
        let menu_view = cx.weak_entity();
        let rule = rule.clone();
        let actions = ui::cell()
            .flex_1()
            .px(rems(0.75))
            .flex()
            .items_center()
            .justify_end()
            .gap(rems(0.25))
            .child(toggle)
            .child(
                ui::icon_button(id("tunnel-actions"), "ellipsis", super::rule_action_tip(active, tr("Tunnel actions")))
                    .disabled(active || locked)
                    .dropdown_menu_with_anchor(gpui::Corner::TopRight, move |menu: PopupMenu, _, cx| {
                        let (edit_view, delete_view) = (menu_view.clone(), menu_view.clone());
                        let (edit, delete) = (rule.clone(), rule.clone());
                        menu.item(PopupMenuItem::new(tr("Edit tunnel…")).icon(ui::icon("pencil"))
                            .on_click(move |_, window, cx| {
                                let _ = edit_view.update(cx, |this, cx| this.edit(Some(edit.clone()), window, cx));
                            }))
                            .separator()
                            .item(ui::danger_item(tr("Delete tunnel…"), Some("trash-2"), false, cx)
                                .on_click(move |_, window, cx| {
                                    let _ = delete_view.update(cx, |this, cx| this.confirm_delete(delete.clone(), window, cx));
                                }))
                    }),
            );
        let line = ui::table_row(id("tunnel"), true, cx)
            .child(tunnel)
            .child(route)
            .child(state)
            .child(actions);
        // What the tunnel's host asks before it connects is answered under its row.
        let prompt = row
            .prompt
            .as_ref()
            .and_then(|prompt| self.approvals.get(prompt_id(prompt)))
            .map(|view| div().px(rems(1.)).pb(rems(0.75)).child(view.clone()));
        let warning_line = warning_text.map(|text| {
            div()
                .px(rems(1.))
                .pb(rems(0.75))
                .text_size(rems(0.75))
                .text_color(warning)
                .child(text)
        });
        div()
            .flex()
            .flex_col()
            .when(!last, |row| row.border_b_1().border_color(cx.theme().border))
            .child(line)
            .children(warning_line)
            .children(prompt)
            .into_any_element()
    }

    /// The editor, in a dialog over the window.
    fn editor(&self, form: &Form, window: &Window, cx: &mut Context<Self>) -> impl IntoElement {
        let view = cx.weak_entity();
        let saving = self.busy;
        let editable = self.catalog.as_ref().is_some_and(|catalog| catalog.editable);
        let mut body = ui::dialog_body("tunnel-editor");
        if let Some(error) = &self.error {
            body = body.child(
                div()
                    .text_size(rems(0.875))
                    .text_color(cx.theme().danger)
                    .child(error.clone()),
            );
        }
        let body = body.children(form.render(saving, cx));
        let footer = ui::dialog_footer(
            div()
                .child(
                    ui::button("cancel-tunnel", None, tr("Cancel"))
                        .outline()
                        .disabled(saving)
                        .on_click(cx.listener(|this, _, window, cx| this.close_editor(window, cx))),
                )
                .child(
                    ui::button("save-tunnel", None, if saving { tr("Saving…") } else { tr("Save tunnel") })
                        .primary()
                        .tooltip(tr(crate::connections::SAVE_TOOLTIP))
                        .disabled(saving || !editable)
                        .on_click(cx.listener(|this, _, _, cx| this.submit(cx))),
                ),
            cx,
        );
        ui::layer(
            "tunnel-layer",
            window,
            move |window, cx| {
                let _ = view.update(cx, |this, cx| this.close_editor(window, cx));
            },
            ui::dialog(
                "tunnel-dialog",
                36.,
                [
                    ui::dialog_header(
                        if form.original.is_some() { tr("Edit tunnel") } else { tr("New tunnel") },
                        Some(tr("Save the rule, then start it on this computer when needed.").into()),
                        cx,
                    )
                    .into_any_element(),
                    body.into_any_element(),
                    footer.into_any_element(),
                ],
                cx,
            )
            .key_context("LibraryEditor")
            .on_action(cx.listener(move |this, _: &crate::connections::SaveEditor, _, cx| {
                if editable && !this.busy { this.submit(cx); }
            }))
            .on_action(cx.listener(|this, _: &crate::connections::DismissEditor, window, cx| {
                this.close_editor(window, cx);
            })),
        )
    }
}

impl Render for TunnelDocument {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if self.search.is_none() {
            let search =
                cx.new(|cx| crate::i18n::input("Search tunnels or hosts…", window, cx));
            cx.subscribe(&search, |_, _, event: &InputEvent, cx| {
                if matches!(event, InputEvent::Change) {
                    cx.notify();
                }
            })
            .detach();
            self.search = Some(search);
        }
        let search = self.search.clone().expect("the search field was made above");
        let query = search.read(cx).value().trim().to_lowercase();
        let muted = cx.theme().muted_foreground;
        let catalog = self.catalog.as_ref();
        let create = ui::button("new-tunnel", Some("plus"), tr("New tunnel"))
            .primary()
            .disabled(self.busy || !catalog.is_some_and(|c| c.editable && !c.hosts.is_empty()))
            .on_click(cx.listener(|this, _, window, cx| this.edit(None, window, cx)));
        let mut page = ui::page("tunnels-panel")
            .child(ui::page_header(
                tr("Tunnels"),
                catalog.map(|catalog| catalog.rows.len()),
                Some(tr("Forward ports through your saved SSH hosts.").into()),
                Some(div().child(create)),
                cx,
            ))
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(rems(0.75))
                    .child(div().flex_1().min_w(rems(12.)).child(ui::search_field(&search, cx)))
                    .child(div().text_size(rems(0.75)).text_color(muted).child(
                        if self.connected {
                            tr("Rules sync · Start separately on each device")
                        } else {
                            tr("Rules sync when you connect an account")
                        },
                    )),
            );
        // An error of the editor is shown in the editor.
        let errors = self
            .load_error
            .iter()
            .chain(self.error.iter().filter(|_| self.form.is_none()));
        for error in errors {
            page = page.child(ui::alert(error.clone(), None, cx));
        }
        match catalog {
            None if self.load_error.is_none() => {
                page = page.child(
                    div()
                        .py(rems(3.))
                        .text_center()
                        .text_size(rems(0.875))
                        .text_color(muted)
                        .child(tr("Loading tunnels…")),
                );
            }
            None => {}
            Some(catalog) if catalog.rows.is_empty() => {
                let mut empty = ui::placeholder(
                    "arrow-left-right",
                    tr("Your private services, within reach"),
                    tr("Create a local, remote or SOCKS5 tunnel. It can keep running when you close a terminal tab."),
                    cx,
                );
                if catalog.hosts.is_empty() {
                    empty = empty.child(
                        div()
                            .text_size(rems(0.875))
                            .text_color(muted)
                            .child(tr("Add an SSH host first to create a tunnel.")),
                    );
                }
                page = page.child(empty);
            }
            Some(catalog) => {
                let shown: Vec<_> = catalog
                    .rows
                    .iter()
                    .enumerate()
                    .filter(|(_, row)| {
                        let rule = &row.view.rule;
                        let host = catalog
                            .hosts
                            .iter()
                            .find(|host| host.0 == rule.host_id)
                            .map_or("", |host| host.1.as_str());
                        format!(
                            "{} {host} {} {}",
                            rule.name, rule.forward.bind_address, rule.forward.target_host
                        )
                        .to_lowercase()
                        .contains(&query)
                    })
                    .collect();
                let head = ui::table_head(cx)
                    .child(ui::cell().w(gpui::relative(TUNNEL)).child(tr("Tunnel")))
                    .child(ui::cell().w(gpui::relative(ROUTE)).child(tr("Route")))
                    .child(ui::cell().w(gpui::relative(STATE)).child(tr("Status")))
                    .child(ui::cell().flex_1());
                let mut table = ui::table(cx).child(head);
                if shown.is_empty() {
                    table = table.child(
                        div()
                            .p(rems(2.))
                            .text_center()
                            .text_size(rems(0.875))
                            .text_color(muted)
                            .child(tr("No tunnels match this search.")),
                    );
                }
                let count = shown.len();
                for (position, (index, row)) in shown.into_iter().enumerate() {
                    table = table.child(self.row(index, position + 1 == count, row, catalog, cx));
                }
                page = page.child(table);
            }
        }
        let editor = self
            .form
            .as_ref()
            .map(|form| self.editor(form, window, cx).into_any_element());
        div().size_full().child(page).children(editor)
    }
}
