use super::*;
fn action(
    id: impl Into<SharedString>,
    label: impl Into<SharedString>,
    disabled: bool,
    cx: &mut Context<CloudDocument>,
    clicked: impl Fn(&mut CloudDocument, &mut Window, &mut Context<CloudDocument>) + 'static,
) -> Button {
    Button::new(id.into())
        .label(label.into())
        .disabled(disabled)
        .on_click(cx.listener(move |v, _, w, cx| clicked(v, w, cx)))
}
fn actions() -> gpui::Div {
    div().flex().flex_wrap().gap_2()
}
fn column() -> gpui::Div {
    div().flex().flex_col().gap_2()
}
impl CloudDocument {
    fn account_rows(&self, cx: &mut Context<Self>) -> gpui::Div {
        let mut body = column();
        let Some(data) = &self.accounts else {
            return body;
        };
        let busy = self.busy() || data.cli.is_none();
        body = body
            .child(
                data.cli
                    .as_ref()
                    .map(|p| format!("Google Cloud CLI · {p}"))
                    .unwrap_or_else(|| "Google Cloud CLI not found.".into()),
            )
            .child(action(
                "cloud-account-add",
                "Add account",
                busy,
                cx,
                |v, w, cx| v.account_action(AccountAction::Add, w, cx),
            ));
        if data.accounts.accounts.is_empty() {
            body = body.child("No saved gcloud accounts.");
        }
        for (index, row) in data.accounts.accounts.iter().enumerate() {
            let who = &row.account;
            let active = data.accounts.active.as_ref() == Some(who);
            let route_count = self.library.as_ref().map_or(0, |lib| {
                lib.hosts
                    .iter()
                    .filter(|h| {
                        h.route.as_ref().is_some_and(|r| {
                            let TransportKind::GcpIap { account, .. } = &r.kind;
                            account.as_ref().or(data.accounts.active.as_ref()) == Some(who)
                        })
                    })
                    .count()
            });
            let mut buttons = actions();
            for (key, label, intent) in [
                (
                    "login",
                    "Sign in again",
                    AccountAction::SignIn {
                        account: who.clone(),
                    },
                ),
                (
                    "active",
                    "Make active",
                    AccountAction::Activate {
                        account: who.clone(),
                    },
                ),
                (
                    "remove",
                    "Revoke",
                    AccountAction::Remove {
                        account: who.clone(),
                    },
                ),
            ] {
                buttons = buttons.child(action(
                    format!("cloud-{key}-{index}"),
                    label,
                    busy || (key == "active" && active),
                    cx,
                    move |v, w, cx| v.account_action(intent.clone(), w, cx),
                ));
            }
            body = body.child(
                column()
                    .child(format!(
                        "{who}{} · {} · {} IAP routes",
                        if active { " (active)" } else { "" },
                        row.state.replace('_', " "),
                        route_count
                    ))
                    .children(row.message.clone())
                    .child(buttons),
            );
        }
        body
    }
    fn host_rows(&self, cx: &mut Context<Self>) -> gpui::Div {
        let mut body = column();
        let Some(lib) = &self.library else {
            return body;
        };
        let busy = self.busy();
        let locked = busy || !lib.writable;
        body = body.child(action(
            "cloud-new-iap",
            "Create IAP host",
            locked,
            cx,
            |v, w, cx| {
                v.note = None;
                v.form = Some(Form::Route(RouteForm::new(None, w, cx)));
                cx.notify();
            },
        ));
        let find = form::text(&self.search, cx).to_lowercase();
        for (i, host) in lib.hosts.iter().enumerate() {
            let target = host.route.as_ref().map(|route| {
                let TransportKind::GcpIap {
                    project,
                    zone,
                    instance,
                    account,
                    ..
                } = &route.kind;
                format!(
                    "{project} / {zone} / {instance} · {}",
                    account.as_deref().unwrap_or("Active gcloud account")
                )
            });
            let caption = format!(
                "{} · {}",
                host.host.draft.alias,
                target.as_deref().unwrap_or("SSH address")
            );
            if !caption.to_lowercase().contains(&find) {
                continue;
            }
            let original = host.clone();
            let mut buttons = actions().child(action(
                format!("iap-edit-{i}"),
                if target.is_some() {
                    "Edit IAP route"
                } else {
                    "Add IAP route"
                },
                locked,
                cx,
                move |v, w, cx| {
                    v.note = None;
                    v.form = Some(Form::Route(RouteForm::new(Some(original.clone()), w, cx)));
                    cx.notify();
                },
            ));
            if target.is_some() {
                let checked = host.clone();
                let removed = host.clone();
                buttons = buttons
                    .child(action(
                        format!("iap-check-{i}"),
                        "Check IAP connection",
                        busy,
                        cx,
                        move |v, w, cx| {
                            let host = checked.clone();
                            v.run(false, w, cx, move |core, runtime, _, _| {
                                core.check_cloud_route(runtime, &host).map(Outcome::Message)
                            });
                        },
                    ))
                    .child(action(
                        format!("iap-remove-{i}"),
                        "Remove route",
                        locked,
                        cx,
                        move |v, w, cx| {
                            let host = removed.clone();
                            let detail = format!(
                                "{} will use its saved SSH address {}.",
                                host.host.draft.alias, host.host.draft.hostname
                            );
                            v.confirm(
                                "Remove the IAP route?",
                                &detail,
                                "Remove route",
                                w,
                                cx,
                                move |v, w, cx| {
                                    v.run(false, w, cx, move |core, _, _, _| {
                                        core.save_cloud_host(
                                            Some(&host),
                                            host.host.draft.clone(),
                                            None,
                                        )?;
                                        Ok(Outcome::Changed("IAP route removed.".into()))
                                    })
                                },
                            );
                        },
                    ));
            }
            body = body.child(
                column()
                    .child(caption)
                    .children(host.route_storage)
                    .child(buttons),
            );
        }
        body
    }
    fn pam_rows(&self, cx: &mut Context<Self>) -> gpui::Div {
        let mut body = column();
        let busy = self.busy();
        if let Some(lib) = &self.library {
            let locked = busy || !lib.writable;
            body = body.child(action(
                "cloud-scope-add",
                "Add search scope",
                locked,
                cx,
                |v, w, cx| {
                    v.form = Some(Form::scope(w, cx));
                    v.note = None;
                    cx.notify();
                },
            ));
            for (i, scope) in lib.scopes.iter().enumerate() {
                let scope = scope.clone();
                let caption = format!(
                    "{} / {} · {}",
                    scope.parent,
                    scope.location,
                    scope.account.as_deref().unwrap_or("Active gcloud account")
                );
                body = body.child(actions().child(caption.clone()).child(action(
                    format!("cloud-scope-remove-{i}"),
                    "Remove",
                    locked,
                    cx,
                    move |v, w, cx| {
                        let scope = scope.clone();
                        v.confirm(
                            "Remove this PAM search scope?",
                            &caption,
                            "Remove",
                            w,
                            cx,
                            move |v, w, cx| {
                                v.run(false, w, cx, move |core, _, _, _| {
                                    core.remove_cloud_scope(&scope)?;
                                    Ok(Outcome::Changed("Search scope removed.".into()))
                                })
                            },
                        );
                    },
                )));
            }
        }
        let Some(access) = &self.access else {
            return body;
        };
        for scope in &access.overview.scopes {
            if scope.from_routes {
                body = body.child(format!(
                    "Host route scope · {} / {} · {}",
                    scope.parent,
                    scope.location,
                    scope.account.as_deref().unwrap_or("Active gcloud account")
                ));
            }
            if let Some(message) = &scope.message {
                body = body.child(format!("{} · {message}", scope.parent));
            }
        }
        let query = form::text(&self.search, cx).to_lowercase();
        let mut any = false;
        for (i, row) in access.overview.entitlements.iter().enumerate() {
            let who = row.account.as_deref().unwrap_or("Active gcloud account");
            let caption = format!("{} · {who} · {}", row.name, row.state.replace('_', " "));
            if !caption.to_lowercase().contains(&query) {
                continue;
            }
            any = true;
            let chosen = row.clone();
            let mut item = column().child(caption);
            if row.needs_approval {
                item = item.child("Requires a Google PAM approver.");
            }
            for role in &row.roles {
                item = item.child(format!("{} · {}", role.role, role.resource));
            }
            if let Some(max) = row.max_duration_secs {
                item = item.child(format!("Maximum duration: {} minutes", max / 60));
            }
            item = item.children(row.message.clone()).child(action(
                format!("pam-ask-{i}"),
                "Request grant",
                busy || row.account.is_none()
                    || matches!(
                        row.state.as_str(),
                        "active" | "approval_awaited" | "activating"
                    ),
                cx,
                move |v, w, cx| {
                    v.form = Some(Form::grant(chosen.clone(), w, cx));
                    v.note = None;
                    cx.notify();
                },
            ));
            body = body.child(item);
        }
        if !any {
            body = body.child("No matching PAM entitlements.");
        }
        body
    }
    fn account_choices(&self, field: &Entity<InputState>, cx: &mut Context<Self>) -> gpui::Div {
        let mut bar = actions();
        let Some(accounts) = self.accounts.as_ref() else {
            return bar;
        };
        let selected = form::text(field, cx);
        for (i, value) in std::iter::once("")
            .chain(
                accounts
                    .accounts
                    .accounts
                    .iter()
                    .map(|row| row.account.as_str()),
            )
            .enumerate()
        {
            let field = field.clone();
            let who = value.to_owned();
            bar = bar.child(action(
                format!("choose-cloud-account-{i}"),
                if value.is_empty() {
                    "Active account".to_owned()
                } else {
                    who.clone()
                },
                self.busy() || value == selected,
                cx,
                move |_, w, cx| field.update(cx, |input, cx| input.set_value(who.clone(), w, cx)),
            ));
        }
        bar
    }
    fn render_form(&self, f: &Form, cx: &mut Context<Self>) -> gpui::Div {
        let busy = self.busy();
        let (form, label) = match f {
            Form::Route(f) => (
                f.render(busy)
                    .child(self.account_choices(&f.account, cx))
                    .child(
                        actions()
                            .child(action(
                                "os-login-username",
                                "Use OS Login username",
                                busy || f.original.as_ref().is_some_and(|r| r.host.inherits_user),
                                cx,
                                |v, w, cx| v.route_tools(true, w, cx),
                            ))
                            .child(action(
                                "pam-suggest",
                                "Find entitlement IDs",
                                busy,
                                cx,
                                |v, w, cx| v.route_tools(false, w, cx),
                            )),
                    ),
                "Save IAP host",
            ),
            Form::Scope {
                parent,
                location,
                account,
            } => (
                column()
                    .child(form::field(
                        "Resource parent (projects/ID, folders/NUMBER or organizations/NUMBER)",
                        parent,
                        busy,
                    ))
                    .child(form::field("PAM location", location, busy))
                    .child(form::field(
                        "Google account (empty for active account)",
                        account,
                        busy,
                    ))
                    .child(self.account_choices(account, cx)),
                "Save search scope",
            ),
            Form::Grant {
                row,
                reason,
                duration,
            } => (
                column()
                    .child(row.name.clone())
                    .child(
                        row.account
                            .clone()
                            .unwrap_or_else(|| "Active gcloud account".into()),
                    )
                    .child(form::field("Justification", reason, busy))
                    .child(form::field("Duration in minutes", duration, busy)),
                "Review request",
            ),
        };
        form.child(
            actions()
                .child(action("cloud-save", label, busy, cx, |v, w, cx| {
                    v.submit(w, cx)
                }))
                .child(action(
                    "cloud-cancel-editor",
                    "Cancel",
                    busy,
                    cx,
                    |v, _, cx| {
                        v.form = None;
                        v.note = None;
                        cx.notify();
                    },
                )),
        )
    }
}
impl Render for CloudDocument {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let busy = self.busy();
        let mut body = column()
            .max_w(px(900.))
            .child(div().text_lg().child("Google Cloud"));
        let mut tabs = actions();
        for (page, id, title) in [
            (Page::Accounts, "accounts", "Accounts"),
            (Page::Hosts, "hosts", "IAP hosts"),
            (Page::Pam, "pam", "PAM access"),
        ] {
            tabs = tabs.child(action(
                id,
                title,
                busy || self.page == page || self.form.is_some(),
                cx,
                move |v, w, cx| {
                    v.page = page;
                    v.search.update(cx, |i, cx| i.set_value("", w, cx));
                    v.load(false, w, cx);
                },
            ));
        }
        body = body.child(tabs);
        if let Some(f) = &self.form {
            body = body.child(self.render_form(f, cx));
        } else {
            body = body.child(action(
                "cloud-refresh",
                if self.page == Page::Accounts {
                    "Check again"
                } else {
                    "Refresh"
                },
                busy,
                cx,
                |v, w, cx| v.load(true, w, cx),
            ));
            if self.page != Page::Accounts {
                body = body.child("Search").child(Input::new(&self.search));
            }
            body = body.child(match self.page {
                Page::Accounts => self.account_rows(cx),
                Page::Hosts => self.host_rows(cx),
                Page::Pam => self.pam_rows(cx),
            });
        }
        if let Some(p) = &self.pending {
            body = body.child("Working…");
            if let Some(url) = p.url.lock().unwrap().clone() {
                body = body.child(action(
                    "gcloud-browser",
                    "Open Google sign-in page",
                    false,
                    cx,
                    move |_, _, cx| cx.open_url(&url),
                ));
            }
            if p.cancellable {
                body = body.child(action(
                    "gcloud-cancel",
                    "Cancel operation",
                    false,
                    cx,
                    |v, _, cx| {
                        if let Some(p) = &v.pending {
                            p.cancel.store(true, Ordering::Release);
                        }
                        cx.notify();
                    },
                ));
            }
        }
        if let Some(note) = &self.note {
            body = body.child(note.clone());
        }
        div()
            .id("cloud-panel")
            .size_full()
            .overflow_y_scroll()
            .p_4()
            .child(body)
    }
}
