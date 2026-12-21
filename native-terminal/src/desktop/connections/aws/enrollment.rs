//! IAM Identity Center enrollment uses the portal's region independently of the EC2 region.
use super::*;
use gpui_component::select::{SearchableVec, SelectItem};

#[derive(Clone)]
struct AccountChoice(aws::Account);

impl SelectItem for AccountChoice {
    type Value = String;

    fn title(&self) -> SharedString {
        let name = crate::ai_request::reveal(self.0.name.trim());
        if name.is_empty() {
            self.0.account_id.clone().into()
        } else {
            format!("{} · {name}", self.0.account_id).into()
        }
    }

    fn value(&self) -> &String {
        &self.0.account_id
    }
}

pub(super) struct Form {
    start_url: Entity<InputState>,
    region: Entity<InputState>,
    account: Option<Entity<SelectState<SearchableVec<AccountChoice>>>>,
    role: Option<Entity<SelectState<Vec<String>>>>,
}

enum Step {
    SignIn,
    Roles(String),
    Save(String, String),
}

enum Response {
    Accounts(Vec<aws::Account>),
    Roles(Vec<String>),
    Saved(String, Result<Vec<String>, String>),
}

impl Step {
    fn run(
        self,
        url: &str,
        region: &str,
        cancelled: oneshot::Receiver<()>,
    ) -> Result<Response, String> {
        match self {
            Self::SignIn => aws::sso_accounts(url, region, cancelled).map(Response::Accounts),
            Self::Roles(account) => aws::sso_roles(url, region, &account).map(Response::Roles),
            Self::Save(account, role) => {
                let profile = aws::save_sso_profile(url, region, &account, &role)?;
                Ok(Response::Saved(profile, aws::profiles()))
            }
        }
    }

    #[cfg(debug_assertions)]
    fn preview(self) -> Response {
        match self {
            Self::SignIn => Response::Accounts(vec![aws::Account {
                account_id: preview_draft().account_id,
                name: "Acme".into(),
            }]),
            Self::Roles(_) => Response::Roles(vec!["ops".into()]),
            Self::Save(_, _) => Response::Saved(
                "acme-ops".into(),
                Ok(vec!["default".into(), "ops".into(), "acme-ops".into()]),
            ),
        }
    }
}

impl Form {
    fn step(&self, cx: &App) -> Option<Step> {
        if self.start_url.read(cx).value().trim().is_empty()
            || self.region.read(cx).value().trim().is_empty()
        {
            return None;
        }
        let Some(accounts) = &self.account else {
            return Some(Step::SignIn);
        };
        let account = accounts.read(cx).selected_value()?.clone();
        match &self.role {
            None => Some(Step::Roles(account)),
            Some(roles) => Some(Step::Save(
                account,
                roles.read(cx).selected_value()?.clone(),
            )),
        }
    }

    pub(super) fn render(&self, busy: bool, cx: &mut Context<AwsPage>) -> Div {
        let label = if self.role.is_some() {
            tr("Save profile")
        } else if self.account.is_some() {
            tr("Load roles")
        } else {
            tr("Sign in")
        };
        let portal = ui::field_row()
            .child(ui::field(
                tr("SSO start URL"),
                ui::field_size(Input::new(&self.start_url)).disabled(busy),
            ))
            .child(ui::field(
                tr("SSO region"),
                ui::field_size(Input::new(&self.region)).disabled(busy),
            ));
        let mut form = div()
            .flex_none()
            .flex()
            .flex_col()
            .gap(rems(1.))
            .child(ui::hint(tr("Enter your AWS access portal URL and IAM Identity Center region. After browser sign-in, choose an account and role for this computer."), cx))
            .child(portal);
        if let Some(account) = &self.account {
            let mut choices = ui::field_row().child(ui::field(
                tr("AWS account"),
                ui::field_size(Select::new(account)).disabled(busy),
            ));
            if let Some(role) = &self.role {
                choices = choices.child(ui::field(
                    tr("Role"),
                    ui::field_size(Select::new(role)).disabled(busy),
                ));
            }
            form = form.child(choices);
        }
        let mut actions = row().child(
            ui::button("aws-sso-next", None, label)
                .primary()
                .disabled(busy || self.step(cx).is_none())
                .on_click(cx.listener(|page, _, window, cx| page.advance_sso(window, cx))),
        );
        if self.account.is_some() {
            actions = actions.child(
                ui::button("aws-sso-retry", None, tr("Sign in again"))
                    .outline()
                    .disabled(busy)
                    .on_click(cx.listener(|page, _, window, cx| {
                        page.reset_sso();
                        page.advance_sso(window, cx);
                    })),
            );
        }
        form.child(
            actions
                .child(
                    ui::button("aws-sso-cancel", None, tr("Cancel"))
                        .outline()
                        .disabled(busy && self.account.is_some())
                        .on_click(cx.listener(|page, _, _, cx| {
                            page.clear_probe();
                            page.enrollment = None;
                            page.error = None;
                            cx.notify();
                        })),
                )
                .when(busy, |line| {
                    line.child(ui::hint(
                        if self.account.is_none() {
                            tr("Finish signing in to AWS in your browser.")
                        } else {
                            tr("Loading…")
                        },
                        cx,
                    ))
                }),
        )
    }
}

impl AwsPage {
    pub(super) fn open_sso(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.pending.is_some() {
            return;
        }
        let start_url =
            cx.new(|cx| InputState::new(window, cx).placeholder("https://acme.awsapps.com/start"));
        let region = cx.new(|cx| InputState::new(window, cx).placeholder("us-east-1"));
        for input in [&start_url, &region] {
            cx.subscribe(input, |page, _, event: &InputEvent, cx| {
                if matches!(event, InputEvent::Change) {
                    page.reset_sso();
                    cx.notify();
                }
            })
            .detach();
        }
        start_url.update(cx, |input, cx| input.focus(window, cx));
        self.error = None;
        self.enrollment = Some(Form {
            start_url,
            region,
            account: None,
            role: None,
        });
        cx.notify();
    }

    fn reset_sso(&mut self) {
        if let Some(form) = &mut self.enrollment {
            form.account = None;
            form.role = None;
            self.clear_probe();
        }
    }

    fn advance_sso(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.pending.is_some() {
            return;
        }
        let Some(form) = &self.enrollment else { return };
        let Some(step) = form.step(cx) else { return };
        let url = form.start_url.read(cx).value().trim().to_owned();
        let region = form.region.read(cx).value().trim().to_owned();
        // Signing in can replace the token shared by existing profiles even
        // if account discovery fails or the user leaves without saving.
        if matches!(step, Step::SignIn) {
            self.clear_scope();
        }
        self.error = None;
        #[cfg(debug_assertions)]
        if SsmDraft::previewing() {
            self.receive_sso(Ok(step.preview()), window, cx);
            return;
        }
        let (stop, cancelled) = oneshot::channel();
        self.signing_in = matches!(step, Step::SignIn).then_some(stop);
        let work = cx
            .background_executor()
            .spawn(async move { step.run(&url, &region, cancelled) });
        self.pending = Some(cx.spawn_in(window, async move |view, cx| {
            let result = work.await;
            let _ = view.update_in(cx, |page, window, cx| {
                page.pending = None;
                page.signing_in = None;
                page.receive_sso(result, window, cx);
            });
        }));
        cx.notify();
    }

    fn receive_sso(
        &mut self,
        result: Result<Response, String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(form) = &mut self.enrollment else {
            return;
        };
        match result {
            Ok(Response::Accounts(accounts)) if accounts.is_empty() => {
                self.error = Some("No AWS accounts are assigned to you.".into());
            }
            Ok(Response::Roles(roles)) if roles.is_empty() => {
                self.error = Some("No roles are assigned to you in this AWS account.".into());
            }
            Ok(Response::Accounts(accounts)) => {
                let selected = (accounts.len() == 1).then(|| IndexPath::new(0));
                let options: Vec<_> = accounts.into_iter().map(AccountChoice).collect();
                let account = cx.new(|cx| {
                    SelectState::new(SearchableVec::new(options), selected, window, cx)
                        .searchable(true)
                });
                cx.subscribe(
                    &account,
                    |page, _, _: &SelectEvent<SearchableVec<AccountChoice>>, cx| {
                        if let Some(form) = &mut page.enrollment {
                            form.role = None;
                            page.clear_probe();
                            cx.notify();
                        }
                    },
                )
                .detach();
                form.account = Some(account);
                form.role = None;
            }
            Ok(Response::Roles(roles)) => {
                let selected = (roles.len() == 1).then(|| IndexPath::new(0));
                let role = cx.new(|cx| SelectState::new(roles, selected, window, cx));
                cx.subscribe(&role, |page, _, _: &SelectEvent<Vec<String>>, cx| {
                    page.clear_probe();
                    cx.notify();
                })
                .detach();
                form.role = Some(role);
            }
            Ok(Response::Saved(name, profiles)) => {
                self.enrollment = None;
                self.clear_scope();
                // A failed refresh must not hide a successful save or select another account.
                let mut profiles = profiles.unwrap_or_else(|error| {
                    self.error = Some(error);
                    Vec::new()
                });
                if !profiles.contains(&name) {
                    profiles.push(name.clone());
                }
                self.set_profiles(profiles, Some(&name), window, cx);
            }
            Err(error) => self.error = Some(error),
        }
        cx.notify();
    }
}

#[cfg(debug_assertions)]
pub(super) fn smoke(doc: &Entity<AwsPage>, launcher: AnyWindowHandle, cx: &mut gpui::AsyncApp) {
    // Give GPUI a chance to deliver field and selection events between actions.
    let mut frame = |action: fn(&mut AwsPage, &mut Window, &mut Context<AwsPage>)| {
        launcher
            .update(cx, |_, window, cx| {
                doc.update(cx, |page, cx| action(page, window, cx));
                window.draw(cx).clear();
            })
            .unwrap();
    };
    frame(|page, window, cx| {
        page.tab = Tab::Accounts;
        page.open_sso(window, cx);
        let form = page.enrollment.as_ref().unwrap();
        assert!(form.step(cx).is_none());
        form.start_url.update(cx, |input, cx| {
            input.set_value("https://acme.awsapps.com/start", window, cx)
        });
        form.region
            .update(cx, |input, cx| input.set_value("us-east-1", window, cx));
    });
    frame(|page, window, cx| {
        assert!(page.identity.is_some() && page.instances.is_some());
        page.advance_sso(window, cx);
        assert!(page.identity.is_none() && page.instances.is_none());
        assert!(matches!(
            page.enrollment.as_ref().unwrap().step(cx),
            Some(Step::Roles(_))
        ));
        page.receive_sso(Ok(Response::Roles(Vec::new())), window, cx);
        assert!(page.error.is_some());
        page.advance_sso(window, cx);
        assert!(matches!(
            page.enrollment.as_ref().unwrap().step(cx),
            Some(Step::Save(_, _))
        ));
    });
    frame(|page, window, cx| {
        let form = page.enrollment.as_ref().unwrap();
        form.region
            .update(cx, |input, cx| input.set_value("us-west-2", window, cx));
    });
    frame(|page, window, cx| {
        assert!(matches!(
            page.enrollment.as_ref().unwrap().step(cx),
            Some(Step::SignIn)
        ));
        let accounts = ["123456789012", "210987654321"]
            .into_iter()
            .map(|id| aws::Account {
                account_id: id.into(),
                name: "Acme".into(),
            })
            .collect();
        page.receive_sso(Ok(Response::Accounts(accounts)), window, cx);
        let form = page.enrollment.as_ref().unwrap();
        assert!(form.step(cx).is_none());
        form.account.as_ref().unwrap().update(cx, |select, cx| {
            select.set_selected_index(Some(IndexPath::new(0)), window, cx);
            cx.emit(SelectEvent::Confirm(select.selected_value().cloned()));
        });
    });
    frame(|page, window, cx| {
        page.advance_sso(window, cx);
        let form = page.enrollment.as_ref().unwrap();
        assert!(matches!(form.step(cx), Some(Step::Save(_, _))));
        form.account.as_ref().unwrap().update(cx, |select, cx| {
            select.set_selected_index(Some(IndexPath::new(1)), window, cx);
            cx.emit(SelectEvent::Confirm(select.selected_value().cloned()));
        });
    });
    frame(|page, window, cx| {
        assert!(
            matches!(page.enrollment.as_ref().unwrap().step(cx), Some(Step::Roles(id)) if id == "210987654321")
        );
        page.advance_sso(window, cx);
        page.advance_sso(window, cx);
        assert!(page.enrollment.is_none());
        assert!(page.identity.is_none() && page.instances.is_none());
        let draft = page.draft(None, cx);
        assert_eq!(draft.profile, "acme-ops");
        assert_eq!(draft.region, "ap-northeast-1");
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_selection_uses_the_id_even_with_repeated_or_misleading_names() {
        let choice = AccountChoice(aws::Account {
            account_id: "123456789012".into(),
            name: "Acme\u{202e}ops".into(),
        });
        assert_eq!(choice.value(), "123456789012");
        assert_eq!(choice.title().as_ref(), "123456789012 · Acme⟨U+202E⟩ops");
    }
}
