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
    /// The accounts the sign-in listed, for the name of the one that is chosen.
    accounts: Vec<aws::Account>,
    role: Option<Entity<SelectState<Vec<String>>>>,
}

enum Step {
    SignIn,
    Roles(String),
    Save(aws::Account, String),
}

enum Response {
    Accounts(Vec<aws::Account>),
    Roles(Vec<String>),
    /// The profile that was saved, and the profiles this computer has now.
    Saved(ProfileSummary, Result<Vec<ProfileSummary>, String>),
}

/// The profile an enrollment saved, as the list of profiles will describe it once it is read again.
fn saved(name: String, account: &aws::Account, role: &str) -> ProfileSummary {
    let label = account.name.trim();
    ProfileSummary {
        name,
        kind: ProfileKind::Sso,
        enrolled: true,
        account_id: Some(account.account_id.clone()),
        account_name: (!label.is_empty()).then(|| label.to_owned()),
        role: Some(role.to_owned()),
    }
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
                let name = aws::save_sso_profile(url, region, &account.account_id, &account.name, &role)?;
                Ok(Response::Saved(saved(name, &account, &role), aws::profile_summaries()))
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
            Self::Save(account, role) => {
                let name = format!("SSO {}/{role} (0123456789ab)", account.account_id);
                let profile = saved(name, &account, &role);
                let mut profiles = AwsPage::preview_profiles();
                profiles.push(profile.clone());
                Response::Saved(profile, Ok(profiles))
            }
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
        let chosen = accounts.read(cx).selected_value()?;
        let account = self.accounts.iter().find(|account| account.account_id == *chosen)?.clone();
        match &self.role {
            None => Some(Step::Roles(account.account_id)),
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
                        .on_click(cx.listener(|page, _, window, cx| {
                            page.stop_step();
                            page.enrollment = None;
                            // A resource tab the form was opened over reads what it lost when the sign-in began.
                            page.read(false, window, cx);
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
    /// Ends the step of an enrollment that is under way, and with it the wait for a sign-in in the browser.
    fn stop_step(&mut self) {
        self.pending = None;
        self.signing_in = None;
        self.error = None;
    }

    pub(super) fn open_sso(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.pending.is_some() || self.checking.is_some() {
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
        self.enrolled = None;
        self.enrollment = Some(Form {
            start_url,
            region,
            account: None,
            accounts: Vec::new(),
            role: None,
        });
        cx.notify();
    }

    fn reset_sso(&mut self) {
        if let Some(form) = &mut self.enrollment {
            form.account = None;
            form.accounts.clear();
            form.role = None;
            self.stop_step();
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
            self.forget();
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
                form.accounts = accounts.clone();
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
                            page.stop_step();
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
                    page.stop_step();
                    cx.notify();
                })
                .detach();
                form.role = Some(role);
            }
            Ok(Response::Saved(profile, profiles)) => {
                self.enrollment = None;
                self.forget();
                // A failed refresh must not hide a successful save or select another account.
                let mut profiles = profiles.unwrap_or_else(|error| {
                    self.error = Some(error);
                    self.profiles.clone()
                });
                let name = profile.name.clone();
                if !profiles.iter().any(|known| known.name == name) {
                    profiles.push(profile);
                }
                self.set_profiles(profiles, Some(&name), window, cx);
                // The list of profiles says what the new one is for, on its own row.
                self.tab = Tab::Profiles;
                self.enrolled = Some(name);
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
        page.tab = Tab::Profiles;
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
        assert!(page.ec2.is_some() && !page.checks.is_empty());
        // A sign-in may replace the session other profiles share, so what AWS said before it is forgotten.
        page.advance_sso(window, cx);
        assert!(page.ec2.is_none() && page.rds.is_none() && page.checks.is_empty());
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
        assert!(page.ec2.is_none() && page.checks.is_empty());
        let saved = "SSO 210987654321/ops (0123456789ab)";
        let query = page.query(cx);
        assert_eq!(query.profile, saved);
        assert_eq!(query.region, "ap-northeast-1");
        assert_eq!(page.enrolled.as_deref(), Some(saved));
        assert!(page.tab == Tab::Profiles);
        // The account's name came with the sign-in, and the profile is chosen by it from now on.
        assert_eq!(page.profile_words(saved), "ops · Acme");
        assert_eq!(page.account_of(saved), Some("210987654321"));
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
