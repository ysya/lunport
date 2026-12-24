//! The profile is local to the device. Only the AWS target travels with a host.
use super::*;
use gpui_component::input::InputEvent;
use lunport_service::aws;

#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct SsmDraft {
    pub(crate) alias: String,
    pub(crate) profile: String,
    pub(crate) account_id: String,
    pub(crate) region: String,
    pub(crate) instance: String,
}

impl SsmDraft {
    pub(crate) fn previewing() -> bool {
        cfg!(debug_assertions)
            && std::env::args_os()
                .nth(1)
                .is_some_and(|flag| flag == "--preview" || flag == "--smoke")
    }

    pub(super) fn from_kind(kind: &TransportKind) -> Option<Self> {
        let TransportKind::AwsSsm {
            account_id,
            region,
            instance,
        } = kind
        else {
            return None;
        };
        Some(Self {
            account_id: account_id.clone(),
            region: region.clone(),
            instance: instance.clone(),
            ..Self::default()
        })
    }

    pub(crate) fn kind(&self) -> TransportKind {
        TransportKind::AwsSsm {
            account_id: self.account_id.clone(),
            region: self.region.clone(),
            instance: self.instance.clone(),
        }
    }

    pub(super) fn hostname(&self) -> String {
        aws::hostname(&self.account_id, &self.region, &self.instance)
    }

    fn check_account(&self, account: &str) -> Result<(), String> {
        if account != self.account_id {
            return Err(tr("This profile belongs to another AWS account.").into());
        }
        Ok(())
    }

    pub(super) fn verify(&self) -> Result<(), String> {
        if SsmDraft::previewing() {
            return Err(tr("AWS access is disabled in preview.").into());
        }
        aws::validate_target(&self.account_id, &self.region, &self.instance)?;
        let identity = aws::identity(&self.profile, &self.region)?;
        self.check_account(&identity.account_id)
    }

    pub(super) fn bind(&self) -> Result<(), String> {
        aws::bind(
            &self.account_id,
            &self.region,
            &self.instance,
            &self.profile,
        )
    }
}

enum Profile {
    Text(Entity<InputState>),
    List(Entity<SelectState<SearchableVec<String>>>),
}

impl Profile {
    fn value(&self, cx: &App) -> String {
        match self {
            Self::Text(input) => input.read(cx).value().trim().to_owned(),
            Self::List(list) => list.read(cx).selected_value().cloned().unwrap_or_default(),
        }
    }
}

// A missing local binding must never silently switch to another identity.
fn profile_index(profiles: &mut Vec<String>, bound: &str) -> Option<IndexPath> {
    if bound.is_empty() {
        return None;
    }
    let index = profiles
        .iter()
        .position(|name| name == bound)
        .unwrap_or_else(|| {
            profiles.push(bound.to_owned());
            profiles.len() - 1
        });
    Some(IndexPath::new(index))
}

/// What to say under a profile that is not chosen: to choose one when this computer has some, where to add one when it has
/// none, and nothing while they are still being looked for.
fn profile_hint(chosen: bool, listed: bool, looked: bool) -> Option<&'static str> {
    if chosen {
        None
    } else if listed {
        Some("Choose an AWS profile available on this computer.")
    } else {
        looked.then_some("No AWS profiles found on this computer. Add an SSO profile in AWS → Profiles.")
    }
}

/// Verifying a profile also fills an account that is still empty, which the button says while it would.
fn verify_label(account: &str) -> &'static str {
    if account.is_empty() {
        "Verify and fill account"
    } else {
        "Verify profile"
    }
}

pub(super) struct SsmFields {
    profile: Profile,
    /// Whether this computer's profiles were looked for and the answer arrived.
    looked: bool,
    initial_profile: String,
    region: Entity<InputState>,
    account_id: Entity<InputState>,
    instance: Entity<InputState>,
    _watch: Vec<gpui::Subscription>,
    checking: Option<gpui::Task<()>>,
    result: Option<Result<String, String>>,
    autofilled_account: Option<String>,
}

impl SsmFields {
    pub(super) fn new(
        draft: SsmDraft,
        window: &mut Window,
        cx: &mut Context<RecordsEditor>,
    ) -> Self {
        let profile = hinted(&draft.profile, "default", window, cx);
        let region = hinted(&draft.region, "us-east-1", window, cx);
        let account_id = hinted(&draft.account_id, "123456789012", window, cx);
        let instance = hinted(&draft.instance, "i-…", window, cx);
        let watch = [&profile, &region, &account_id, &instance]
            .into_iter()
            .map(|input| {
                cx.subscribe(input, |editor, changed, event: &InputEvent, cx| {
                    if matches!(event, InputEvent::Change) {
                        // Filling the account from STS also emits Change. Keep that identity result.
                        if let Some(fields) = &mut editor.route.ssm
                            && changed == fields.account_id
                            && fields.autofilled_account.take().as_deref()
                                == Some(changed.read(cx).value().as_ref())
                        {
                            return;
                        }
                        editor.reset_ssm_check();
                        cx.notify();
                    }
                })
            })
            .collect();
        let field = profile.clone();
        let work = cx.background_executor().spawn(async {
            if SsmDraft::previewing() {
                // One preview document shows a computer that has no profiles.
                let none = std::env::args().nth(2).as_deref() == Some("new-ssm-host-no-profiles");
                Ok(if none { Vec::new() } else { vec!["default".into(), "ops".into()] })
            } else {
                aws::profiles()
            }
        });
        cx.spawn_in(window, async move |view, cx| {
            let mut profiles = work.await.unwrap_or_default();
            let _ = view.update_in(cx, |editor, window, cx| {
                let Some(fields) = &mut editor.route.ssm else {
                    return;
                };
                if !matches!(&fields.profile, Profile::Text(input) if input == &field) {
                    return;
                }
                fields.looked = true;
                cx.notify();
                // Keep edits made during discovery, including changes of target.
                if profiles.is_empty() || fields.profile_changed(cx) {
                    return;
                }
                let index = profile_index(&mut profiles, &fields.initial_profile);
                let list = cx.new(|cx| {
                    SelectState::new(SearchableVec::new(profiles), index, window, cx)
                        .searchable(true)
                });
                cx.subscribe(
                    &list,
                    |editor, _, _: &SelectEvent<SearchableVec<String>>, cx| {
                        editor.reset_ssm_check();
                        cx.notify();
                    },
                )
                .detach();
                fields.profile = Profile::List(list);
                cx.notify();
            });
        })
        .detach();
        Self {
            profile: Profile::Text(profile),
            looked: false,
            initial_profile: draft.profile,
            region,
            account_id,
            instance,
            _watch: watch,
            checking: None,
            result: None,
            autofilled_account: None,
        }
    }

    pub(super) fn checking(&self) -> bool {
        self.checking.is_some()
    }

    pub(super) fn reset(&mut self) {
        self.checking = None;
        self.result = None;
        self.autofilled_account = None;
    }

    pub(super) fn profile_changed(&self, cx: &App) -> bool {
        self.profile.value(cx) != self.initial_profile
    }

    pub(super) fn draft(&self, cx: &App) -> SsmDraft {
        let read = |input: &Entity<InputState>| input.read(cx).value().trim().to_owned();
        SsmDraft {
            profile: self.profile.value(cx),
            region: read(&self.region),
            account_id: read(&self.account_id),
            instance: read(&self.instance),
            ..SsmDraft::default()
        }
    }

    pub(super) fn render(
        &self,
        block: Div,
        port: Div,
        locked: bool,
        has_jumps: bool,
        cx: &mut Context<RecordsEditor>,
    ) -> Div {
        let input = |field| ui::field_size(Input::new(field)).disabled(locked);
        let checking = self.checking.is_some();
        let draft = self.draft(cx);
        let profile = match &self.profile {
            Profile::Text(field) => ui::field(tr("AWS profile"), input(field)),
            Profile::List(list) => ui::field(
                tr("AWS profile"),
                ui::field_size(Select::new(list).placeholder(tr("Choose a profile"))).disabled(locked),
            ),
        };
        let hint = profile_hint(
            !draft.profile.is_empty(),
            matches!(self.profile, Profile::List(_)),
            self.looked,
        );
        let mut form = block.child(ui::field_row()
                .child(profile)
                .child(ui::field(tr("Region"), input(&self.region))))
            .children(hint.map(|hint| ui::hint(tr(hint), cx).text_color(cx.theme().warning)))
            .child(ui::field(tr("AWS account"), input(&self.account_id)))
            .child(div().grid().grid_cols(3).gap(rems(1.))
                .child(ui::field(tr("Instance ID"), input(&self.instance)).col_span(2))
                .child(port))
            .child(ui::hint(tr("This profile is used for all hosts on this computer targeting the same account, region and instance."), cx))
            .child(ui::hint(tr("SSM opens the tunnel. SSH still verifies the server and requires your login."), cx))
            .when(has_jumps, |form| form.child(ui::hint(tr("Remove jump hosts in Advanced SSH settings before using SSM."), cx).text_color(cx.theme().warning)))
            .child(layout::actions()
                .child(layout::action("ssm-identity", tr(verify_label(&draft.account_id)))
                    .disabled(locked || checking || draft.profile.is_empty() || draft.region.is_empty())
                    .on_click(cx.listener(|editor, _, window, cx| editor.check_ssm(false, window, cx))))
                .child(layout::action("ssm-probe", if checking { tr("Checking…") } else { tr("Check SSH via SSM") })
                    .disabled(locked || checking || has_jumps || draft.profile.is_empty() || draft.region.is_empty() || draft.instance.is_empty() || draft.account_id.is_empty())
                    .on_click(cx.listener(|editor, _, window, cx| editor.check_ssm(true, window, cx)))));
        if let Some(result) = &self.result
            && !has_jumps
        {
            form = form.child(match result {
                Ok(note) => ui::hint(note.clone(), cx),
                Err(error) => {
                    ui::hint(crate::ai_request::reveal(tr(error)), cx).text_color(cx.theme().danger)
                }
            });
        }
        form
    }
}

impl RecordsEditor {
    fn check_ssm(&mut self, probe: bool, window: &mut Window, cx: &mut Context<Self>) {
        if self.saving {
            return;
        }
        if SsmDraft::previewing() {
            self.error = Some(tr("AWS access is disabled in preview.").into());
            cx.notify();
            return;
        }
        let Some(draft) = self.route.ssm_draft(cx) else {
            return;
        };
        let inherited = self
            .details
            .as_ref()
            .is_some_and(|fields| fields.inherits(InheritedField::Port));
        let port = if inherited {
            self.details.as_ref().and_then(DetailFields::inherited_port)
        } else {
            self.fields
                .port
                .read(cx)
                .value()
                .trim()
                .parse::<u16>()
                .ok()
                .filter(|p| *p != 0)
        };
        let Some(fields) = self.route.ssm.as_mut() else {
            return;
        };
        fields.result = None;
        let work = cx.background_executor().spawn(async move {
            if probe {
                let port = port
                    .ok_or_else(|| tr("Set an explicit SSH port to test this draft.").to_owned())?;
                aws::probe(
                    &draft.profile,
                    &draft.account_id,
                    &draft.region,
                    &draft.instance,
                    port,
                )?;
                Ok((
                    None,
                    message(
                        "SSH responded on port {0} through SSM. Host identity and login were not verified.",
                        &[&port],
                    ),
                ))
            } else {
                let identity = aws::identity(&draft.profile, &draft.region)?;
                if !draft.account_id.is_empty() {
                    draft.check_account(&identity.account_id)?;
                }
                Ok((
                    draft.account_id.is_empty().then_some(identity.account_id),
                    identity.arn,
                ))
            }
        });
        fields.checking = Some(cx.spawn_in(window, async move |view, cx| {
            let result: Result<(Option<String>, String), String> = work.await;
            let _ = view.update_in(cx, |editor, window, cx| {
                let Some(fields) = &mut editor.route.ssm else {
                    return;
                };
                fields.checking = None;
                fields.result = Some(result.map(|(account, note)| {
                    if let Some(account) = account {
                        fields.autofilled_account = Some(account.clone());
                        fields
                            .account_id
                            .update(cx, |input, cx| input.set_value(account, window, cx));
                    }
                    note
                }));
                cx.notify();
            });
        }));
        cx.notify();
    }

    pub(super) fn reset_ssm_check(&mut self) {
        if let Some(fields) = &mut self.route.ssm {
            fields.reset();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unchosen_profile_says_to_choose_one_or_where_to_add_one() {
        assert_eq!(profile_hint(true, true, true), None);
        assert_eq!(
            profile_hint(false, true, true),
            Some("Choose an AWS profile available on this computer.")
        );
        // Nothing is said of this computer's profiles before they were looked for.
        assert_eq!(profile_hint(false, false, false), None);
        assert!(profile_hint(false, false, true).unwrap().contains("AWS → Profiles"));
    }

    #[test]
    fn verifying_says_when_it_also_fills_the_account() {
        assert_eq!(verify_label(""), "Verify and fill account");
        assert_eq!(verify_label("123456789012"), "Verify profile");
    }

    #[test]
    fn a_synced_target_has_no_default_and_a_missing_binding_stays_visible() {
        let mut profiles = vec!["default".to_owned()];
        assert_eq!(profile_index(&mut profiles, ""), None);
        assert_eq!(profile_index(&mut profiles, "ops"), Some(IndexPath::new(1)));
        assert_eq!(profile_index(&mut profiles, "ops"), Some(IndexPath::new(1)));
        assert_eq!(profiles, ["default", "ops"]);
    }

    #[test]
    fn the_local_profile_is_excluded_from_the_route_and_a_different_account_is_refused() {
        let draft = SsmDraft {
            account_id: "123456789012".into(),
            region: "us-east-1".into(),
            instance: "i-0123456789abcdef0".into(),
            profile: "default".into(),
            ..SsmDraft::default()
        };
        let mut second = draft.clone();
        second.profile = "ops".into();
        assert!(draft.kind() == second.kind());
        assert!(
            SsmDraft::from_kind(&draft.kind())
                .unwrap()
                .profile
                .is_empty()
        );
        assert!(draft.check_account("123456789012").is_ok());
        assert!(draft.check_account("210987654321").is_err());
        assert!(draft.hostname().ends_with(".ssm.invalid"));
    }
}
