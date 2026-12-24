//! RDS adds AWS connection settings to a PostgreSQL server. Only its endpoint and
//! sign-in method are shared. The profile and discovery results stay on this device.
use super::*;
use crate::workspace::{SsmDraft, choices::Choice};
use gpui_component::select::{SelectEvent, SelectState};
use lunport_service::aws::{self, RdsInstance};

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct RdsDraft {
    pub(crate) database: SavedDatabase,
    pub(crate) profile: String,
    pub(crate) reader: Option<String>,
    public: Option<bool>,
    iam_available: Option<bool>,
}

impl RdsDraft {
    fn matches_saved(&self, saved: &SavedDatabase) -> bool {
        let (Some(server), Some(expected)) = (&saved.server, &self.database.server) else {
            return false;
        };
        let (Some(target), Some(scope)) = (&server.rds, &expected.rds) else {
            return false;
        };
        target.account_id == scope.account_id
            && target.region == scope.region
            && server.port == expected.port
            && (server.host == expected.host || self.reader.as_ref() == Some(&server.host))
    }

    pub(crate) fn new(
        account_id: String,
        region: String,
        profile: String,
        row: Option<&RdsInstance>,
    ) -> Self {
        let mut database = new_database(DatabaseKind::Postgres);
        let server = database.server.as_mut().expect("PostgreSQL server");
        server.tls = TlsMode::VerifyFull;
        server.rds = Some(RdsTarget {
            account_id,
            region,
            iam: row.is_some_and(|row| row.iam),
            ssm_instance: row
                .is_some_and(|row| row.public == Some(false))
                .then(String::new),
        });
        if let Some(row) = row {
            database.name = row.id.clone();
            if !row.database.is_empty() {
                database.default_database = row.database.clone();
            }
            server.host = row.endpoint.clone();
            server.port = row.port;
        }
        Self {
            database,
            profile,
            reader: row.and_then(|row| row.reader.clone()),
            public: row.and_then(|row| row.public),
            iam_available: row.map(|row| row.iam),
        }
    }
}

pub(in super::super) struct Fields {
    region: Text,
    account: Text,
    profile: Entity<SelectState<Vec<String>>>,
    initial_profile: Option<String>,
    pub(super) port: Text,
    pub(in super::super) iam: bool,
    pub(super) ssm: bool,
    instance: Text,
    writer: String,
    reader: Option<String>,
    public: Option<bool>,
    iam_available: Option<bool>,
    loading: Option<gpui::Task<()>>,
    instances: Option<Choices<String>>,
}

impl Fields {
    pub(super) fn new(draft: &SavedDatabase, window: &mut Window, cx: &mut App) -> Option<Self> {
        let target = draft.rds()?;
        let profile = cx.new(|cx| SelectState::new(Vec::<String>::new(), None, window, cx));
        let mut field =
            |label, value: &str, hint| Text::new(label, value, hint, false, None, window, cx);
        Some(Self {
            region: field(tr("Region"), &target.region, "ap-northeast-1"),
            account: field(tr("AWS account"), &target.account_id, "123456789012"),
            port: field(
                tr("Port on 127.0.0.1"),
                &draft.local_port.map(|p| p.to_string()).unwrap_or_default(),
                "",
            ),
            instance: field(
                tr("Instance ID"),
                target.ssm_instance.as_deref().unwrap_or_default(),
                "i-…",
            ),
            profile,
            initial_profile: None,
            iam: target.iam,
            ssm: target.ssm_instance.is_some(),
            writer: draft.server.as_ref()?.host.clone(),
            reader: None,
            public: None,
            iam_available: None,
            loading: None,
            instances: None,
        })
    }

    fn choose_profile(
        &mut self,
        mut profiles: Vec<String>,
        selected: Option<String>,
        window: &mut Window,
        cx: &mut App,
    ) {
        if let Some(name) = &selected
            && !profiles.contains(name)
        {
            profiles.push(name.clone());
        }
        self.profile.update(cx, |selector, cx| {
            let index = selected
                .as_ref()
                .and_then(|name| profiles.iter().position(|p| p == name))
                .map(IndexPath::new);
            selector.set_items(profiles, window, cx);
            selector.set_selected_index(index, window, cx);
        });
        self.initial_profile = selected;
    }

    pub(super) fn target(&self, cx: &App) -> Result<RdsTarget, String> {
        Ok(RdsTarget {
            account_id: self.account.value(cx)?.trim().into(),
            region: self.region.value(cx)?.trim().into(),
            iam: self.iam,
            ssm_instance: if self.ssm {
                Some(self.instance.value(cx)?.trim().into())
            } else {
                None
            },
        })
    }

    fn profile(&self, cx: &App) -> Option<String> {
        self.profile.read(cx).selected_value().cloned()
    }

    fn reset_inventory(&mut self) {
        self.instances = None;
        self.loading = None;
    }

    pub(super) fn forwarding(&self, busy: bool, cx: &mut Context<DatabaseEditor>) -> Div {
        let loading = self.loading.is_some();
        let mut block = div()
            .flex()
            .flex_col()
            .gap(rems(0.5))
            .child(ui::hint(
                tr("SSM forwards the port without an SSH key."),
                cx,
            ))
            .child(
                div()
                    .flex()
                    .items_end()
                    .gap(rems(0.5))
                    .child(self.instance.field(busy, true, cx).flex_1())
                    .child(
                        ui::button(
                            "rds-instances",
                            loading.then_some("loader-circle"),
                            tr("Browse EC2"),
                        )
                        .outline()
                        .disabled(
                            busy || loading
                                || self.profile(cx).is_none()
                                || self.region.is_empty(cx),
                        )
                        .on_click(cx.listener(|editor, _, window, cx| editor.load_ec2(window, cx))),
                    ),
            );
        if let Some(choices) = &self.instances {
            block = block.child(ui::field(
                tr("Managed EC2 instance"),
                ui::field_size(Select::new(choices).disabled(busy)),
            ));
        }
        block
    }
}

impl Form {
    pub(in super::super) fn profile_changed(&self, cx: &App) -> bool {
        self.rds
            .as_ref()
            .is_some_and(|rds| rds.profile(cx) != rds.initial_profile)
    }

    pub(in super::super) fn aws_profile(
        &self,
        draft: &SavedDatabase,
        cx: &App,
    ) -> Result<Option<String>, String> {
        let Some(target) = draft.rds() else {
            return Ok(None);
        };
        let fields = self.rds.as_ref().expect("RDS fields");
        let server = draft.server.as_ref().expect("RDS server");
        aws::refuse_rds_proxy(&server.host)?;
        aws::validate_rds_endpoint(&target.region, &server.host)?;
        aws::validate_account(&target.account_id)?;
        if let Some(id) = &target.ssm_instance {
            aws::validate_target(&target.account_id, &target.region, id)?;
        }
        if target.iam && fields.iam_available == Some(false) && self.imported_endpoint(&server.host)
        {
            return Err(tr("IAM authentication is off for this database. Choose Password.").into());
        }
        if !target.needs_profile() {
            return Ok(None);
        }
        fields
            .profile(cx)
            .map(Some)
            .ok_or_else(|| tr("Choose an AWS profile on this computer before connecting.").into())
    }

    fn imported_endpoint(&self, host: &str) -> bool {
        self.rds
            .as_ref()
            .is_some_and(|fields| fields.writer == host || fields.reader.as_deref() == Some(host))
    }

    pub(super) fn rds_scope(
        &self,
        fields: &Fields,
        busy: bool,
        cx: &mut Context<DatabaseEditor>,
    ) -> Div {
        let mut scope = div().flex().flex_col().gap(rems(0.75)).child(
            ui::field_row()
                .child(fields.account.field(busy, true, cx))
                .child(fields.region.field(busy, true, cx)),
        );
        if fields.iam || fields.ssm {
            scope = scope.child(ui::field(tr("AWS profile"), ui::field_size(Select::new(&fields.profile)).disabled(busy))
                .child(ui::hint(if fields.profile(cx).is_none() {
                    tr("Choose an AWS profile, or add an SSO profile in AWS → Profiles.")
                } else {
                    tr("This profile is used on this computer for the same AWS account, region, endpoint and port.")
                }, cx)));
        }
        if let Some(reader) = &fields.reader {
            let host = self.checked_text(Field::Host).unwrap().current(cx);
            let selected = self
                .imported_endpoint(&host)
                .then_some(usize::from(&host == reader));
            scope = scope.child(segmented(
                "rds-endpoint",
                &[tr("Writer"), tr("Reader")],
                selected,
                busy,
                |editor, index, window, cx| {
                    if let Some(form) = &mut editor.form {
                        form.pick_endpoint(index, window, cx);
                    }
                },
                cx,
            ));
        }
        scope
    }

    pub(super) fn pick_endpoint(&mut self, index: usize, window: &mut Window, cx: &mut App) {
        if let Target::Server { host, .. } = &mut self.target
            && let Some(fields) = &self.rds
            && let Some(reader) = &fields.reader
        {
            host.fill(if index == 1 { reader } else { &fields.writer }, window, cx);
        }
    }

    pub(super) fn rds_auth(
        &self,
        fields: &Fields,
        busy: bool,
        cx: &mut Context<DatabaseEditor>,
    ) -> Div {
        let mut block = div()
            .flex()
            .flex_col()
            .gap(rems(0.5))
            .child(group_label(tr("Authentication")))
            .child(segmented(
                "rds-auth",
                &[tr("IAM authentication"), tr("Password")],
                Some(usize::from(!fields.iam)),
                busy,
                |editor, index, window, cx| {
                    editor.set_iam(index == 0, window, cx);
                },
                cx,
            ));
        if fields.iam {
            let host = self.checked_text(Field::Host).unwrap().current(cx);
            block = if fields.iam_available == Some(false) && self.imported_endpoint(&host) {
                block.child(
                    ui::hint(
                        tr("IAM authentication is off for this database. Choose Password."),
                        cx,
                    )
                    .text_color(cx.theme().warning),
                )
            } else {
                block.child(ui::hint(tr("Each login uses a temporary IAM token."), cx))
            };
            if !self.draft.id.is_empty() && self.draft.rds().is_some_and(|r| !r.iam) {
                block = block.child(
                    ui::hint(
                        tr("Saving with IAM removes the existing password from all your devices."),
                        cx,
                    )
                    .text_color(cx.theme().warning),
                );
            }
        }
        block
    }

    pub(super) fn rds_private(&self, cx: &App) -> bool {
        self.rds.as_ref().is_some_and(|r| r.public == Some(false))
            && self
                .checked_text(Field::Host)
                .is_some_and(|host| self.imported_endpoint(&host.current(cx)))
    }
}

impl DatabaseEditor {
    /// Editing from AWS retains the saved endpoint, login and route. Only enrich
    /// matching records with the inventory's actual endpoint choices and capabilities.
    pub(crate) fn apply_rds_inventory(&mut self, inventory: RdsDraft) {
        if let Some(form) = &mut self.form
            && inventory.matches_saved(&form.draft)
            && let Some(fields) = &mut form.rds
            && let Some(server) = inventory.database.server
        {
            fields.writer = server.host;
            fields.reader = inventory.reader;
            fields.iam_available = inventory.iam_available;
            fields.public = inventory.public;
        }
    }

    pub(crate) fn import_rds(
        &mut self,
        mut draft: RdsDraft,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        // Offer a known SSH route only if there is a single ready host in this scope.
        if draft.public == Some(false)
            && let Some(target) = draft
                .database
                .server
                .as_mut()
                .and_then(|server| server.rds.as_mut())
            && target.ssm_instance.as_deref() == Some("")
        {
            let mut hosts = self
                .hosts
                .iter()
                .filter(|host| host.in_aws_scope(target, &draft.profile));
            if let (Some(host), None) = (hosts.next(), hosts.next()) {
                target.ssm_instance = None;
                draft.database.via_host = Some(host.id.clone());
                draft.database.network = DatabaseNetwork::Private;
            }
        }
        let mut form = Form::new(draft.database, false, &self.hosts, window, cx);
        let fields = form.rds.as_mut().expect("RDS import");
        fields.reader = draft.reader;
        fields.public = draft.public;
        fields.iam_available = draft.iam_available;
        if !draft.profile.is_empty() {
            fields.choose_profile(Vec::new(), Some(draft.profile), window, cx);
        }
        // Prefer the reader when AWS advertises one. The picker keeps both actual endpoints.
        form.pick_endpoint(1, window, cx);
        form.focus_handle(cx).focus(window);
        self.open_form(form, window, cx);
        cx.notify();
    }

    pub(in super::super) fn set_iam(
        &mut self,
        on: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(fields) = self.form.as_mut().and_then(|form| form.rds.as_mut()) {
            fields.iam = on;
            if on {
                self.revealed = false;
                self.password = cx.new(|cx| InputState::new(window, cx).masked(true));
            }
            self.error = None;
            cx.notify();
        }
    }

    pub(in super::super) fn load_profiles(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(form) = &self.form else { return };
        let Some(fields) = &form.rds else { return };
        let selector = fields.profile.clone();
        let reset = |editor: &mut DatabaseEditor, cx: &mut Context<Self>| {
            if let Some(fields) = editor.form.as_mut().and_then(|f| f.rds.as_mut()) {
                fields.reset_inventory();
            }
            cx.notify();
        };
        self._checks.push(cx.subscribe(
            &selector,
            move |editor, _, _: &SelectEvent<Vec<String>>, cx| reset(editor, cx),
        ));
        for field in [&fields.account, &fields.region, &fields.instance] {
            let scope = field.input != fields.instance.input;
            self._checks.push(cx.subscribe(
                &field.input,
                move |editor, _, event: &gpui_component::input::InputEvent, cx| {
                    if matches!(event, gpui_component::input::InputEvent::Change) {
                        if scope {
                            reset(editor, cx);
                        } else {
                            cx.notify();
                        }
                    }
                },
            ));
        }
        let saved = self
            .original
            .as_ref()
            .and_then(|row| row.database.server.clone());
        let work = cx.background_executor().spawn(async move {
            if SsmDraft::previewing() {
                return (vec!["default".into(), "ops".into()], None);
            }
            let bound = saved.and_then(|server| {
                let rds = server.rds?;
                aws::bound_rds_profile(&rds.account_id, &rds.region, &server.host, server.port).ok()
            });
            (aws::profiles().unwrap_or_default(), bound)
        });
        cx.spawn_in(window, async move |editor, cx| {
            let (profiles, bound) = work.await;
            let _ = editor.update_in(cx, |editor, window, cx| {
                if let Some(form) = &mut editor.form
                    && let Some(fields) = &mut form.rds
                    && fields.profile == selector
                {
                    let current = fields.profile(cx);
                    fields.choose_profile(profiles, current.or(bound), window, cx);
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn load_ec2(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(fields) = self.form.as_mut().and_then(|f| f.rds.as_mut()) else {
            return;
        };
        let Some(profile) = fields.profile(cx) else {
            return;
        };
        let region = fields.region.current(cx).trim().to_owned();
        let account = fields.account.current(cx).trim().to_owned();
        self.error = None;
        fields.reset_inventory();
        let work = cx.background_executor().spawn(async move {
            if SsmDraft::previewing() {
                return Ok(vec![(
                    "web-1 · i-0123456789abcdef0".to_owned(),
                    "i-0123456789abcdef0".to_owned(),
                )]);
            }
            let (identity, rows) = aws::instances(&profile, &region)?;
            if identity.account_id != account {
                return Err(tr("This profile belongs to another AWS account.").to_owned());
            }
            Ok(rows
                .into_iter()
                .filter(|row| row.state == "running" && row.ssm == Some(true))
                .map(|row| {
                    (
                        format!("{} · {}", crate::ai_request::reveal(&row.name), row.id),
                        row.id,
                    )
                })
                .collect())
        });
        fields.loading = Some(cx.spawn_in(window, async move |editor, cx| {
            let result = work.await;
            let _ = editor.update_in(cx, |editor, window, cx| {
                let Some(fields) = editor.form.as_mut().and_then(|f| f.rds.as_mut()) else {
                    return;
                };
                fields.loading = None;
                match result {
                    Err(error) => editor.error = Some(error),
                    Ok(rows) if rows.is_empty() => {
                        editor.error = Some(tr("No online SSM instances in this region.").into())
                    }
                    Ok(rows) => {
                        let list = choices(rows, None, window, cx);
                        cx.subscribe_in(
                            &list,
                            window,
                            |editor, list, event: &SelectEvent<Vec<Choice<String>>>, window, cx| {
                                if let Some(fields) =
                                    editor.form.as_mut().and_then(|f| f.rds.as_mut())
                                    && fields.instances.as_ref() == Some(list)
                                    && let SelectEvent::Confirm(Some(id)) = event
                                {
                                    fields.instance.fill(id, window, cx);
                                    fields.instances = None;
                                    cx.notify();
                                }
                            },
                        )
                        .detach();
                        fields.instances = Some(list);
                    }
                }
                cx.notify();
            });
        }));
        cx.notify();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inventory_only_enriches_the_same_database_across_both_cluster_endpoints() {
        let mut inventory = RdsDraft::new(
            "123456789012".into(),
            "ap-northeast-1".into(),
            "default".into(),
            None,
        );
        inventory.database.server.as_mut().unwrap().host =
            "web-1.cluster-abcdefgh1234.ap-northeast-1.rds.amazonaws.com".into();
        inventory.reader =
            Some("web-1.cluster-ro-abcdefgh1234.ap-northeast-1.rds.amazonaws.com".into());
        let mut saved = inventory.database.clone();
        assert!(inventory.matches_saved(&saved));
        saved.server.as_mut().unwrap().host = inventory.reader.clone().unwrap();
        assert!(inventory.matches_saved(&saved));
        for field in 0..4 {
            let mut other = saved.clone();
            let server = other.server.as_mut().unwrap();
            match field {
                0 => server.host = "web-1.abcdefgh1234.ap-northeast-1.rds.amazonaws.com".into(),
                1 => server.port = 5433,
                2 => server.rds.as_mut().unwrap().account_id = "210987654321".into(),
                _ => server.rds.as_mut().unwrap().region = "us-east-1".into(),
            }
            assert!(!inventory.matches_saved(&other));
        }
    }

    #[test]
    fn manual_rds_uses_verified_postgres_and_keeps_the_profile_separate() {
        let draft = RdsDraft::new(
            "123456789012".into(),
            "ap-northeast-1".into(),
            "ops".into(),
            None,
        );
        assert_eq!(draft.database.kind(), DatabaseKind::Postgres);
        assert!(!draft.database.rds().unwrap().needs_profile());
        assert_eq!(
            draft.database.server.as_ref().unwrap().tls,
            TlsMode::VerifyFull
        );
        assert!(draft.database.account.is_none());
    }
}
