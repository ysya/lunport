//! Address, Google Cloud IAP and AWS SSM share one revision-checked host route.
use crate::i18n::{message, tr};
use super::super::cloud::{IapFields, blank_route};
use super::*;
use gpui::{ElementId, FontWeight, Subscription, Task, px};
use lunport_service::desktop_core::cloud::{
    CloudHost, GcloudAccountsView, HostRoute, HostTransport, OsLoginProfileView, RouteChange,
    TransportKind, route_problem,
};

/// What the web interface says of a library whose writes are blocked, a refused route write included.
const SYNC_PAUSED: &str = "Sync changes are paused while account data is reviewed.";
/// Where an IAP route is kept, said under Connect via for the save the draft would make.
const SYNCED: &str = "Saved with the host, so it syncs wherever the host does.";
const LOCAL: &str = "Saved on this computer only.";

/// The account, project and OS Login setting a Use OS Login username note speaks of.
type NoteKey = (Option<String>, String, bool);

/// What can keep a host's route from being saved.
#[derive(Default)]
struct Blocks {
    reading: bool,
    unavailable: bool,
    paused: bool,
    problem: Option<String>,
    checking: bool,
    jumps: bool,
}

/// The first of them, as the sentence that tells what to wait for or to change. What Lunport is still doing or cannot do now
/// comes before what the person has to fill in, and the fields come before the settings further down.
fn first_blocker(blocks: Blocks) -> Option<String> {
    if blocks.reading {
        Some(tr("Loading…").into())
    } else if blocks.unavailable {
        Some(tr("This host changed or became unavailable. Your draft and saved revision are retained.").into())
    } else if blocks.paused {
        Some(tr(SYNC_PAUSED).into())
    } else if blocks.problem.is_some() {
        blocks.problem
    } else if blocks.checking {
        Some(tr("Checking…").into())
    } else {
        blocks
            .jumps
            .then(|| tr("Remove jump hosts in Advanced SSH settings before using SSM.").into())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Via {
    Address,
    Iap,
    Ssm,
}

impl Via {
    fn for_route(route: Option<&HostTransport>) -> Self {
        match route.map(|route| &route.kind) {
            Some(TransportKind::GcpIap { .. }) => Self::Iap,
            Some(TransportKind::AwsSsm { .. }) => Self::Ssm,
            None => Self::Address,
        }
    }
}

/// Keep drafts across provider switches. Only the active provider is saved.
pub(super) struct ConnectVia {
    via: Via,
    pub(super) ssm: Option<ssm::SsmFields>,
    /// The host's saved route as it was read, where it is kept, and whether a route can be written; none until it is read.
    begun: Option<HostRoute>,
    latest: Option<HostRoute>,
    _library_changes: Option<Task<()>>,
    /// Why the saved route could not be read. The route is then left as it is.
    failed: Option<String>,
    fields: Option<IapFields>,
    /// What the last use of the OS Login username learned, while it still speaks of the route's account, project and OS Login.
    note: Option<(NoteKey, String)>,
    /// Whether gcloud's accounts were asked for.
    accounts: bool,
    _watch: Vec<Subscription>,
}

/// The document the preview was started on.
#[cfg(debug_assertions)]
fn preview_document() -> Option<String> {
    let mut args = std::env::args().skip_while(|arg| arg != "--preview");
    args.next()?;
    args.next()
}

/// Whether the program runs as the preview, which reaches neither gcloud nor Google.
pub(super) fn previewing() -> bool {
    #[cfg(debug_assertions)]
    return std::env::args_os().nth(1).is_some_and(|flag| flag == "--preview");
    #[cfg(not(debug_assertions))]
    false
}

/// The route the `host-iap` preview shows on its host, with synthetic accounts and suggestions.
#[cfg(debug_assertions)]
fn preview_route(host: &str) -> HostRoute {
    use lunport_service::desktop_core::cloud::PamCheck;
    HostRoute {
        available: true,
        route: Some(HostTransport {
            host_id: host.into(),
            kind: TransportKind::GcpIap {
                project: "acme-prod-123456".into(),
                zone: "asia-east1-b".into(),
                instance: "web-2".into(),
                interface: "nic0".into(),
                account: Some("frank@example.com".into()),
                os_login: true,
                pam: Some(PamCheck {
                    entitlements: vec!["prod-operate".into()],
                    location: "global".into(),
                    duration_secs: 1800,
                    justification: None,
                }),
            },
        }),
        synced: true,
        central: true,
        writable: true,
    }
}

#[cfg(debug_assertions)]
fn preview_accounts() -> GcloudAccountsView {
    use lunport_service::desktop_core::cloud::GcloudAccountView;
    let account = |account: &str, state: &str| GcloudAccountView {
        account: account.into(),
        state: state.into(),
        message: None,
    };
    GcloudAccountsView {
        config_found: true,
        active: Some("frank@example.com".into()),
        accounts: vec![
            account("frank@example.com", "signed_in"),
            account("ops@example.com", "expired"),
        ],
    }
}

impl ConnectVia {
    /// Start the draft on the saved provider until its route has been read.
    pub(super) fn new(edit: &Edit) -> Self {
        Self {
            begun: None,
            latest: None,
            _library_changes: None,
            failed: None,
            via: match edit {
                Edit::Host(host) | Edit::Duplicate(host) => Via::for_route(host.route.as_ref()),
                _ => Via::Address,
            },
            ssm: None,
            fields: None,
            note: None,
            accounts: false,
            _watch: Vec::new(),
        }
    }

    /// Whether the saved route is still being read: Save and the choice wait for it.
    pub(super) fn reading(&self) -> bool {
        self.begun.is_none() && self.failed.is_none()
    }

    /// Whether a route can be written now.
    fn writable(&self) -> bool {
        self.latest.as_ref().or(self.begun.as_ref()).is_some_and(|route| route.writable)
    }

    fn unavailable(&self) -> bool {
        self.latest.as_ref().or(self.begun.as_ref()).is_some_and(|route| !route.available)
    }

    fn changed_elsewhere(&self) -> bool {
        self.unavailable()
            || matches!((&self.begun, &self.latest), (Some(begun), Some(latest)) if begun.route != latest.route)
    }

    /// The route the draft would save: none for Address.
    fn draft(&self, cx: &App) -> Result<Option<TransportKind>, String> {
        match self.via {
            Via::Address => Ok(None),
            Via::Iap => self.fields.as_ref().map(|fields| fields.kind(cx)).transpose(),
            Via::Ssm => Ok(self.ssm_draft(cx).map(|draft| draft.kind())),
        }
    }

    pub(super) fn ssm_draft(&self, cx: &App) -> Option<SsmDraft> {
        self.ssm.as_ref().filter(|_| self.via == Via::Ssm).map(|fields| fields.draft(cx))
    }

    pub(super) fn needs_binding(&self, cx: &App) -> bool {
        self.via == Via::Ssm && self.ssm.as_ref().is_some_and(|fields| fields.profile_changed(cx))
    }

    /// The sentence for the first bad IAP field; Address has no route to be wrong.
    pub(super) fn problem(&self, cx: &App) -> Option<String> {
        if self.ssm_draft(cx).is_some_and(|draft| draft.profile.is_empty()) {
            return Some(tr("Choose an AWS profile on this computer before connecting.").into());
        }
        match self.draft(cx) {
            Ok(Some(kind)) => route_problem(&kind).map(|problem| tr(&problem).to_owned()),
            Ok(None) => None,
            Err(error) => Some(error),
        }
    }

    /// The instance a new IAP host takes as its hostname, which Connect via does not show.
    pub(super) fn instance(&self, cx: &App) -> Option<String> {
        self.fields.as_ref().filter(|_| self.via == Via::Iap).map(|fields| fields.instance(cx))
    }

    /// The route half of the save: the route the editor began from (`expected`) and the route to save, none for Address; `None`
    /// when the draft leaves the route as it is, or the route could not be read, so that the host is saved without touching it.
    pub(super) fn change(
        &self,
        expected: Option<HostTransport>,
        cx: &App,
    ) -> Result<Option<RouteChange>, String> {
        if self.begun.is_none() {
            return Ok(None);
        }
        let kind = self.draft(cx)?;
        Ok((kind != expected.as_ref().map(|route| route.kind.clone()))
            .then_some(RouteChange { expected, kind }))
    }

    /// Whether the route half is an unsaved change. For a saved host, any route that would save differently, a blank IAP route
    /// included; for a new host, only a route with something typed, as a new host's empty fields are not an edit yet either.
    pub(super) fn unsaved(&self, expected: Option<HostTransport>, saved: bool, cx: &App) -> bool {
        if self.begun.is_none() {
            return false;
        }
        if saved {
            return self.needs_binding(cx) || !matches!(self.change(expected, cx), Ok(None));
        }
        if let Some(draft) = self.ssm_draft(cx) {
            return draft != SsmDraft::default();
        }
        match self.draft(cx) {
            Ok(Some(kind)) => kind != blank_route(),
            Ok(None) => false,
            Err(_) => true,
        }
    }
}

impl RecordsEditor {
    /// The editor's IAP fields, once the route was read.
    fn route_fields(view: &mut Self) -> Option<&mut IapFields> {
        view.route.fields.as_mut()
    }

    /// The saved route a save is checked against: the host's own. A new host, a duplicate included, has none.
    pub(super) fn expected_route(&self) -> Option<HostTransport> {
        match &self.edit {
            Edit::Host(_) => self.route.begun.as_ref().and_then(|begun| begun.route.clone()),
            _ => None,
        }
    }

    /// Reads the saved route of the host, or of the host a duplicate copies, and where it is kept.
    pub(super) fn read_route(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let id = match &self.edit {
            Edit::Host(host) | Edit::Duplicate(host) => Some(host.id.clone()),
            Edit::NewHost(_) => None,
        };
        #[cfg(debug_assertions)]
        if let (Some(host), true) = (&id, preview_document().is_some_and(|d| d.starts_with("host-iap"))) {
            let route = preview_route(host);
            if preview_document().as_deref() == Some("host-iap-changed") {
                let mut latest = preview_route(host);
                latest.route = None;
                self.route.latest = Some(latest);
            }
            return self.route_read(Ok(route), window, cx);
        }
        let core = self.core.clone();
        let work = cx
            .background_executor()
            .spawn(async move {
                let result = core.host_route(id.as_deref());
                let ssm = result.as_ref().ok().and_then(|begun| begun.route.as_ref())
                    .and_then(|route| SsmDraft::from_kind(&route.kind)).map(|mut draft| {
                        if !SsmDraft::previewing() {
                            draft.profile = lunport_service::aws::bound_profile(
                                &draft.account_id, &draft.region, &draft.instance,
                            ).unwrap_or_default();
                        }
                        draft
                    });
                (result, ssm)
            });
        cx.spawn_in(window, async move |view, cx| {
            let (result, ssm) = work.await;
            let _ = cx.update(|window, cx| {
                view.update(cx, |this, cx| {
                    if let Some(draft) = ssm {
                        this.route.ssm = Some(ssm::SsmFields::new(draft, window, cx));
                    }
                    this.route_read(result, window, cx);
                })
            });
        })
        .detach();
    }

    /// Follow saved routes as the library changes, keeping the draft's original route until Reload.
    pub(super) fn watch_route(&mut self, cx: &mut Context<Self>) {
        let Edit::Host(host) = &self.edit else { return };
        if previewing() {
            return;
        }
        let core = self.core.clone();
        let id = host.id.clone();
        let mut changes = core.library_changes();
        self.route._library_changes = Some(cx.spawn(async move |view, cx| {
            while changes.changed().await.is_ok() {
                let core = core.clone();
                let id = id.clone();
                let result = cx.background_executor().spawn(async move {
                    core.host_route(Some(&id))
                }).await;
                if let Ok(route) = result
                    && view.update(cx, |this, cx| {
                        this.route.latest = Some(route);
                        cx.notify();
                    }).is_err()
                {
                    break;
                }
            }
        }));
    }

    fn reload_route(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Edit::Host(host) = &self.edit else { return };
        if self.saving || self.route.unavailable() {
            return;
        }
        let id = host.id.clone();
        #[cfg(debug_assertions)]
        if previewing() {
            self.route = ConnectVia::new(&self.edit);
            self.route_read(Ok(preview_route(&id)), window, cx);
            return;
        }
        self.saving = true;
        let core = self.core.clone();
        let read = cx.background_executor().spawn(async move { core.snapshot() });
        cx.spawn_in(window, async move |view, cx| {
            let result = read.await;
            let _ = view.update_in(cx, |this, window, cx| {
                this.saving = false;
                match result {
                    Ok(snapshot) => {
                        if let Some(host) = snapshot.hosts.iter().find(|host| host.id == id) {
                            *this = Self::new(this.core.clone(), this.runtime.clone(),
                                Edit::Host(Box::new(host.clone())), &snapshot, window, cx);
                            this.focus_handle(cx).focus(window);
                        } else {
                            this.error = Some(tr("This host changed or became unavailable.").into());
                        }
                    }
                    Err(error) => this.error = Some(crate::ai_request::reveal(&error)),
                }
                cx.notify();
            });
        }).detach();
        cx.notify();
    }

    fn route_read(&mut self, result: Result<HostRoute, String>, window: &mut Window, cx: &mut Context<Self>) {
        match result {
            Ok(begun) => {
                // The fields begin as the saved route, or as a duplicate's copy of its source's.
                let began = begun.route.as_ref().map(|route| route.kind.clone());
                let fields = IapFields::new(began.as_ref(), window, cx);
                self.route._watch = fields.watch(Self::route_changed, cx);
                if !matches!(self.edit, Edit::NewHost(_)) {
                    self.route.via = Via::for_route(begun.route.as_ref());
                }
                self.route.fields = Some(fields);
                self.route.begun = Some(begun);
                #[cfg(debug_assertions)]
                if preview_document().is_some_and(|d| d.starts_with("host-iap")) {
                    if let Some(fields) = &mut self.route.fields {
                        fields.offer_accounts(Some(&preview_accounts()), window, cx);
                        fields.show_found(vec!["prod-operate".into(), "prod-deploy".into()], cx);
                    }
                    if let Some(fields) = &self.route.fields {
                        self.route._watch = fields.watch(Self::route_changed, cx);
                    }
                    self.route.accounts = true;
                    if preview_document().as_deref() == Some("host-iap-options") {
                        // The route's fields at the top of the drawer, with their options unfolded below them.
                        self.scroll.set_offset(gpui::point(px(0.), px(-430.)));
                    }
                }
                if self.route.via == Via::Iap {
                    self.read_accounts(window, cx);
                }
                self.route_changed(cx);
            }
            Err(error) => self.route.failed = Some(error),
        }
        cx.notify();
    }

    /// Offers gcloud's accounts in the Google account field, read once the route is shown.
    fn read_accounts(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.route.accounts || previewing() {
            return;
        }
        self.route.accounts = true;
        let core = self.core.clone();
        let runtime = self.runtime.clone();
        let work = cx
            .background_executor()
            .spawn(async move { core.cloud_accounts(&runtime, false) });
        cx.spawn_in(window, async move |view, cx| {
            let Ok(accounts) = work.await else {
                return;
            };
            let _ = cx.update(|window, cx| {
                view.update(cx, |this, cx| {
                    if let Some(fields) = &mut this.route.fields {
                        fields.offer_accounts(Some(&accounts.accounts), window, cx);
                    }
                    if let Some(fields) = &this.route.fields {
                        this.route._watch = fields.watch(Self::route_changed, cx);
                    }
                    cx.notify();
                })
            });
        })
        .detach();
    }

    /// Looks up the entitlements the route's account may request as the fields name them.
    fn route_changed(&mut self, cx: &mut Context<Self>) {
        let core = self.core.clone();
        if let Some(fields) = self.route.fields.as_mut() {
            fields.look_up(&core, Self::route_fields, cx);
        }
    }

    /// Begins a new host on Google Cloud IAP, as the Google Cloud page's New IAP host does.
    pub(crate) fn start_on_iap(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.choose_via(Via::Iap, window, cx);
    }

    pub(crate) fn start_on_ssm(&mut self, draft: SsmDraft, window: &mut Window, cx: &mut Context<Self>) {
        self.fields.alias.update(cx, |input, cx| input.set_value(draft.alias.clone(), window, cx));
        self.route.ssm = Some(ssm::SsmFields::new(draft, window, cx));
        self.choose_via(Via::Ssm, window, cx);
    }

    fn choose_via(&mut self, via: Via, window: &mut Window, cx: &mut Context<Self>) {
        if self.route.via == Via::Ssm && via != Via::Ssm {
            self.reset_ssm_check();
            if self.fields.hostname.read(cx).value().ends_with(".ssm.invalid") {
                self.fields.hostname.update(cx, |input, cx| input.set_value("", window, cx));
            }
        }
        self.route.via = via;
        if via == Via::Iap && self.route.fields.is_some() {
            self.read_accounts(window, cx);
            self.route_changed(cx);
        }
        if via == Via::Ssm && self.route.ssm.is_none() {
            self.route.ssm = Some(ssm::SsmFields::new(SsmDraft::default(), window, cx));
        }
        cx.notify();
    }

    /// What the note under Use OS Login username speaks of now.
    fn note_key(&self, cx: &App) -> Option<NoteKey> {
        let fields = self.route.fields.as_ref()?;
        Some((fields.account(cx), fields.project(cx), fields.os_login()))
    }

    /// Asks OS Login for the POSIX username of the route's account in the route's project and puts it in the Username field, saved
    /// with the host like any other edit; nothing is written now.
    fn use_os_login_username(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let (Some(fields), Some(key)) = (&self.route.fields, self.note_key(cx)) else {
            return;
        };
        if self.saving {
            return;
        }
        if previewing() {
            self.error = Some(tr("The preview does not run gcloud or call Google.").into());
            cx.notify();
            return;
        }
        let project = fields.project(cx);
        let account = fields.account(cx);
        let host = match &self.edit {
            Edit::Host(host) => Some(CloudHost {
                host: (**host).clone(),
                route: self.expected_route(),
                route_storage: None,
            }),
            _ => None,
        };
        self.saving = true;
        self.error = None;
        self.route.note = None;
        let core = self.core.clone();
        let work = cx.background_executor().spawn(async move {
            core.cloud_os_login(&project, account.as_deref(), host.as_ref())
        });
        cx.spawn_in(window, async move |view, cx| {
            let result = work.await;
            let _ = cx.update(|window, cx| {
                view.update(cx, |this, cx| {
                    this.saving = false;
                    this.os_login_found(result, key, window, cx);
                    cx.notify();
                })
            });
        })
        .detach();
        cx.notify();
    }

    fn os_login_found(
        &mut self,
        result: Result<OsLoginProfileView, String>,
        key: NoteKey,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let profile = match result {
            Ok(profile) => profile,
            Err(error) => {
                self.error = Some(error);
                return;
            }
        };
        let Some(name) = profile.username else {
            self.error = Some(message("OS Login has no POSIX account for {0} in this project; the project may not have OS Login enabled.", &[&profile.account]));
            return;
        };
        self.fields
            .user
            .update(cx, |input, cx| input.set_value(name.clone(), window, cx));
        let unregistered = if profile.key_registered == Some(false) {
            tr(" This key is not registered with OS Login yet; it is registered at the first connection.")
        } else {
            ""
        };
        self.route.note = Some((key, message("OS Login username: {0}.{1}", &[&name, &unregistered])));
    }

    /// Use OS Login username under the Username field while the route uses OS Login, with what its last use learned. Off while
    /// the host takes its username from its Group, which the field does not decide.
    pub(super) fn os_login_username(&self, field: Div, cx: &mut Context<Self>) -> Div {
        let Some(fields) = self.route.fields.as_ref().filter(|f| self.route.via == Via::Iap && f.os_login()) else {
            return field;
        };
        let inherited = self
            .details
            .as_ref()
            .is_some_and(|details| details.inherits(InheritedField::User));
        let off = self.saving || fields.project(cx).is_empty() || inherited;
        let theme = cx.theme();
        let color = if off {
            ui::mix(theme.primary, gpui::transparent_black(), 0.5)
        } else {
            theme.primary
        };
        let press = div()
            .id("use-os-login-username")
            .text_size(rems(0.75))
            .text_color(color)
            .child(tr("Use OS Login username"))
            .when(!off, |press| {
                press
                    .cursor_pointer()
                    .hover(|press| press.underline())
                    .on_click(cx.listener(|this, _, window, cx| this.use_os_login_username(window, cx)))
            });
        let note = if inherited {
            Some(tr("This host takes its username from its Group; change it there, or stop inheriting it in the host editor.").to_owned())
        } else {
            let now = self.note_key(cx);
            self.route
                .note
                .as_ref()
                .filter(|(key, _)| Some(key) == now.as_ref())
                .map(|(_, note)| note.clone())
        };
        field.child(
            div()
                .flex()
                .flex_col()
                .gap(rems(0.25))
                .child(press)
                .children(note.map(|note| ui::hint(note, cx))),
        )
    }

    /// What the route lets the editor say above its sections: that the library's writes keep the route as it is, or that the
    /// route could not be read. What the edited route still needs is said at the editor's foot, beside Save.
    pub(super) fn route_status(&self, cx: &mut Context<Self>) -> Option<Div> {
        let theme = cx.theme();
        let line = |text: String, color| {
            div()
                .flex_none()
                .text_size(rems(0.875))
                .line_height(gpui::relative(1.45))
                .text_color(color)
                .child(text)
        };
        if self.route.begun.is_some() && !self.route.writable() {
            return Some(line(tr(SYNC_PAUSED).into(), theme.danger));
        }
        self.route
            .failed
            .as_ref()
            .map(|error| line(crate::ai_request::reveal(error), theme.danger))
    }

    pub(super) fn route_notice(&self, cx: &mut Context<Self>) -> Option<Div> {
        self.route.changed_elsewhere().then(|| {
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap(rems(0.75))
                .p(rems(0.75))
                .border_1()
                .border_color(cx.theme().border)
                .rounded(rems(0.375))
                .text_size(rems(0.875))
                .child(tr("This host changed or became unavailable. Your draft and saved revision are retained."))
                .child(Button::new("reload-host-route")
                    .outline()
                    .small()
                    .label(tr("Reload saved settings"))
                    .disabled(self.saving || self.route.unavailable())
                    .on_click(cx.listener(|this, _, window, cx| this.reload_route(window, cx))))
        })
    }

    /// Why Save must wait, in a sentence for the editor's foot: the route is still being read, a route change cannot be written
    /// now, the route the draft would save is not acceptable yet, or an AWS check or a jump host stands in the way.
    pub(super) fn save_blocker(&self, cx: &App) -> Option<String> {
        let changed = matches!(self.route.change(self.expected_route(), cx), Ok(Some(_)));
        let ssm = self.route.via == Via::Ssm;
        first_blocker(Blocks {
            reading: self.route.reading(),
            unavailable: self.route.unavailable(),
            paused: changed && !self.route.writable(),
            problem: self.route.problem(cx),
            checking: ssm && self.route.ssm.as_ref().is_some_and(|fields| fields.checking()),
            jumps: ssm && self.details.as_ref().is_some_and(DetailFields::has_jumps),
        })
    }


    /// The bordered Connect via block: what the choice means, the choice itself, and the fields of the one chosen: the hostname
    /// beside the port, or the IAP route with the instance in the hostname's place.
    pub(super) fn connect_via(&self, hostname: Div, port: Div, cx: &mut Context<Self>) -> Div {
        let theme = cx.theme();
        let (border, muted, input, foreground, quiet) = (
            theme.border,
            theme.muted,
            theme.input,
            theme.foreground,
            theme.muted_foreground,
        );
        let locked = self.saving || !self.route.writable();
        let via = self.route.via;
        let description = if via == Via::Address {
            tr("The hostname or IP address this host is dialed at.")
        } else {
            let unchanged = matches!(self.route.change(self.expected_route(), cx), Ok(None));
            let begun = self.route.begun.as_ref();
            let synced = if unchanged {
                begun.is_some_and(|begun| begun.synced)
            } else {
                begun.is_some_and(|begun| begun.central)
            };
            if synced { tr(SYNCED) } else { tr(LOCAL) }
        };
        // The choice, drawn as a row of buttons on the muted ground, the chosen one raised, as the web interface draws a radio group.
        let choice = |provider: Via, label: &'static str, cx: &mut Context<Self>| {
            let index = provider as u64;
            let on = via == provider;
            div()
                .id(ElementId::NamedInteger("connect-via".into(), index))
                .flex_grow()
                .h(rems(1.75))
                .px(rems(0.5))
                .flex()
                .items_center()
                .justify_center()
                .gap(rems(0.375))
                .border_1()
                .rounded(rems(0.4))
                .text_size(rems(0.875))
                .font_weight(FontWeight::MEDIUM)
                .whitespace_nowrap()
                .group(ui::HOVER)
                .child(ui::hover_tint((!locked && !on).then_some(foreground), move || label))
                .when(on, |choice| {
                    choice
                        .border_color(input)
                        .bg(ui::mix(input, gpui::transparent_black(), 0.3))
                        .text_color(foreground)
                })
                .when(!on, |choice| choice.border_color(gpui::transparent_black()).text_color(quiet))
                .when(locked, |choice| choice.opacity(0.5))
                .when(!locked, |choice| {
                    choice
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, window, cx| this.choose_via(provider, window, cx)))
                })
        };
        let choices = div()
            .w_full()
            .flex()
            .gap(px(2.))
            .p(px(3.))
            .rounded(rems(0.5))
            .bg(muted)
            .flex_wrap()
            .child(choice(Via::Address, tr("Address"), cx))
            .child(choice(Via::Iap, tr("Google Cloud IAP"), cx))
            .child(choice(Via::Ssm, "AWS SSM", cx));
        let block = div()
            .flex_none()
            .flex()
            .flex_col()
            .gap(rems(1.))
            .p(rems(1.))
            .border_1()
            .border_color(border)
            .rounded(rems(0.5))
            .bg(ui::mix(muted, gpui::transparent_black(), 0.2))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(rems(0.5))
                    .child(
                        div()
                            .child(ui::field_label(tr("Connect via")))
                            .child(ui::hint(description, cx)),
                    )
                    .child(choices),
            );
        match (&self.route.fields, &self.route.ssm, via) {
            (_, Some(fields), Via::Ssm) => fields.render(
                block, port, locked, self.details.as_ref().is_some_and(DetailFields::has_jumps), cx,
            ),
            (Some(fields), _, Via::Iap) => block.children(fields.render(
                "host-route",
                port.into_any_element(),
                locked,
                Self::route_fields,
                Self::route_changed,
                cx,
            )),
            // A route still being read shows no fields yet.
            (_, _, Via::Iap | Via::Ssm) => block,
            _ => block.child(
                div()
                    .grid()
                    .grid_cols(3)
                    .gap(rems(1.))
                    .child(hostname.col_span(2))
                    .child(port),
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_foot_names_the_first_thing_that_keeps_a_route_from_being_saved() {
        assert_eq!(first_blocker(Blocks::default()), None);
        let problem = || Some("Choose an AWS profile on this computer before connecting.".to_owned());
        // What Lunport is still reading, or cannot write, comes before what is left to fill in.
        assert_eq!(
            first_blocker(Blocks { reading: true, problem: problem(), ..Blocks::default() }).as_deref(),
            Some(tr("Loading…"))
        );
        assert_eq!(
            first_blocker(Blocks { paused: true, problem: problem(), ..Blocks::default() }).as_deref(),
            Some(tr(SYNC_PAUSED))
        );
        // A field comes before a running check and before the jump hosts further down.
        assert_eq!(
            first_blocker(Blocks { problem: problem(), checking: true, jumps: true, ..Blocks::default() }),
            problem()
        );
        assert_eq!(
            first_blocker(Blocks { checking: true, jumps: true, ..Blocks::default() }).as_deref(),
            Some(tr("Checking…"))
        );
        assert_eq!(
            first_blocker(Blocks { jumps: true, ..Blocks::default() }).as_deref(),
            Some(tr("Remove jump hosts in Advanced SSH settings before using SSM."))
        );
        assert!(first_blocker(Blocks { unavailable: true, ..Blocks::default() }).is_some());
    }
}
