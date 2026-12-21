//! The Google Cloud IAP side of a host's Connect via, as the web interface's route fields draw it: the instance beside the host's
//! own port, the project and zone under them, and the rest folded into Google Cloud options. The host editor and the Google Cloud
//! page's route both hold one; the view that holds it reaches it again through `Get`, and hears of every change through `Changed`.
use crate::i18n::{message, tr};
use super::form::{AccountPick, input, placeholder, text};
use super::words::ACTIVE_ACCOUNT;
use crate::ui;
use gpui::{
    AnyElement, App, Context, Div, ElementId, Entity, FontWeight, Subscription, Window, div,
    prelude::*, relative, rems,
};
use gpui_component::{
    ActiveTheme, Disableable, Sizable,
    button::Button,
    input::{Input, InputEvent, InputState},
    select::Select,
    switch::Switch,
};
use lunport_service::desktop_core::{
    DesktopCore,
    cloud::{GcloudAccountsView, PamCheck, TransportKind, pam_lookup_ready},
};
use std::{sync::Arc, time::Duration};

/// How the view that holds the fields reaches them again, from a press or a call that answered.
pub(crate) type Get<T> = fn(&mut T) -> Option<&mut IapFields>;
/// What the view that holds the fields does once they changed.
pub(crate) type Changed<T> = fn(&mut T, &mut Context<T>);

/// What the entitlements the account may request are looked up for: the account, the project and the PAM location.
type Lookup = (Option<String>, String, String);

/// The most entitlements a route lists; no more are offered once it lists this many.
const MAX_ENTITLEMENTS: usize = 8;

/// The route a new IAP host starts from: the defaults, nothing typed.
pub(crate) fn blank_route() -> TransportKind {
    TransportKind::GcpIap {
        project: String::new(),
        zone: String::new(),
        instance: String::new(),
        interface: "nic0".into(),
        account: None,
        os_login: true,
        pam: None,
    }
}

pub(crate) struct IapFields {
    pub(super) instance: Entity<InputState>,
    pub(super) project: Entity<InputState>,
    pub(super) zone: Entity<InputState>,
    pub(super) interface: Entity<InputState>,
    pub(super) account: AccountPick,
    pub(super) os_login: bool,
    /// Whether connecting requires a Privileged Access Manager grant.
    pub(super) pam: bool,
    pub(super) entitlements: Entity<InputState>,
    pub(super) location: Entity<InputState>,
    pub(super) duration: Entity<InputState>,
    /// Whether the Google Cloud options are unfolded.
    pub(super) options: bool,
    /// The justification an earlier release saved with the route, kept as it is.
    justification: Option<String>,
    /// The entitlements found for the lookup they answer.
    found: Option<(Lookup, Vec<String>)>,
    /// The lookup last asked for, the only one whose answer is taken.
    asked: Option<Lookup>,
}

impl IapFields {
    /// The fields of `kind`, or of a new route.
    pub(crate) fn new(kind: Option<&TransportKind>, window: &mut Window, cx: &mut App) -> Self {
        let TransportKind::GcpIap {
            project,
            zone,
            instance,
            interface,
            account,
            os_login,
            pam,
        } = kind.filter(|kind| matches!(kind, TransportKind::GcpIap { .. })).cloned().unwrap_or_else(blank_route) else {
            unreachable!("a blank Google Cloud route uses IAP");
        };
        Self {
            instance: placeholder(instance, "jumpbox", window, cx),
            project: placeholder(project, "my-project-123456", window, cx),
            zone: placeholder(zone, "asia-east1-b", window, cx),
            interface: placeholder(interface, "nic0", window, cx),
            account: AccountPick::new(None, account, true, window, cx),
            os_login,
            pam: pam.is_some(),
            entitlements: placeholder(
                pam.as_ref()
                    .map(|p| p.entitlements.join(", "))
                    .unwrap_or_default(),
                "prod-operate, prod-admin",
                window,
                cx,
            ),
            location: placeholder(
                pam.as_ref()
                    .map_or_else(|| "global".to_owned(), |p| p.location.clone()),
                "global",
                window,
                cx,
            ),
            duration: input(
                (pam.as_ref().map_or(1800, |p| p.duration_secs) / 60).to_string(),
                window,
                cx,
            ),
            options: false,
            justification: pam.and_then(|p| p.justification),
            found: None,
            asked: None,
        }
    }

    /// Offers gcloud's accounts in place of the typed account, once they are read.
    pub(crate) fn offer_accounts(
        &mut self,
        accounts: Option<&GcloudAccountsView>,
        window: &mut Window,
        cx: &mut App,
    ) {
        if accounts.is_some_and(|accounts| accounts.config_found) {
            let account = self.account.value(cx);
            self.account = AccountPick::new(accounts, account, true, window, cx);
        }
    }

    /// Hears every change of the fields: `changed` runs, and the view is drawn again.
    pub(crate) fn watch<T: 'static>(&self, changed: Changed<T>, cx: &mut Context<T>) -> Vec<Subscription> {
        let mut watched: Vec<_> = [
            &self.instance,
            &self.project,
            &self.zone,
            &self.interface,
            &self.entitlements,
            &self.location,
            &self.duration,
        ]
        .into_iter()
        .map(|input| {
            cx.subscribe(input, move |view, _, event: &InputEvent, cx| {
                if matches!(event, InputEvent::Change) {
                    changed(view, cx);
                    cx.notify();
                }
            })
        })
        .collect();
        watched.push(match &self.account {
            AccountPick::Choose(choice) => cx.observe(choice, move |view, _, cx| {
                changed(view, cx);
                cx.notify();
            }),
            AccountPick::Type(field) => cx.subscribe(field, move |view, _, event: &InputEvent, cx| {
                if matches!(event, InputEvent::Change) {
                    changed(view, cx);
                    cx.notify();
                }
            }),
        });
        watched
    }

    /// The route as the fields hold it.
    pub(crate) fn kind(&self, cx: &App) -> Result<TransportKind, String> {
        let pam = if self.pam {
            Some(PamCheck {
                entitlements: self.entitlement_list(cx),
                location: text(&self.location, cx),
                duration_secs: super::form::minutes(&self.duration, cx)?,
                justification: self.justification.clone(),
            })
        } else {
            None
        };
        Ok(TransportKind::GcpIap {
            project: text(&self.project, cx),
            zone: text(&self.zone, cx),
            instance: text(&self.instance, cx),
            interface: text(&self.interface, cx),
            account: self.account.value(cx),
            os_login: self.os_login,
            pam,
        })
    }

    pub(crate) fn project(&self, cx: &App) -> String {
        text(&self.project, cx)
    }

    pub(crate) fn instance(&self, cx: &App) -> String {
        text(&self.instance, cx)
    }

    pub(crate) fn account(&self, cx: &App) -> Option<String> {
        self.account.value(cx)
    }

    pub(crate) fn os_login(&self) -> bool {
        self.os_login
    }

    pub(super) fn entitlement_list(&self, cx: &App) -> Vec<String> {
        text(&self.entitlements, cx)
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect()
    }

    /// Adds an entitlement the account may request to the list.
    fn add_entitlement(&self, id: &str, window: &mut Window, cx: &mut App) {
        let mut list = self.entitlement_list(cx);
        list.push(id.to_owned());
        let joined = list.join(", ");
        self.entitlements
            .update(cx, |input, cx| input.set_value(joined, window, cx));
    }

    /// The account, the project and the location to look up while a grant is required and the project and location read as ids.
    fn lookup(&self, cx: &App) -> Option<Lookup> {
        let project = text(&self.project, cx);
        let location = text(&self.location, cx);
        (self.pam && pam_lookup_ready(&project, &location)).then(|| (self.account.value(cx), project, location))
    }

    /// The entitlements found for the lookup the fields name now that the route does not list yet, while it can list more.
    fn offered(&self, cx: &App) -> Vec<String> {
        let listed = self.entitlement_list(cx);
        match (&self.found, self.lookup(cx)) {
            (Some((asked, found)), Some(now)) if *asked == now && listed.len() < MAX_ENTITLEMENTS => found
                .iter()
                .filter(|id| !listed.contains(id))
                .cloned()
                .collect(),
            _ => Vec::new(),
        }
    }

    /// Looks up the entitlements the account may request, once the fields name a lookup not asked for yet, without holding up
    /// the form: the answer arrives while the person goes on typing, and only the answer to the last lookup asked is taken. Nothing
    /// is offered while Google has none to offer or cannot say.
    pub(crate) fn look_up<T: 'static>(&mut self, core: &Arc<DesktopCore>, get: Get<T>, cx: &mut Context<T>) {
        let Some(lookup) = self.lookup(cx) else {
            return;
        };
        if self.asked.as_ref() == Some(&lookup) {
            return;
        }
        self.asked = Some(lookup.clone());
        // A preview reaches neither gcloud nor Google: it shows what it was given.
        #[cfg(debug_assertions)]
        if super::preview::previewing() {
            return;
        }
        let core = core.clone();
        cx.spawn(async move |view, cx| {
            // A pause, so that a project typed letter by letter is looked up once.
            cx.background_executor().timer(Duration::from_millis(400)).await;
            let asked = |view: &mut T, lookup: &Lookup| get(view).is_some_and(|f| f.asked.as_ref() == Some(lookup));
            if !view.update(cx, |v, _| asked(v, &lookup)).unwrap_or(false) {
                return;
            }
            let (account, project, location) = lookup.clone();
            let found = cx
                .background_executor()
                .spawn(async move { core.cloud_pam_suggestions(&project, &location, account.as_deref()) })
                .await
                .unwrap_or_default();
            let _ = view.update(cx, |v, cx| {
                if asked(v, &lookup) {
                    if let Some(f) = get(v) {
                        f.found = Some((lookup, found));
                    }
                    cx.notify();
                }
            });
        })
        .detach();
    }

    /// The entitlements a lookup found, as the preview shows them.
    #[cfg(debug_assertions)]
    pub(crate) fn show_found(&mut self, found: Vec<String>, cx: &App) {
        self.options = true;
        if let Some(lookup) = self.lookup(cx) {
            self.asked = Some(lookup.clone());
            self.found = Some((lookup, found));
        }
    }

    /// What the folded options hold, after their title: the account, OS Login and the grant's entitlements.
    fn summary(&self, cx: &App) -> String {
        let entitlements = self.entitlement_list(cx);
        [
            Some(self.account.value(cx).unwrap_or_else(|| tr(ACTIVE_ACCOUNT).into())),
            self.os_login.then(|| tr("OS Login").to_owned()),
            self.pam.then(|| {
                format!(
                    "PAM: {}",
                    if entitlements.is_empty() {
                        tr("no entitlement yet").to_owned()
                    } else {
                        entitlements.join(", ")
                    }
                )
            }),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" · ")
    }

    /// The fields, in the web interface's order: the instance beside `port`, the project and zone, and the Google Cloud options.
    /// `id` keeps the ids of two views' fields apart; `locked` turns every field off.
    pub(crate) fn render<T: 'static>(
        &self,
        id: &'static str,
        port: AnyElement,
        locked: bool,
        get: Get<T>,
        changed: Changed<T>,
        cx: &mut Context<T>,
    ) -> Vec<Div> {
        let theme = cx.theme();
        let (border, background, quiet) = (theme.border, theme.background, theme.muted_foreground);
        let field = |state: &Entity<InputState>| ui::field_size(Input::new(state)).disabled(locked);
        let small = |text: String, cx: &App| ui::hint(text, cx);
        let name = |part: &str| ElementId::Name(format!("{id}-{part}").into());

        let fold = div()
            .id(name("options"))
            .flex()
            .items_baseline()
            .gap(rems(0.5))
            .cursor_pointer()
            .child(
                div()
                    .flex()
                    .flex_none()
                    .items_center()
                    .gap(rems(0.3))
                    .text_size(rems(0.875))
                    .font_weight(FontWeight::MEDIUM)
                    .child(ui::icon(if self.options { "chevron-down" } else { "chevron-right" }).size(rems(0.75)))
                    .child(tr("Google Cloud options")),
            )
            .child(small(self.summary(cx), cx).min_w_0().truncate())
            .on_click(cx.listener(move |v, _, _, cx| {
                if let Some(f) = get(v) {
                    f.options = !f.options;
                }
                cx.notify();
            }));
        let mut options = div()
            .flex_none()
            .flex()
            .flex_col()
            .px(rems(0.75))
            .py(rems(0.625))
            .border_1()
            .border_color(border)
            .rounded(rems(0.4))
            .bg(background)
            .child(fold);
        if self.options {
            let account_control: AnyElement = match &self.account {
                AccountPick::Choose(choice) => ui::field_size(Select::new(choice)).disabled(locked).into_any_element(),
                AccountPick::Type(input) => field(input).into_any_element(),
            };
            let switch = |part: &str, on: bool, title: &'static str, about: &'static str, toggle: fn(&mut IapFields, bool), cx: &mut Context<T>| {
                div()
                    .flex()
                    .items_start()
                    .gap(rems(0.75))
                    .text_size(rems(0.875))
                    .child(
                        Switch::new(name(part))
                            .checked(on)
                            .disabled(locked)
                            .mt(rems(0.125))
                            .on_click(cx.listener(move |v, checked: &bool, _, cx| {
                                if let Some(f) = get(v) {
                                    toggle(f, *checked);
                                }
                                changed(v, cx);
                                cx.notify();
                            })),
                    )
                    .child(div().min_w_0().child(title).child(ui::hint(about, cx)))
            };
            let mut inner = div()
                .mt(rems(1.))
                .pb(rems(0.25))
                .flex()
                .flex_col()
                .gap(rems(1.))
                .child(
                    ui::field(tr("Google account"), account_control)
                        .child(ui::hint(tr("Accounts come from gcloud on this computer; each computer signs in on its own."), cx)),
                )
                .child(switch(
                    "os-login",
                    self.os_login,
                    tr("OS Login"),
                    tr("Register this host's key with OS Login and check the username before connecting."),
                    |f, on| f.os_login = on,
                    cx,
                ))
                .child(switch(
                    "pam",
                    self.pam,
                    tr("Require a Privileged Access Manager grant"),
                    tr("When no grant is active, connecting asks for one first."),
                    |f, on| f.pam = on,
                    cx,
                ));
            if self.pam {
                // The entitlements the account may request, offered as they are found: one press adds one.
                let offered = self.offered(cx);
                let mut entitlements = ui::field(tr("Entitlements"), field(&self.entitlements));
                if !offered.is_empty() {
                    entitlements = entitlements.child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap(rems(0.375))
                            .pt(rems(0.25))
                            .text_size(rems(0.75))
                            .line_height(relative(1.5))
                            .text_color(quiet)
                            .child(tr("You may request:"))
                            .children(offered.into_iter().enumerate().map(|(index, entitlement)| {
                                Button::new(ElementId::NamedInteger(format!("{id}-suggestion").into(), index as u64))
                                    .outline()
                                    .xsmall()
                                    .h(rems(1.5))
                                    .px(rems(0.5))
                                    .child(div().text_size(rems(0.75)).child(entitlement.clone()))
                                    .tooltip(message("Add {0}", &[&entitlement]))
                                    .disabled(locked)
                                    .on_click(cx.listener(move |v, _, window, cx| {
                                        if let Some(f) = get(v) {
                                            f.add_entitlement(&entitlement, window, cx);
                                        }
                                        changed(v, cx);
                                        cx.notify();
                                    }))
                            })),
                    );
                }
                inner = inner.child(entitlements).child(
                    ui::field_row()
                        .child(ui::field(tr("Location"), field(&self.location)))
                        .child(ui::field(tr("Default grant (minutes)"), field(&self.duration))),
                );
            }
            inner = inner
                .child(ui::field(
                    tr("Network interface"),
                    div().max_w(rems(8.)).child(field(&self.interface)),
                ))
                .child(ui::hint(tr("The instance's firewall must allow 35.235.240.0/20 to this port."), cx));
            options = options.child(inner);
        }
        vec![
            // Two thirds for the instance, one for the port beside it, so switching keeps both where they were.
            div()
                .flex_none()
                .grid()
                .grid_cols(3)
                .gap(rems(1.))
                .child(ui::field(tr("Instance"), field(&self.instance)).col_span(2))
                .child(port),
            ui::field_row()
                .flex_none()
                .child(ui::field(tr("Project"), field(&self.project)))
                .child(ui::field(tr("Zone"), field(&self.zone))),
            options,
        ]
    }
}
