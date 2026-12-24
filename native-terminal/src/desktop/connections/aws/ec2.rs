//! The EC2 tab: each instance with what Hosts holds for it and the one step to take next. A row opens in place for the rest.
use super::*;
use gpui_component::menu::{DropdownMenu, PopupMenu, PopupMenuItem};
use lunport_service::desktop_core::cloud::TransportKind;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Filter {
    All,
    Unsaved,
    Saved,
    Running,
    Stopped,
    Offline,
}

impl Filter {
    pub(super) const OPTIONS: [(Self, &'static str); 6] = [
        (Self::All, "All instances"),
        (Self::Unsaved, "Not in Hosts"),
        (Self::Saved, "In Hosts"),
        (Self::Running, "Running"),
        (Self::Stopped, "Stopped"),
        (Self::Offline, "SSM offline"),
    ];

    fn label(self) -> &'static str {
        Self::OPTIONS.iter().find(|(filter, _)| *filter == self).map_or("", |(_, label)| label)
    }

    /// `saved` is how many hosts the instance has, which is not known until the library is read.
    pub(super) fn matches(self, row: &Instance, saved: Option<usize>, query: &str) -> bool {
        let chosen = match self {
            Self::All => true,
            Self::Unsaved => saved == Some(0),
            Self::Saved => saved.is_some_and(|hosts| hosts > 0),
            Self::Running => row.state == "running",
            Self::Stopped => row.state == "stopped",
            Self::Offline => row.ssm == Some(false),
        };
        chosen && matches_text(query, &[&row.name, &row.id, &row.tags.join(" ")])
    }
}

/// A check of an instance's SSH port through SSM, as it was asked, so that its answer shows only where it applies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Probe {
    pub(super) profile: String,
    pub(super) account_id: String,
    pub(super) region: String,
    pub(super) instance: String,
    pub(super) port: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct SshHost {
    pub(super) id: String,
    pub(super) alias: String,
    pub(super) user: String,
    pub(super) port: u16,
    pub(super) key_id: Option<String>,
    pub(super) authentication: String,
    pub(super) ready: bool,
    /// The host's own word for what it still needs, "Ready" when nothing.
    pub(super) readiness: &'static str,
    /// Whether the account keeps the library from being used.
    pub(super) locked: bool,
}

/// What Hosts holds for the instances of one account and region, and the profile this computer connects to each with.
#[derive(Clone, Default)]
pub(super) struct Saved {
    /// The saved hosts of each instance, by its ID.
    pub(super) hosts: HashMap<String, Vec<SshHost>>,
    /// The profile chosen on this computer for each instance, by its ID.
    pub(super) profiles: HashMap<String, String>,
}

/// The saved hosts of each instance in an account and region, from one pass over the library.
pub(super) fn saved_hosts(library: &LibrarySnapshot, account: &str, region: &str) -> HashMap<String, Vec<SshHost>> {
    let mut hosts: HashMap<String, Vec<SshHost>> = HashMap::new();
    for host in &library.hosts {
        let Some(TransportKind::AwsSsm { account_id, region: place, instance }) = host.route.as_ref().map(|route| &route.kind)
        else {
            continue;
        };
        if account_id == account && place == region {
            hosts.entry(instance.clone()).or_default().push(SshHost {
                id: host.id.clone(),
                alias: host.draft.alias.clone(),
                user: host.effective_user.clone(),
                port: host.effective_port,
                key_id: host.key_id.clone(),
                authentication: host.auth_label.clone(),
                ready: host.ready && !library.account_locked,
                readiness: host.readiness,
                locked: library.account_locked,
            });
        }
    }
    hosts
}

/// The profile this computer connects to an instance with, and what is known of it without asking AWS again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Bound<'a> {
    pub(super) profile: &'a str,
    /// Whether the profile is still among this computer's.
    pub(super) present: bool,
    /// The account it signs in to, when its files say or AWS has answered.
    pub(super) account: Option<&'a str>,
}

/// What keeps a saved host from a terminal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Blocker {
    /// The instance is stopped, or its agent is offline.
    Instance,
    /// The account keeps the library from being used.
    Locked,
    /// The host's own word for what it still needs, such as a key.
    Host(&'static str),
    /// No AWS profile is chosen for the instance on this computer.
    Unbound,
    /// The profile chosen for the instance is not on this computer any more.
    Missing(String),
    /// The profile chosen for the instance signs in to another account than the instance's.
    Foreign(String),
}

/// The first thing that keeps the one saved host of an instance from connecting. The instance comes first because nothing done
/// here changes it; the host's own needs come before the profile, as editing the host shows both. Which profile the list was
/// read with has no part in it: a connection uses the one chosen for the instance.
pub(super) fn blocker(host: &SshHost, bound: Option<Bound>, account: &str, reachable: bool) -> Option<Blocker> {
    if !reachable {
        Some(Blocker::Instance)
    } else if host.locked {
        Some(Blocker::Locked)
    } else if !host.ready {
        Some(Blocker::Host(host.readiness))
    } else {
        match bound {
            None => Some(Blocker::Unbound),
            Some(bound) if bound.profile.is_empty() => Some(Blocker::Unbound),
            Some(bound) if !bound.present => Some(Blocker::Missing(bound.profile.to_owned())),
            Some(bound) if bound.account.is_some_and(|theirs| theirs != account) => {
                Some(Blocker::Foreign(bound.profile.to_owned()))
            }
            Some(_) => None,
        }
    }
}

impl Blocker {
    /// The few words a row has room for.
    fn brief(&self) -> String {
        match self {
            Self::Instance => tr("Instance not reachable").into(),
            Self::Locked => tr("Account sync is blocked").into(),
            Self::Host(needs) => tr(needs).into(),
            Self::Unbound => tr("No AWS profile chosen on this computer").into(),
            Self::Missing(_) => tr("Its AWS profile is not on this computer").into(),
            Self::Foreign(_) => tr("Its AWS profile is for another account").into(),
        }
    }

    /// The whole of it, with what to do, where a row is open.
    fn words(&self, profile: impl Fn(&str) -> String, account: &str) -> String {
        match self {
            Self::Instance => tr("SSM needs a running instance with an online agent.").into(),
            Self::Locked => tr(
                "Account sync is blocked. Open Account to resolve the migration, update or sync error before retrying.",
            )
            .into(),
            Self::Host(needs) => message("This host is not ready: {0}. Edit it before connecting.", &[&tr(needs)]),
            Self::Unbound => {
                tr("No AWS profile is chosen for this host on this computer. Edit the host to choose one.").into()
            }
            Self::Missing(name) => message(
                "This host connects with the AWS profile {0}, which is not on this computer any more. Edit the host to choose another.",
                &[&profile(name)],
            ),
            Self::Foreign(name) => message(
                "This host connects with the AWS profile {0}, which signs in to another account. Edit the host to choose a profile for account {1}.",
                &[&profile(name), &account],
            ),
        }
    }
}

/// The one step a row offers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Offer {
    Nothing,
    Add,
    Connect,
    Edit,
    Show,
}

/// How an instance stands with Hosts, and so what its row says and offers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Standing {
    /// How many hosts are saved for it, unknown until the library is read.
    pub(super) saved: Option<usize>,
    pub(super) blocker: Option<Blocker>,
    pub(super) offer: Offer,
    /// The profile a connection uses, when it is not the one the list was read with.
    pub(super) connects_with: Option<String>,
}

/// `hosts` is what Hosts holds for the instance, unknown until the library is read. `browsed` is the profile the list was read
/// with, which only decides whether the row names the profile a connection uses.
pub(super) fn standing(
    hosts: Option<&[SshHost]>,
    bound: Option<Bound>,
    account: &str,
    reachable: bool,
    browsed: &str,
) -> Standing {
    let mut standing = Standing {
        saved: hosts.map(<[SshHost]>::len),
        blocker: None,
        offer: Offer::Nothing,
        connects_with: None,
    };
    match hosts {
        None => {}
        Some([]) => {
            standing.blocker = (!reachable).then_some(Blocker::Instance);
            // A stopped instance can still be saved, from its opened row.
            standing.offer = if reachable { Offer::Add } else { Offer::Nothing };
        }
        Some([host]) => {
            standing.blocker = blocker(host, bound, account, reachable);
            standing.offer = match &standing.blocker {
                None => Offer::Connect,
                Some(Blocker::Instance | Blocker::Locked) => Offer::Nothing,
                Some(_) => Offer::Edit,
            };
            if standing.blocker.is_none() {
                standing.connects_with = bound.filter(|bound| bound.profile != browsed).map(|bound| bound.profile.to_owned());
            }
        }
        Some(_) => standing.offer = Offer::Show,
    }
    standing
}

/// The words for an instance's state, with AWS's own word for one this has none for.
fn state_words(row: &Instance) -> String {
    match row.state.as_str() {
        "running" => tr("Running").to_owned(),
        "stopped" => tr("Stopped").to_owned(),
        other => other.to_owned(),
    }
}

fn agent_words(row: &Instance) -> &'static str {
    match row.ssm {
        Some(true) => tr("SSM online"),
        Some(false) => tr("SSM offline"),
        None => tr("SSM status unknown"),
    }
}

/// A fact of an opened row: what it is over its value.
pub(super) fn fact(label: &'static str, value: impl Into<SharedString>, cx: &App) -> Div {
    div()
        .min_w(rems(8.))
        .flex()
        .flex_col()
        .gap(rems(0.15))
        .child(ui::hint(label, cx))
        .child(div().text_size(rems(0.8)).line_height(gpui::relative(1.5)).child(value.into()))
}

impl AwsPage {
    /// What Hosts holds for the account and region of the list on screen. None until the library is read, so that no instance
    /// is called unsaved before it is known.
    fn saved(&self, account: &str, region: &str, cx: &App) -> Option<Saved> {
        #[cfg(debug_assertions)]
        if SsmDraft::previewing() {
            let mut saved = self.preview_saved();
            // The preview's library holds none of these hosts, so one of its own stands in for the host that is to be edited.
            let own = self
                .parent
                .upgrade()
                .and_then(|parent| Some(parent.read(cx).entries.as_ref()?.snapshot.as_ref()?.hosts.first()?.id.clone()));
            let edited = saved.hosts.get_mut("i-0123456789abcdef2").and_then(|hosts| hosts.first_mut());
            if let (Some(own), Some(host)) = (own, edited) {
                host.id = own;
            }
            return Some(saved);
        }
        let parent = self.parent.upgrade()?;
        let entries = parent.read(cx).entries.as_ref()?;
        let hosts = saved_hosts(entries.snapshot.as_ref()?, account, region);
        let chosen: HashMap<&str, &str> = entries
            .hosts
            .iter()
            .filter_map(|card| match &card.cloud {
                Some(CloudRoute::Ssm { profile: Some(profile), .. }) => Some((card.id.as_str(), profile.as_str())),
                _ => None,
            })
            .collect();
        let profiles = hosts
            .iter()
            .filter_map(|(instance, hosts)| Some((instance.clone(), (*chosen.get(hosts.first()?.id.as_str())?).to_owned())))
            .collect();
        Some(Saved { hosts, profiles })
    }

    fn bound<'a>(&'a self, profile: &'a str) -> Bound<'a> {
        Bound {
            profile,
            present: self.profiles.iter().any(|known| known.name == profile),
            account: self.account_of(profile),
        }
    }

    pub(super) fn ssm_draft(listing: &Listing<Instance>, row: Option<&Instance>) -> SsmDraft {
        SsmDraft {
            profile: listing.query.profile.clone(),
            region: listing.query.region.clone(),
            account_id: listing.identity.account_id.clone(),
            instance: row.map(|row| row.id.clone()).unwrap_or_default(),
            alias: row.map(alias).unwrap_or_default(),
        }
    }

    pub(super) fn row_key(listing: &Listing<Instance>, row: &Instance) -> String {
        format!("{}/{}/{}", listing.identity.account_id, listing.query.region, row.id)
    }

    /// Opens a terminal on the one saved host of an instance. The library and the profile chosen for the instance are read
    /// again first: a profile-only edit need not change the host's library revision. The connection itself uses that profile,
    /// whichever profile the list was read with.
    fn connect(
        &mut self,
        draft: SsmDraft,
        expected: SshHost,
        bound: String,
        key: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.connecting.is_some() {
            return;
        }
        self.error = None;
        if SsmDraft::previewing() {
            self.error = Some(tr("AWS access is disabled in preview.").into());
            cx.notify();
            return;
        }
        let Source::Owned { core, .. } = cx.global::<Windows>().source.clone() else {
            return;
        };
        let work = cx.background_executor().spawn(async move {
            let hosts = saved_hosts(&core.snapshot()?, &draft.account_id, &draft.region)
                .remove(&draft.instance)
                .unwrap_or_default();
            if hosts.as_slice() != [expected.clone()] {
                return Err(tr("This host changed or became unavailable.").to_owned());
            }
            let chosen = aws::bound_profile(&draft.account_id, &draft.region, &draft.instance).ok();
            if !still_bound(chosen.as_deref(), &bound) {
                return Err(tr("The AWS profile chosen for this host changed. Check the host again, then connect.").to_owned());
            }
            Ok(expected.id)
        });
        let task = cx.spawn_in(window, async move |view, cx| {
            let result: Result<String, String> = work.await;
            let _ = view.update_in(cx, |page, window, cx| {
                page.connecting = None;
                let _ = page.parent.update(cx, |parent, cx| {
                    if parent.page != Page::Aws || parent.drawer.is_some() {
                        return;
                    }
                    match result {
                        Ok(id) => parent.launch(Open::Host(id, false), window, cx),
                        Err(error) => {
                            page.error = Some(error);
                            parent.refresh(cx);
                        }
                    }
                });
                cx.notify();
            });
        });
        self.connecting = Some((key, task));
        cx.notify();
    }

    /// Asks whether SSH answers on a port of an instance through SSM. Searching, filtering and paging leave it running.
    fn probe(&mut self, probe: Probe, window: &mut Window, cx: &mut Context<Self>) {
        if self.probing.is_some() {
            return;
        }
        self.probed = None;
        #[cfg(debug_assertions)]
        if SsmDraft::previewing() {
            self.probed = Some((probe, Ok(())));
            cx.notify();
            return;
        }
        let asked = probe.clone();
        let work = cx.background_executor().spawn(async move {
            aws::probe(&asked.profile, &asked.account_id, &asked.region, &asked.instance, asked.port)
        });
        let task = cx.spawn_in(window, async move |view, cx| {
            let answer = work.await;
            let _ = view.update(cx, |page, cx| {
                if let Some((probe, _)) = page.probing.take() {
                    page.probed = Some((probe, answer));
                }
                cx.notify();
            });
        });
        self.probing = Some((probe, task));
        cx.notify();
    }

    /// Entering an instance by hand keeps the profile, region and account of the list on screen, or of what is being edited
    /// when there is none.
    pub(super) fn enter_instance(&self, cx: &mut Context<Self>) -> SsmDraft {
        match &self.ec2 {
            Some(listing) => Self::ssm_draft(listing, None),
            None => {
                let query = self.query(cx);
                SsmDraft {
                    account_id: self.account_of(&query.profile).unwrap_or_default().to_owned(),
                    profile: query.profile,
                    region: query.region,
                    ..SsmDraft::default()
                }
            }
        }
    }

    /// The list AWS gave. `stale` while a newer one is being read: it is shown dimmed, and nothing in it can be acted on.
    pub(super) fn ec2_panel(&self, listing: &Listing<Instance>, stale: bool, cx: &mut Context<Self>) -> Div {
        let account = listing.identity.account_id.as_str();
        let saved = self.saved(account, &listing.query.region, cx);
        let query = self.search.read(cx).value().to_lowercase();
        let count = |row: &Instance| saved.as_ref().map(|saved| saved.hosts.get(&row.id).map_or(0, Vec::len));
        let filtered: Vec<&Instance> =
            listing.rows.iter().filter(|row| self.filter.matches(row, count(row), &query)).collect();
        let mut panel = div().flex_none().flex().flex_col().gap(rems(0.75));
        if listing.rows.is_empty() {
            let draft = self.enter_instance(cx);
            return panel.child(
                ui::placeholder(
                    "server",
                    tr("No instances in this region"),
                    tr("Read another region or profile above, or enter an instance ID by hand."),
                    cx,
                )
                .child(
                    ui::small_button("aws-by-hand", Some("plus"), tr("Enter instance ID manually"))
                        .outline()
                        .disabled(stale)
                        .on_click(move |_, _, cx| open_in_library(Open::NewSsmHost(draft.clone()), cx)),
                ),
            );
        }
        let narrowed = self.filter != Filter::All || !query.trim().is_empty();
        let view = cx.weak_entity();
        let chosen = self.filter;
        let filter = ui::small_button("ec2-filter", Some("sliders-horizontal"), tr(chosen.label()))
            .outline()
            .h(rems(2.))
            .dropdown_menu_with_anchor(gpui::Corner::TopRight, move |mut menu: PopupMenu, _, _| {
                for (filter, label) in Filter::OPTIONS {
                    let view = view.clone();
                    menu = menu.item(PopupMenuItem::new(tr(label)).checked(filter == chosen).on_click(move |_, _, cx| {
                        let _ = view.update(cx, |page, cx| {
                            page.filter = filter;
                            page.offset = 0;
                            cx.notify();
                        });
                    }));
                }
                menu
            });
        let draft = self.enter_instance(cx);
        let more = gpui_component::button::Button::new("ec2-more")
            .outline()
            .size(rems(2.))
            .icon(ui::icon("ellipsis").size(rems(1.)))
            .tooltip(tr("More actions"))
            .disabled(stale)
            .dropdown_menu_with_anchor(gpui::Corner::TopRight, move |menu: PopupMenu, _, _| {
                let draft = draft.clone();
                menu.item(
                    PopupMenuItem::new(tr("Enter instance ID manually"))
                        .icon(ui::icon("plus"))
                        .on_click(move |_, _, cx| open_in_library(Open::NewSsmHost(draft.clone()), cx)),
                )
            });
        panel = panel.child(
            row()
                .flex_nowrap()
                .child(div().flex_1().min_w(rems(10.)).child(ui::search_field(&self.search, cx)))
                .child(filter)
                .child(more),
        );
        let offset = match filtered.len() {
            0 => 0,
            matching => self.offset.min((matching - 1) / PAGE_SIZE * PAGE_SIZE),
        };
        let visible = &filtered[offset..filtered.len().min(offset + PAGE_SIZE)];
        let tally = if narrowed {
            message("{0} of {1} instances", &[&filtered.len(), &listing.rows.len()])
        } else if listing.rows.len() == 1 {
            tr("1 instance").to_owned()
        } else {
            message("{0} instances", &[&listing.rows.len()])
        };
        let mut summary = row().flex_nowrap().child(ui::hint(tally, cx));
        if narrowed {
            summary = summary.child(
                ui::small_button("ec2-clear", None, tr("Clear"))
                    .ghost()
                    .on_click(cx.listener(|page, _, window, cx| {
                        page.filter = Filter::All;
                        page.offset = 0;
                        page.search.update(cx, |search, cx| search.set_value("", window, cx));
                        cx.notify();
                    })),
            );
        }
        panel = panel.child(summary.child(div().flex_1()).children(self.pager(offset, filtered.len(), cx)));
        if filtered.is_empty() {
            return panel.child(
                ui::notice(cx).child(tr("No matching instances. Try another name, ID or tag, or change the filter.")),
            );
        }
        let rows: Vec<Div> = visible
            .iter()
            .enumerate()
            .map(|(index, instance)| {
                self.ec2_row(listing, instance, saved.as_ref(), index, index + 1 == visible.len(), stale, cx)
            })
            .collect();
        panel.child(ui::table(cx).when(stale, |table| table.opacity(0.55)).children(rows))
    }

    #[allow(clippy::too_many_arguments)]
    fn ec2_row(
        &self,
        listing: &Listing<Instance>,
        item: &Instance,
        saved: Option<&Saved>,
        index: usize,
        last: bool,
        stale: bool,
        cx: &mut Context<Self>,
    ) -> Div {
        let (success, warning, muted, border, primary) = {
            let theme = cx.theme();
            (theme.success, theme.warning, theme.muted_foreground, theme.border, theme.primary)
        };
        let id = |name: &'static str| gpui::ElementId::NamedInteger(name.into(), index as u64);
        let account = listing.identity.account_id.as_str();
        let key = Self::row_key(listing, item);
        let open = self.expanded.as_deref() == Some(key.as_str());
        let hosts = saved.map(|saved| saved.hosts.get(&item.id).map_or(&[][..], Vec::as_slice));
        let chosen = saved.and_then(|saved| saved.profiles.get(&item.id)).map(String::as_str);
        let bound = chosen.map(|profile| self.bound(profile));
        let running = item.state == "running";
        let reachable = running && item.ssm != Some(false);
        let standing = standing(hosts, bound, account, reachable, &listing.query.profile);
        let host = match hosts {
            Some([host]) => Some(host),
            _ => None,
        };
        let draft = Self::ssm_draft(listing, Some(item));

        let colour = match (running, item.ssm) {
            (true, Some(true)) => success,
            (true, _) => warning,
            _ => ui::mix(muted, gpui::transparent_black(), 0.5),
        };
        let about = div()
            .flex_1()
            .min_w(rems(11.))
            .flex()
            .items_start()
            .gap(rems(0.6))
            .child(ui::dot(colour).mt(rems(0.5)))
            .child(
                div()
                    .min_w_0()
                    .flex_1()
                    .child(div().truncate().font_weight(FontWeight::MEDIUM).child(crate::ai_request::reveal(&item.name)))
                    .child(ui::detail(format!("{} · {} · {}", item.id, state_words(item), agent_words(item)), cx)),
            );

        let mut relation = div().w(rems(15.)).flex_none().min_w_0().flex().flex_col();
        relation = match standing.saved {
            None => relation,
            Some(0) => relation.child(div().text_color(muted).child(tr("Not in Hosts"))),
            Some(1) => relation.child(
                div()
                    .flex()
                    .items_center()
                    .gap(rems(0.35))
                    .child(ui::icon("check").flex_none().size(rems(0.875)).text_color(success))
                    .child(div().min_w_0().truncate().child(match host {
                        Some(host) if host.alias != item.name => {
                            message("In Hosts as {0}", &[&crate::ai_request::reveal(&host.alias)])
                        }
                        _ => tr("In Hosts").to_owned(),
                    })),
            ),
            Some(logins) => relation.child(message("{0} saved logins", &[&logins])),
        };
        match (&standing.blocker, host) {
            (Some(Blocker::Instance), None) => {}
            (Some(blocker), _) if !matches!(blocker, Blocker::Instance) => {
                relation = relation.child(ui::detail(blocker.brief(), cx).whitespace_normal().text_color(warning));
            }
            (_, Some(host)) => {
                let user = if host.user.is_empty() { tr("Terminal default") } else { &host.user };
                relation = relation.child(ui::detail(format!("{} · SSH {}", crate::ai_request::reveal(user), host.port), cx));
            }
            _ => {}
        }
        if let Some(profile) = &standing.connects_with {
            relation = relation.child(
                ui::detail(message("Connects with profile {0}", &[&self.profile_words(profile)]), cx).whitespace_normal(),
            );
        }

        let connecting = matches!(&self.connecting, Some((busy, _)) if *busy == key);
        let step = match (standing.offer, host) {
            (Offer::Add, _) => {
                let draft = draft.clone();
                Some(
                    ui::small_button(id("ec2-add"), Some("plus"), tr("Add to Hosts…"))
                        .outline()
                        .disabled(stale)
                        .on_click(move |_, _, cx| {
                            cx.stop_propagation();
                            open_in_library(Open::NewSsmHost(draft.clone()), cx)
                        }),
                )
            }
            (Offer::Connect, Some(host)) => {
                let (draft, expected, key) = (draft.clone(), host.clone(), key.clone());
                let bound = chosen.unwrap_or_default().to_owned();
                Some(
                    ui::small_button(id("ec2-connect"), None, if connecting { tr("Connecting…") } else { tr("Connect") })
                        .primary()
                        .disabled(stale || self.connecting.is_some())
                        .on_click(cx.listener(move |page, _, window, cx| {
                            cx.stop_propagation();
                            page.connect(draft.clone(), expected.clone(), bound.clone(), key.clone(), window, cx);
                        })),
                )
            }
            (Offer::Edit, Some(host)) => {
                let edit = host.id.clone();
                Some(
                    ui::small_button(id("ec2-edit"), Some("pencil"), tr("Edit host…"))
                        .primary()
                        .disabled(stale)
                        .on_click(move |_, _, cx| {
                            cx.stop_propagation();
                            edit_host_route_in_library(edit.clone(), cx)
                        }),
                )
            }
            (Offer::Show, _) => {
                let query = format!("AWS SSM {} {} {}", draft.account_id, draft.region, draft.instance);
                Some(
                    ui::small_button(id("ec2-show"), Some("server"), tr("Show in Hosts"))
                        .outline()
                        .on_click(cx.listener(move |page, _, window, cx| {
                            cx.stop_propagation();
                            page.show_in_hosts(query.clone(), window, cx);
                        })),
                )
            }
            _ => None,
        };
        let toggle = key.clone();
        let line = div()
            .id(id("ec2-row"))
            .flex()
            .flex_wrap()
            .items_center()
            .gap_x(rems(1.))
            .gap_y(rems(0.5))
            .px(rems(1.))
            .py(rems(0.7))
            .cursor_pointer()
            .when(open, |line| line.bg(ui::selected(cx)))
            .hover(|line| line.bg(ui::mix(muted, gpui::transparent_black(), 0.08)))
            .on_click(cx.listener(move |page, _, _, cx| {
                page.expanded = (page.expanded.as_deref() != Some(toggle.as_str())).then(|| toggle.clone());
                cx.notify();
            }))
            .child(about)
            .child(relation)
            .child(
                div()
                    .w(rems(10.5))
                    .flex_none()
                    .flex()
                    .items_center()
                    .justify_end()
                    .gap(rems(0.5))
                    .children(step)
                    .child(
                        ui::icon(if open { "chevron-up" } else { "chevron-down" })
                            .flex_none()
                            .size(rems(0.875))
                            .text_color(muted),
                    ),
            );
        let mut block = div()
            .flex()
            .flex_col()
            .text_size(rems(0.875))
            .when(!last, |block| block.border_b_1().border_color(border))
            .child(line);
        if !open {
            return block;
        }

        // Opened: what keeps it, the host, what can be done, the instance.
        let mut inside = div()
            .flex()
            .flex_col()
            .gap(rems(0.85))
            .pl(rems(1.975))
            .pr(rems(1.))
            .pt(rems(0.35))
            .pb(rems(1.))
            .bg(ui::selected(cx));
        if let Some(blocker) = &standing.blocker {
            inside = inside.child(
                div()
                    .text_size(rems(0.8))
                    .line_height(gpui::relative(1.5))
                    .text_color(warning)
                    .child(blocker.words(|name| self.profile_words(name), account)),
            );
        }
        if standing.saved.is_some_and(|logins| logins > 1) {
            inside = inside.child(ui::hint(tr("Several SSH hosts use this instance. Choose the login in Hosts."), cx));
        }
        if let Some(host) = host {
            let user = if host.user.is_empty() { tr("Terminal default") } else { &host.user };
            inside = inside.child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap_x(rems(2.))
                    .gap_y(rems(0.6))
                    .child(fact(tr("SSH login"), format!("{} · {}", crate::ai_request::reveal(user), host.port), cx))
                    .when(!host.authentication.is_empty(), |facts| {
                        facts.child(fact(tr("Authentication"), tr(&host.authentication).to_owned(), cx))
                    })
                    .child(fact(
                        tr("AWS profile for connecting"),
                        match chosen {
                            Some(profile) => self.profile_words(profile),
                            None => tr("Not chosen on this computer").to_owned(),
                        },
                        cx,
                    )),
            );
        }
        // A saved host is checked as it connects: with the profile chosen for it and on its own port.
        let asks = match (host, chosen, standing.saved) {
            (Some(host), Some(profile), _) => Some((profile.to_owned(), host.port)),
            (None, _, Some(0)) => Some((listing.query.profile.clone(), 22)),
            _ => None,
        }
        .filter(|_| reachable)
        .map(|(profile, port)| Probe {
            profile,
            account_id: account.to_owned(),
            region: listing.query.region.clone(),
            instance: item.id.clone(),
            port,
        });
        let mut actions = row();
        if let Some(host) = host {
            let shown = host.id.clone();
            actions = actions.child(
                ui::small_button(id("ec2-open-host"), Some("server"), tr("Show in Hosts"))
                    .outline()
                    .on_click(move |_, _, cx| show_host_in_library(shown.clone(), cx)),
            );
        }
        if standing.saved == Some(0) && standing.offer != Offer::Add {
            let draft = draft.clone();
            actions = actions.child(
                ui::small_button(id("ec2-add-open"), Some("plus"), tr("Add to Hosts…"))
                    .outline()
                    .disabled(stale)
                    .on_click(move |_, _, cx| open_in_library(Open::NewSsmHost(draft.clone()), cx)),
            );
        }
        let mut answer = None;
        if let Some(asks) = asks {
            let checking = matches!(&self.probing, Some((probe, _)) if *probe == asks);
            answer = match &self.probed {
                _ if checking => Some(ui::hint(tr("Checking…"), cx)),
                Some((probe, Ok(()))) if *probe == asks => Some(
                    div()
                        .flex()
                        .items_start()
                        .gap(rems(0.35))
                        .child(ui::icon("check").flex_none().mt(rems(0.15)).size(rems(0.875)).text_color(success))
                        .child(ui::hint(
                            message(
                                "SSH responded on port {0} through SSM. Host identity and login were not verified.",
                                &[&asks.port],
                            ),
                            cx,
                        )),
                ),
                Some((probe, Err(error))) if *probe == asks => {
                    Some(ui::hint(crate::ai_request::reveal(tr(error)), cx).text_color(cx.theme().danger))
                }
                _ => None,
            };
            let port = asks.port;
            actions = actions.child(
                ui::small_button(id("ec2-probe"), None, tr("Check SSH via SSM"))
                    .outline()
                    .disabled(stale || self.probing.is_some())
                    .on_click(cx.listener(move |page, _, window, cx| page.probe(asks.clone(), window, cx))),
            );
            if host.is_none() {
                actions = actions.child(ui::hint(message("Port {0}, with the profile above", &[&port]), cx));
            }
        }
        inside = inside.child(div().flex().flex_col().gap(rems(0.45)).child(actions).children(answer));
        let mut facts = div()
            .flex()
            .flex_wrap()
            .gap_x(rems(2.))
            .gap_y(rems(0.6))
            .pt(rems(0.85))
            .border_t_1()
            .border_color(ui::mix(primary, border, 0.12))
            .child(fact(tr("Type"), item.instance_type.clone(), cx))
            .child(fact(tr("Availability zone"), item.zone.clone(), cx))
            .child(fact(tr("AWS account"), self.account_words(account), cx))
            .child(fact(tr("Instance ID"), item.id.clone(), cx));
        if !item.tags.is_empty() {
            facts = facts.child(
                div()
                    .w_full()
                    .flex()
                    .flex_col()
                    .gap(rems(0.3))
                    .child(ui::hint(tr("Tags"), cx))
                    .child(
                        div().flex().flex_wrap().gap(rems(0.4)).children(
                            item.tags.iter().map(|tag| ui::tag(crate::ai_request::reveal(tag), cx).max_w(rems(18.))),
                        ),
                    ),
            );
        }
        block = block.child(inside.child(facts));
        block
    }

    /// Shows Hosts narrowed to the logins saved for one instance.
    fn show_in_hosts(&mut self, query: String, window: &mut Window, cx: &mut Context<Self>) {
        let _ = self.parent.update(cx, |parent, cx| {
            parent.scope = Scope::All;
            parent.show(Page::Hosts, window, cx);
            parent.search.update(cx, |input, cx| input.set_value(query.clone(), window, cx));
        });
    }
}

/// Whether the profile read again for an instance is still the one its row was shown with.
pub(super) fn still_bound(chosen: Option<&str>, shown: &str) -> bool {
    !shown.is_empty() && chosen == Some(shown)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACCOUNT: &str = "123456789012";

    fn saved_host() -> SshHost {
        SshHost {
            id: "host-1".into(),
            alias: "web-1".into(),
            user: "frank".into(),
            port: 2222,
            key_id: None,
            authentication: "SSH key".into(),
            ready: true,
            readiness: "Ready",
            locked: false,
        }
    }

    fn bound(profile: &str) -> Option<Bound<'_>> {
        Some(Bound {
            profile,
            present: true,
            account: None,
        })
    }

    #[test]
    fn a_saved_host_names_the_first_thing_that_keeps_it_from_connecting() {
        let host = saved_host();
        assert_eq!(blocker(&host, bound("default"), ACCOUNT, true), None);
        assert_eq!(blocker(&host, None, ACCOUNT, true), Some(Blocker::Unbound));
        assert_eq!(blocker(&host, bound(""), ACCOUNT, true), Some(Blocker::Unbound));
        // A stopped instance is said first: nothing done here changes it.
        assert_eq!(blocker(&host, None, ACCOUNT, false), Some(Blocker::Instance));
        let needs_key = SshHost {
            ready: false,
            readiness: "Needs key",
            ..host.clone()
        };
        assert_eq!(blocker(&needs_key, None, ACCOUNT, true), Some(Blocker::Host("Needs key")));
        let locked = SshHost {
            ready: false,
            locked: true,
            ..host.clone()
        };
        assert_eq!(blocker(&locked, bound("default"), ACCOUNT, true), Some(Blocker::Locked));
    }

    #[test]
    fn a_profile_that_cannot_reach_the_instances_account_is_said_before_connecting() {
        let host = saved_host();
        let known = |account| {
            Some(Bound {
                profile: "ops",
                present: true,
                account,
            })
        };
        // The profile's files, or AWS since the page opened, say which account it signs in to.
        assert_eq!(blocker(&host, known(Some(ACCOUNT)), ACCOUNT, true), None);
        assert_eq!(
            blocker(&host, known(Some("210987654321")), ACCOUNT, true),
            Some(Blocker::Foreign("ops".into()))
        );
        // Keys that were never verified here are not guessed at: the connection checks them.
        assert_eq!(blocker(&host, known(None), ACCOUNT, true), None);
        let gone = Some(Bound {
            profile: "ops",
            present: false,
            account: Some(ACCOUNT),
        });
        assert_eq!(blocker(&host, gone, ACCOUNT, true), Some(Blocker::Missing("ops".into())));
    }

    #[test]
    fn each_row_offers_the_one_step_its_standing_allows() {
        let host = saved_host();
        let one = std::slice::from_ref(&host);
        let offer = |hosts, bound, reachable| standing(hosts, bound, ACCOUNT, reachable, "default").offer;
        // Nothing is said of Hosts before the library is read.
        let unread = standing(None, None, ACCOUNT, true, "default");
        assert_eq!((unread.saved, unread.offer), (None, Offer::Nothing));
        assert_eq!(offer(Some(&[][..]), None, true), Offer::Add);
        // A stopped instance offers nothing in its row. It can still be saved from the opened row.
        let stopped = standing(Some(&[]), None, ACCOUNT, false, "default");
        assert_eq!((stopped.offer, stopped.blocker), (Offer::Nothing, Some(Blocker::Instance)));
        assert_eq!(offer(Some(one), bound("default"), true), Offer::Connect);
        assert_eq!(offer(Some(one), None, true), Offer::Edit);
        assert_eq!(offer(Some(one), bound("default"), false), Offer::Nothing);
        let needs_key = SshHost {
            ready: false,
            readiness: "Needs key",
            ..host.clone()
        };
        assert_eq!(offer(Some(std::slice::from_ref(&needs_key)), bound("default"), true), Offer::Edit);
        let locked = SshHost {
            ready: false,
            locked: true,
            ..host.clone()
        };
        assert_eq!(offer(Some(std::slice::from_ref(&locked)), bound("default"), true), Offer::Nothing);
        let second = SshHost {
            id: "host-2".into(),
            user: "ops".into(),
            ..host.clone()
        };
        let several = standing(Some(&[host.clone(), second]), bound("default"), ACCOUNT, true, "default");
        assert_eq!((several.saved, several.offer, several.blocker), (Some(2), Offer::Show, None));
    }

    #[test]
    fn the_profile_the_list_was_read_with_does_not_keep_a_host_from_connecting() {
        let host = saved_host();
        let one = std::slice::from_ref(&host);
        let same = standing(Some(one), bound("default"), ACCOUNT, true, "default");
        assert_eq!((same.offer, same.connects_with), (Offer::Connect, None));
        // The row says which profile the connection uses when it is another than the one browsed with.
        let other = standing(Some(one), bound("ops"), ACCOUNT, true, "default");
        assert_eq!((other.offer, other.connects_with), (Offer::Connect, Some("ops".into())));
        // A host that cannot connect says why instead.
        let unbound = standing(Some(one), None, ACCOUNT, true, "default");
        assert_eq!(unbound.connects_with, None);
    }

    #[test]
    fn a_connection_goes_ahead_only_with_the_profile_its_row_showed() {
        assert!(still_bound(Some("default"), "default"));
        assert!(!still_bound(Some("ops"), "default"));
        assert!(!still_bound(None, "default"));
        assert!(!still_bound(Some(""), ""));
    }

    #[test]
    fn instances_are_filtered_by_state_and_by_what_hosts_holds() {
        let mut row = preview_instance();
        assert!(Filter::All.matches(&row, None, "web-1 0123 environment=dev"));
        assert!(!Filter::All.matches(&row, None, "web-1 environment=prod"));
        assert!(Filter::Running.matches(&row, None, ""));
        assert!(!Filter::Stopped.matches(&row, None, ""));
        assert!(!Filter::Offline.matches(&row, None, ""));
        row.ssm = None;
        assert!(!Filter::Offline.matches(&row, None, ""));
        row.ssm = Some(false);
        assert!(Filter::Offline.matches(&row, None, ""));
        // Until the library is read, an instance is neither saved nor unsaved.
        assert!(!Filter::Saved.matches(&row, None, ""));
        assert!(!Filter::Unsaved.matches(&row, None, ""));
        assert!(Filter::Unsaved.matches(&row, Some(0), ""));
        assert!(!Filter::Saved.matches(&row, Some(0), ""));
        assert!(Filter::Saved.matches(&row, Some(2), ""));
        assert!(!Filter::Saved.matches(&row, Some(2), "no-such-name"));
        assert_eq!(Filter::OPTIONS.map(|(filter, _)| filter.label()).len(), 6);
    }
}
