//! Profile discovery is local. AWS is asked about the profile and region chosen on a resource tab, and when a profile is
//! verified or signed in to again.
use super::*;
use crate::ui;
use gpui::{Div, FontWeight, Task, rems};
use gpui_component::{
    ActiveTheme, Disableable, IndexPath,
    button::ButtonVariants,
    select::{Select, SelectEvent, SelectState},
    tooltip::Tooltip,
};
use lunport_service::aws::{self, Identity, Instance, ProfileKind, ProfileSummary};
use lunport_service::desktop_core::LibrarySnapshot;
use std::collections::HashMap;

use tokio::sync::oneshot;

mod ec2;
mod enrollment;
mod profiles;
mod rds;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tab {
    Profiles,
    Ec2,
    Rds,
}

fn browse(page: &LibraryPage, tab: Tab, window: &mut Window, cx: &mut App) {
    if let Ok(doc) = page.view.clone().downcast::<AwsPage>() {
        doc.update(cx, |page, cx| {
            if page.enrollment.is_none() && page.signing_in.is_none() {
                page.switch(tab, window, cx);
            }
        });
    }
}

pub(super) fn browse_rds(page: &LibraryPage, window: &mut Window, cx: &mut App) {
    browse(page, Tab::Rds, window, cx);
}

pub(super) fn browse_ec2(page: &LibraryPage, window: &mut Window, cx: &mut App) {
    browse(page, Tab::Ec2, window, cx);
}

const PAGE_SIZE: usize = 20;

/// How long a region that lost the keyboard waits before it is read, so that the press that took the keyboard is dealt with
/// first: a tab or a profile it chose reads for itself.
const SETTLE: std::time::Duration = std::time::Duration::from_millis(150);

/// The profile and region a list is asked for.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Query {
    profile: String,
    region: String,
}

/// A list as AWS gave it: what was asked, whose resources they are, and the resources. Everything done with a row uses the
/// list's own query and account, never what has been typed above it since.
struct Listing<T> {
    query: Query,
    identity: Identity,
    rows: Vec<T>,
}

enum Rows {
    Ec2(Vec<Instance>),
    Rds(Vec<aws::RdsInstance>),
}

/// Whether a list is asked of AWS. `edited` is what the scope bar holds, `loaded` what the list on screen was read with,
/// `pending` what is being read and `refused` what AWS last refused. Pressing Enter, leaving the field and Refresh are one
/// request while it is under way; what is on screen, or was refused, is read again only when asked to with `again`.
fn asks(edited: &Query, loaded: Option<&Query>, pending: Option<&Query>, refused: Option<&Query>, again: bool) -> bool {
    !edited.profile.is_empty()
        && !edited.region.is_empty()
        && pending != Some(edited)
        && (again || (loaded != Some(edited) && refused != Some(edited)))
}

/// The region to put in the field when a profile is chosen: the one that profile last read a list in. A region that was typed
/// and not read yet stays, as does one that is already there.
fn returning_region(typed: &str, asked: Option<&str>, remembered: Option<&str>) -> Option<String> {
    let unread = asked.is_some_and(|asked| asked != typed);
    remembered.filter(|region| !unread && *region != typed).map(str::to_owned)
}

pub(super) fn page(window: &mut Window, cx: &mut Context<Connections>) -> LibraryPage {
    let parent = cx.entity();
    let page = cx.new(|cx| {
        cx.observe(&parent, |_, _, cx| cx.notify()).detach();
        let profile = cx.new(|cx| SelectState::new(Vec::<profiles::Choice>::new(), None, window, cx));
        let region = cx.new(|cx| InputState::new(window, cx).default_value("ap-northeast-1"));
        let search = cx.new(|cx| crate::i18n::input("Search by name, ID or tag", window, cx));
        cx.subscribe_in(
            &profile,
            window,
            |page: &mut AwsPage, _, _: &SelectEvent<Vec<profiles::Choice>>, window, cx| page.profile_chosen(window, cx),
        )
        .detach();
        cx.subscribe_in(&region, window, |page: &mut AwsPage, _, event: &InputEvent, window, cx| match event {
            // Typing reads nothing: the list on screen stays until the region is entered.
            InputEvent::Change => cx.notify(),
            InputEvent::PressEnter { .. } => page.read(true, window, cx),
            InputEvent::Blur => page.region_left(window, cx),
            InputEvent::Focus => {}
        })
        .detach();
        // Searching leaves a check or a connection that is under way alone.
        cx.subscribe(&search, |page: &mut AwsPage, _, event: &InputEvent, cx| {
            if matches!(event, InputEvent::Change) {
                page.offset = 0;
                cx.notify();
            }
        })
        .detach();
        AwsPage {
            parent: parent.downgrade(),
            profiles: Vec::new(),
            listed: false,
            profile,
            region,
            search,
            enrollment: None,
            tab: Tab::Profiles,
            ec2: None,
            rds: None,
            reading: None,
            refused: None,
            asked_region: None,
            regions: HashMap::new(),
            checks: HashMap::new(),
            checking: None,
            signing_in: None,
            filter: ec2::Filter::All,
            access: rds::Access::All,
            offset: 0,
            expanded: None,
            probing: None,
            probed: None,
            connecting: None,
            error: None,
            pending: None,
            enrolled: None,
        }
    });
    page.update(cx, |page, cx| page.setup(window, cx));
    LibraryPage::idle(page.into())
}

struct AwsPage {
    parent: WeakEntity<Connections>,
    /// What this computer's files say of its profiles.
    profiles: Vec<ProfileSummary>,
    /// Whether the profiles were looked for at all.
    listed: bool,
    /// The scope bar's profile, by the name it is saved under.
    profile: Entity<SelectState<Vec<profiles::Choice>>>,
    region: Entity<InputState>,
    search: Entity<InputState>,
    enrollment: Option<enrollment::Form>,
    tab: Tab,
    ec2: Option<Listing<Instance>>,
    rds: Option<Listing<aws::RdsInstance>>,
    /// The list being read, for which tab and query. Dropping the task discards its answer.
    reading: Option<(Tab, Query, Task<()>)>,
    /// What AWS answered instead of the last list asked of it, and for which tab and query. A check, a sign-in and a
    /// connection that fail are told elsewhere.
    refused: Option<(Tab, Query, String)>,
    /// The region of the last list asked for, to tell a region that was typed and not read yet.
    asked_region: Option<String>,
    /// The region each profile last read a list in, until the window closes.
    regions: HashMap<String, String>,
    /// What AWS said of each profile when it was last asked, by the profile's name.
    checks: HashMap<String, profiles::Check>,
    /// The profile being verified or signed in to.
    checking: Option<(String, Task<()>)>,
    /// Ends the wait for a sign-in in the browser when dropped.
    signing_in: Option<oneshot::Sender<()>>,
    filter: ec2::Filter,
    access: rds::Access,
    offset: usize,
    /// The one row that is open, by its account, region and resource.
    expanded: Option<String>,
    /// The check of an SSH port that is under way, and the last one's answer with what was asked.
    probing: Option<(ec2::Probe, Task<()>)>,
    probed: Option<(ec2::Probe, Result<(), String>)>,
    /// The row a terminal or a console is being opened for.
    connecting: Option<(String, Task<()>)>,
    /// Why the profiles could not be read, or what kept a terminal or a console from opening.
    error: Option<String>,
    /// Reading the profiles, or a step of an enrollment.
    pending: Option<Task<()>>,
    /// The profile an enrollment has just saved, until the page moves on from it.
    enrolled: Option<String>,
}

/// This moment, in milliseconds after the epoch.
fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_millis() as u64)
}

fn alias(instance: &Instance) -> String {
    let name = instance.name.trim();
    if name.is_empty()
        || name.starts_with('-')
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._@%-".contains(&b))
    {
        instance.id.clone()
    } else {
        name.to_owned()
    }
}

impl AwsPage {
    /// What the scope bar holds.
    fn query(&self, cx: &App) -> Query {
        Query {
            profile: self.profile.read(cx).selected_value().cloned().unwrap_or_default(),
            region: self.region.read(cx).value().trim().to_owned(),
        }
    }

    /// What the list of a tab was read with.
    fn loaded(&self, tab: Tab) -> Option<&Query> {
        match tab {
            Tab::Profiles => None,
            Tab::Ec2 => self.ec2.as_ref().map(|listing| &listing.query),
            Tab::Rds => self.rds.as_ref().map(|listing| &listing.query),
        }
    }

    /// The region a profile is asked in when no list is: the one it last read a list in, else the scope bar's.
    fn region_for(&self, profile: &str, cx: &App) -> String {
        self.regions
            .get(profile)
            .cloned()
            .unwrap_or_else(|| self.region.read(cx).value().trim().to_owned())
    }

    /// Forgets what AWS has said, as when a sign-in may have replaced the session other profiles share.
    fn forget(&mut self) {
        self.ec2 = None;
        self.rds = None;
        self.reading = None;
        self.refused = None;
        self.checks.clear();
        self.checking = None;
        self.signing_in = None;
        self.probing = None;
        self.probed = None;
        self.connecting = None;
        self.error = None;
        self.expanded = None;
        self.offset = 0;
    }

    /// Reads the profiles this computer has. Nothing is asked of AWS.
    fn setup(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.pending.is_some() {
            return;
        }
        self.error = None;
        #[cfg(debug_assertions)]
        if SsmDraft::previewing() {
            self.preview_setup(window, cx);
            return;
        }
        let work = cx.background_executor().spawn(async { aws::profile_summaries() });
        self.pending = Some(cx.spawn_in(window, async move |view, cx| {
            let found = work.await;
            let _ = view.update_in(cx, |page, window, cx| {
                page.pending = None;
                page.listed = true;
                match found {
                    Ok(profiles) => page.set_profiles(profiles, None, window, cx),
                    Err(error) => {
                        page.set_profiles(Vec::new(), None, window, cx);
                        page.error = Some(error);
                    }
                }
                page.read(false, window, cx);
                cx.notify();
            });
        }));
        cx.notify();
    }

    fn set_profiles(
        &mut self,
        profiles: Vec<ProfileSummary>,
        preferred: Option<&str>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let choices = profiles::Choice::list(&profiles);
        self.checks.retain(|name, _| profiles.iter().any(|profile| profile.name == *name));
        self.profiles = profiles;
        self.profile.update(cx, |select, cx| {
            let index = preferred
                .or_else(|| select.selected_value().map(String::as_str))
                .and_then(|previous| choices.iter().position(|choice| choice.name == previous))
                .or_else(|| (!choices.is_empty()).then_some(0))
                .map(IndexPath::new);
            select.set_items(choices, window, cx);
            select.set_selected_index(index, window, cx);
        });
    }

    /// Reads the list of the tab on screen for what the scope bar holds, unless that is the answer already there or under
    /// way. `again` reads it anyway, as Refresh and Enter do.
    fn read(&mut self, again: bool, window: &mut Window, cx: &mut Context<Self>) {
        let tab = self.tab;
        if tab == Tab::Profiles || self.enrollment.is_some() {
            return;
        }
        let query = self.query(cx);
        let pending = self.reading.as_ref().filter(|(reading, ..)| *reading == tab).map(|(_, query, _)| query);
        let refused = self.refused.as_ref().filter(|(refused, ..)| *refused == tab).map(|(_, query, _)| query);
        if !asks(&query, self.loaded(tab), pending, refused, again) {
            return;
        }
        #[cfg(debug_assertions)]
        let first = self.asked_region.is_none();
        self.asked_region = Some(query.region.clone());
        self.refused = None;
        self.error = None;
        #[cfg(debug_assertions)]
        if SsmDraft::previewing() {
            self.reading = None;
            let answer = self.preview_answer(tab, &query, first);
            self.receive(tab, query, answer, cx);
            return;
        }
        let asked = query.clone();
        let work = cx.background_executor().spawn(async move {
            if tab == Tab::Rds {
                aws::rds(&asked.profile, &asked.region).map(|(identity, rows)| (identity, Rows::Rds(rows)))
            } else {
                aws::instances(&asked.profile, &asked.region).map(|(identity, rows)| (identity, Rows::Ec2(rows)))
            }
        });
        let task = cx.spawn_in(window, async move |view, cx| {
            let answer = work.await;
            let _ = view.update(cx, |page, cx| {
                if let Some((tab, query, _)) = page.reading.take() {
                    page.receive(tab, query, answer, cx);
                }
            });
        });
        self.reading = Some((tab, query, task));
        cx.notify();
    }

    fn receive(&mut self, tab: Tab, query: Query, answer: Result<(Identity, Rows), String>, cx: &mut Context<Self>) {
        if tab == self.tab {
            self.offset = 0;
        }
        match answer {
            Ok((identity, rows)) => {
                self.regions.insert(query.profile.clone(), query.region.clone());
                let check = self.checks.entry(query.profile.clone()).or_default();
                check.identity = Some((identity.clone(), now()));
                check.error = None;
                match rows {
                    Rows::Ec2(rows) => self.ec2 = Some(Listing { query, identity, rows }),
                    Rows::Rds(rows) => self.rds = Some(Listing { query, identity, rows }),
                }
            }
            // A list that could not be read again is not left on screen as if it still stood.
            Err(error) => {
                match tab {
                    Tab::Ec2 => self.ec2 = None,
                    Tab::Rds => self.rds = None,
                    Tab::Profiles => {}
                }
                self.refused = Some((tab, query, error));
            }
        }
        cx.notify();
    }

    /// The region field lost the keyboard: its region is read, unless what took the keyboard reads for itself.
    fn region_left(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let tab = self.tab;
        cx.spawn_in(window, async move |view, cx| {
            cx.background_executor().timer(SETTLE).await;
            let _ = view.update_in(cx, |page, window, cx| {
                let choosing = page.profile.read(cx).focus_handle(cx).contains_focused(window, cx);
                if page.tab == tab && !choosing {
                    page.read(false, window, cx);
                }
            });
        })
        .detach();
    }

    /// Brings back the region a profile last read a list in, unless one was typed and not read yet.
    fn return_region(&mut self, profile: &str, window: &mut Window, cx: &mut Context<Self>) {
        let typed = self.region.read(cx).value().trim().to_owned();
        let remembered = self.regions.get(profile).map(String::as_str);
        if let Some(region) = returning_region(&typed, self.asked_region.as_deref(), remembered) {
            self.asked_region = Some(region.clone());
            self.region.update(cx, |input, cx| input.set_value(region, window, cx));
        }
    }

    /// A profile was chosen in the scope bar: its list is read at once.
    fn profile_chosen(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let profile = self.query(cx).profile;
        self.return_region(&profile, window, cx);
        self.read(false, window, cx);
        cx.notify();
    }

    /// Opens a resource tab with a profile chosen in its scope bar.
    fn browse(&mut self, profile: &str, tab: Tab, window: &mut Window, cx: &mut Context<Self>) {
        self.profile
            .update(cx, |select, cx| select.set_selected_value(&profile.to_owned(), window, cx));
        self.return_region(profile, window, cx);
        self.switch(tab, window, cx);
        // The tab may be the one already on screen.
        self.read(false, window, cx);
    }

    fn switch(&mut self, tab: Tab, window: &mut Window, cx: &mut Context<Self>) {
        if self.tab == tab {
            return;
        }
        self.tab = tab;
        self.enrolled = None;
        self.offset = 0;
        self.expanded = None;
        self.error = None;
        self.filter = ec2::Filter::All;
        self.access = rds::Access::All;
        self.search.update(cx, |search, cx| {
            search.set_value("", window, cx);
            search.set_placeholder(
                if tab == Tab::Rds {
                    tr("Search by name or engine")
                } else {
                    tr("Search by name, ID or tag")
                },
                window,
                cx,
            );
        });
        self.read(false, window, cx);
        cx.notify();
    }

    /// The page of a list that is shown and the buttons to its neighbours, when the list has more than one.
    fn pager(&self, offset: usize, count: usize, cx: &mut Context<Self>) -> Option<Div> {
        (count > PAGE_SIZE).then(|| {
            let next = offset + PAGE_SIZE;
            row()
                .flex_nowrap()
                .child(ui::hint(
                    message("{0}–{1} of {2}", &[&(offset + 1), &next.min(count), &count]),
                    cx,
                ))
                .child(
                    ui::icon_button("aws-prev", "chevron-left", tr("Previous"))
                        .disabled(offset == 0)
                        .on_click(cx.listener(move |page, _, _, cx| {
                            page.offset = offset.saturating_sub(PAGE_SIZE);
                            cx.notify();
                        })),
                )
                .child(
                    ui::icon_button("aws-next", "chevron-right", tr("Next"))
                        .disabled(next >= count)
                        .on_click(cx.listener(move |page, _, _, cx| {
                            page.offset = next;
                            cx.notify();
                        })),
                )
        })
    }

    /// A query in words, beside the other it is told from: its region, and its profile too when they differ in that.
    fn query_words(&self, query: &Query, other: &Query) -> String {
        if query.profile == other.profile {
            query.region.clone()
        } else {
            format!("{} · {}", self.profile_words(&query.profile), query.region)
        }
    }

    /// Whose resources a profile reaches: the account and identity AWS answered for the list on screen or for a check, else
    /// the account the profile's files state, which AWS has not confirmed.
    fn who(&self, profile: &str) -> Option<(String, Option<String>)> {
        let listed = match self.tab {
            Tab::Ec2 => self.ec2.as_ref().map(|listing| (&listing.query, &listing.identity)),
            Tab::Rds => self.rds.as_ref().map(|listing| (&listing.query, &listing.identity)),
            Tab::Profiles => None,
        };
        let answered = listed
            .filter(|(query, _)| query.profile == profile)
            .map(|(_, identity)| identity)
            .or_else(|| Some(&self.checks.get(profile)?.identity.as_ref()?.0));
        match answered {
            Some(identity) => Some((identity.account_id.clone(), Some(identity.arn.clone()))),
            None => Some((self.account_of(profile)?.to_owned(), None)),
        }
    }

    /// One line in place of a form: the profile and region a list is read with, whose resources they are, and Refresh.
    fn scope_bar(&self, cx: &mut Context<Self>) -> Div {
        let (success, muted) = {
            let theme = cx.theme();
            (theme.success, theme.muted_foreground)
        };
        let query = self.query(cx);
        let reading = matches!(&self.reading, Some((tab, ..)) if *tab == self.tab);
        let label = |text: &'static str| div().flex_none().text_size(rems(0.8)).text_color(muted).child(text);
        let mut bar = div()
            .flex_none()
            .flex()
            .flex_wrap()
            .items_center()
            .gap_x(rems(0.6))
            .gap_y(rems(0.5))
            .child(label(tr("AWS profile")))
            .child(
                div()
                    .w(rems(17.))
                    .child(Select::new(&self.profile).h(rems(2.)).text_size(rems(0.875))),
            )
            .child(label(tr("AWS region")).ml(rems(0.4)))
            .child(
                div()
                    .w(rems(9.5))
                    .child(Input::new(&self.region).h(rems(2.)).text_size(rems(0.875))),
            )
            .child(
                ui::small_button("aws-refresh-list", Some("refresh-cw"), tr("Refresh"))
                    .outline()
                    .h(rems(2.))
                    .disabled(reading || query.profile.is_empty() || query.region.is_empty())
                    .on_click(cx.listener(|page, _, window, cx| page.read(true, window, cx))),
            )
            .when(reading, |bar| bar.child(ui::hint(tr("Reading…"), cx)));
        // Whose list it is comes last, so a narrow window moves it to a line of its own and keeps the fields together.
        if let Some((account, arn)) = self.who(&query.profile) {
            let mut identity = div()
                .id("aws-identity")
                .min_w_0()
                .flex()
                .items_center()
                .gap(rems(0.4))
                .text_size(rems(0.8))
                .child(ui::dot(if arn.is_some() {
                    success
                } else {
                    ui::mix(muted, gpui::transparent_black(), 0.5)
                }))
                .child(div().truncate().child(self.account_words(&account)));
            if let Some(arn) = arn {
                let name = crate::ai_request::reveal(profiles::principal(&arn));
                let arn: SharedString = crate::ai_request::reveal(&arn).into();
                identity = identity
                    .child(div().truncate().text_color(muted).child(name))
                    .tooltip(move |window, cx| Tooltip::new(arn.clone()).build(window, cx));
            }
            bar = bar.child(identity);
        }
        bar
    }

    /// Reading the profiles again and adding one, where the profiles are listed or missed.
    fn profile_actions(&self, cx: &mut Context<Self>) -> Div {
        let busy = self.pending.is_some() || self.checking.is_some();
        let reload = ui::small_button("aws-refresh", Some("refresh-cw"), tr("Reload profiles"))
            .outline()
            .disabled(busy)
            .on_click(cx.listener(|page, _, window, cx| page.setup(window, cx)));
        let add = ui::small_button("aws-add", Some("plus"), tr("Add SSO profile"))
            .disabled(busy)
            .on_click(cx.listener(|page, _, window, cx| page.open_sso(window, cx)));
        // Adding one is the step to take only while there is none to choose.
        if self.profiles.is_empty() {
            row().justify_center().child(add.primary()).child(reload)
        } else {
            row().child(reload).child(add.outline())
        }
    }

    /// Under the scope bar: the list, the one being read, or why there is none.
    fn resources(&self, cx: &mut Context<Self>) -> Div {
        let tab = self.tab;
        let edited = self.query(cx);
        let pending = self.reading.as_ref().filter(|(reading, ..)| *reading == tab).map(|(_, query, _)| query.clone());
        let mut panel = div().flex_none().flex().flex_col().gap(rems(0.75));
        if let Some(loaded) = self.loaded(tab).cloned() {
            // The list stays while another is read or a region is typed, so it is said whose it is.
            let note = match &pending {
                Some(pending) if *pending == loaded => None,
                Some(pending) => Some(message(
                    "Reading {0}. The list below still shows {1}.",
                    &[&self.query_words(pending, &loaded), &self.query_words(&loaded, pending)],
                )),
                None if loaded != edited && !edited.region.is_empty() => Some(message(
                    "The list shows {0}. Press Enter in the region field to read {1}.",
                    &[&self.query_words(&loaded, &edited), &self.query_words(&edited, &loaded)],
                )),
                None => None,
            };
            panel = panel.children(note.map(|note| ui::hint(note, cx)));
            let stale = pending.is_some();
            return panel.child(match (tab, &self.ec2, &self.rds) {
                (Tab::Rds, _, Some(listing)) => self.rds_panel(listing, stale, cx),
                (_, Some(listing), _) => self.ec2_panel(listing, stale, cx),
                _ => div(),
            });
        }
        if let Some(pending) = pending {
            return panel.child(ui::hint(
                message("Reading {0}…", &[&self.query_words(&pending, &Query::default())]),
                cx,
            ));
        }
        if let Some((_, query, error)) = self.refused.as_ref().filter(|(refused, ..)| *refused == tab) {
            let sso = self
                .profiles
                .iter()
                .any(|profile| profile.name == query.profile && profile.kind == ProfileKind::Sso);
            let signing_in = self.signing_in.is_some();
            let mut actions = row();
            // Signing in again only helps a profile that signs in. Keys are fixed where they are kept.
            if sso && signing_in {
                actions = actions
                    .child(
                        ui::small_button("aws-refused-cancel", None, tr("Cancel"))
                            .outline()
                            .on_click(cx.listener(|page, _, _, cx| page.cancel_sign_in(cx))),
                    )
                    .child(ui::hint(tr("Finish signing in to AWS in your browser."), cx));
            } else if sso {
                let profile = query.profile.clone();
                actions = actions.child(
                    ui::small_button("aws-refused-sign-in", None, tr("Sign in again"))
                        .primary()
                        .disabled(self.checking.is_some())
                        .on_click(cx.listener(move |page, _, window, cx| {
                            page.check_profile(profile.clone(), true, window, cx)
                        })),
                );
            }
            if !signing_in {
                actions = actions.child(self.enter_by_hand(cx));
            }
            let failed = self.checks.get(&query.profile).and_then(|check| check.error.clone());
            return panel
                .child(ui::alert(crate::ai_request::reveal(tr(error)), None, cx))
                .children(failed.map(|error| ui::alert(crate::ai_request::reveal(tr(&error)), None, cx)))
                .child(ui::hint(
                    message(
                        "Asked with {0} in {1}.",
                        &[&self.profile_words(&query.profile), &query.region],
                    ),
                    cx,
                ))
                .child(actions);
        }
        panel.child(ui::hint(
            if edited.region.is_empty() {
                tr("Enter the AWS region to read, such as ap-northeast-1.")
            } else {
                tr("Press Refresh to read this region.")
            },
            cx,
        ))
    }

    /// Entering a resource by hand keeps the profile and region chosen here.
    fn enter_by_hand(&self, cx: &mut Context<Self>) -> gpui_component::button::Button {
        if self.tab == Tab::Rds {
            let draft = self.enter_endpoint(cx);
            ui::small_button("aws-by-hand", Some("plus"), tr("Enter endpoint manually"))
                .outline()
                .on_click(move |_, _, cx| open_in_library(Open::NewRds(Box::new(draft.clone())), cx))
        } else {
            let draft = self.enter_instance(cx);
            ui::small_button("aws-by-hand", Some("plus"), tr("Enter instance ID manually"))
                .outline()
                .on_click(move |_, _, cx| open_in_library(Open::NewSsmHost(draft.clone()), cx))
        }
    }
}

fn row() -> Div {
    div()
        .flex()
        .flex_wrap()
        .items_center()
        .gap(rems(0.5))
        .text_size(rems(0.825))
}

impl Render for AwsPage {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let busy = self.pending.is_some();
        if let Some(form) = &self.enrollment {
            return ui::page("aws-sso")
                .child(ui::page_header(
                    "AWS IAM Identity Center",
                    None,
                    None,
                    None,
                    cx,
                ))
                .child(form.render(busy, cx))
                .when_some(self.error.as_ref(), |page, error| {
                    page.child(ui::alert(crate::ai_request::reveal(tr(error)), None, cx))
                });
        }
        let none = self.profiles.is_empty();
        let view = cx.weak_entity();
        let tabs = ui::tabs(
            "aws-pages",
            &[tr("Profiles"), "EC2", "RDS"],
            self.tab as usize,
            move |index, window, cx| {
                let _ = view.update(cx, |page, cx| {
                    page.switch([Tab::Profiles, Tab::Ec2, Tab::Rds][index], window, cx);
                });
            },
            cx,
        );
        // The header holds no buttons, so the tabs stay where they are from one tab to the next.
        let page = ui::page("aws-panel")
            .child(ui::page_header(
                "AWS",
                None,
                Some(
                    tr("Browse EC2 and RDS with the AWS profiles on this computer, and add what you find to Hosts and Databases.")
                        .into(),
                ),
                None,
                cx,
            ))
            .child(tabs.flex_none());
        let error = self
            .error
            .as_ref()
            .map(|error| ui::alert(crate::ai_request::reveal(tr(error)), None, cx).flex_none());
        if none {
            return if busy || !self.listed {
                page.child(ui::hint(tr("Loading…"), cx))
            } else {
                page.children(error).child(
                    ui::placeholder(
                        "user",
                        tr("No AWS profiles on this computer"),
                        tr("Add an SSO profile here, or set one up in the AWS configuration files and reload."),
                        cx,
                    )
                    .flex_none()
                    .child(self.profile_actions(cx)),
                )
            };
        }
        if self.tab == Tab::Profiles {
            return page.children(error).child(self.profiles_panel(cx));
        }
        if self.query(cx).profile.is_empty() {
            return page.children(error).child(
                ui::notice(cx)
                    .flex_none()
                    .child(tr("None of this computer's AWS profiles can be used as it is. Open Profiles to see why, or add an SSO profile there.")),
            );
        }
        page.child(self.scope_bar(cx)).children(error).child(self.resources(cx))
    }
}

#[cfg(debug_assertions)]
pub(crate) fn preview_rds() -> crate::workspace::RdsDraft {
    let scope = preview_draft();
    crate::workspace::RdsDraft::new(
        scope.account_id,
        scope.region,
        scope.profile,
        Some(&rds::preview_rows()[0]),
    )
}

#[cfg(debug_assertions)]
pub(super) fn preview_draft() -> SsmDraft {
    SsmDraft {
        alias: "web-1".into(),
        account_id: "123456789012".into(),
        region: "ap-northeast-1".into(),
        instance: "i-0123456789abcdef0".into(),
        profile: "default".into(),
    }
}

#[cfg(any(debug_assertions, test))]
fn preview_instance() -> Instance {
    Instance {
        id: "i-0123456789abcdef0".into(),
        name: "web-1".into(),
        state: "running".into(),
        zone: "ap-northeast-1a".into(),
        instance_type: "t3.small".into(),
        tags: vec!["service=web".into(), "environment=dev".into()],
        ssm: Some(true),
    }
}

/// The profile a preview browses with, as an enrollment names one, and one of another account.
#[cfg(debug_assertions)]
const PREVIEW_PROFILE: &str = "SSO 123456789012/AdministratorAccess (0123456789ab)";
#[cfg(debug_assertions)]
const PREVIEW_ELSEWHERE: &str = "SSO 210987654321/ReadOnly (0123456789ab)";

#[cfg(debug_assertions)]
impl AwsPage {
    /// Profiles of two accounts, of every kind: enrolled with and without the account's name, shared, keys and unusable.
    fn preview_profiles() -> Vec<ProfileSummary> {
        let profile = |name: &str, kind, account: Option<&str>, role: Option<&str>| ProfileSummary {
            name: name.into(),
            kind,
            enrolled: name.starts_with("SSO "),
            account_id: account.map(str::to_owned),
            account_name: None,
            role: role.map(str::to_owned),
        };
        vec![
            ProfileSummary {
                account_name: Some("acme-prod".into()),
                ..profile(PREVIEW_PROFILE, ProfileKind::Sso, Some("123456789012"), Some("AdministratorAccess"))
            },
            profile(
                "SSO 123456789012/ReadOnly (0123456789ab)",
                ProfileKind::Sso,
                Some("123456789012"),
                Some("ReadOnly"),
            ),
            profile(PREVIEW_ELSEWHERE, ProfileKind::Sso, Some("210987654321"), Some("ReadOnly")),
            profile("default", ProfileKind::Keys, None, None),
            profile("legacy", ProfileKind::Unavailable, None, None),
            profile("ops", ProfileKind::Sso, Some("123456789012"), Some("ops")),
        ]
    }

    /// Who a synthetic profile is.
    fn preview_identity(&self, profile: &str) -> Identity {
        let known = self.profiles.iter().find(|known| known.name == profile);
        let account = known
            .and_then(|known| known.account_id.clone())
            .unwrap_or_else(|| preview_draft().account_id);
        let arn = match known.and_then(|known| known.role.as_deref()) {
            Some(role) => format!(
                "arn:aws:sts::{account}:assumed-role/AWSReservedSSO_{role}_0123456789abcdef/frank@example.com"
            ),
            None => format!("arn:aws:iam::{account}:user/frank"),
        };
        Identity { account_id: account, arn }
    }

    /// The instances a preview lists: one for each way an instance can stand with Hosts.
    fn preview_instances(count: usize) -> Vec<Instance> {
        let named = |index: usize, name: &str, state: &str, ssm: Option<bool>| Instance {
            id: format!("i-0123456789abc{:04x}", 0xdef0 + index),
            name: name.into(),
            state: state.into(),
            ssm,
            ..preview_instance()
        };
        let mut rows = vec![
            preview_instance(),
            named(1, "api-1", "running", Some(true)),
            named(2, "worker-1", "running", Some(true)),
            named(3, "db-admin", "running", Some(true)),
            named(4, "batch-1", "running", Some(true)),
            named(5, "cache-1", "stopped", Some(false)),
            named(6, "bastion", "running", None),
            named(7, "legacy-1", "running", Some(true)),
        ];
        rows.extend((rows.len()..count).map(|index| named(index, &format!("node-{index}"), "running", Some(true))));
        rows
    }

    /// What Hosts holds for those instances, and the profile this computer connects to each with.
    fn preview_saved(&self) -> ec2::Saved {
        let host = |number: u8, alias: &str, user: &str| ec2::SshHost {
            id: format!("00000000000000a{number}"),
            alias: alias.into(),
            user: user.into(),
            port: 22,
            key_id: None,
            authentication: "SSH key".into(),
            ready: true,
            readiness: "Ready",
            locked: false,
        };
        let id = |index: usize| format!("i-0123456789abcdef{index}");
        let needs_key = ec2::SshHost {
            ready: false,
            readiness: "Needs key",
            ..host(4, "db-admin", "postgres")
        };
        ec2::Saved {
            hosts: HashMap::from([
                (id(0), vec![host(1, "web-1", "frank")]),
                (id(1), vec![host(2, "api", "ubuntu")]),
                (id(2), vec![host(3, "worker-1", "ec2-user")]),
                (id(3), vec![needs_key]),
                (id(6), vec![host(5, "bastion", "frank"), host(6, "bastion-ops", "ops")]),
                (id(7), vec![host(7, "legacy-1", "frank")]),
            ]),
            profiles: HashMap::from([
                (id(0), PREVIEW_PROFILE.to_owned()),
                (id(1), "ops".to_owned()),
                (id(3), PREVIEW_PROFILE.to_owned()),
                (id(6), PREVIEW_PROFILE.to_owned()),
                (id(7), PREVIEW_ELSEWHERE.to_owned()),
            ]),
        }
    }

    /// The synthetic answer to a list. The document named on the command line decides the first; every later one is answered
    /// in full, so that pressing Refresh or changing the scope shows the step from one state to the next.
    fn preview_answer(&self, tab: Tab, query: &Query, first: bool) -> Result<(Identity, Rows), String> {
        let document = std::env::args().nth(2).unwrap_or_default();
        if first && document.ends_with("-failed") {
            return Err(tr("Could not verify the AWS identity. Check the profile, sign-in and region.").into());
        }
        let empty = first && document.ends_with("-empty");
        let rows = match tab {
            Tab::Rds => Rows::Rds(if empty { Vec::new() } else { rds::preview_rows() }),
            _ => Rows::Ec2(if empty {
                Vec::new()
            } else {
                Self::preview_instances(if document == "aws-ec2-many" { 45 } else { 0 })
            }),
        };
        Ok((self.preview_identity(&query.profile), rows))
    }

    /// Synthetic profiles, and the state the document named on the command line opens the page in.
    fn preview_setup(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let document = std::env::args().nth(2).unwrap_or_default();
        self.listed = true;
        if document != "aws-none" {
            self.set_profiles(Self::preview_profiles(), Some(PREVIEW_PROFILE), window, cx);
        }
        if document == "aws-sso" {
            self.open_sso(window, cx);
            return;
        }
        self.tab = if document.starts_with("aws-ec2") {
            Tab::Ec2
        } else if document.starts_with("aws-rds") {
            Tab::Rds
        } else {
            Tab::Profiles
        };
        if self.tab == Tab::Rds {
            self.search.update(cx, |input, cx| {
                input.set_placeholder(tr("Search by name or engine"), window, cx)
            });
        }
        match document.as_str() {
            // One profile AWS answered for, one it refused, the rest not asked.
            "aws" => {
                let admin = self.preview_identity(PREVIEW_PROFILE);
                self.checks.insert(
                    PREVIEW_PROFILE.into(),
                    profiles::Check {
                        identity: Some((admin, now())),
                        error: None,
                    },
                );
                self.checks.insert(
                    PREVIEW_ELSEWHERE.into(),
                    profiles::Check {
                        identity: None,
                        error: Some(
                            tr("Could not verify the AWS identity. Check the profile, sign-in and region.").into(),
                        ),
                    },
                );
            }
            "aws-enrolled" => self.enrolled = Some(PREVIEW_PROFILE.into()),
            "aws-signing-in" => {
                let (stop, _) = oneshot::channel();
                self.signing_in = Some(stop);
                self.checking = Some((PREVIEW_PROFILE.into(), Task::ready(())));
            }
            _ => {}
        }
        self.read(false, window, cx);
        if let Some(listing) = &self.ec2 {
            let open = |index: usize| Some(Self::row_key(listing, &listing.rows[index]));
            match document.as_str() {
                // A host that can connect, opened, with the answer of a check under it.
                "aws-ec2-expanded" => {
                    self.expanded = open(0);
                    self.probed = Some((
                        ec2::Probe {
                            profile: PREVIEW_PROFILE.into(),
                            account_id: listing.identity.account_id.clone(),
                            region: listing.query.region.clone(),
                            instance: listing.rows[0].id.clone(),
                            port: 22,
                        },
                        Ok(()),
                    ));
                }
                // A host with no profile chosen on this computer, opened.
                "aws-ec2-unbound" => self.expanded = open(2),
                // The instances that are not saved yet, with the first opened.
                "aws-ec2-new" => {
                    self.filter = ec2::Filter::Unsaved;
                    self.expanded = open(4);
                }
                // Another region being read while this list is still on screen.
                "aws-ec2-reading" => {
                    let query = Query {
                        region: "us-east-1".into(),
                        ..listing.query.clone()
                    };
                    self.region
                        .update(cx, |input, cx| input.set_value(query.region.clone(), window, cx));
                    self.reading = Some((Tab::Ec2, query, Task::ready(())));
                }
                _ => {}
            }
        }
        if let Some(listing) = &self.rds
            && document == "aws-rds-expanded"
        {
            self.expanded = Some(format!(
                "{}/{}/{}",
                listing.identity.account_id, listing.query.region, listing.rows[0].endpoint
            ));
        }
        cx.notify();
    }
}

#[cfg(debug_assertions)]
pub(super) fn smoke(
    parent: &Entity<Connections>,
    launcher: AnyWindowHandle,
    cx: &mut gpui::AsyncApp,
) {
    assert!(
        std::env::args_os()
            .nth(1)
            .is_some_and(|flag| flag == "--smoke")
    );
    let doc = launcher
        .update(cx, |_, window, cx| {
            let doc = parent.update(cx, |view, cx| {
                let page = page(window, cx);
                let doc = page.view.clone().downcast::<AwsPage>().ok().unwrap();
                view.pages.insert(Page::Aws, page);
                view.show(Page::Aws, window, cx);
                doc
            });
            // The profiles of two accounts, by account.
            window.draw(cx).clear();
            doc.update(cx, |page, cx| {
                assert_eq!(page.query(cx).profile, PREVIEW_PROFILE);
                assert!(page.ec2.is_none() && page.rds.is_none() && page.checks.is_empty());
                page.check_profile("default".into(), false, window, cx);
                assert_eq!(page.account_of("default"), Some("123456789012"));
                page.switch(Tab::Rds, window, cx);
                let listing = page.rds.as_ref().unwrap();
                let row = &listing.rows[0];
                let draft = AwsPage::rds_draft(listing, Some(row));
                assert_eq!(draft.profile, PREVIEW_PROFILE);
                assert_eq!(draft.reader, row.reader);
                assert_eq!(draft.database.server.unwrap().host, row.endpoint);
                page.expanded = Some(format!(
                    "{}/{}/{}",
                    listing.identity.account_id, listing.query.region, row.endpoint
                ));
            });
            window.draw(cx).clear();
            doc.update(cx, |page, cx| {
                page.switch(Tab::Ec2, window, cx);
                let listing = page.ec2.as_ref().unwrap();
                let expected = SsmDraft {
                    profile: PREVIEW_PROFILE.into(),
                    ..preview_draft()
                };
                assert!(AwsPage::ssm_draft(listing, Some(&listing.rows[0])) == expected);
                // A list that is shown is not read again until asked to.
                assert!(page.reading.is_none() && page.refused.is_none());
                page.expanded = Some(AwsPage::row_key(listing, &listing.rows[0]));
            });
            window.draw(cx).clear();
            doc.update(cx, |page, cx| {
                // Another profile reads at once, and every row of its list carries that profile.
                page.browse("ops", Tab::Ec2, window, cx);
                let listing = page.ec2.as_ref().unwrap();
                assert_eq!(listing.query.profile, "ops");
                assert_eq!(AwsPage::ssm_draft(listing, None).profile, "ops");
                page.browse(PREVIEW_PROFILE, Tab::Ec2, window, cx);
                assert_eq!(page.ec2.as_ref().unwrap().query.profile, PREVIEW_PROFILE);
            });
            window.draw(cx).clear();
            doc
        })
        .unwrap();
    enrollment::smoke(&doc, launcher, cx);
    launcher
        .update(cx, |_, window, cx| {
            parent.update(cx, |view, cx| {
                view.show(Page::Hosts, window, cx);
                view.pages.remove(&Page::Aws);
            });
            window.draw(cx).clear();
        })
        .unwrap();
    println!(
        "Rendered AWS Profiles, RDS and EC2 with an opened row, checked database and host drafts and enrolled a synthetic SSO profile."
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_is_asked_for_once_and_read_again_only_on_request() {
        let tokyo = Query {
            profile: "default".into(),
            region: "ap-northeast-1".into(),
        };
        let virginia = Query {
            region: "us-east-1".into(),
            ..tokyo.clone()
        };
        // Opening a tab reads what the scope bar holds.
        assert!(asks(&tokyo, None, None, None, false));
        // Enter, leaving the field and Refresh are one request while it is under way.
        assert!(!asks(&tokyo, None, Some(&tokyo), None, false));
        assert!(!asks(&tokyo, None, Some(&tokyo), None, true));
        // What is on screen is read again only when asked to.
        assert!(!asks(&tokyo, Some(&tokyo), None, None, false));
        assert!(asks(&tokyo, Some(&tokyo), None, None, true));
        // Another region or profile reads, also while the list before it is on screen or still being read.
        assert!(asks(&virginia, Some(&tokyo), None, None, false));
        assert!(asks(&virginia, None, Some(&tokyo), None, false));
        let other = Query {
            profile: "ops".into(),
            ..tokyo.clone()
        };
        assert!(asks(&other, Some(&tokyo), None, None, false));
        // What AWS refused is not asked again by leaving the field, only on request or for something else.
        assert!(!asks(&tokyo, None, None, Some(&tokyo), false));
        assert!(asks(&tokyo, None, None, Some(&tokyo), true));
        assert!(asks(&virginia, None, None, Some(&tokyo), false));
        // Nothing is asked without both a profile and a region.
        assert!(!asks(&Query::default(), None, None, None, true));
        let nowhere = Query {
            region: String::new(),
            ..tokyo.clone()
        };
        assert!(!asks(&nowhere, Some(&tokyo), None, None, true));
    }

    #[test]
    fn a_chosen_profile_brings_back_its_region_unless_one_was_typed() {
        // Nothing read yet, or the field holds what was last read: the profile's own region comes back.
        assert_eq!(returning_region("ap-northeast-1", None, Some("us-east-1")).as_deref(), Some("us-east-1"));
        assert_eq!(
            returning_region("ap-northeast-1", Some("ap-northeast-1"), Some("us-east-1")).as_deref(),
            Some("us-east-1")
        );
        // A region that was typed and not read yet is what the person wants read.
        assert_eq!(returning_region("eu-west-1", Some("ap-northeast-1"), Some("us-east-1")), None);
        // A profile that never read a list keeps the region that is there, as does one already in it.
        assert_eq!(returning_region("ap-northeast-1", Some("ap-northeast-1"), None), None);
        assert_eq!(returning_region("us-east-1", Some("us-east-1"), Some("us-east-1")), None);
    }

    #[test]
    fn an_invalid_ec2_name_uses_the_instance_id_as_the_host_alias() {
        let mut row = preview_instance();
        assert_eq!(alias(&row), "web-1");
        row.name = "web host".into();
        assert_eq!(alias(&row), row.id);
    }
}
