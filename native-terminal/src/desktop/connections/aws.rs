//! Profile discovery is local. Only an explicit action reads identity or resources.
use super::*;
use crate::ui;
use gpui::{Div, Task, rems};
use gpui_component::{
    ActiveTheme, Disableable, IndexPath,
    button::ButtonVariants,
    select::{Select, SelectEvent, SelectState},
};
use lunport_service::aws::{self, Identity, Instance};
use lunport_service::desktop_core::LibrarySnapshot;

use tokio::sync::oneshot;

mod enrollment;
mod rds;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Accounts,
    Ec2,
    Rds,
}

pub(super) fn browse_rds(page: &LibraryPage, window: &mut Window, cx: &mut App) {
    if let Ok(doc) = page.view.clone().downcast::<AwsPage>() {
        doc.update(cx, |page, cx| {
            if page.enrollment.is_none() && page.signing_in.is_none() {
                page.switch(Tab::Rds, window, cx);
            }
        });
    }
}

const PAGE_SIZE: usize = 20;

pub(super) fn page(window: &mut Window, cx: &mut Context<Connections>) -> LibraryPage {
    let parent = cx.entity();
    let page = cx.new(|cx| {
        cx.observe(&parent, |_, _, cx| cx.notify()).detach();
        let profile = cx.new(|cx| SelectState::new(Vec::<String>::new(), None, window, cx));
        let region = cx.new(|cx| InputState::new(window, cx).default_value("ap-northeast-1"));
        let search = cx.new(|cx| crate::i18n::input("Search by name, ID or tag", window, cx));
        cx.subscribe(
            &profile,
            |page: &mut AwsPage, _, _: &SelectEvent<Vec<String>>, cx| {
                page.clear_scope();
                cx.notify();
            },
        )
        .detach();
        cx.subscribe(&region, |page: &mut AwsPage, _, event: &InputEvent, cx| {
            if matches!(event, InputEvent::Change) {
                page.clear_scope();
                cx.notify();
            }
        })
        .detach();
        cx.subscribe(&search, |page: &mut AwsPage, _, event: &InputEvent, cx| {
            if matches!(event, InputEvent::Change) {
                if page.instances.is_some() || page.databases.is_some() {
                    page.clear_probe();
                }
                page.offset = 0;
                cx.notify();
            }
        })
        .detach();
        AwsPage {
            parent: parent.downgrade(),
            profile,
            region,
            search,
            enrollment: None,
            identity: None,
            instances: None,
            databases: None,
            tab: Tab::Accounts,
            access: rds::Access::All,
            filter: Filter::All,
            offset: 0,
            selected: None,
            pending: None,
            signing_in: None,
            error: None,
            checked: None,
        }
    });
    page.update(cx, |page, cx| page.run(Action::Setup, window, cx));
    LibraryPage::idle(page.into())
}

struct AwsPage {
    parent: WeakEntity<Connections>,
    profile: Entity<SelectState<Vec<String>>>,
    region: Entity<InputState>,
    search: Entity<InputState>,
    enrollment: Option<enrollment::Form>,
    identity: Option<Identity>,
    instances: Option<Vec<Instance>>,
    databases: Option<Vec<aws::RdsInstance>>,
    tab: Tab,
    access: rds::Access,
    filter: Filter,
    offset: usize,
    selected: Option<String>,
    pending: Option<Task<()>>,
    signing_in: Option<oneshot::Sender<()>>,
    error: Option<String>,
    checked: Option<(String, u16)>,
}

#[derive(Clone, Copy)]
enum Action {
    Setup,
    Login,
    Verify,
    Inventory,
    Probe(u16),
}

enum Outcome {
    Profiles(Vec<String>),
    Account(Identity, Option<Vec<Instance>>),
    Rds(Identity, Vec<aws::RdsInstance>),
    Checked(String, u16),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Filter {
    All,
    Running,
    Stopped,
    Offline,
}

impl Filter {
    const OPTIONS: [Self; 4] = [Self::All, Self::Running, Self::Stopped, Self::Offline];
    fn matches(self, row: &Instance, query: &str) -> bool {
        let status = match self {
            Self::All => true,
            Self::Running => row.state == "running",
            Self::Stopped => row.state == "stopped",
            Self::Offline => row.ssm == Some(false),
        };
        status && matches_text(query, &[&row.name, &row.id, &row.tags.join(" ")])
    }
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

fn agent(row: &Instance) -> &'static str {
    match row.ssm {
        Some(true) => tr("Online"),
        Some(false) => tr("Offline"),
        None => tr("Unknown"),
    }
}

#[derive(Clone, PartialEq, Eq)]
struct SshHost {
    id: String,
    alias: String,
    user: String,
    port: u16,
    key_id: Option<String>,
    ready: bool,
}

fn matching_hosts(library: &LibrarySnapshot, draft: &SsmDraft) -> Vec<SshHost> {
    let kind = draft.kind();
    library
        .hosts
        .iter()
        .filter(|host| host.route.as_ref().is_some_and(|route| route.kind == kind))
        .map(|host| SshHost {
            id: host.id.clone(),
            alias: host.draft.alias.clone(),
            user: host.effective_user.clone(),
            port: host.effective_port,
            key_id: host.key_id.clone(),
            ready: host.ready && !library.account_locked,
        })
        .collect()
}

fn can_connect(hosts: &[SshHost], binding: Option<&str>, profile: &str) -> bool {
    matches!(hosts, [host] if host.ready && !profile.is_empty() && binding == Some(profile))
}

const BINDING_HINT: &str = "Edit this host to bind the selected AWS profile on this computer.";

impl AwsPage {
    // Dropping the delivery task also discards any outstanding results for the old selection.
    fn clear_scope(&mut self) {
        self.clear_probe();
        self.identity = None;
        self.instances = None;
        self.databases = None;
        self.selected = None;
        self.offset = 0;
    }

    fn clear_probe(&mut self) {
        self.pending = None;
        self.signing_in = None;
        self.checked = None;
        self.error = None;
    }

    fn draft(&self, row: Option<&Instance>, cx: &App) -> SsmDraft {
        SsmDraft {
            profile: self
                .profile
                .read(cx)
                .selected_value()
                .cloned()
                .unwrap_or_default(),
            region: self.region.read(cx).value().trim().to_owned(),
            account_id: self
                .identity
                .as_ref()
                .map(|identity| identity.account_id.clone())
                .unwrap_or_default(),
            instance: row.map(|row| row.id.clone()).unwrap_or_default(),
            alias: row.map(alias).unwrap_or_default(),
        }
    }

    fn saved(&self, draft: &SsmDraft, cx: &App) -> Option<(Vec<SshHost>, Option<String>)> {
        let parent = self.parent.upgrade()?;
        let entries = parent.read(cx).entries.as_ref()?;
        let hosts = matching_hosts(entries.snapshot.as_ref()?, draft);
        let binding = if let [host] = hosts.as_slice() {
            entries
                .hosts
                .iter()
                .find(|card| card.id == host.id)
                .and_then(|card| match &card.cloud {
                    Some(CloudRoute::Ssm { profile, .. }) => profile.clone(),
                    _ => None,
                })
        } else {
            None
        };
        Some((hosts, binding))
    }

    // A profile-only edit need not change a host's library revision. Read both again.
    fn connect(
        &mut self,
        draft: SsmDraft,
        expected: SshHost,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if SsmDraft::previewing() {
            self.error = Some(tr("AWS access is disabled in preview.").into());
            cx.notify();
            return;
        }
        let Source::Owned { core, .. } = cx.global::<Windows>().source.clone() else {
            return;
        };
        if self.pending.is_some() {
            return;
        }
        self.error = None;
        self.selected = Some(draft.instance.clone());
        let work = cx.background_executor().spawn(async move {
            let hosts = matching_hosts(&core.snapshot()?, &draft);
            if hosts.as_slice() != [expected.clone()] {
                return Err(tr("This host changed or became unavailable.").to_owned());
            }
            let binding =
                aws::bound_profile(&draft.account_id, &draft.region, &draft.instance).ok();
            if !can_connect(&hosts, binding.as_deref(), &draft.profile) {
                return Err(tr(BINDING_HINT).to_owned());
            }
            Ok(expected.id)
        });
        self.pending = Some(cx.spawn_in(window, async move |view, cx| {
            let result = work.await;
            let _ = view.update_in(cx, |page, window, cx| {
                page.pending = None;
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
        }));
        cx.notify();
    }

    fn switch(&mut self, tab: Tab, window: &mut Window, cx: &mut Context<Self>) {
        if self.tab == tab {
            return;
        }
        self.tab = tab;
        self.selected = None;
        self.offset = 0;
        self.checked = None;
        self.filter = Filter::All;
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
        if tab != Tab::Accounts && !self.draft(None, cx).profile.is_empty() {
            self.clear_probe();
            self.run(Action::Inventory, window, cx);
        }
        cx.notify();
    }

    fn run(&mut self, action: Action, window: &mut Window, cx: &mut Context<Self>) {
        if self.pending.is_some() {
            return;
        }
        let mut draft = self.draft(None, cx);
        let tab = self.tab;
        self.error = None;
        self.checked = None;
        if matches!(action, Action::Probe(_)) {
            let Some(id) = self.selected.clone() else {
                return;
            };
            draft.instance = id;
        } else {
            self.clear_scope();
        }
        #[cfg(debug_assertions)]
        if SsmDraft::previewing() {
            self.preview(action, window, cx);
            return;
        }
        let (stop, cancelled) = oneshot::channel();
        self.signing_in = matches!(action, Action::Login).then_some(stop);
        let work = cx.background_executor().spawn(async move {
            match action {
                Action::Setup => Ok(Outcome::Profiles(aws::profiles()?)),
                Action::Probe(port) => {
                    aws::probe(
                        &draft.profile,
                        &draft.account_id,
                        &draft.region,
                        &draft.instance,
                        port,
                    )?;
                    Ok(Outcome::Checked(draft.instance, port))
                }
                _ => {
                    if matches!(action, Action::Login) {
                        aws::login(&draft.profile, cancelled)?;
                    }
                    if tab == Tab::Rds {
                        let (identity, rows) = aws::rds(&draft.profile, &draft.region)?;
                        Ok(Outcome::Rds(identity, rows))
                    } else if tab == Tab::Ec2 {
                        let (identity, rows) = aws::instances(&draft.profile, &draft.region)?;
                        Ok(Outcome::Account(identity, Some(rows)))
                    } else {
                        Ok(Outcome::Account(
                            aws::identity(&draft.profile, &draft.region)?,
                            None,
                        ))
                    }
                }
            }
        });
        self.pending = Some(cx.spawn_in(window, async move |view, cx| {
            let result: Result<Outcome, String> = work.await;
            let _ = view.update_in(cx, |page, window, cx| {
                page.pending = None;
                page.signing_in = None;
                match result {
                    Ok(Outcome::Profiles(profiles)) => {
                        page.set_profiles(profiles, None, window, cx);
                        if page.tab != Tab::Accounts && !page.draft(None, cx).profile.is_empty() {
                            page.run(Action::Inventory, window, cx);
                        }
                    }
                    Ok(Outcome::Account(identity, rows)) => {
                        page.identity = Some(identity);
                        page.instances = rows;
                    }
                    Ok(Outcome::Rds(identity, rows)) => {
                        page.identity = Some(identity);
                        page.databases = Some(rows);
                    }
                    Ok(Outcome::Checked(id, port)) => page.checked = Some((id, port)),
                    Err(error) => {
                        if matches!(action, Action::Setup) {
                            page.set_profiles(vec![], None, window, cx);
                        }
                        page.error = Some(error);
                    }
                }
                cx.notify();
            });
        }));
        cx.notify();
    }

    fn set_profiles(
        &mut self,
        profiles: Vec<String>,
        preferred: Option<&str>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.profile.update(cx, |select, cx| {
            let index = preferred
                .or_else(|| select.selected_value().map(String::as_str))
                .and_then(|previous| profiles.iter().position(|p| p == previous))
                .or_else(|| (!profiles.is_empty()).then_some(0))
                .map(IndexPath::new);
            select.set_items(profiles, window, cx);
            select.set_selected_index(index, window, cx);
        });
    }

    fn results(&self, rows: &[Instance], cx: &mut Context<Self>) -> Div {
        let query = self.search.read(cx).value().to_lowercase();
        let filtered: Vec<_> = rows
            .iter()
            .filter(|row| self.filter.matches(row, &query))
            .collect();
        let view = cx.weak_entity();
        let filters = ui::tabs(
            "ec2-status",
            &[
                tr("All states"),
                tr("Running"),
                tr("Stopped"),
                tr("Offline"),
            ],
            self.filter as usize,
            move |index, _, cx| {
                let _ = view.update(cx, |page, cx| {
                    page.filter = Filter::OPTIONS[index];
                    page.clear_probe();
                    page.offset = 0;
                    cx.notify();
                });
            },
            cx,
        );
        let mut panel = div().flex_none().flex().flex_col().gap(rems(0.75)).child(
            row()
                .child(
                    div()
                        .flex_1()
                        .min_w(rems(14.))
                        .child(ui::search_field(&self.search, cx)),
                )
                .child(filters),
        );
        if filtered.is_empty() {
            return panel.child(ui::notice(cx).child(if rows.is_empty() {
                tr("No instances in this region. Choose another region or enter an instance ID in New host.")
            } else {
                tr("No matching instances. Try another name, ID or tag, or change the filter.")
            }));
        }
        let offset = self
            .offset
            .min((filtered.len() - 1) / PAGE_SIZE * PAGE_SIZE);
        let visible = &filtered[offset..filtered.len().min(offset + PAGE_SIZE)];
        let selected = visible
            .iter()
            .copied()
            .find(|item| Some(&item.id) == self.selected.as_ref())
            .unwrap_or(visible[0]);
        let mut table = div()
            .flex()
            .flex_col()
            .flex_1()
            .min_w(rems(18.))
            .rounded(rems(0.5))
            .border_1()
            .border_color(cx.theme().border)
            .overflow_hidden()
            .child(
                row()
                    .px(rems(0.75))
                    .py(rems(0.5))
                    .bg(cx.theme().muted)
                    .child(
                        div()
                            .flex_1()
                            .child(format!("{} · {}", tr("Instance"), filtered.len())),
                    )
                    .child(div().w(rems(5.)).child(tr("State")))
                    .child(div().w(rems(5.5)).child(tr("SSM agent"))),
            );
        for (index, instance) in visible.iter().enumerate() {
            let instance_id = instance.id.clone();
            let state = match instance.state.as_str() {
                "running" => tr("Running").to_owned(),
                "stopped" => tr("Stopped").to_owned(),
                _ => instance.state.clone(),
            };
            table = table.child(
                row()
                    .id(("ec2-row", index))
                    .border_t_1()
                    .border_color(cx.theme().border)
                    .px(rems(0.75))
                    .py(rems(0.65))
                    .when(selected.id == instance.id, |line| line.bg(ui::selected(cx)))
                    .cursor_pointer()
                    .hover(|line| line.bg(cx.theme().muted))
                    .on_click(cx.listener(move |page, _, _, cx| {
                        if page.selected.as_ref() != Some(&instance_id) {
                            page.clear_probe();
                            page.selected = Some(instance_id.clone());
                            cx.notify();
                        }
                    }))
                    .child(
                        div()
                            .min_w_0()
                            .flex_1()
                            .child(
                                div()
                                    .truncate()
                                    .child(crate::ai_request::reveal(&instance.name)),
                            )
                            .child(ui::hint(instance.id.clone(), cx).truncate()),
                    )
                    .child(div().w(rems(5.)).truncate().child(state))
                    .child(
                        div()
                            .w(rems(5.5))
                            .truncate()
                            .when(instance.ssm == Some(true), |v| {
                                v.text_color(cx.theme().primary)
                            })
                            .child(agent(instance)),
                    ),
            );
        }
        table = self.paged(table, filtered.len(), cx);
        panel = panel.child(
            div()
                .flex()
                .flex_wrap()
                .items_start()
                .gap(rems(1.))
                .child(table)
                .child(self.details(selected, cx)),
        );
        panel
    }

    fn paged(&self, mut table: Div, count: usize, cx: &mut Context<Self>) -> Div {
        if count > PAGE_SIZE {
            let next = self.offset + PAGE_SIZE;
            table = table.child(
                row()
                    .p(rems(0.75))
                    .child(
                        ui::small_button("aws-prev", None, tr("Previous"))
                            .outline()
                            .disabled(self.offset == 0)
                            .on_click(cx.listener(|page, _, _, cx| {
                                page.clear_probe();
                                page.offset = page.offset.saturating_sub(PAGE_SIZE);
                                cx.notify();
                            })),
                    )
                    .child(
                        ui::small_button("aws-next", None, tr("Next"))
                            .outline()
                            .disabled(next >= count)
                            .on_click(cx.listener(move |page, _, _, cx| {
                                page.clear_probe();
                                page.offset = next;
                                cx.notify();
                            })),
                    ),
            );
        }
        table
    }

    fn details(&self, item: &Instance, cx: &mut Context<Self>) -> Div {
        let draft = self.draft(Some(item), cx);
        let saved = self.saved(&draft, cx);
        let (hosts, binding) = saved.as_ref().map_or((&[][..], None), |(hosts, profile)| {
            (hosts.as_slice(), profile.as_deref())
        });
        let port = match hosts {
            [host] => host.port,
            _ => 22,
        };
        let mut card = ui::notice(cx)
            .w(rems(19.))
            .child(
                div()
                    .w_full()
                    .truncate()
                    .font_weight(gpui::FontWeight::SEMIBOLD)
                    .child(crate::ai_request::reveal(&item.name)),
            )
            .child(ui::hint(item.id.clone(), cx))
            .child(ui::hint(
                format!("{} · {}", item.instance_type, item.zone),
                cx,
            ))
            .child(ui::hint(
                format!("{} · {}", draft.account_id, draft.region),
                cx,
            ))
            .child(ui::hint(
                format!("{} · {}", tr("AWS profile"), draft.profile),
                cx,
            ))
            .children(item.tags.iter().map(|tag| {
                ui::hint(crate::ai_request::reveal(tag), cx)
                    .w_full()
                    .truncate()
            }));
        if hosts.len() > 1 {
            let query = format!(
                "AWS SSM {} {} {}",
                draft.account_id, draft.region, draft.instance
            );
            return card
                .child(ui::hint(
                    tr("Several SSH hosts use this instance. Choose the login in Hosts."),
                    cx,
                ))
                .child(
                    ui::small_button("ec2-hosts", Some("server"), tr("Hosts"))
                        .outline()
                        .on_click(cx.listener(move |page, _, window, cx| {
                            let _ = page.parent.update(cx, |parent, cx| {
                                parent.scope = Scope::All;
                                parent.show(Page::Hosts, window, cx);
                                parent.search.update(cx, |input, cx| {
                                    input.set_value(query.clone(), window, cx)
                                });
                            });
                        })),
                );
        }
        card = card.child(ui::hint(format!("Lunport → AWS SSM → SSH · {port}"), cx));
        if item.ssm == Some(false) || item.state != "running" {
            card = card.child(
                ui::hint(tr("SSM needs a running instance with an online agent."), cx)
                    .text_color(cx.theme().warning),
            );
        }
        if let Some((id, checked_port)) = &self.checked
            && id == &item.id
            && *checked_port == port
        {
            card = card.child(ui::hint(
                message(
                    "SSH port {0} reached through SSM. Login was not tested.",
                    &[&port],
                ),
                cx,
            ));
        }
        let instance = item.id.clone();
        let blocked = self.pending.is_some() || item.ssm == Some(false) || item.state != "running";
        let mut actions = row().child(
            ui::small_button("ec2-probe", None, tr("Check through SSM"))
                .outline()
                .disabled(blocked)
                .on_click(cx.listener(move |page, _, window, cx| {
                    page.selected = Some(instance.clone());
                    page.run(Action::Probe(port), window, cx);
                })),
        );
        if let [host] = hosts {
            let can_connect = can_connect(hosts, binding, &draft.profile);
            let user = if host.user.is_empty() {
                tr("Terminal default")
            } else {
                &host.user
            };
            card = card.child(ui::hint(
                format!("{} · {} · SSH {port}", host.alias, user),
                cx,
            ));
            if binding != Some(&draft.profile) {
                card = card.child(ui::hint(tr(BINDING_HINT), cx).text_color(cx.theme().warning));
            }
            let edit = host.id.clone();
            let expected = host.clone();
            actions = actions
                .child(
                    ui::small_button("ec2-edit", Some("pencil"), tr("Edit"))
                        .outline()
                        .on_click(move |_, _, cx| {
                            open_in_library(Open::EditHost(edit.clone()), cx)
                        }),
                )
                .child(
                    ui::small_button("ec2-connect", None, tr("Connect"))
                        .primary()
                        .disabled(blocked || !can_connect)
                        .on_click(cx.listener(move |page, _, window, cx| {
                            page.connect(draft.clone(), expected.clone(), window, cx);
                        })),
                );
        } else {
            actions = actions.child(
                ui::small_button("ec2-import", Some("plus"), tr("Add to Hosts"))
                    .primary()
                    .on_click(move |_, _, cx| open_in_library(Open::NewSsmHost(draft.clone()), cx)),
            );
        }
        card.child(actions)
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
        let draft = self.draft(None, cx);
        let has_profile = !draft.profile.is_empty();
        let disabled = busy || draft.region.is_empty();
        let view = cx.weak_entity();
        let tabs = ui::tabs_with_disabled(
            "aws-pages",
            &[tr("Accounts"), "EC2", "RDS"],
            self.tab as usize,
            busy,
            move |index, window, cx| {
                let _ = view.update(cx, |page, cx| {
                    page.switch([Tab::Accounts, Tab::Ec2, Tab::Rds][index], window, cx);
                });
            },
            cx,
        );
        let mut actions = row().child(
            ui::button("aws-refresh", Some("refresh-cw"), tr("Refresh"))
                .outline()
                .disabled(busy)
                .on_click(cx.listener(|page, _, window, cx| {
                    page.run(
                        if page.tab != Tab::Accounts
                            && page.profile.read(cx).selected_value().is_some()
                        {
                            Action::Inventory
                        } else {
                            Action::Setup
                        },
                        window,
                        cx,
                    );
                })),
        );
        if self.tab == Tab::Rds {
            let new = self.rds_draft(None, cx);
            actions = actions.child(
                ui::button("aws-new-database", Some("plus"), tr("New database"))
                    .primary()
                    .on_click(move |_, _, cx| {
                        open_in_library(Open::NewRds(Box::new(new.clone())), cx)
                    }),
            );
        } else if self.tab == Tab::Ec2 {
            actions = actions.child(
                ui::button("aws-new", Some("plus"), tr("New host"))
                    .primary()
                    .on_click(move |_, _, cx| open_in_library(Open::NewSsmHost(draft.clone()), cx)),
            );
        } else {
            actions = actions.child(
                ui::button("aws-add", Some("plus"), tr("Add SSO profile"))
                    .primary()
                    .disabled(busy)
                    .on_click(cx.listener(|page, _, window, cx| page.open_sso(window, cx))),
            );
        }
        let mut page = ui::page("aws-panel")
            .child(ui::page_header("AWS", None, None, Some(actions), cx))
            .child(tabs.flex_none());
        if !has_profile {
            if busy {
                page = page.child(ui::hint(tr("Loading…"), cx));
            } else if self.error.is_none() {
                page = page.child(ui::notice(cx).child(tr("No AWS profiles found. Add an SSO profile in Accounts or refresh after setting up a local profile.")));
            }
        } else {
            page = page
                .child(
                    ui::field_row()
                        .flex_none()
                        .child(ui::field(
                            tr("AWS profile"),
                            ui::field_size(Select::new(&self.profile)).disabled(busy),
                        ))
                        .child(ui::field(
                            tr("Region"),
                            ui::field_size(Input::new(&self.region)).disabled(busy),
                        )),
                )
                .child(
                    row()
                        .flex_none()
                        .child(
                            ui::small_button(
                                "aws-verify",
                                None,
                                match self.tab {
                                    Tab::Rds => tr("Browse RDS"),
                                    Tab::Ec2 => tr("Browse EC2"),
                                    Tab::Accounts => tr("Verify profile"),
                                },
                            )
                            .primary()
                            .disabled(disabled)
                            .on_click(cx.listener(
                                |page, _, window, cx| page.run(Action::Verify, window, cx),
                            )),
                        )
                        .child(
                            ui::small_button(
                                "aws-login",
                                None,
                                format!("{} · SSO", tr("Sign in again")),
                            )
                            .outline()
                            .disabled(disabled)
                            .on_click(cx.listener(
                                |page, _, window, cx| page.run(Action::Login, window, cx),
                            )),
                        )
                        .when(self.signing_in.is_some(), |line| {
                            line.child(
                                ui::small_button("aws-login-cancel", None, tr("Cancel"))
                                    .outline()
                                    .on_click(cx.listener(|page, _, _, cx| {
                                        page.clear_scope();
                                        cx.notify();
                                    })),
                            )
                        })
                        .when(busy, |line| {
                            line.child(ui::hint(
                                if self.signing_in.is_some() {
                                    tr("Finish signing in to AWS in your browser.")
                                } else {
                                    tr("Loading…")
                                },
                                cx,
                            ))
                        }),
                );
        }
        if let Some(error) = &self.error {
            page = page.child(ui::alert(crate::ai_request::reveal(tr(error)), None, cx));
        }
        if let Some(identity) = &self.identity {
            page = page.child(
                row()
                    .flex_none()
                    .child(ui::badge(
                        identity.account_id.clone(),
                        ui::Tone::Secondary,
                        cx,
                    ))
                    .child(ui::hint(identity.arn.clone(), cx)),
            );
        }
        if self.tab == Tab::Accounts && has_profile {
            page = page.child(ui::notice(cx).child(tr("Profiles and credentials stay on this computer. Verify a profile or open EC2 or RDS to check your AWS identity.")));
        } else if self.tab == Tab::Rds {
            if let Some(items) = &self.databases {
                page = page.child(self.rds_results(items, cx));
            }
        } else if let Some(items) = &self.instances {
            page = page.child(self.results(items, cx));
        }
        page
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

#[cfg(debug_assertions)]
impl AwsPage {
    fn preview(&mut self, action: Action, window: &mut Window, cx: &mut Context<Self>) {
        if matches!(action, Action::Setup) {
            if std::env::args_os()
                .nth(2)
                .is_some_and(|arg| arg == "aws-sso")
            {
                self.open_sso(window, cx);
                return;
            }
            self.set_profiles(vec!["default".into(), "ops".into()], None, window, cx);
            self.tab = match std::env::args().nth(2).as_deref() {
                Some("aws-ec2") => Tab::Ec2,
                Some("aws-rds") => Tab::Rds,
                _ => Tab::Accounts,
            };
            if self.tab == Tab::Rds {
                self.search.update(cx, |input, cx| {
                    input.set_placeholder(tr("Search by name or engine"), window, cx)
                });
            }
        }
        self.identity = Some(Identity {
            account_id: preview_draft().account_id,
            arn: "arn:aws:iam::123456789012:role/ops".into(),
        });
        if self.tab == Tab::Rds {
            self.databases = Some(rds::preview_rows());
        } else if self.tab == Tab::Ec2 {
            self.instances = Some(vec![
                preview_instance(),
                Instance {
                    id: "i-0123456789abcdef1".into(),
                    name: "i-0123456789abcdef1".into(),
                    state: "stopped".into(),
                    ssm: Some(false),
                    ..preview_instance()
                },
            ]);
        }
        if matches!(action, Action::Probe(_) | Action::Login) {
            self.error = Some(tr("AWS access is disabled in preview.").into());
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
            window.draw(cx).clear();
            doc.update(cx, |page, cx| {
                assert_eq!(page.draft(None, cx).profile, "default");
                page.tab = Tab::Rds;
                page.run(Action::Inventory, window, cx);
                let row = &page.databases.as_ref().unwrap()[0];
                let draft = page.rds_draft(Some(row), cx);
                assert_eq!(draft.profile, "default");
                assert_eq!(draft.reader, row.reader);
                assert_eq!(draft.database.server.unwrap().host, row.endpoint);
            });
            window.draw(cx).clear();
            doc.update(cx, |page, cx| {
                page.tab = Tab::Ec2;
                page.run(Action::Inventory, window, cx);
                let row = &page.instances.as_ref().unwrap()[0];
                assert!(page.draft(Some(row), cx) == preview_draft());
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
        "Rendered AWS Accounts, RDS and EC2, checked database and host drafts and enrolled a synthetic SSO profile."
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instance_search_combines_words_across_names_ids_and_tags() {
        let mut row = preview_instance();
        assert!(Filter::All.matches(&row, "web-1 0123 environment=dev"));
        assert!(!Filter::All.matches(&row, "web-1 environment=prod"));
        assert!(Filter::Running.matches(&row, ""));
        assert!(!Filter::Stopped.matches(&row, ""));
        assert!(!Filter::Offline.matches(&row, ""));
        row.ssm = None;
        assert!(!Filter::Offline.matches(&row, ""));
        row.ssm = Some(false);
        assert!(Filter::Offline.matches(&row, ""));
    }

    #[test]
    fn only_one_ready_host_with_the_selected_local_binding_can_connect() {
        let host = SshHost {
            id: "host-1".into(),
            alias: "web-1".into(),
            user: "frank".into(),
            port: 2222,
            key_id: None,
            ready: true,
        };
        let saved = std::slice::from_ref(&host);
        assert!(can_connect(saved, Some("default"), "default"));
        assert!(!can_connect(saved, Some("ops"), "default"));
        assert!(!can_connect(saved, None, "default"));
        assert!(!can_connect(&[], Some("default"), "default"));
        let second = SshHost {
            user: "ops".into(),
            port: 22,
            ..host.clone()
        };
        assert!(!can_connect(
            &[host.clone(), second],
            Some("default"),
            "default"
        ));
        assert!(!can_connect(
            &[SshHost {
                ready: false,
                ..host
            }],
            Some("default"),
            "default"
        ));
    }

    #[test]
    fn an_invalid_ec2_name_uses_the_instance_id_as_the_host_alias() {
        let mut row = preview_instance();
        assert_eq!(alias(&row), "web-1");
        row.name = "web host".into();
        assert_eq!(alias(&row), row.id);
    }
}
