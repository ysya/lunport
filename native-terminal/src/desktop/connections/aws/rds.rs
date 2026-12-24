//! The RDS tab: PostgreSQL instances and clusters, each with the logins Databases holds for it. A row opens in place for
//! its endpoints and those logins.
use super::*;
use crate::workspace::RdsDraft;
use gpui_component::menu::{DropdownMenu, PopupMenu, PopupMenuItem};
use lunport_service::aws::RdsInstance;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Access {
    All,
    Private,
    Public,
}

impl Access {
    const OPTIONS: [(Self, &'static str); 3] = [
        (Self::All, "All access"),
        (Self::Private, "Private"),
        (Self::Public, "Public"),
    ];

    fn label(self) -> &'static str {
        Self::OPTIONS.iter().find(|(access, _)| *access == self).map_or("", |(_, label)| label)
    }

    fn matches(self, db: &RdsInstance, query: &str) -> bool {
        let access = match self {
            Self::All => true,
            Self::Private => db.public == Some(false),
            Self::Public => db.public == Some(true),
        };
        access && matches_text(query, &[&db.id, &db.engine, &db.version, &db.endpoint])
    }
}

fn engine(db: &RdsInstance) -> String {
    let engine = match db.engine.as_str() {
        "aurora-postgresql" => "Aurora PostgreSQL",
        "postgres" => "PostgreSQL",
        other => other,
    };
    format!("{engine} {}", db.version)
}

/// A login Databases holds for an endpoint of this account and region.
#[derive(Clone)]
pub(super) struct Login {
    pub(super) id: String,
    pub(super) name: String,
    /// The endpoint and port it connects to.
    pub(super) target: String,
    pub(super) console: bool,
}

/// What Databases holds, and whether it can be changed or used now.
pub(super) struct Logins {
    pub(super) saved: Vec<Login>,
    pub(super) editable: bool,
    pub(super) locked: bool,
}

/// The profile, region and account a database is opened in: those of the list its row came from.
#[derive(Clone)]
struct Loaded {
    profile: String,
    region: String,
    account_id: String,
}

impl AwsPage {
    pub(super) fn rds_draft(listing: &Listing<RdsInstance>, row: Option<&RdsInstance>) -> RdsDraft {
        RdsDraft::new(
            listing.identity.account_id.clone(),
            listing.query.region.clone(),
            listing.query.profile.clone(),
            row,
        )
    }

    /// Entering an endpoint by hand keeps the profile, region and account of the list on screen, or of what is being edited
    /// when there is none.
    pub(super) fn enter_endpoint(&self, cx: &mut Context<Self>) -> RdsDraft {
        match &self.rds {
            Some(listing) => Self::rds_draft(listing, None),
            None => {
                let query = self.query(cx);
                let account = self.account_of(&query.profile).unwrap_or_default().to_owned();
                RdsDraft::new(account, query.region, query.profile, None)
            }
        }
    }

    /// The Amazon RDS logins of Databases. None until the library is read.
    fn logins(&self, cx: &App) -> Option<Logins> {
        #[cfg(debug_assertions)]
        if SsmDraft::previewing() {
            return Some(Logins {
                saved: vec![Login {
                    id: "0000000000000d01".into(),
                    name: "orders-admin".into(),
                    target: format!("{}:5432", preview_rows()[0].endpoint),
                    console: true,
                }],
                editable: true,
                locked: false,
            });
        }
        let parent = self.parent.upgrade()?;
        let entries = parent.read(cx).entries.as_ref()?;
        let snapshot = entries.snapshot.as_ref()?;
        Some(Logins {
            saved: snapshot
                .databases
                .iter()
                .filter(|db| db.kind == "Amazon RDS for PostgreSQL")
                .map(|db| Login {
                    id: db.id.clone(),
                    name: db.name.clone(),
                    target: db.target.clone(),
                    console: db.supports_console,
                })
                .collect(),
            editable: entries.editable,
            locked: snapshot.account_locked,
        })
    }

    // A binding may change independently of the synced database. Never silently
    // open a saved IAM or SSM connection under a different local profile.
    fn open_rds(&mut self, id: String, expected: String, scope: Loaded, window: &mut Window, cx: &mut Context<Self>) {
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
        let key = id.clone();
        let work = cx.background_executor().spawn(async move {
            let (row, _) = core.open_database_editor(&id)?;
            let mismatch = tr("This database uses a different AWS profile. Edit it before connecting.");
            let target = row.database.rds().ok_or(mismatch)?;
            let server = row.database.server.as_ref().ok_or(mismatch)?;
            if target.account_id != scope.account_id
                || target.region != scope.region
                || format!("{}:{}", server.host, server.port) != expected
            {
                return Err(mismatch.to_owned());
            }
            if target.needs_profile()
                && aws::bound_rds_profile(&target.account_id, &target.region, &server.host, server.port)? != scope.profile
            {
                return Err(mismatch.to_owned());
            }
            Ok(id)
        });
        let task = cx.spawn_in(window, async move |view, cx| {
            let result: Result<String, String> = work.await;
            let _ = view.update_in(cx, |page, window, cx| {
                page.connecting = None;
                match result {
                    Err(error) => page.error = Some(error),
                    Ok(id) => {
                        let _ = page.parent.update(cx, |parent, cx| {
                            if parent.page == Page::Aws && parent.drawer.is_none() {
                                parent.launch(Open::OpenRdsConsole(id), window, cx);
                            }
                        });
                    }
                }
                cx.notify();
            });
        });
        self.connecting = Some((key, task));
        cx.notify();
    }

    /// The list AWS gave. `stale` while a newer one is being read: it is shown dimmed, and nothing in it can be acted on.
    pub(super) fn rds_panel(&self, listing: &Listing<RdsInstance>, stale: bool, cx: &mut Context<Self>) -> Div {
        let query = self.search.read(cx).value().to_lowercase();
        let filtered: Vec<&RdsInstance> = listing.rows.iter().filter(|db| self.access.matches(db, &query)).collect();
        let mut panel = div().flex_none().flex().flex_col().gap(rems(0.75));
        if listing.rows.is_empty() {
            let draft = self.enter_endpoint(cx);
            return panel.child(
                ui::placeholder(
                    "database",
                    tr("No PostgreSQL databases in this region"),
                    tr("Read another region or profile above, or enter an endpoint by hand."),
                    cx,
                )
                .child(
                    ui::small_button("aws-by-hand", Some("plus"), tr("Enter endpoint manually"))
                        .outline()
                        .disabled(stale)
                        .on_click(move |_, _, cx| open_in_library(Open::NewRds(Box::new(draft.clone())), cx)),
                ),
            );
        }
        let narrowed = self.access != Access::All || !query.trim().is_empty();
        let view = cx.weak_entity();
        let chosen = self.access;
        let filter = ui::small_button("rds-filter", Some("sliders-horizontal"), tr(chosen.label()))
            .outline()
            .h(rems(2.))
            .dropdown_menu_with_anchor(gpui::Corner::TopRight, move |mut menu: PopupMenu, _, _| {
                for (access, label) in Access::OPTIONS {
                    let view = view.clone();
                    menu = menu.item(PopupMenuItem::new(tr(label)).checked(access == chosen).on_click(move |_, _, cx| {
                        let _ = view.update(cx, |page, cx| {
                            page.access = access;
                            page.offset = 0;
                            cx.notify();
                        });
                    }));
                }
                menu
            });
        let draft = self.enter_endpoint(cx);
        let more = gpui_component::button::Button::new("rds-more")
            .outline()
            .size(rems(2.))
            .icon(ui::icon("ellipsis").size(rems(1.)))
            .tooltip(tr("More actions"))
            .disabled(stale)
            .dropdown_menu_with_anchor(gpui::Corner::TopRight, move |menu: PopupMenu, _, _| {
                let draft = draft.clone();
                menu.item(
                    PopupMenuItem::new(tr("Enter endpoint manually"))
                        .icon(ui::icon("plus"))
                        .on_click(move |_, _, cx| open_in_library(Open::NewRds(Box::new(draft.clone())), cx)),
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
            message("{0} of {1} databases", &[&filtered.len(), &listing.rows.len()])
        } else if listing.rows.len() == 1 {
            tr("1 database").to_owned()
        } else {
            message("{0} databases", &[&listing.rows.len()])
        };
        let mut summary = row().flex_nowrap().child(ui::hint(tally, cx));
        if narrowed {
            summary = summary.child(
                ui::small_button("rds-clear", None, tr("Clear"))
                    .ghost()
                    .on_click(cx.listener(|page, _, window, cx| {
                        page.access = Access::All;
                        page.offset = 0;
                        page.search.update(cx, |search, cx| search.set_value("", window, cx));
                        cx.notify();
                    })),
            );
        }
        panel = panel.child(summary.child(div().flex_1()).children(self.pager(offset, filtered.len(), cx)));
        if filtered.is_empty() {
            return panel.child(ui::notice(cx).child(tr("No databases match this search.")));
        }
        let logins = self.logins(cx);
        let rows: Vec<Div> = visible
            .iter()
            .enumerate()
            .map(|(index, item)| self.rds_row(listing, item, logins.as_ref(), index, index + 1 == visible.len(), stale, cx))
            .collect();
        panel.child(ui::table(cx).when(stale, |table| table.opacity(0.55)).children(rows))
    }

    #[allow(clippy::too_many_arguments)]
    fn rds_row(
        &self,
        listing: &Listing<RdsInstance>,
        item: &RdsInstance,
        logins: Option<&Logins>,
        index: usize,
        last: bool,
        stale: bool,
        cx: &mut Context<Self>,
    ) -> Div {
        let (success, muted, border, primary) = {
            let theme = cx.theme();
            (theme.success, theme.muted_foreground, theme.border, theme.primary)
        };
        let id = |name: &'static str| gpui::ElementId::NamedInteger(name.into(), index as u64);
        let account = listing.identity.account_id.as_str();
        let key = format!("{account}/{}/{}", listing.query.region, item.endpoint);
        let open = self.expanded.as_deref() == Some(key.as_str());
        let writer = format!("{}:{}", item.endpoint, item.port);
        let reader = item.reader.as_ref().map(|host| format!("{host}:{}", item.port));
        let saved: Option<Vec<&Login>> = logins.map(|logins| {
            logins
                .saved
                .iter()
                .filter(|login| login.target == writer || Some(&login.target) == reader.as_ref())
                .collect()
        });
        let scope = Loaded {
            profile: listing.query.profile.clone(),
            region: listing.query.region.clone(),
            account_id: account.to_owned(),
        };
        let usable = !stale && self.connecting.is_none() && !logins.is_some_and(|logins| logins.locked);

        let mut traits = vec![engine(item), item.status.clone()];
        match item.public {
            Some(true) => traits.push(tr("Public").to_owned()),
            Some(false) => traits.push(tr("Private").to_owned()),
            None => {}
        }
        if item.iam {
            traits.push(tr("IAM sign-in").to_owned());
        }
        let about = div()
            .flex_1()
            .min_w(rems(11.))
            .flex()
            .items_start()
            .gap(rems(0.6))
            .child(
                ui::dot(if item.status == "available" {
                    success
                } else {
                    ui::mix(muted, gpui::transparent_black(), 0.5)
                })
                .mt(rems(0.5)),
            )
            .child(
                div()
                    .min_w_0()
                    .flex_1()
                    .child(div().truncate().font_weight(FontWeight::MEDIUM).child(crate::ai_request::reveal(&item.id)))
                    .child(ui::detail(traits.join(" · "), cx)),
            );

        let mut relation = div().w(rems(15.)).flex_none().min_w_0().flex().flex_col();
        relation = match saved.as_deref() {
            None => relation,
            Some([]) => relation.child(div().text_color(muted).child(tr("Not in Databases"))),
            Some([login]) => relation
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(rems(0.35))
                        .child(ui::icon("check").flex_none().size(rems(0.875)).text_color(success))
                        .child(div().min_w_0().truncate().child(tr("In Databases"))),
                )
                .child(ui::detail(crate::ai_request::reveal(&login.name), cx)),
            Some(several) => relation.child(message("{0} saved logins", &[&several.len()])),
        };

        // The row offers a database's only login itself, so the same button under it is not the page's main one twice.
        let single = matches!(saved.as_deref(), Some([_]));
        let console = |login: &Login, id: gpui::ElementId, main: bool, cx: &mut Context<Self>| {
            let (open, expected, scope) = (login.id.clone(), login.target.clone(), scope.clone());
            let opening = matches!(&self.connecting, Some((busy, _)) if *busy == login.id);
            let button = ui::small_button(id, None, if opening { tr("Opening…") } else { tr("Open console") });
            if main { button.primary() } else { button.outline() }
                .disabled(!usable || !login.console)
                .on_click(cx.listener(move |page, _, window, cx| {
                    cx.stop_propagation();
                    page.open_rds(open.clone(), expected.clone(), scope.clone(), window, cx)
                }))
        };
        let step = match saved.as_deref() {
            Some([]) => {
                let draft = Self::rds_draft(listing, Some(item));
                Some(
                    ui::small_button(id("rds-add"), Some("plus"), tr("Add database…"))
                        .outline()
                        .disabled(stale || item.endpoint.is_empty())
                        .on_click(move |_, _, cx| {
                            cx.stop_propagation();
                            open_in_library(Open::NewRds(Box::new(draft.clone())), cx)
                        }),
                )
            }
            Some([login]) => Some(console(login, id("rds-open"), true, cx)),
            _ => None,
        };
        let toggle = key.clone();
        let line = div()
            .id(id("rds-row"))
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
        let block = div()
            .flex()
            .flex_col()
            .text_size(rems(0.875))
            .when(!last, |block| block.border_b_1().border_color(border))
            .child(line);
        if !open {
            return block;
        }

        // Opened: the logins Databases holds, then where the database is.
        let mut inside = div()
            .flex()
            .flex_col()
            .gap(rems(0.85))
            .pl(rems(1.975))
            .pr(rems(1.))
            .pt(rems(0.35))
            .pb(rems(1.))
            .bg(ui::selected(cx));
        let editable = logins.is_some_and(|logins| logins.editable);
        for (place, login) in saved.iter().flatten().enumerate() {
            let place_id = |name: &'static str| gpui::ElementId::NamedInteger(name.into(), (index * 100 + place) as u64);
            let edit = login.id.clone();
            let inventory = Self::rds_draft(listing, Some(item));
            let side = if Some(&login.target) == reader.as_ref() { tr("Reader") } else { tr("Writer") };
            inside = inside.child(
                row()
                    .child(
                        div()
                            .flex_1()
                            .min_w(rems(10.))
                            .child(div().truncate().font_weight(FontWeight::MEDIUM).child(crate::ai_request::reveal(&login.name)))
                            .child(ui::hint(if item.reader.is_some() { side } else { tr("Endpoint") }, cx)),
                    )
                    .child(
                        ui::small_button(place_id("rds-edit"), Some("pencil"), tr("Edit"))
                            .outline()
                            .disabled(stale || !editable)
                            .on_click(move |_, _, cx| {
                                open_in_library(Open::EditRds(edit.clone(), Box::new(inventory.clone())), cx)
                            }),
                    )
                    .child(console(login, place_id("rds-open-login"), !single, cx)),
            );
        }
        let draft = Self::rds_draft(listing, Some(item));
        inside = inside.child(
            row().child(
                ui::small_button(
                    id("rds-add-open"),
                    Some("plus"),
                    if saved.as_ref().is_some_and(|saved| !saved.is_empty()) {
                        tr("Add another login…")
                    } else {
                        tr("Add database…")
                    },
                )
                .outline()
                .disabled(stale || item.endpoint.is_empty())
                .on_click(move |_, _, cx| open_in_library(Open::NewRds(Box::new(draft.clone())), cx)),
            ),
        );
        let endpoint = |label: &'static str, host: &str, cx: &App| {
            ec2::fact(label, format!("{}:{}", crate::ai_request::reveal(host), item.port), cx)
        };
        let mut facts = div()
            .flex()
            .flex_wrap()
            .gap_x(rems(2.))
            .gap_y(rems(0.6))
            .pt(rems(0.85))
            .border_t_1()
            .border_color(ui::mix(primary, border, 0.12));
        facts = match &item.reader {
            Some(reader) => facts
                .child(endpoint(tr("Writer"), &item.endpoint, cx))
                .child(endpoint(tr("Reader"), reader, cx)),
            None => facts.child(endpoint(tr("Endpoint"), &item.endpoint, cx)),
        };
        facts = facts.child(ec2::fact(tr("AWS account"), self.account_words(account), cx));
        block.child(inside.child(facts))
    }
}

#[cfg(any(debug_assertions, test))]
pub(super) fn preview_rows() -> Vec<RdsInstance> {
    let cluster = RdsInstance {
        id: "web-1".into(),
        engine: "aurora-postgresql".into(),
        version: "16.4".into(),
        status: "available".into(),
        endpoint: "web-1.cluster-abcdefgh1234.ap-northeast-1.rds.amazonaws.com".into(),
        reader: Some("web-1.cluster-ro-abcdefgh1234.ap-northeast-1.rds.amazonaws.com".into()),
        port: 5432,
        database: "orders".into(),
        iam: true,
        public: Some(false),
    };
    let instance = RdsInstance {
        id: "orders".into(),
        engine: "postgres".into(),
        endpoint: "web-1.abcdefgh1234.ap-northeast-1.rds.amazonaws.com".into(),
        reader: None,
        iam: false,
        public: Some(true),
        ..cluster.clone()
    };
    vec![cluster, instance]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn search_includes_engine_and_does_not_guess_unknown_access() {
        let mut db = preview_rows().remove(0);
        assert!(Access::Private.matches(&db, "web-1 aurora 16"));
        assert!(!Access::Public.matches(&db, "web-1"));
        db.public = None;
        assert!(!Access::Private.matches(&db, ""));
        assert!(!Access::Public.matches(&db, ""));
        assert!(Access::All.matches(&db, "postgres"));
        assert_eq!(Access::Public.label(), "Public");
    }
}
