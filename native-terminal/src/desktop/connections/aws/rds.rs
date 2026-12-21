//! PostgreSQL instances and clusters discovered with the selected AWS profile.
use super::*;
use crate::workspace::RdsDraft;
use lunport_service::aws::RdsInstance;

#[derive(Clone, Copy)]
pub(super) enum Access {
    All,
    Private,
    Public,
}

impl Access {
    fn matches(self, db: &RdsInstance, query: &str) -> bool {
        let access = match self {
            Self::All => true,
            Self::Private => db.public == Some(false),
            Self::Public => db.public == Some(true),
        };
        access && matches_text(query, &[&db.id, &db.engine, &db.version, &db.endpoint])
    }
}

fn network(db: &RdsInstance) -> &'static str {
    match db.public {
        Some(true) => tr("Public"),
        Some(false) => tr("Private"),
        None => tr("Unknown"),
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

impl AwsPage {
    pub(super) fn rds_draft(&self, row: Option<&RdsInstance>, cx: &App) -> RdsDraft {
        let scope = self.draft(None, cx);
        RdsDraft::new(scope.account_id, scope.region, scope.profile, row)
    }

    pub(super) fn rds_results(&self, rows: &[RdsInstance], cx: &mut Context<Self>) -> Div {
        let query = self.search.read(cx).value().to_lowercase();
        let filtered: Vec<_> = rows
            .iter()
            .filter(|db| self.access.matches(db, &query))
            .collect();
        let view = cx.weak_entity();
        let filters = ui::tabs(
            "rds-access",
            &[tr("All access"), tr("Private"), tr("Public")],
            self.access as usize,
            move |index, _, cx| {
                let _ = view.update(cx, |page, cx| {
                    page.access = [Access::All, Access::Private, Access::Public][index];
                    page.offset = 0;
                    cx.notify();
                });
            },
            cx,
        );
        let panel = div().flex_none().flex().flex_col().gap(rems(0.75)).child(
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
                tr("No PostgreSQL databases in this region. Choose another region or add a database manually.")
            } else {
                tr("No databases match this search.")
            }));
        }
        let offset = self
            .offset
            .min((filtered.len() - 1) / PAGE_SIZE * PAGE_SIZE);
        let visible = &filtered[offset..filtered.len().min(offset + PAGE_SIZE)];
        let selected = visible
            .iter()
            .copied()
            .find(|item| Some(&item.endpoint) == self.selected.as_ref())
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
                            .child(format!("{} · {}", tr("Database"), filtered.len())),
                    )
                    .child(div().w(rems(5.)).child(tr("Network")))
                    .child(div().w(rems(4.)).child("IAM")),
            );
        for (index, item) in visible.iter().enumerate() {
            let endpoint = item.endpoint.clone();
            table = table.child(
                row()
                    .id(("rds-row", index))
                    .border_t_1()
                    .border_color(cx.theme().border)
                    .px(rems(0.75))
                    .py(rems(0.65))
                    .when(selected.endpoint == item.endpoint, |line| {
                        line.bg(ui::selected(cx))
                    })
                    .cursor_pointer()
                    .hover(|line| line.bg(cx.theme().muted))
                    .on_click(cx.listener(move |page, _, _, cx| {
                        page.selected = Some(endpoint.clone());
                        cx.notify();
                    }))
                    .child(
                        div()
                            .min_w_0()
                            .flex_1()
                            .child(div().truncate().child(crate::ai_request::reveal(&item.id)))
                            .child(ui::hint(engine(item), cx).truncate()),
                    )
                    .child(div().w(rems(5.)).truncate().child(network(item)))
                    .child(
                        div()
                            .w(rems(4.))
                            .truncate()
                            .when(item.iam, |line| line.text_color(cx.theme().primary))
                            .child(if item.iam { "✓" } else { tr("Off") }),
                    ),
            );
        }
        panel.child(
            div()
                .flex()
                .flex_wrap()
                .items_start()
                .gap(rems(1.))
                .child(self.paged(table, filtered.len(), cx))
                .child(self.rds_details(selected, cx)),
        )
    }

    // A binding may change independently of the synced database. Never silently
    // open a saved IAM or SSM connection under a different local profile.
    fn open_rds(
        &mut self,
        id: String,
        expected: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.pending.is_some() || SsmDraft::previewing() {
            return;
        }
        let Source::Owned { core, .. } = cx.global::<Windows>().source.clone() else {
            return;
        };
        let scope = self.draft(None, cx);
        self.error = None;
        let work = cx.background_executor().spawn(async move {
            let (row, _) = core.open_database_editor(&id)?;
            let mismatch =
                tr("This database uses a different AWS profile. Edit it before connecting.");
            let target = row.database.rds().ok_or(mismatch)?;
            let server = row.database.server.as_ref().ok_or(mismatch)?;
            if target.account_id != scope.account_id
                || target.region != scope.region
                || format!("{}:{}", server.host, server.port) != expected
            {
                return Err(mismatch.to_owned());
            }
            if target.needs_profile()
                && aws::bound_rds_profile(
                    &target.account_id,
                    &target.region,
                    &server.host,
                    server.port,
                )? != scope.profile
            {
                return Err(mismatch.to_owned());
            }
            Ok(id)
        });
        self.pending = Some(cx.spawn_in(window, async move |view, cx| {
            let result = work.await;
            let _ = view.update_in(cx, |page, window, cx| {
                page.pending = None;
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
        }));
        cx.notify();
    }

    fn rds_details(&self, item: &RdsInstance, cx: &mut Context<Self>) -> Div {
        let scope = self.draft(None, cx);
        let mut card = ui::notice(cx)
            .w(rems(19.))
            .child(
                div()
                    .w_full()
                    .truncate()
                    .font_weight(gpui::FontWeight::SEMIBOLD)
                    .child(crate::ai_request::reveal(&item.id)),
            )
            .child(ui::hint(format!("{} · {}", engine(item), item.status), cx))
            .child(ui::hint(
                format!("{} · {}", scope.account_id, scope.region),
                cx,
            ))
            .child(ui::hint(
                format!("{} · {}", tr("AWS profile"), scope.profile),
                cx,
            ));
        let endpoint = |label: &'static str, host: &str| {
            div().w_full().child(ui::field_label(label)).child(ui::hint(
                format!("{}:{}", crate::ai_request::reveal(host), item.port),
                cx,
            ))
        };
        if let Some(reader) = &item.reader {
            card = card
                .child(endpoint(tr("Writer"), &item.endpoint))
                .child(endpoint(tr("Reader"), reader));
        } else {
            card = card.child(endpoint(tr("Endpoint"), &item.endpoint));
        }
        let writer = format!("{}:{}", item.endpoint, item.port);
        let reader = item
            .reader
            .as_ref()
            .map(|host| format!("{host}:{}", item.port));
        if let Some(parent) = self.parent.upgrade()
            && let Some(entries) = &parent.read(cx).entries
            && let Some(snapshot) = &entries.snapshot
        {
            for (index, db) in snapshot
                .databases
                .iter()
                .filter(|db| {
                    db.kind == "Amazon RDS for PostgreSQL"
                        && (db.target == writer || Some(&db.target) == reader.as_ref())
                })
                .enumerate()
            {
                let edit = db.id.clone();
                let inventory = self.rds_draft(Some(item), cx);
                let open = db.id.clone();
                let expected = db.target.clone();
                card = card
                    .child(div().truncate().child(crate::ai_request::reveal(&db.name)))
                    .child(
                        row()
                            .child(
                                ui::small_button(("rds-edit", index), Some("pencil"), tr("Edit"))
                                    .outline()
                                    .disabled(!entries.editable)
                                    .on_click(move |_, _, cx| {
                                        open_in_library(
                                            Open::EditRds(
                                                edit.clone(),
                                                Box::new(inventory.clone()),
                                            ),
                                            cx,
                                        )
                                    }),
                            )
                            .child(
                                ui::small_button(("rds-open", index), None, tr("Open console"))
                                    .primary()
                                    .disabled(
                                        SsmDraft::previewing()
                                            || self.pending.is_some()
                                            || snapshot.account_locked
                                            || !db.supports_console,
                                    )
                                    .on_click(cx.listener(move |page, _, window, cx| {
                                        page.open_rds(open.clone(), expected.clone(), window, cx)
                                    })),
                            ),
                    );
            }
        }
        let draft = self.rds_draft(Some(item), cx);
        card.child(
            row().child(
                ui::small_button("rds-import", Some("plus"), tr("Add database"))
                    .primary()
                    .disabled(item.endpoint.is_empty())
                    .on_click(move |_, _, cx| {
                        open_in_library(Open::NewRds(Box::new(draft.clone())), cx)
                    }),
            ),
        )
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
    }
}
