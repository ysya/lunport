//! Suggested route hosts and a search over the library from either database editor.
use crate::i18n::{message, tr};
use super::*;

#[derive(Clone)]
pub(crate) struct RouteHost {
    pub(in super::super) id: String,
    pub(in super::super) alias: String,
    address: String,
    group: String,
    search: String,
    project: Option<String>,
    aws: Option<(String, String, String)>,
}

const SUGGESTED_LIMIT: usize = 6;

impl RouteHost {
    pub(super) fn in_aws_scope(&self, target: &RdsTarget, profile: &str) -> bool {
        self.aws.as_ref().is_some_and(|(account, region, bound)| {
            !profile.is_empty() && bound == profile && account == &target.account_id && region == &target.region
        })
    }

    pub(crate) fn from_library(
        library: &lunport_service::desktop_core::LibrarySnapshot,
        profiles: &std::collections::HashMap<&str, &str>,
    ) -> Vec<Self> {
        use lunport_service::desktop_core::cloud::TransportKind;
        let groups = &library.groups.entries;
        let group_path = |id: Option<&str>| {
            let mut id = id;
            let mut names = Vec::new();
            while let Some(group) =
                id.and_then(|id| groups.iter().find(|group| group.group.id == id))
            {
                if names.len() >= groups.len() {
                    break;
                }
                names.push(group.group.payload.name.as_str());
                id = group.group.payload.parent_id.as_deref();
            }
            names.reverse();
            names.join(" / ")
        };
        let mut hosts: Vec<_> = library
            .hosts
            .iter()
            .map(|host| {
                let group = group_path(host.group_id.as_deref());
                let project = host.route.as_ref().and_then(|route| match &route.kind {
                    TransportKind::GcpIap { project, .. } => Some(project.clone()),
                    TransportKind::AwsSsm { .. } => None,
                });
                RouteHost {
                    id: host.id.clone(),
                    alias: host.draft.alias.clone(),
                    address: host.effective_address.clone(),
                    search: format!(
                        "{} {} {} {} {} {} {} {}",
                        host.draft.alias,
                        host.draft.hostname,
                        host.effective_address,
                        host.effective_user,
                        host.effective_port,
                        host.details.tags.join(" "),
                        group,
                        host.id,
                    )
                    .to_lowercase(),
                    group,
                    project,
                    aws: host.route.as_ref().and_then(|route| match &route.kind {
                        TransportKind::AwsSsm { account_id, region, .. } if host.ready => {
                            let profile = profiles.get(host.id.as_str())?;
                            Some((account_id.clone(), region.clone(), (*profile).to_owned()))
                        }
                        _ => None,
                    }),
                }
            })
            .collect();
        hosts.sort_by_cached_key(|host| (host.alias.to_lowercase(), host.id.clone()));
        hosts
    }

    pub(super) fn shown_alias(&self) -> String {
        if sensitive_field(&self.alias) {
            tr("Hidden host name").into()
        } else {
            crate::ai_request::reveal(&self.alias)
        }
    }

    fn summary_with_group(&self, text: &str) -> String {
        if self.group.is_empty() {
            text.to_owned()
        } else {
            format!("{text} · {}", crate::ai_request::reveal(&self.group))
        }
    }

    #[cfg(debug_assertions)]
    pub(crate) fn preview() -> Self {
        Self::smoke("00000000000000a1", "web-1", Some("acme-prod-123456"))
    }

    pub(in super::super) fn smoke(id: &str, alias: &str, project: Option<&str>) -> Self {
        Self {
            id: id.into(),
            alias: alias.into(),
            address: alias.into(),
            group: String::new(),
            search: format!("{alias} {id}").to_lowercase(),
            project: project.map(str::to_owned),
            aws: None,
        }
    }
}

fn suggested_hosts<'a>(hosts: &'a [RouteHost], project: Option<&str>) -> Vec<&'a RouteHost> {
    hosts
        .iter()
        .filter(|host| project.is_none_or(|project| host.project.as_deref() == Some(project)))
        .take(SUGGESTED_LIMIT)
        .collect()
}

fn matching_hosts<'a>(hosts: &'a [RouteHost], words: &[&str]) -> Vec<&'a RouteHost> {
    hosts
        .iter()
        .filter(|host| words.iter().all(|word| host.search.contains(word)))
        .collect()
}

impl Form {
    #[cfg(debug_assertions)]
    pub(in super::super) fn preview_private_route(&mut self, window: &mut Window, cx: &mut App) {
        self.set_route(true, window, cx);
    }

    pub(super) fn clear_route_search(&self, window: &mut Window, cx: &mut App) {
        self.route_search
            .update(cx, |input, cx| input.set_value("", window, cx));
    }

    pub(super) fn host_picker(&self, busy: bool, cx: &mut Context<DatabaseEditor>) -> Div {
        let theme = cx.theme();
        let (muted, warning, border, background, chosen_ground, hover) = (
            theme.muted_foreground,
            theme.warning,
            theme.border,
            theme.background,
            ui::selected(cx),
            ui::mix(theme.muted, gpui::transparent_black(), 0.4),
        );
        let chosen = self
            .route
            .read(cx)
            .selected_value()
            .and_then(|id| id.as_deref());
        let selected = self
            .hosts
            .iter()
            .find(|host| Some(host.id.as_str()) == chosen);
        let status = match (chosen, selected) {
            (Some(_), None) => ui::hint(tr("Host unavailable"), cx).text_color(warning),
            (_, Some(host)) => ui::hint(
                message("Selected host: {0}", &[&host.summary_with_group(&host.shown_alias())]),
                cx,
            ),
            (None, None) => ui::hint(tr(NO_HOST), cx),
        };
        let project = match &self.target {
            Target::Cloud { project, .. } => Some(project.input.read(cx).value()),
            _ => None,
        };
        let suggested =
            suggested_hosts(&self.hosts, project.as_ref().map(|project| project.trim()));
        let selected_other =
            selected.filter(|host| !suggested.iter().any(|suggestion| suggestion.id == host.id));
        let create_host = self.rds.is_none() && chosen.is_none() && suggested.is_empty();
        let query = self.route_search.read(cx).value().to_lowercase();
        let words: Vec<_> = query.split_whitespace().collect();
        let searching = !words.is_empty();
        let groups = if searching {
            vec![(tr("Matching hosts"), matching_hosts(&self.hosts, &words))]
        } else {
            vec![
                (tr("Selected host"), selected_other.into_iter().collect()),
                (
                    if project.is_some() {
                        tr("Suggested for this project")
                    } else {
                        tr("Library hosts")
                    },
                    suggested,
                ),
            ]
        };
        let count: usize = groups.iter().map(|(_, hosts)| hosts.len()).sum();
        let mut list = div()
            .id("route-host-results")
            .max_h(rems(15.))
            .overflow_y_scroll()
            .p(rems(0.25));
        if count == 0 {
            list = list.child(
                div()
                    .p(rems(0.75))
                    .text_center()
                    .text_size(rems(0.875))
                    .text_color(muted)
                    .child(if searching {
                        tr("No matching hosts.")
                    } else if self.hosts.is_empty() {
                        tr("No hosts available.")
                    } else {
                        tr("Search to find other hosts.")
                    }),
            );
        }
        for (heading, hosts) in groups.into_iter().filter(|(_, hosts)| !hosts.is_empty()) {
            list = list.child(
                div()
                    .px(rems(0.5))
                    .py(rems(0.375))
                    .text_size(rems(0.75))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(muted)
                    .child(heading),
            );
            for host in hosts {
                let pick = host.id.clone();
                let on = Some(pick.as_str()) == chosen;
                let address = if sensitive_field(&host.address) {
                    tr("Hidden saved value").into()
                } else {
                    crate::ai_request::reveal(&host.address)
                };
                list = list.child(
                    div()
                        .id(gpui::SharedString::from(format!("route-host-{pick}")))
                        .px(rems(0.5))
                        .py(rems(0.375))
                        .rounded(rems(0.375))
                        .flex()
                        .items_center()
                        .gap(rems(0.5))
                        .when(on, |row| row.bg(chosen_ground))
                        .when(!busy, |row| {
                            row.cursor_pointer()
                                .when(!on, |row| row.hover(move |row| row.bg(hover)))
                                .on_click(cx.listener(move |editor, _, window, cx| {
                                    if let Some(form) = &mut editor.form {
                                        form.route.update(cx, |route, cx| {
                                            route.set_selected_value(
                                                &Some(pick.clone()),
                                                window,
                                                cx,
                                            )
                                        });
                                        form.clear_route_search(window, cx);
                                    }
                                    cx.notify();
                                }))
                        })
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .child(
                                    div()
                                        .truncate()
                                        .text_size(rems(0.875))
                                        .font_weight(FontWeight::MEDIUM)
                                        .child(host.shown_alias()),
                                )
                                .child(ui::hint(host.summary_with_group(&address), cx).truncate()),
                        )
                        .when(on, |row| row.child(ui::icon("check").size(rems(0.875)))),
                );
            }
        }
        div()
            .flex()
            .flex_col()
            .gap(rems(0.5))
            .child(status)
            .child(
                div()
                    .flex()
                    .flex_col()
                    .min_w_0()
                    .rounded(rems(0.5))
                    .border_1()
                    .border_color(border)
                    .bg(background)
                    .child(ui::field_size(Input::new(&self.route_search)).disabled(busy))
                    .child(list),
            )
            .children((!searching && self.hosts.len() > count).then(|| {
                ui::hint(
                    tr("Search to find other hosts by name, address, or Group path."),
                    cx,
                )
            }))
            .children(create_host.then(|| {
                div().child(
                    ui::small_button("database-new-iap-host", Some("plus"), tr("New IAP host"))
                        .outline()
                        .disabled(busy)
                        .on_click(
                            cx.listener(|editor, _, window, cx| {
                                editor.close_with(true, window, cx)
                            }),
                        ),
                )
            }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn automatic_rds_routes_need_the_same_local_binding() {
        let target = RdsTarget {
            account_id: "123456789012".into(), region: "ap-northeast-1".into(),
            iam: true, ssm_instance: None,
        };
        let mut host = RouteHost::smoke("00000000000000fd", "web-1", None);
        assert!(!host.in_aws_scope(&target, "ops"));
        host.aws = Some((target.account_id.clone(), target.region.clone(), "ops".into()));
        assert!(!host.in_aws_scope(&target, "default"));
        assert!(!host.in_aws_scope(&target, ""));
        assert!(host.in_aws_scope(&target, "ops"));
        assert!(!host.in_aws_scope(&RdsTarget { region: "us-east-1".into(), ..target }, "ops"));
    }

    #[test]
    fn initial_suggestions_only_show_the_first_six_hosts_for_the_project() {
        let matching = (0..8).map(|i| {
            RouteHost::smoke(
                &format!("{i:016x}"),
                &format!("web-{i}"),
                Some("acme-prod-123456"),
            )
        });
        let hosts: Vec<_> = [RouteHost::smoke(
            "00000000000000fd",
            "web-9",
            Some("acme-dev-654321"),
        )]
        .into_iter()
        .chain(matching)
        .collect();
        let suggested = suggested_hosts(&hosts, Some("acme-prod-123456"));
        let aliases: Vec<_> = suggested.iter().map(|host| host.alias.as_str()).collect();
        assert_eq!(
            aliases,
            ["web-0", "web-1", "web-2", "web-3", "web-4", "web-5"]
        );
    }

    #[test]
    fn search_combines_words_across_the_library() {
        let mut dev = RouteHost::smoke("00000000000000fd", "web-1", Some("acme-dev-654321"));
        dev.search.push_str(" db.example.com operations");
        let mut prod = RouteHost::smoke("00000000000000fe", "web-2", Some("acme-prod-123456"));
        prod.search.push_str(" db.example.com");
        let hosts = [dev, prod];
        assert_eq!(
            suggested_hosts(&hosts, Some("acme-prod-123456"))[0].alias,
            "web-2"
        );
        let found = matching_hosts(&hosts, &["db.example.com", "operations"]);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].alias, "web-1");
    }
}
