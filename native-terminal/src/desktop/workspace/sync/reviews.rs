//! Review only the versions and library ticket returned for the observed account.
use crate::i18n::{message, tr};
use super::*;
use gpui::Div;
use lunport_service::desktop_core::sync_ui::{
    Conflict, ConflictChoice, MigrationReview, migration_available,
};
use serde_json::{Map, Value};

#[derive(Default)]
pub(super) struct Reviews {
    pub(super) conflicts: Vec<Conflict>,
    pub(super) migration: Option<MigrationReview>,
    pub(super) copy: Option<(String, String, Entity<InputState>)>,
    /// Whether the conflicts and the library setup's progress were asked for since the account was observed.
    pub(super) conflicts_asked: bool,
    pub(super) progress_asked: bool,
    /// Whether the conflicts could not be read, which their box says in place of the list.
    pub(super) conflicts_failed: bool,
    /// Whether the person agreed to sync the complete library the review shows.
    pub(super) acknowledged: bool,
}

/// The catalog's title, as the web interface names it in a conflict.
const CATALOG_TITLE: &str = "Tunnels, routes, databases and collections";

/// Said above the settings of a host or Group that both devices changed differently.
const MERGE_NOTE: &str = "Both devices changed these settings. Every other change from both devices is kept, whichever version you choose.";

/// Whether the row is a host or Group both devices hold, whose versions merge setting by setting: only the listed ones are chosen.
fn merges(row: &Conflict) -> bool {
    matches!(row.kind.as_str(), "host" | "group") && !row.local_deleted && !row.remote_deleted
}

/// What confirming a version does to the record.
fn effect(merges: bool, local: bool) -> &'static str {
    match (merges, local) {
        (true, true) => tr("This device’s values will be used for the settings listed. Every other change from both devices stays."),
        (true, false) => tr("The synced values will be used for the settings listed. Every other change from both devices stays."),
        (false, true) => tr("Your current device’s version will replace the synced version for this record."),
        (false, false) => tr("The reviewed synced version will replace this device’s current record."),
    }
}

fn display(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => "—".into(),
        Some(Value::String(text)) if text.is_empty() => "—".into(),
        Some(Value::String(text)) => text.escape_debug().to_string(),
        Some(Value::Array(items)) if items.iter().all(Value::is_string) => {
            let joined = items
                .iter()
                .filter_map(Value::as_str)
                .map(|item| item.escape_debug().to_string())
                .collect::<Vec<_>>()
                .join(", ");
            if joined.is_empty() { "—".into() } else { joined }
        }
        Some(value) => value.to_string().escape_debug().to_string(),
    }
}

/// A setting's name as the comparison shows it.
fn label(field: &str) -> String {
    match field {
        "alias" => tr("Host name"),
        "hostname" => tr("Address"),
        "port" => tr("Port"),
        "user" => tr("User"),
        "auth" => tr("Authentication"),
        "key_id" => tr("SSH key"),
        "jump" => tr("Jump hosts"),
        "group_id" => tr("Group"),
        "parent_id" => tr("Parent Group"),
        "name" => tr("Name"),
        "tags" => tr("Tags"),
        "notes" => tr("Notes"),
        "fingerprint" => tr("Fingerprint"),
        "server_key" => tr("Server key"),
        "type" => tr("Key type"),
        "keepalive_secs" => tr("Keepalive interval"),
        "keepalive_max_missed" => tr("Missed keepalives"),
        "connect_timeout_secs" => tr("Connection timeout"),
        other => return other.replace('_', " "),
    }
    .into()
}

/// A version's settings, with its defaults and their authentication spread among them and its internal fields left out.
fn entries(value: Option<&Value>) -> Map<String, Value> {
    let Some(Value::Object(object)) = value else {
        return Map::new();
    };
    let mut rest = object.clone();
    // The approved server key is compared by the fingerprint a person can check.
    let server_key = rest.remove("host_key").and_then(|key| key.get("fingerprint").cloned());
    for field in ["schema", "imported"] {
        rest.remove(field);
    }
    rest.extend(server_key.map(|fingerprint| ("server_key".to_owned(), fingerprint)));
    if let Some(Value::Object(defaults)) = rest.remove("defaults") {
        for (field, item) in defaults {
            match (field.as_str(), item) {
                ("authentication", Value::Object(authentication)) => rest.extend(authentication),
                (_, item) => {
                    rest.insert(field, item);
                }
            }
        }
    }
    rest
}

/// A table of three columns: what differs, this device's version and the synced version.
fn comparison(head: &'static str, rows: Vec<(String, String, String)>, cx: &App) -> Div {
    let theme = cx.theme();
    let line = theme.border;
    let count = rows.len();
    // The setting takes a quarter of the row and each version half of the rest, as the web interface's fixed table does.
    let share = |cell: Div, grow: f32| {
        let mut cell = cell.flex_basis(px(0.)).min_w_0().p(rems(0.5));
        cell.style().flex_grow = Some(grow);
        cell
    };
    let cells = |first: Div, local: Div, remote: Div| {
        div()
            .flex_none()
            .flex()
            .items_start()
            .child(share(first, 2.))
            .child(share(local, 3.))
            .child(share(remote, 3.))
    };
    let table = div()
        .id(head)
        .flex()
        .flex_col()
        .max_h(rems(18.))
        .overflow_y_scroll()
        .border_1()
        .border_color(line)
        .rounded(rems(0.4))
        .text_size(rems(0.75))
        .child(
            cells(div().child(head), div().child(tr("This device")), div().child(tr("Synced version")))
                .border_b_1()
                .border_color(line)
                .bg(theme.muted)
                .font_weight(FontWeight::SEMIBOLD),
        )
        .children(rows.into_iter().enumerate().map(move |(index, (setting, local, remote))| {
            cells(
                div().font_weight(FontWeight::MEDIUM).child(setting),
                div().child(local),
                div().child(remote),
            )
            .when(index + 1 < count, |row| row.border_b_1().border_color(line))
        }));
    // In a row the table's width is settled before its cells wrap, so its height counts every wrapped line.
    div().flex().child(table.flex_1().min_w_0())
}

/// How the two versions of a record differ, or why the difference is not shown.
fn difference(row: &Conflict, cx: &App) -> Div {
    if let Some(review) = &row.catalog {
        if review.items.is_empty() {
            return text(
                review
                    .over
                    .clone()
                    .unwrap_or_else(|| tr("Lunport combines both devices’ changes on the next sync.").into()),
                true,
                cx,
            );
        }
        // The catalog's review holds only the public items both devices changed differently.
        let rows = review
            .items
            .iter()
            .filter_map(|item| serde_json::to_value(item).ok())
            .map(|item| {
                let kind = display(item.get("kind"));
                let key = display(item.get("id").or(item.get("host_id")).or(item.get("scope")));
                let side = |name| match item.get(name) {
                    None | Some(Value::Null) => tr("Removed").to_owned(),
                    value => display(value),
                };
                (format!("{kind} {key}"), side("local"), side("remote"))
            })
            .collect();
        return div()
            .flex()
            .flex_col()
            .gap(rems(0.5))
            .child(text(tr("Another device changed the same items at the same time. When you choose, Lunport keeps every other change from both devices. Until then, changes to tunnels, routes, databases, search scopes, grant memory and collections wait on this device."), false, cx))
            .child(comparison(tr("Item"), rows, cx))
            .children(review.over.clone().map(|over| text(over, false, cx)));
    }
    let (left, right) = (entries(row.local.as_ref()), entries(row.remote.as_ref()));
    let mut fields: Vec<&String> = left.keys().chain(right.keys()).collect();
    fields.sort();
    fields.dedup();
    let rows: Vec<_> = fields
        .into_iter()
        .filter(|field| left.get(*field) != right.get(*field))
        .map(|field| {
            (
                label(field),
                if row.local_deleted { tr("Deleted").into() } else { display(left.get(field)) },
                if row.remote_deleted { tr("Deleted").into() } else { display(right.get(field)) },
            )
        })
        .collect();
    if rows.is_empty() {
        return text(
            if row.kind == "password" {
                if row.database {
                    tr("Saved database passwords differ. Choose which version to keep; passwords are never displayed.")
                } else {
                    tr("Saved SSH passwords differ. Choose which version to keep; passwords are never displayed.")
                }
            } else if row.kind == "key" {
                tr("Private key material differs. It stays inside Lunport and is never displayed.")
            } else {
                tr("The saved versions differ in protected metadata. Review the choice before continuing.")
            },
            true,
            cx,
        );
    }
    let table = comparison(tr("Setting"), rows, cx);
    if merges(row) { div().flex().flex_col().gap(rems(0.5)).child(text(MERGE_NOTE, false, cx)).child(table) } else { table }
}

impl SyncDocument {
    /// The conflicts to review and the encrypted library's setup.
    pub(super) fn review_controls(&mut self, mut card: Div, s: &Status, cx: &mut Context<Self>) -> Div {
        let net = self.busy() || s.cooldown_seconds > 0 || s.login_pending;
        if s.can_sync && s.conflicts > 0 {
            card = card.child(self.conflicts(s, net, cx));
        }
        if migration_available(s) {
            card = card.child(self.migration(s, net, cx));
        }
        card
    }

    fn conflicts(&mut self, s: &Status, net: bool, cx: &mut Context<Self>) -> Div {
        let expected = s.clone();
        let mut area = boxed(0.5, cx)
            .gap(rems(0.75))
            .child(subheading(tr("Review sync conflicts")))
            .child(text(tr("Choose the version to use, or keep a host copy. Before applying your choice, Lunport keeps an encrypted local recovery snapshot. Unrelated records continue syncing."), true, cx));
        if self.reviews.conflicts_failed {
            area = area.child(text(tr("Could not load conflict review. Refresh the account or retry loading."), false, cx));
        } else if self.reviews.conflicts.is_empty() && (self.working || !self.reviews.conflicts_asked) {
            area = area.child(tr("Loading verified versions…"));
        }
        for index in 0..self.reviews.conflicts.len() {
            let shown = self.conflict(index, &self.reviews.conflicts[index], s, net, cx);
            area = area.child(shown);
        }
        area.child(
            div().flex().child(
                ui::small_button("review-conflicts", None, tr("Refresh conflicts"))
                    .ghost()
                    .disabled(net)
                    .on_click(cx.listener(move |view, _, _, cx| {
                        view.reviews.conflicts.clear();
                        view.reviews.copy = None;
                        view.run(expected.clone(), SyncAction::Conflicts, cx);
                    })),
            ),
        )
    }

    fn conflict(&self, index: usize, row: &Conflict, s: &Status, net: bool, cx: &mut Context<Self>) -> Div {
        let name = row.name.escape_debug().to_string();
        let title = if row.catalog.is_some() {
            tr(CATALOG_TITLE).to_owned()
        } else if row.kind == "password" && row.database {
            name.clone()
        } else {
            format!("{name} · {}", if row.kind == "password" { tr("SSH password") } else { row.kind.as_str() })
        };
        let mut area = boxed(0.4, cx)
            .gap(rems(0.5))
            .child(div().text_size(rems(0.875)).font_weight(FontWeight::MEDIUM).child(title));
        if row.catalog.is_none() {
            if row.local_deleted {
                area = area.child(text(tr("Deleted on this device"), false, cx));
            }
            if row.remote_deleted {
                area = area.child(text(tr("Deleted on another device"), false, cx));
            }
        }
        area = area.child(difference(row, cx));
        if !row.can_resolve {
            area = area.child(text(tr("Sync must verify the pending write receipt before this conflict can be resolved."), true, cx));
        } else if row.catalog.is_none() && !row.can_remote {
            area = area.child(text(tr("This record contains key material or library structure. You can retain this device’s version; previous encrypted versions remain in history. Private keys are never displayed here."), true, cx));
        }
        let choices = match &row.catalog {
            Some(catalog) => vec![
                (ConflictChoice::Local, tr("Keep this device’s versions…"), catalog.can_local),
                (ConflictChoice::Remote, tr("Use the synced versions…"), catalog.can_remote),
            ],
            None => vec![
                (ConflictChoice::Local, tr("Keep this device’s version…"), true),
                (ConflictChoice::Remote, tr("Use synced version…"), row.can_remote),
                (ConflictChoice::CopyRemote, tr("Keep both hosts…"), row.can_copy),
            ],
        };
        let (catalog, merges) = (row.catalog.is_some(), merges(row));
        let mut buttons = div().flex().flex_wrap().gap(rems(0.5));
        for (number, (choice, label, permitted)) in choices.into_iter().enumerate() {
            if !permitted {
                continue;
            }
            let (expected, id, token, name) = (s.clone(), row.id.clone(), row.token.clone(), name.clone());
            buttons = buttons.child(
                ui::small_button(gpui::ElementId::NamedInteger("conflict-choice".into(), (index * 4 + number) as u64), None, label)
                    .outline()
                    .disabled(net || !row.can_resolve)
                    .on_click(cx.listener(move |view, _, window, cx| {
                        if matches!(choice, ConflictChoice::CopyRemote) {
                            let alias = format!("{name}-copy");
                            let field = cx.new(|cx| InputState::new(window, cx).default_value(alias));
                            view.reviews.copy = Some((id.clone(), token.clone(), field));
                            cx.notify();
                            return;
                        }
                        let (title, detail) = if catalog {
                            (
                                if matches!(choice, ConflictChoice::Local) {
                                    tr("Keep this device’s versions of these items?")
                                } else {
                                    tr("Use the synced versions of these items?")
                                },
                                message("{0}\n\nEvery other change from both devices stays. Previous versions are kept in an encrypted local recovery snapshot on this device.", &[&tr(CATALOG_TITLE)]),
                            )
                        } else {
                            (
                                tr("Use this version?"),
                                message("{0}\n\n{1} Previous versions are kept in an encrypted local recovery snapshot on this device.", &[&name, &effect(merges, matches!(choice, ConflictChoice::Local))]),
                            )
                        };
                        let (expected, id, token) = (expected.clone(), id.clone(), token.clone());
                        view.confirm(title, &detail, tr("Confirm version"), window, cx, move |view, cx| {
                            view.run(expected, SyncAction::ResolveConflict { id, token, choice, alias: None }, cx);
                        });
                    })),
            );
        }
        area = area.child(buttons);
        if let Some((id, token, field)) = &self.reviews.copy
            && id == &row.id
            && token == &row.token
        {
            let (expected, id, token, field) = (s.clone(), id.clone(), token.clone(), field.clone());
            area = area.child(div().child(
                div()
                    .w(rems(32.))
                    .max_w_full()
                    .flex()
                    .flex_col()
                    .gap(rems(0.75))
                    .child(ui::field(tr("New host name"), ui::field_size(Input::new(&field)).disabled(net)))
                    .child(div().flex().child(
                        ui::small_button("create-conflict-copy", None, tr("Confirm version"))
                            .primary()
                            .disabled(net)
                            .on_click(cx.listener(move |view, _, window, cx| {
                                let alias = field.read(cx).value().to_string();
                                if alias.trim().is_empty() || alias.chars().count() > 128 {
                                    view.set_error(tr("Enter a host name of up to 128 characters."), true);
                                    cx.notify();
                                    return;
                                }
                                let (expected, id, token) = (expected.clone(), id.clone(), token.clone());
                                let detail = message("{0}\n\nKeep this device’s host and create a separate host using the synced settings. Assign and verify its authentication before connecting. Previous versions are kept in an encrypted local recovery snapshot on this device.", &[&alias.escape_debug()]);
                                view.confirm(tr("Keep both host versions?"), &detail, tr("Confirm version"), window, cx, move |view, cx| {
                                    view.run(expected, SyncAction::ResolveConflict { id, token, choice: ConflictChoice::CopyRemote, alias: Some(alias) }, cx);
                                });
                            })),
                    )),
            ));
        }
        area
    }

    /// The setup of the encrypted library: its progress, the review of what it will hold, and the agreement to sync it.
    fn migration(&mut self, s: &Status, net: bool, cx: &mut Context<Self>) -> Div {
        let theme = cx.theme();
        let line = theme.border;
        let progress = self.reviews.migration.as_ref().map(|prepared| prepared.progress.clone());
        let mut area = div()
            .flex()
            .flex_col()
            .items_start()
            .gap(rems(0.75))
            .pt(rems(1.))
            .border_t_1()
            .border_color(line)
            .child(subheading(if s.needs_reconciliation {
                tr("Reconcile restored library")
            } else if progress.as_ref().is_some_and(|p| p.mode == "join") {
                tr("Connect this device")
            } else {
                tr("Enable encrypted library sync")
            }))
            .child(match progress.as_ref().map(|p| p.phase) {
                None => tr("Checking saved migration progress."),
                Some("idle") => tr("Review the complete library before enabling encrypted sync."),
                Some("capturing") => tr("Preparing and verifying the complete source snapshot."),
                Some("waiting") => tr("Waiting for the existing encrypted library to become available."),
                Some("review") => tr("Your complete library is ready for review."),
                Some("staging") => tr("Uploading the confirmed encrypted library."),
                Some("reading") => tr("Reading back and verifying the committed library."),
                Some("publishing") => tr("Finishing the protected local library transaction."),
                Some(_) => tr("The encrypted library is connected."),
            });
        if s.needs_reconciliation {
            area = area.child(tr("Review the restored history before merging it with your encrypted library. Original files stay preserved; sync resumes after the merge is verified."));
        }
        let Some(progress) = progress else {
            let expected = s.clone();
            return area.child(
                ui::small_button("review-progress", None, tr("Check library progress"))
                    .ghost()
                    .disabled(net)
                    .on_click(cx.listener(move |view, _, _, cx| view.run(expected.clone(), SyncAction::MigrationStatus, cx))),
            );
        };
        if progress.mode == "publish" && !progress.approved {
            area = area.child(tr("Original local data and saved progress are retained until this library setup finishes."));
        }
        if progress.legacy_sources {
            return area.child(tr("This saved setup requires the retired chain service and cannot continue. Your local files are retained. Start a new Records workspace, import hosts from the old local sync-state.json, then enable encrypted library sync."));
        }
        if progress.mode == "join" && progress.phase == "waiting" {
            area = area.child(tr("Verify the existing encrypted library before connecting this device. Any local data will be reviewed as a separate merge before upload."));
        }
        if progress.total > 0 {
            area = area.child(if progress.mode == "join" {
                message("{0} of {1} records verified · {2} local records merged", &[&progress.verified, &progress.total, &progress.staged])
            } else {
                message("{0} of {1} records staged · {2} verified by readback", &[&progress.staged, &progress.total, &progress.verified])
            });
        }
        if progress.phase == "complete" {
            return area;
        }
        if progress.approved {
            let expected = s.clone();
            return area.child(
                ui::button("continue-library", None, tr("Continue library sync"))
                    .primary()
                    .disabled(net)
                    .on_click(cx.listener(move |view, _, _, cx| view.run(expected.clone(), SyncAction::ContinueMigration, cx))),
            );
        }
        let review = self.reviews.migration.as_ref().and_then(|prepared| prepared.review.as_ref());
        let Some(preview) = review.filter(|preview| !preview.approved) else {
            let expected = s.clone();
            return area.child(
                ui::button(
                    "prepare-library",
                    None,
                    match progress.phase {
                        "idle" => tr("Prepare library review"),
                        "review" => tr("Review complete library"),
                        _ => tr("Continue preparing"),
                    },
                )
                .primary()
                .disabled(net)
                .on_click(cx.listener(move |view, _, _, cx| view.run(expected.clone(), SyncAction::PrepareMigration, cx))),
            );
        };
        let summary = &preview.summary;
        area = area
            .child(message("{0} hosts · {1} Groups · {2} collections", &[&summary.hosts, &summary.groups, &summary.collections]))
            .child(message("{0} managed private key versions and {1} history records are included. Older retained versions stay in the encrypted history.", &[&summary.private_key_versions, &summary.history_records]));
        if !summary.key_versions.is_empty() {
            area = area.child(
                div()
                    .id("included-keys")
                    .w_full()
                    .max_h(rems(16.))
                    .overflow_y_scroll()
                    .flex()
                    .flex_col()
                    .gap(rems(0.5))
                    .children(summary.key_versions.iter().map(|key| {
                        boxed(0.25, cx)
                            .p(rems(0.5))
                            .w_full()
                            .child(format!("{}{}", key.name.escape_debug(), if key.retained { tr(" (retained version)") } else { "" }))
                            .child(div().font_family(ui::mono(cx)).text_size(rems(0.75)).child(key.fingerprint.escape_debug().to_string()))
                            .child(format!(
                                "{} · {}",
                                key.key_type.escape_debug(),
                                match (key.storage, key.has_passphrase) {
                                    ("managed", true) => tr("Managed key, passphrase protected"),
                                    ("managed", false) => tr("Managed key"),
                                    ("hardware", _) => tr("Hardware key reference"),
                                    _ => tr("External agent reference"),
                                }
                            ))
                    })),
            );
        }
        area = area.child(tr("Managed SSH private keys are encrypted before upload and become available on your approved devices. Hardware and external agent keys remain public references. Saved SSH passwords are encrypted with your library. Key passphrases stay on this device."));
        if progress.phase != "review" {
            return area;
        }
        let acknowledged = self.reviews.acknowledged;
        let (expected, ticket) = (s.clone(), preview.ticket.clone());
        let generation = self.review_generation;
        area.child(
            gpui_component::checkbox::Checkbox::new("acknowledge-library")
                .label(tr("I agree to sync this complete library, including saved SSH passwords and the managed SSH private keys shown above, to my approved devices."))
                .checked(acknowledged)
                .disabled(net)
                .on_click(cx.listener(|view, checked: &bool, _, cx| {
                    view.reviews.acknowledged = *checked;
                    cx.notify();
                })),
        )
        .child(
            ui::button("confirm-library", None, tr("Confirm library sync"))
                .primary()
                .disabled(net || !acknowledged)
                .on_click(cx.listener(move |view, _, _, cx| {
                    if view.review_generation == generation && view.reviews.acknowledged {
                        view.reviews.acknowledged = false;
                        view.run(expected.clone(), SyncAction::ConfirmMigration(ticket.clone()), cx);
                    }
                })),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn changed(kind: &str) -> Conflict {
        Conflict {
            id: "1".repeat(64),
            token: "2".repeat(64),
            kind: kind.into(),
            name: "web-1".into(),
            database: false,
            local: Some(json!({"port":22})),
            remote: Some(json!({"port":2222})),
            local_deleted: false,
            remote_deleted: false,
            remote_revision: "3".into(),
            can_resolve: true,
            can_remote: true,
            can_copy: false,
            catalog: None,
        }
    }

    #[test]
    fn a_host_both_devices_changed_says_that_only_the_listed_settings_are_chosen() {
        for kind in ["host", "group"] {
            assert!(merges(&changed(kind)));
            assert!(!merges(&Conflict { remote_deleted: true, ..changed(kind) }));
        }
        // A key or a password is one value: choosing a version replaces all of it.
        assert!(!merges(&changed("password")) && !merges(&changed("key")));
        assert!(effect(true, true).contains("Every other change from both devices stays."));
        assert!(effect(false, true).contains("will replace the synced version"));
    }

    #[test]
    fn two_server_keys_are_told_apart_by_their_fingerprints() {
        let version = |fingerprint: &str| entries(Some(&json!({"alias":"web-1","host_key":{"fingerprint":fingerprint,"public_key":"AAAA","pinned_at_ms":1}})));
        assert_eq!(version("SHA256:one").get("server_key"), Some(&json!("SHA256:one")));
        assert_ne!(version("SHA256:one"), version("SHA256:two"));
        assert_eq!(entries(Some(&json!({"alias":"web-1","host_key":null}))).len(), 1);
        assert_eq!(label("server_key"), "Server key");
    }
}
