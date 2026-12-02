//! Review only the versions and library ticket returned for the observed account.
use super::*;
use gpui::Div;
use lunport_service::desktop_core::sync_ui::{
    Conflict, ConflictChoice, MigrationReview, migration_available,
};
use serde_json::Value;
use std::collections::BTreeSet;

#[derive(Default)]
pub(super) struct Reviews {
    pub(super) conflicts: Vec<Conflict>,
    pub(super) migration: Option<MigrationReview>,
    copy: Option<(String, String, Entity<InputState>)>,
}

fn display(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => "—".into(),
        Some(Value::String(text)) => text.escape_debug().to_string(),
        Some(value) => value.to_string().escape_debug().to_string(),
    }
}

fn diff_fields(row: &Conflict, mut form: Div) -> Div {
    if let Some(review) = &row.catalog {
        if let Some(message) = &review.over {
            form = form.child(message.clone());
        }
        if review.items.is_empty() {
            return form.child("Waiting for the next sync round.");
        }
        for item in &review.items {
            // CatalogReview contains only the public items changed differently on both devices.
            if let Ok(item) = serde_json::to_value(item) {
                let label = display(item.get("kind"));
                let key = display(item.get("id").or(item.get("host_id")).or(item.get("scope")));
                form = form
                    .child(format!("{label} · {key}"))
                    .child(format!("This device  {}", display(item.get("local"))))
                    .child(format!("Synced  {}", display(item.get("remote"))));
            }
        }
        return form;
    }
    let left = row.local.as_ref().and_then(Value::as_object);
    let right = row.remote.as_ref().and_then(Value::as_object);
    let fields: BTreeSet<_> = left
        .into_iter()
        .chain(right)
        .flat_map(|object| object.keys())
        .collect();
    if fields.is_empty() {
        return form.child(
            "The versions differ in protected material. Private keys and passwords stay hidden.",
        );
    }
    for field in fields {
        if matches!(field.as_str(), "schema" | "host_key" | "imported") {
            continue;
        }
        let a = left.and_then(|v| v.get(field));
        let b = right.and_then(|v| v.get(field));
        if a != b {
            form = form.child(format!(
                "{}\nThis device  {}\nSynced  {}",
                field.escape_debug(),
                display(a),
                display(b)
            ));
        }
    }
    form
}

impl SyncDocument {
    pub(super) fn review_controls(
        &self,
        mut form: Div,
        s: &Status,
        net: bool,
        cx: &Context<Self>,
    ) -> Div {
        if s.can_sync && s.conflicts > 0 {
            let expected = s.clone();
            form = form.child(button(
                "review-conflicts",
                "Review sync conflicts",
                net,
                cx,
                move |v, _, cx| {
                    v.reviews.conflicts.clear();
                    v.reviews.copy = None;
                    v.run(expected.clone(), SyncAction::Conflicts, cx);
                },
            ));
            for row in &self.reviews.conflicts {
                let name = row.name.escape_debug().to_string();
                form = form.child(format!(
                    "{name} · {} · synced revision {}",
                    row.kind, row.remote_revision
                ));
                if row.local_deleted {
                    form = form.child("Deleted on this device");
                }
                if row.remote_deleted {
                    form = form.child("Deleted in the synced version");
                }
                form = diff_fields(row, form);
                if !row.can_resolve {
                    form = form.child("Sync must verify the pending write receipt before this record can be resolved.");
                    continue;
                }
                for (choice, label, permitted) in [
                    (
                        ConflictChoice::Local,
                        "Keep this device’s version…",
                        row.catalog.as_ref().is_none_or(|c| c.can_local),
                    ),
                    (
                        ConflictChoice::Remote,
                        "Use synced version…",
                        row.can_remote,
                    ),
                    (ConflictChoice::CopyRemote, "Keep both hosts…", row.can_copy),
                ] {
                    if !permitted {
                        continue;
                    }
                    let (expected, id, token, name) =
                        (s.clone(), row.id.clone(), row.token.clone(), name.clone());
                    let detail = if row.catalog.is_some() {
                        "The selected side wins for every colliding item shown. Other compatible changes are merged."
                    } else if matches!(choice, ConflictChoice::Local) {
                        "The version on this device will replace the synced version."
                    } else {
                        "The reviewed synced version will replace this device’s current record."
                    };
                    form = form.child(button(SharedString::from(format!("{label}-{id}")), label, net, cx, move |v, w, cx| {
                        if matches!(choice, ConflictChoice::CopyRemote) {
                            let alias = format!("{name}-copy");
                            let field = cx.new(|cx| InputState::new(w, cx).default_value(alias));
                            v.reviews.copy = Some((id.clone(), token.clone(), field));
                            cx.notify();
                            return;
                        }
                        let detail = format!("{name}\n\n{detail} Lunport keeps an encrypted local recovery snapshot.");
                        let (expected, id, token) = (expected.clone(), id.clone(), token.clone());
                        v.confirm("Apply the reviewed version?", &detail, "Apply version", w, cx, move |v, cx| {
                            v.run(expected, SyncAction::ResolveConflict { id, token, choice, alias: None }, cx);
                        });
                    }));
                }
                if let Some((id, token, field)) = &self.reviews.copy
                    && id == &row.id
                    && token == &row.token
                {
                    let (expected, id, token, field) =
                        (s.clone(), id.clone(), token.clone(), field.clone());
                    form = form.child("New host name").child(Input::new(&field).disabled(net))
                        .child(button("create-conflict-copy", "Confirm host copy…", net, cx, move |v, w, cx| {
                            let alias = field.read(cx).value().to_string();
                            if alias.trim().is_empty() || alias.chars().count() > 128 {
                                v.error = Some("Enter a host name of up to 128 characters.".into()); cx.notify(); return;
                            }
                            let (expected, id, token) = (expected.clone(), id.clone(), token.clone());
                            let detail = format!("Keep the local host and create {} using the synced settings. Verify its authentication before connecting. Previous versions are kept in an encrypted local recovery snapshot.", alias.escape_debug());
                            v.confirm("Keep both host versions?", &detail, "Create host copy", w, cx, move |v, cx| {
                                v.run(expected, SyncAction::ResolveConflict { id, token, choice: ConflictChoice::CopyRemote, alias: Some(alias) }, cx);
                            });
                        }));
                }
            }
        }
        if !migration_available(s) {
            return form;
        }
        let expected = s.clone();
        form = form.child("Encrypted library setup").child(button(
            "review-progress",
            "Check library progress",
            net,
            cx,
            move |v, _, cx| v.run(expected.clone(), SyncAction::MigrationStatus, cx),
        ));
        let Some(prepared) = &self.reviews.migration else {
            return form;
        };
        let progress = &prepared.progress;
        form = form.child(format!(
            "{} · {} of {} staged · {} verified",
            progress.phase, progress.staged, progress.total, progress.verified
        ));
        if progress.legacy_sources {
            return form.child(
                "This setup requires the retired chain service. Your local files are retained.",
            );
        }
        if progress.phase == "complete" {
            return form;
        }
        if progress.approved {
            let expected = s.clone();
            return form.child(button(
                "continue-library",
                "Continue library sync",
                net,
                cx,
                move |v, _, cx| v.run(expected.clone(), SyncAction::ContinueMigration, cx),
            ));
        }
        let Some(preview) = &prepared.review else {
            let expected = s.clone();
            return form.child(button(
                "prepare-library",
                "Prepare library review",
                net,
                cx,
                move |v, _, cx| v.run(expected.clone(), SyncAction::PrepareMigration, cx),
            ));
        };
        let summary = &preview.summary;
        form = form.child(format!(
            "{} hosts · {} groups · {} collections · {} private key versions · {} history records",
            summary.hosts,
            summary.groups,
            summary.collections,
            summary.private_key_versions,
            summary.history_records
        ));
        for key in &summary.key_versions {
            let retained = if key.retained {
                " · Retained version"
            } else {
                ""
            };
            let protection = if key.has_passphrase {
                " · Passphrase protected"
            } else {
                ""
            };
            form = form.child(format!(
                "{} · {} · {}{retained}{protection}\n{}",
                key.name.escape_debug(),
                key.key_type.escape_debug(),
                key.storage,
                key.fingerprint.escape_debug()
            ));
        }
        if preview.approved || progress.phase != "review" {
            return form;
        }
        let (expected, ticket) = (s.clone(), preview.ticket.clone());
        let generation = self.review_generation;
        form.child(button("confirm-library", "Confirm library sync…", net, cx, move |v, w, cx| {
            let (expected, ticket) = (expected.clone(), ticket.clone());
            v.confirm("Sync the complete reviewed library?", "I agree to sync this complete library, including saved SSH passwords and the managed SSH private keys shown, to my approved devices. Key passphrases stay on this device.", "Agree and sync", w, cx, move |v, cx| {
                if v.review_generation == generation { v.run(expected, SyncAction::ConfirmMigration(ticket), cx); }
            });
        }))
    }
}
