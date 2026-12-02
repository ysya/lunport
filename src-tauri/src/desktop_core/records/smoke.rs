//! A populated library for the native window smoke, held in memory only.
use super::*;
use crate::sync::{
    group_order, record_groups,
    records_v3::{GroupDefaults, GroupPayload, GROUPED_HOST_SCHEMA, GROUP_SCHEMA},
};
use std::sync::Arc;

const WEB_1: &str = "00000000000000a1";
const WEB_2: &str = "00000000000000a2";
const OPERATIONS: &str = "00000000000000b1";
const DEVELOPMENT: &str = "00000000000000b2";

fn library() -> Result<SyncStateV3, AppError> {
    let failed = |e: repo::RepositoryError| AppError::Other(e.to_string());
    let mut state = record_runtime::fresh_records("web-1")?;
    for (id, name, user) in [
        (OPERATIONS, "Operations", Some("ops")),
        (DEVELOPMENT, "Development", None),
    ] {
        let group = GroupPayload {
            schema: GROUP_SCHEMA,
            name: name.into(),
            parent_id: None,
            defaults: GroupDefaults {
                user: user.map(str::to_owned),
                ..Default::default()
            },
        };
        state = record_groups::create_group(&state, id, HostScope::Local, group, true, 1)
            .map_err(failed)?;
    }
    state = group_order::set(
        &state,
        &[],
        None,
        vec![OPERATIONS.into(), DEVELOPMENT.into()],
        1,
    )
    .map_err(failed)?;
    for (id, alias, extra) in [
        (WEB_1, "web-1", serde_json::json!({})),
        (
            WEB_2,
            "web-2",
            serde_json::json!({
                "schema": GROUPED_HOST_SCHEMA, "group_id": OPERATIONS, "jump": [WEB_1],
                "tags": ["prod", "web"], "notes": "Reached through web-1"
            }),
        ),
    ] {
        let mut host = serde_json::json!({
            "schema": HOST_SCHEMA, "alias": alias, "hostname": format!("{alias}.example.com"),
            "user": "frank", "port": 22, "auth": "interactive"
        });
        for (key, value) in extra.as_object().into_iter().flatten() {
            host[key] = value.clone();
        }
        let payload: HostPayload = serde_json::from_value(host)
            .map_err(|_| AppError::Other("Invalid smoke host.".into()))?;
        state = record_commands::create_host_with_route(
            &state,
            id,
            &HostScope::Local,
            &payload,
            true,
            None,
            1,
        )?;
    }
    Ok(state)
}

/// A disposable owner whose library holds two ordered Groups and a grouped host with a jump host, tags and notes.
#[doc(hidden)]
pub fn isolated_hosts_smoke() -> Result<(Arc<DesktopCore>, tempfile::TempDir), String> {
    let probe = record_runtime::StartupProbe::Records {
        state: Box::new(library().map_err(|e| e.to_string())?),
        fresh: true,
    };
    let (core, _, root) = crate::desktop_core::sync_ui::isolated_owner(probe)?;
    Ok((core, root))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_smoke_library_lists_ordered_groups_and_a_grouped_host_with_details() {
        let (core, _root) = isolated_hosts_smoke().unwrap();
        let library = core.snapshot().unwrap();
        let names: Vec<_> = library
            .groups
            .ordered()
            .into_iter()
            .map(|(_, group)| group.group.payload.name.as_str())
            .collect();
        assert_eq!(names, ["Operations", "Development"]);
        let host = library.hosts.iter().find(|h| h.id == WEB_2).unwrap();
        assert_eq!(host.details.tags, ["prod", "web"]);
        assert_eq!(host.details.jump, [WEB_1]);
        let inherited = host.inherited.as_ref().unwrap();
        assert_eq!(inherited.user, "ops");
        assert_eq!(inherited.source(InheritedField::User), Some("Operations"));
    }
}
