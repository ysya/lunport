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
    let (core, _, root) = crate::desktop_core::sync_ui::isolated_owner(hosts_probe()?)?;
    Ok((core, root))
}

/// A disposable owner for smoke checks that persist host records.
#[doc(hidden)]
pub fn isolated_mutable_hosts_smoke() -> Result<(Arc<DesktopCore>, tempfile::TempDir), String> {
    if cfg!(test) || crate::app_profile::CURRENT == crate::app_profile::AppProfile::Production {
        return isolated_hosts_smoke();
    }
    let parent = crate::fsutil::app_data_root().map_err(|e| e.to_string())?;
    crate::fsutil::ensure_dir_secure(&parent).map_err(|e| e.to_string())?;
    let mut builder = tempfile::Builder::new();
    builder.prefix(".host-smoke-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    let root = builder.tempdir_in(parent).map_err(|e| e.to_string())?;
    let (core, _, root) = crate::desktop_core::sync_ui::isolated_owner_in(hosts_probe()?, root)?;
    Ok((core, root))
}

fn hosts_probe() -> Result<record_runtime::StartupProbe, String> {
    Ok(record_runtime::StartupProbe::Records {
        state: Box::new(library().map_err(|e| e.to_string())?),
        fresh: true,
    })
}

/// The smoke library with what the interface preview lists besides hosts and Groups: two tunnel rules through `web-1`.
fn preview_library() -> Result<SyncStateV3, AppError> {
    use crate::ssh::forward::{ForwardKind, ForwardSpec};
    use crate::sync::tunnel_rules::{self, TunnelRule};
    let mut state = library()?;
    for (id, name, kind, port, target) in [
        ("00000000000000c1", "Orders database", ForwardKind::Local, 15432, ("127.0.0.1", 5432)),
        ("00000000000000c2", "Browser proxy", ForwardKind::Dynamic, 1080, ("", 0)),
    ] {
        let rule = TunnelRule {
            id: id.into(),
            name: name.into(),
            host_id: WEB_1.into(),
            forward: ForwardSpec {
                kind,
                bind_address: "127.0.0.1".into(),
                port,
                target_host: target.0.into(),
                target_port: target.1,
            },
        };
        state = tunnel_rules::set(&state, None, id, None, Some(rule), 1)
            .map_err(|e| AppError::Other(e.to_string()))?;
    }
    preview_databases(state)
}

/// Three saved databases for the Databases page: a Cloud SQL instance offered on a local port, a PostgreSQL server reached directly and
/// one reached through `web-1`, one of each environment. None has a password.
fn preview_databases(mut state: SyncStateV3) -> Result<SyncStateV3, AppError> {
    use crate::sync::databases::{
        self, DatabaseEngine, DatabaseEnvironment, DatabaseNetwork, SavedDatabase, ServerTarget,
        TlsMode,
    };
    let server = |host: &str, tls| ServerTarget {
        rds: None,
        host: host.into(),
        port: 5432,
        user: "app".into(),
        tls,
        ca_pem: None,
        options: None,
    };
    let base = |id: &str, name: &str, environment| SavedDatabase {
        id: id.into(),
        name: name.into(),
        engine: DatabaseEngine::Postgres,
        project: String::new(),
        region: String::new(),
        instance: String::new(),
        environment,
        network: DatabaseNetwork::Public,
        via_host: None,
        profile: None,
        account: None,
        default_database: "orders".into(),
        pam: None,
        local_port: None,
        server: None,
        file: None,
    };
    let cloud = SavedDatabase {
        project: "acme-prod-123456".into(),
        region: "asia-east1".into(),
        instance: "orders-pg".into(),
        account: Some("frank@example.com".into()),
        local_port: Some(6543),
        ..base("00000000000000d1", "Orders", DatabaseEnvironment::Prod)
    };
    let direct = SavedDatabase {
        server: Some(server("db.example.com", TlsMode::Prefer)),
        ..base("00000000000000d2", "Orders staging", DatabaseEnvironment::Staging)
    };
    let through = SavedDatabase {
        network: DatabaseNetwork::Private,
        via_host: Some(WEB_1.into()),
        default_database: "warehouse".into(),
        server: Some(server("db.internal.example.com", TlsMode::VerifyFull)),
        ..base("00000000000000d3", "Warehouse", DatabaseEnvironment::Dev)
    };
    for database in [cloud, direct, through] {
        let id = database.id.clone();
        state = databases::set(&state, &id, None, Some(database), 1)
            .map_err(|e| AppError::Other(e.to_string()))?;
    }
    Ok(state)
}

/// A disposable owner for looking at the interface: the smoke library, and saved records for the pages that list other kinds.
#[doc(hidden)]
pub fn isolated_preview() -> Result<(Arc<DesktopCore>, tempfile::TempDir), String> {
    let probe = record_runtime::StartupProbe::Records {
        state: Box::new(preview_library().map_err(|e| e.to_string())?),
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

    #[test]
    fn the_preview_library_adds_tunnel_rules_to_the_smoke_library() {
        let (core, _root) = isolated_preview().unwrap();
        assert_eq!(core.snapshot().unwrap().hosts.len(), 2);
        let tunnels = core.tunnel_catalog().unwrap();
        let names: Vec<_> = tunnels.rows.iter().map(|row| row.view.rule.name.as_str()).collect();
        // The catalog lists rules by name.
        assert_eq!(names, ["Browser proxy", "Orders database"]);
    }

    #[test]
    fn the_preview_library_adds_a_database_of_each_kind_and_environment() {
        let (core, _root) = isolated_preview().unwrap();
        let views = core.sql().database_views().unwrap();
        let listed: Vec<_> = views
            .iter()
            .map(|view| (view.database.name.as_str(), view.database.kind(), view.environment))
            .collect();
        use crate::sync::databases::{DatabaseEnvironment as E, DatabaseKind as K};
        assert_eq!(
            listed,
            [
                ("Orders", K::CloudSql, E::Prod),
                ("Orders staging", K::Postgres, E::Staging),
                ("Warehouse", K::Postgres, E::Dev),
            ]
        );
        assert_eq!(views[0].database.local_port, Some(6543));
        assert_eq!(views[2].database.via_host.as_deref(), Some(WEB_1));
        assert_eq!(core.snapshot().unwrap().databases.len(), 3);
    }
}
