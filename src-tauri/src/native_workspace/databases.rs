use crate::sync::{
    databases::{self, DatabaseEnvironment, DatabaseKind, SavedDatabase},
    records_v3::SyncStateV3,
};
use serde::Serialize;
use std::collections::HashMap;

#[derive(Serialize)]
pub(crate) struct DisplayDatabase {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) kind: &'static str,
    #[serde(skip)]
    pub(crate) supports_console: bool,
    #[serde(skip)]
    pub(crate) environment: DatabaseEnvironment,
    pub(crate) target: String,
    pub(crate) route: String,
}

// A display field may contain a pasted connection URI or libpq keyword/value string.
pub(crate) fn has_connection_parameters(value: &str) -> bool {
    value.match_indices('=').any(|(end, _)| {
        let word = value[..end]
            .trim_end()
            .rsplit(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .next()
            .unwrap_or_default();
        matches!(
            word.to_ascii_lowercase().as_str(),
            "user"
                | "password"
                | "passfile"
                | "sslpassword"
                | "sslkey"
                | "sslcert"
                | "host"
                | "hostaddr"
                | "dbname"
                | "service"
                | "options"
                | "sslrootcert"
                | "oauth_client_secret"
                | "oauth_client_id"
                | "oauth_issuer"
        )
    })
}

fn display_text(value: String) -> String {
    if value.contains("://") || value.contains('@') || has_connection_parameters(&value) {
        "Hidden".into()
    } else {
        value
    }
}

fn display(db: SavedDatabase, hosts: &HashMap<String, String>) -> DisplayDatabase {
    let kind = db.kind();
    let target = if let Some(server) = &db.server {
        if server.host.contains(['/', '@', '?', '#', '\\']) {
            "Hidden".into()
        } else if server.host.parse::<std::net::Ipv6Addr>().is_ok() {
            format!("[{}]:{}", server.host, server.port)
        } else {
            format!("{}:{}", server.host, server.port)
        }
    } else if let Some(file) = &db.file {
        file.path
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or_default()
            .to_owned()
    } else {
        db.connection_name()
    };
    let rds = db.rds();
    let route = match (kind, db.route_host()) {
        (_, Some(id)) => match hosts.get(id) {
            Some(name) => format!("Via {}", display_text(name.clone())),
            None => "Saved route host unavailable".into(),
        },
        (DatabaseKind::CloudSql, None) => "Public IP".into(),
        (DatabaseKind::Sqlite, None) => "Local file".into(),
        _ => rds
            .and_then(|target| target.ssm_instance.as_ref())
            .map(|id| format!("AWS SSM · {id}"))
            .unwrap_or_else(|| "Direct".into()),
    };
    let is_rds = rds.is_some();
    DisplayDatabase {
        id: db.id,
        name: display_text(db.name),
        kind: match kind {
            DatabaseKind::CloudSql => "Cloud SQL for PostgreSQL",
            DatabaseKind::Postgres if is_rds => "Amazon RDS for PostgreSQL",
            DatabaseKind::Postgres => "PostgreSQL",
            DatabaseKind::Mysql => "MySQL",
            DatabaseKind::Sqlite => "SQLite",
        },
        supports_console: matches!(kind, DatabaseKind::CloudSql | DatabaseKind::Postgres),
        environment: db.environment,
        target: display_text(target),
        route,
    }
}

pub(crate) fn summaries(state: &SyncStateV3) -> Result<Vec<DisplayDatabase>, String> {
    let hosts = crate::sync::record_repository::list_hosts(state)
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|view| (view.host.id, view.host.payload.alias))
        .collect();
    Ok(list(state, &hosts))
}

pub(super) fn list(state: &SyncStateV3, hosts: &HashMap<String, String>) -> Vec<DisplayDatabase> {
    databases::view(state)
        .into_iter()
        .map(|row| display(row.database, hosts))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::databases::tests::{postgres, sqlite, through_host, ROUTE_HOST};
    use serde_json::json;

    #[test]
    fn direct_postgres_projects_only_display_fields() {
        let id = "00000000000000d1";
        let mut db = postgres(id);
        let server = db.server.as_mut().unwrap();
        server.host = "web-1".into();
        server.user = "private-user".into();
        server.options = Some("private-options".into());
        server.ca_pem = Some("private-ca".into());
        let expected = json!({"id":id,"name":db.name,"kind":"PostgreSQL","target":format!("web-1:{}",server.port),"route":"Direct"});
        assert_eq!(
            serde_json::to_value(display(db, &HashMap::new())).unwrap(),
            expected
        );
    }

    #[test]
    fn pasted_connection_uri_is_hidden_in_display_fields() {
        let mut db = postgres("00000000000000d1");
        let uri = "postgresql://example.com/library";
        db.name = uri.into();
        db.server.as_mut().unwrap().host = uri.into();
        let row = display(db, &HashMap::new());
        assert_eq!(
            (row.name.as_str(), row.target.as_str()),
            ("Hidden", "Hidden")
        );
    }

    #[test]
    fn sqlite_target_uses_only_the_filename_for_each_platform() {
        for path in [
            "/library/private/orders.db",
            r"C:\library\private\orders.db",
            r"\\web-1\share\private\orders.db",
        ] {
            let mut db = sqlite("00000000000000d1");
            db.file.as_mut().unwrap().path = path.into();
            assert_eq!(display(db, &HashMap::new()).target, "orders.db");
        }
    }

    #[test]
    fn connection_parameters_are_hidden_in_names_and_routes() {
        for dsn in [
            "host=web-1 user=frank password='test value'",
            "passfile = /private/file",
            "SSLPassword = synthetic",
            "oauth_client_secret=synthetic",
        ] {
            let mut db = through_host("00000000000000d1");
            db.name = dsn.into();
            let hosts = HashMap::from([(ROUTE_HOST.into(), dsn.into())]);
            let row = display(db, &hosts);
            assert_eq!(
                (row.name.as_str(), row.route.as_str()),
                ("Hidden", "Via Hidden")
            );
        }
        assert_eq!(
            display_text("warehouse tier=blue".into()),
            "warehouse tier=blue"
        );
    }

    #[test]
    fn cloud_sql_projects_instance_and_route_without_account() {
        let id = "00000000000000d2";
        let db = through_host(id);
        let expected = json!({"id":id,"name":db.name,"kind":"Cloud SQL for PostgreSQL","target":db.connection_name(),"route":"Via web-1"});
        let hosts = HashMap::from([(ROUTE_HOST.to_owned(), "web-1".to_owned())]);
        assert_eq!(serde_json::to_value(display(db, &hosts)).unwrap(), expected);
    }
}
