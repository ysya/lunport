//! What the native editor reads for the person while a database is filled in: a pasted connection URL, and a project's instances.
use super::super::DesktopCore;
use crate::gcp::cloudsql::RestSqlAdmin;
use crate::session::database_url::{self, CaFiles};
use crate::sync::{
    databases::ServerTarget,
    record_repository as repo, record_runtime,
    records_v3::SyncStateV3,
    transports::{self, TransportKind},
};
use zeroize::Zeroizing;

pub use crate::gcp::cloudsql::InstanceSummary;

/// What a pasted PostgreSQL connection URL fills in. It has no `Debug`, so that the password it carried is never printed.
pub struct ConnectionUrl {
    pub server: ServerTarget,
    pub database: String,
    password: Option<Zeroizing<String>>,
    /// Sentences about parameters that were accepted without effect, or a CA file that could not be read.
    pub notes: Vec<String>,
}

impl ConnectionUrl {
    /// The password the URL carried, handed over once for the editor's password field.
    pub fn take_password(&mut self) -> Option<String> {
        self.password
            .take()
            .map(|password| password.as_str().to_owned())
    }
}

/// Reads a pasted PostgreSQL connection URL into the editor's fields. A CA certificate file the URL names is read from this
/// computer, as the person's own editor may; nothing is saved and nothing connects.
pub fn read_connection_url(text: String) -> Result<ConnectionUrl, String> {
    let text = Zeroizing::new(text);
    let parsed = database_url::parse(&text, CaFiles::Read)?;
    Ok(ConnectionUrl {
        server: parsed.server,
        database: parsed.database,
        password: parsed.password,
        notes: parsed.notes,
    })
}

/// Whether `text` reads as a Google Cloud project, so that its instances can be listed.
pub fn is_project_id(text: &str) -> bool {
    transports::is_project(text)
}

/// A project's PostgreSQL instances, and the library hosts an instance without a public IP is reached through unless another is chosen.
pub struct ProjectInstances {
    pub instances: Vec<InstanceSummary>,
    /// The ids of the hosts whose own Google Cloud IAP route is in the project.
    pub jump_hosts: Vec<String>,
}

/// What the list says of an instance's version: `POSTGRES_16` is PostgreSQL 16, and any other form is shown as Google gives it.
pub fn version_name(version: &str) -> String {
    match version.strip_prefix("POSTGRES_") {
        Some(major) if !major.is_empty() && major.bytes().all(|byte| byte.is_ascii_digit()) => {
            format!("PostgreSQL {major}")
        }
        _ if version.is_empty() => "PostgreSQL".into(),
        _ => version.to_owned(),
    }
}

/// What the list says of the addresses an instance has.
pub fn addresses(instance: &InstanceSummary) -> &'static str {
    match (instance.public_ip, instance.private_ip) {
        (true, true) => "Public IP and private IP",
        (true, false) => "Public IP",
        (false, true) => "Private IP only",
        (false, false) => "No IP address",
    }
}

/// Why an instance is listed but cannot be chosen, or none when it can.
pub fn instance_problem(instance: &InstanceSummary) -> Option<&'static str> {
    (!instance.iam_authentication).then_some("IAM sign-in is off on this instance.")
}

/// The ids of the hosts whose own Google Cloud IAP route is in `project`; a host reached through another is judged by its own route.
fn jump_hosts(state: &SyncStateV3, project: &str) -> Result<Vec<String>, String> {
    Ok(repo::snapshot(state)
        .map_err(|e| e.to_string())?
        .hosts
        .into_iter()
        .map(|row| row.host.id)
        .filter(|id| {
            transports::get(state, id).is_some_and(|route| {
                let TransportKind::GcpIap { project: own, .. } = route.kind;
                own == project
            })
        })
        .collect())
}

impl DesktopCore {
    /// The PostgreSQL instances `account` (none: gcloud's active account) can list in `project`: none for text that is not a project,
    /// or the sentence of why the list could not be had. It asks the Cloud SQL Admin API, so it runs off the interface thread.
    pub fn cloud_sql_instances(
        &self,
        account: Option<&str>,
        project: &str,
    ) -> Result<ProjectInstances, String> {
        let admin = RestSqlAdmin::new(self.terminal_services().gcp.tokens());
        let instances = crate::session::databases::list_instances(&admin, account, project)?;
        let state = self
            .with_env(|env| record_runtime::snapshot(env).map(|(state, _)| state))
            .map_err(|e| e.to_string())?;
        Ok(ProjectInstances {
            instances,
            jump_hosts: jump_hosts(&state, project)?,
        })
    }
}

#[cfg(test)]
#[path = "assist_tests.rs"]
mod tests;
