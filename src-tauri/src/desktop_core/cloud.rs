//! Foreground Google Cloud management for the desktop that owns the library.
use super::{DesktopCore, EditableHost, HostDraft};
use crate::{
    error::AppError,
    gcp::{auth, cli, pam::EntitlementName, rest::GcpClient},
    session::{gcloud, grants, pam, transports as google},
    sync::{
        pam_records, record_commands, record_repository, record_runtime, records_v3::SyncStateV3,
        transports,
    },
};
use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::Instant,
};

mod profiles;
pub use crate::gcp::{profiles::validate_name as check_profile_name, GoogleIdentity};
pub use profiles::{CloudProfile, CloudSignIns, ProfileAccounts, ProfileFolder};

pub use crate::session::{
    gcloud::AccountAction,
    pam::{PamEntitlementView, PamOverview, PamRoleView, PamScopeView},
    transports::{GcloudAccountView, GcloudAccountsView, OsLoginProfileView, PamStatusView},
};
pub use crate::sync::{
    pam_records::PamScope,
    transports::{HostTransport, PamCheck, RouteChange, TransportKind},
};

#[derive(Clone)]
pub struct CloudHost {
    pub host: EditableHost,
    pub route: Option<HostTransport>,
    pub route_storage: Option<&'static str>,
}

pub struct CloudLibrary {
    pub hosts: Vec<CloudHost>,
    pub scopes: Vec<PamScope>,
    pub writable: bool,
    /// Whether the library uses central sync, so that a new or changed route is saved into it.
    pub central: bool,
}

/// What the host editor's Connect via begins from: the host's saved route, where it is kept, and whether a route can be written now.
pub struct HostRoute {
    /// Whether the saved host still exists. A new host has no record to read.
    pub available: bool,
    /// The route as the library has it, the `expected` of the save that changes it; none for a host without one.
    pub route: Option<HostTransport>,
    /// Whether the saved route is the library's, so that it syncs wherever the host does.
    pub synced: bool,
    /// Whether the library uses central sync, so that a new or changed route is saved into it.
    pub central: bool,
    /// Whether a route can be written: in a library that uses central sync, not while its writes are blocked.
    pub writable: bool,
}

/// The sentence for the first field of `kind` the save would refuse, else `None`: the rules of `HostTransport::validate`.
pub fn route_problem(kind: &TransportKind) -> Option<String> {
    HostTransport {
        host_id: "0000000000000001".into(),
        kind: kind.clone(),
    }
    .validate()
    .err()
}

/// Whether the entitlements an account may request can be looked up in `project`'s PAM `location`: both read as ids.
pub fn pam_lookup_ready(project: &str, location: &str) -> bool {
    crate::gcp::pam::is_project_id(project) && crate::gcp::pam::is_resource_id(location)
}

pub struct CloudAccounts {
    pub accounts: GcloudAccountsView,
    pub cli: Option<String>,
}

pub struct PamCatalog {
    pub overview: PamOverview,
    library: Option<String>,
}

/// `ms` after the epoch as a clock time of this computer's day, `HH:MM`, for the line that says until when a grant is active.
pub fn clock_time(ms: u64) -> String {
    let time = std::time::UNIX_EPOCH + std::time::Duration::from_millis(ms);
    chrono::DateTime::<chrono::Local>::from(time)
        .format("%H:%M")
        .to_string()
}

impl DesktopCore {
    pub fn cloud_library(&self) -> Result<CloudLibrary, String> {
        let snapshot = self.snapshot()?;
        let state = self.cloud_state()?;
        let no_room = transports::local_routes(&state)
            .map(|v| v.no_room)
            .unwrap_or_default();
        let central = transports::central_library(&state);
        let hosts = snapshot
            .hosts
            .into_iter()
            .map(|host| {
                let route = transports::get(&state, &host.id);
                let route_storage = route.as_ref().map(|_| {
                    if transports::synced(&state, &host.id) {
                        "Synced with library"
                    } else if no_room.contains(&host.id) {
                        "On this computer · library is full"
                    } else {
                        "On this computer"
                    }
                });
                CloudHost {
                    host,
                    route,
                    route_storage,
                }
            })
            .collect();
        Ok(CloudLibrary {
            hosts,
            scopes: pam_records::scopes(&state),
            writable: !snapshot.account_locked
                && !(central && crate::sync::records_v3::account_writes_blocked(&state)),
            central,
        })
    }

    /// The saved route of the host `host_id` (none for a new host) as the host editor begins from it.
    pub fn host_route(&self, host_id: Option<&str>) -> Result<HostRoute, String> {
        let state = self.cloud_state()?;
        let central = transports::central_library(&state);
        let route = host_id.and_then(|id| transports::get(&state, id));
        Ok(HostRoute {
            available: host_id.is_none_or(|id| record_repository::get_host(&state, id).is_ok()),
            synced: route.is_some() && host_id.is_some_and(|id| transports::synced(&state, id)),
            route,
            central,
            writable: !(central && crate::sync::records_v3::account_writes_blocked(&state)),
        })
    }

    fn cloud_state(&self) -> Result<SyncStateV3, String> {
        self.with_env(|env| record_runtime::snapshot(env).map(|(state, _)| state))
            .map_err(|e| e.to_string())
    }

    pub fn save_cloud_host(
        &self,
        original: Option<&CloudHost>,
        host: HostDraft,
        kind: Option<TransportKind>,
    ) -> Result<(), String> {
        let change = transports::RouteChange {
            expected: original.and_then(|h| h.route.clone()),
            kind,
        };
        let host = host.with_route_hostname(change.kind.as_ref());
        match original {
            Some(original) => {
                self.update_host_and_route(&original.host, &host, None, Some(&change))
            }
            None => self.create_host_and_route(&host, None, Some(&change)),
        }
    }

    /// The accounts of `profile` (none: the default one) and the state of each sign-in, or the sentence of why this computer cannot read
    /// the profile.
    pub fn cloud_accounts(
        &self,
        runtime: &tokio::runtime::Handle,
        profile: Option<&str>,
        relocate: bool,
    ) -> Result<CloudAccounts, String> {
        if relocate {
            cli::relocate();
        }
        let cli = cli::locate().map(|path| path.display().to_string());
        let services = self.terminal_services();
        let dir = services.google.dir(profile).map_err(|e| e.to_string())?;
        let accounts = runtime.block_on(google::gcloud_accounts(
            profile.map(str::to_owned),
            dir,
            services.gcp.tokens(),
            google::ACCOUNTS_BOUND,
        ))?;
        Ok(CloudAccounts { accounts, cli })
    }

    /// Runs gcloud for `action` on the accounts of `profile` (none: the default one) alone.
    pub fn cloud_account_action(
        &self,
        profile: Option<&str>,
        action: &AccountAction,
        cancel: &AtomicBool,
        on_url: &mut dyn FnMut(String),
    ) -> Result<String, String> {
        action.args()?;
        let path = cli::locate().ok_or(gcloud::NOT_FOUND)?;
        let services = self.terminal_services();
        let dir = services.google.dir(profile).map_err(|e| e.to_string())?;
        run_account_action(
            action,
            path,
            profile,
            &dir,
            &*services.gcp.tokens(),
            cancel,
            on_url,
        )
    }

    pub fn cloud_os_login(
        &self,
        project: &str,
        who: &GoogleIdentity,
        host: Option<&CloudHost>,
    ) -> Result<OsLoginProfileView, String> {
        if !crate::gcp::pam::is_project_id(project) {
            return Err("Enter the Google Cloud project ID.".into());
        }
        pam::checked_google(who)?;
        let state = self.cloud_state()?;
        let key = host
            .and_then(|h| record_repository::get_host(&state, &h.host.id).ok())
            .and_then(|host| host.effective_payload.key_id)
            .and_then(|id| record_repository::resolve_key(&state, &id).ok()?.public)
            .map(|key| key.public_key);
        let label = self
            .signed_in(who)
            .map_err(|e| e.to_string())?
            .account
            .unwrap_or_else(|| who.label());
        google::os_login_profile(
            &*self.terminal_services().gcp,
            &label,
            who,
            project,
            key.as_deref(),
        )
    }

    pub fn cloud_pam_suggestions(
        &self,
        project: &str,
        location: &str,
        who: &GoogleIdentity,
    ) -> Result<Vec<String>, String> {
        pam::checked_google(who)?;
        if !crate::gcp::pam::is_project_id(project) || !crate::gcp::pam::is_resource_id(location) {
            return Err("Enter a valid project and PAM location.".into());
        }
        Ok(pam::suggestions(
            &*self.terminal_services().gcp,
            who,
            project,
            location,
        ))
    }

    pub fn check_cloud_route(
        &self,
        runtime: &tokio::runtime::Handle,
        original: &CloudHost,
    ) -> Result<String, String> {
        let state = self.cloud_state()?;
        if original.route != transports::get(&state, &original.host.id)
            || record_repository::get_host(&state, &original.host.id)
                .map_err(|e| e.to_string())?
                .revision
                != original.host.revision
        {
            return Err("The host or route changed. Refresh and check again.".into());
        }
        if matches!(original.route.as_ref().map(|route| &route.kind), Some(TransportKind::AwsSsm { .. })) {
            return self.check_host_connection(runtime, &original.host).map(|result| result.label);
        }
        let view = runtime.block_on(google::probe_saved(
            google::probe_target(&state, &original.host.id)?,
            self.terminal_services().gcp.tokens(),
        ))?;
        Ok(view
            .message
            .unwrap_or_else(|| format!("IAP {} ({} ms).", view.status, view.elapsed_ms)))
    }

    pub fn save_cloud_scope(
        &self,
        parent: &str,
        location: &str,
        who: GoogleIdentity,
    ) -> Result<(), String> {
        let scope = PamScope {
            id: record_commands::new_host_id().map_err(|e| e.to_string())?,
            parent: parent.trim().into(),
            location: location.trim().into(),
            profile: who.profile,
            account: who.account,
        };
        scope.validate()?;
        self.with_edit_env(|env| {
            record_commands::edit_records(env, |state, now| {
                pam_records::save_scope(state, scope.clone(), now).map_err(AppError::Other)
            })
        })
        .map(|_| ())
        .map_err(|e| e.to_string())
    }
    pub fn remove_cloud_scope(&self, original: &PamScope) -> Result<(), String> {
        self.with_edit_env(|env| {
            record_commands::edit_records(env, |state, now| {
                if !pam_records::scopes(state).contains(original) {
                    return Err(AppError::Other(
                        "The search scope changed. Refresh and try again.".into(),
                    ));
                }
                pam_records::remove_scope(state, &original.id, now).map_err(AppError::Other)
            })
        })
        .map(|_| ())
        .map_err(|e| e.to_string())
    }

    pub fn cloud_pam(&self) -> Result<PamCatalog, String> {
        self.pam_overview_with(&*self.terminal_services().gcp, &|profile| {
            self.active_account(profile)
        })
    }

    /// The sign-in `who` stands for on this computer now, or why there is none.
    fn signed_in(&self, who: &GoogleIdentity) -> Result<GoogleIdentity, auth::AuthError> {
        let account = self.terminal_services().google.sign_in(who)?.account;
        Ok(who.with_account(account))
    }

    /// The active account of `profile`; none also for one this computer does not have, which the call to Google then says.
    fn active_account(&self, profile: Option<&str>) -> Option<String> {
        self.signed_in(&GoogleIdentity::new(profile, None)).ok()?.account
    }

    fn pam_overview_with(
        &self,
        gcp: &dyn GcpClient,
        active: pam::Active,
    ) -> Result<PamCatalog, String> {
        let state = self.cloud_state()?;
        let overview = pam::overview(
            gcp,
            active,
            &google::live_routes(&state)?,
            &pam_records::scopes(&state),
            &pam_records::memories(&state),
            Instant::now() + pam::OVERVIEW_BOUND,
        );
        Ok(PamCatalog {
            overview,
            library: state.account.map(|a| a.chain_id),
        })
    }

    pub fn request_cloud_grant(
        &self,
        catalog: &PamCatalog,
        entitlement: &PamEntitlementView,
        justification: &str,
        duration: u32,
        cancel: &AtomicBool,
    ) -> Result<PamStatusView, String> {
        self.request_grant_with(
            &*self.terminal_services().gcp,
            &|profile| self.active_account(profile),
            catalog,
            entitlement,
            justification,
            duration,
            cancel,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn request_grant_with(
        &self,
        gcp: &dyn GcpClient,
        active: pam::Active,
        catalog: &PamCatalog,
        row: &PamEntitlementView,
        reason: &str,
        duration: u32,
        cancel: &AtomicBool,
    ) -> Result<PamStatusView, String> {
        if row.account.is_none() {
            return Err("Choose a signed-in Google account and refresh PAM access.".into());
        }
        let who = GoogleIdentity::new(row.profile.as_deref(), row.account.as_deref());
        pam::checked_google(&who)?;
        let justification = google::checked_request(reason, duration)?;
        if !catalog.overview.entitlements.contains(row)
            || row.max_duration_secs.is_some_and(|max| duration > max)
        {
            return Err("Refresh the entitlement and choose a duration within its limit.".into());
        }
        let state = self.cloud_state()?;
        let matches_library = |state: &SyncStateV3| {
            state.account.as_ref().map(|a| &a.chain_id) == catalog.library.as_ref()
        };
        if !matches_library(&state)
            || !pam::listed(
                &row.name,
                &who,
                active,
                &google::live_routes(&state)?,
                &pam_records::scopes(&state),
            )
        {
            return Err(
                "This entitlement is no longer listed for that account and library.".into(),
            );
        }
        let id = EntitlementName::parse(&row.name)
            .ok_or("Invalid entitlement.")?
            .id;
        let remember = |name: &str, why: &str, seconds: u32| {
            self.with_edit_env(|env| {
                record_commands::edit_records(env, |state, now| {
                    if !matches_library(state) {
                        return Err(AppError::Other("The library changed.".into()));
                    }
                    Ok(pam_records::remember(state, name, why, seconds, None, now)
                        .unwrap_or_else(|| state.clone()))
                })
            })
            .map(|_| ())
            .map_err(|e| e.to_string())
        };
        google::request_on(
            gcp,
            &who,
            &row.name,
            &id,
            &justification,
            duration,
            &remember,
            &|| cancel.load(Ordering::Acquire),
            grants::POLL_EVERY,
            grants::ACTIVE_WITHIN,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn run_account_action(
    action: &AccountAction,
    path: std::path::PathBuf,
    profile: Option<&str>,
    dir: &std::path::Path,
    tokens: &dyn auth::TokenSource,
    cancel: &AtomicBool,
    on_url: &mut dyn FnMut(String),
) -> Result<String, String> {
    action.args()?;
    if action.account().is_some_and(|account| {
        !auth::credentialed_accounts(dir)
            .iter()
            .any(|saved| saved == account)
    }) {
        return Err("The saved Google account changed. Refresh Accounts and try again.".into());
    }
    gcloud::perform(action, path, profile, dir, tokens, cancel, on_url)
        .map(|v| v.message)
        .map_err(|_| {
            if cancel.load(Ordering::Acquire) {
                "Google account action cancelled."
            } else {
                "gcloud could not finish this account action. Check the sign-in and retry."
            }
            .to_owned()
        })
}

#[cfg(test)]
mod tests;
