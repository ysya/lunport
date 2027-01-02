//! The Privileged Access Manager grants a saved database needs, as its details show them: the database's own grant check, and the grant
//! of the host it is reached through, read on that host's first hop.
use super::{target::Target, ApprovalTarget, RouteAttempt, SqlRoutes};
use crate::{
    desktop_core::DesktopCore,
    session::{
        connect::CancelToken,
        transports::{pam_status, pam_status_for, PamStatusView},
    },
    sync::{
        databases::{self, SavedDatabase},
        record_repository,
        records_v3::SyncStateV3,
        transports::{self, PamCheck, TransportKind},
    },
};
use std::sync::Arc;

/// The grant of the host a database is reached through.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteGrant {
    /// The host a connection dials first, whose route holds the grant check.
    pub host_id: String,
    /// The alias of the host the database names, which leads the grant's line.
    pub alias: String,
    pub pam: PamCheck,
}

/// What the details of a database show of the grants it needs, read from the library alone.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DatabaseGrants {
    /// A Cloud SQL database's own grant check.
    pub own: Option<PamCheck>,
    /// The grant the host the database is reached through needs, when that host's first hop has a route with a grant check.
    pub route: Option<RouteGrant>,
    /// Whether the host the database is reached through is dialled over Google Cloud IAP, which the way to it names.
    pub iap: bool,
}

const NO_DATABASE: &str = "This database is no longer in the library.";

fn saved(state: &SyncStateV3, id: &str) -> Result<SavedDatabase, String> {
    databases::view(state)
        .into_iter()
        .map(|row| row.database)
        .find(|database| database.id == id)
        .ok_or_else(|| NO_DATABASE.to_owned())
}

/// The grants database `id` needs, as `state` holds it: its own grant check, and the grant check of the first hop of the host it is
/// reached through. A host that is not in the library, or whose jump hosts cannot be followed, has none.
pub(crate) fn grants_of(state: &SyncStateV3, id: &str) -> Result<DatabaseGrants, String> {
    let database = saved(state, id)?;
    let own = database.is_cloud_sql().then(|| database.pam.clone()).flatten();
    let Some(via) = database.route_host() else {
        return Ok(DatabaseGrants { own, ..Default::default() });
    };
    let chain = record_repository::resolve_host_chain(state, via).unwrap_or_default();
    let (Some(first), Some(host)) = (chain.first(), chain.iter().find(|host| host.host.id == via)) else {
        return Ok(DatabaseGrants { own, ..Default::default() });
    };
    let first_route = transports::get(state, &first.host.id);
    let iap = matches!(first_route.as_ref().map(|route| &route.kind), Some(TransportKind::GcpIap { .. }));
    let route = first_route.and_then(|route| match route.kind {
        TransportKind::GcpIap { pam: Some(pam), .. } => Some(RouteGrant {
            host_id: first.host.id.clone(),
            alias: host.host.payload.alias.clone(),
            pam,
        }),
        _ => None,
    });
    Ok(DatabaseGrants { own, route, iap })
}

impl DesktopCore {
    /// The grants the details of database `id` show. Reads the library only.
    pub fn database_grants(self: &Arc<Self>, id: &str) -> Result<DatabaseGrants, String> {
        grants_of(&(self.sql().library)()?, id)
    }

    /// The state of database `id`'s own grant, as its grant line shows it: read for the database's account, in its project, over every
    /// entitlement its grant check lists; `none` for a database with no grant check. Blocks on a PAM call for each entitlement.
    pub fn database_grant_status(self: &Arc<Self>, id: &str) -> Result<PamStatusView, String> {
        let database = saved(&(self.sql().library)()?, id)?;
        let gcp = self.terminal_services().gcp.clone();
        Ok(pam_status_for(&*gcp, &database.google(), &database.project, database.pam.as_ref()))
    }

    /// The state of the grant the route of host `host_id` needs, as a host's details read it. Blocks on a PAM call for each entitlement.
    pub fn host_grant_status(self: &Arc<Self>, host_id: &str) -> Result<PamStatusView, String> {
        let state = (self.sql().library)()?;
        let route = transports::get(&state, host_id).ok_or("This host has no Google Cloud route.")?;
        Ok(pam_status(&*self.terminal_services().gcp, &route))
    }

    /// Asks for a grant database `id` needs, as a connection to it does when none is held: its own grant, or with `route` the grant of
    /// the host it is reached through. The Request-a-grant window comes through `routes`, as the other questions of a start do. Answers
    /// once the grant is active, or with the sentence of why not; blocks for as long as the person takes to answer, and then for the
    /// request.
    pub fn request_database_grant(self: &Arc<Self>, id: &str, route: bool, routes: &SqlRoutes) -> Result<(), String> {
        let sql = self.sql();
        let state = (sql.library)()?;
        let grants = routes.grants.as_ref().ok_or("Grant requests need the port panel's windows.")?;
        let attempt = RouteAttempt::new(Target::read(&state, id)?);
        let cancel = CancelToken::default();
        *routes.target.lock().unwrap() = Some(ApprovalTarget { attempt: attempt.clone(), cancel: cancel.clone() });
        let result = if route {
            grants.request_route_grant(&attempt, &cancel)
        } else {
            grants
                .cloud_sql(&attempt, attempt.checked_library(sql.library.clone()))
                .and_then(|cloud| cloud.request_grant(&attempt.saved.db, &cancel))
        };
        cancel.cancel();
        *routes.target.lock().unwrap() = None;
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::transports::HostTransport;

    const ORDERS: &str = "00000000000000d1";
    const STAGING: &str = "00000000000000d2";
    const WAREHOUSE: &str = "00000000000000d3";
    const WEB_1: &str = "00000000000000a1";
    const WEB_2: &str = "00000000000000a2";

    fn pam(entitlement: &str) -> PamCheck {
        PamCheck {
            entitlements: vec![entitlement.into()],
            location: "global".into(),
            duration_secs: 1800,
            justification: None,
        }
    }

    fn iap(host_id: &str, pam: Option<PamCheck>) -> HostTransport {
        HostTransport {
            host_id: host_id.into(),
            kind: TransportKind::GcpIap {
                project: "acme-prod-123456".into(),
                zone: "asia-east1-b".into(),
                instance: "web-1".into(),
                interface: "nic0".into(),
                profile: None,
                account: Some("frank@example.com".into()),
                os_login: true,
                pam,
            },
        }
    }

    fn preview_state() -> (SyncStateV3, tempfile::TempDir) {
        let (core, root) = crate::desktop_core::records::isolated_preview().unwrap();
        let state = (core.sql().library)().unwrap();
        (state, root)
    }

    #[test]
    fn a_database_reached_directly_or_through_a_host_without_a_route_needs_no_grant() {
        let (state, _root) = preview_state();
        for id in [ORDERS, STAGING, WAREHOUSE] {
            assert_eq!(grants_of(&state, id), Ok(DatabaseGrants::default()), "{id}");
        }
        assert_eq!(grants_of(&state, "00000000000000ff"), Err(NO_DATABASE.to_owned()));
    }

    #[test]
    fn a_cloud_sql_database_shows_its_own_grant_check() {
        let (state, _root) = preview_state();
        let mut orders = saved(&state, ORDERS).unwrap();
        let before = orders.clone();
        orders.pam = Some(pam("read-orders"));
        let state = databases::set(&state, ORDERS, Some(&before), Some(orders), 2).unwrap();
        let grants = grants_of(&state, ORDERS).unwrap();
        assert_eq!(grants.own, Some(pam("read-orders")));
        assert_eq!(grants.route, None);
    }

    #[test]
    fn the_route_grant_is_read_on_the_first_hop_and_led_by_the_named_hosts_alias() {
        let (state, _root) = preview_state();
        // web-2 jumps through web-1, so a database reached through web-2 dials web-1 first.
        let state = transports::set(&state, WEB_1, None, Some(iap(WEB_1, Some(pam("ssh-web")))), 2).unwrap();
        let mut warehouse = saved(&state, WAREHOUSE).unwrap();
        let before = warehouse.clone();
        warehouse.via_host = Some(WEB_2.into());
        let state = databases::set(&state, WAREHOUSE, Some(&before), Some(warehouse), 3).unwrap();
        let grants = grants_of(&state, WAREHOUSE).unwrap();
        assert!(grants.iap);
        assert_eq!(
            grants.route,
            Some(RouteGrant { host_id: WEB_1.into(), alias: "web-2".into(), pam: pam("ssh-web") })
        );
        assert_eq!(grants.own, None);
    }

    #[test]
    fn an_iap_route_without_a_grant_check_is_named_but_asks_for_no_grant() {
        let (state, _root) = preview_state();
        let state = transports::set(&state, WEB_1, None, Some(iap(WEB_1, None)), 2).unwrap();
        let grants = grants_of(&state, WAREHOUSE).unwrap();
        assert!(grants.iap);
        assert_eq!(grants.route, None);
    }
}
