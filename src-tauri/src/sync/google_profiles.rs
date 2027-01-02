//! Which Google Cloud profiles the library's records name. A profile's folder is each computer's own (`gcp::profiles`).
use std::collections::BTreeMap;

use super::records_v3::SyncStateV3;
use super::{databases, pam_records, transports};

/// How many records of the library (host routes, databases and PAM search scopes) use each named profile, in order of name.
pub(crate) fn uses(state: &SyncStateV3) -> BTreeMap<String, usize> {
    let routes = transports::view(state).into_iter().filter_map(|route| route.kind.google()?.profile);
    let databases = databases::view(state).into_iter().filter_map(|row| row.database.profile);
    let scopes = pam_records::scopes(state).into_iter().filter_map(|scope| scope.profile);
    let mut uses = BTreeMap::new();
    for name in routes.chain(databases).chain(scopes) {
        *uses.entry(name).or_default() += 1;
    }
    uses
}
