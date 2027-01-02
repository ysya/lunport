//! The Google Cloud profiles as the settings and the editors list them: the default one, those this computer has a gcloud folder for, and
//! those the library's records name that this computer has none for yet.
use std::{
    collections::BTreeMap,
    path::PathBuf,
};

use super::{
    cli::{self, Installed},
    CloudAccounts, DesktopCore, GcloudAccountsView,
};
use crate::{
    gcp::{
        auth::AuthError,
        profiles::{typed_folder, Profiles},
    },
    sync::{google_profiles, records_v3::SyncStateV3},
};

/// What this computer has for a profile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProfileFolder {
    /// Its gcloud configuration folder, which is there. The default profile's may be missing: nobody signed in with gcloud yet.
    Ready(PathBuf),
    /// The folder the person chose, which is gone.
    Missing(PathBuf),
    /// None: a record of the library names the profile, and no folder was chosen for it here.
    NotSetUp,
}

/// A Google Cloud profile. Its name is in the records that use it and syncs with them; its folder is this computer's alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloudProfile {
    /// `None` for the default one, gcloud's own folder.
    pub name: Option<String>,
    pub folder: ProfileFolder,
    /// How many saved hosts, databases and PAM search scopes use it.
    pub uses: usize,
}

impl CloudProfile {
    /// Whether accounts can be read from it here.
    pub fn ready(&self) -> bool {
        matches!(self.folder, ProfileFolder::Ready(_))
    }
}

/// A profile with its accounts, or the sentence of why they cannot be read; none while this computer has no folder to read them from.
pub struct ProfileAccounts {
    pub profile: CloudProfile,
    pub accounts: Option<Result<GcloudAccountsView, String>>,
}

/// Every profile of this computer with its accounts, and the gcloud that changes them: where it is and whether it starts; none when Lunport
/// does not find it.
pub struct CloudSignIns {
    pub cli: Option<Installed>,
    pub profiles: Vec<ProfileAccounts>,
}

/// The default profile, then the named ones in order of name.
fn listed(profiles: &Profiles, state: &SyncStateV3) -> Result<Vec<CloudProfile>, AuthError> {
    let used = google_profiles::uses(state);
    let mut named: BTreeMap<String, ProfileFolder> = used.keys().map(|name| (name.clone(), ProfileFolder::NotSetUp)).collect();
    for profile in profiles.named()? {
        let folder = if profile.dir.is_dir() { ProfileFolder::Ready(profile.dir) } else { ProfileFolder::Missing(profile.dir) };
        named.insert(profile.name, folder);
    }
    let first = CloudProfile { name: None, folder: ProfileFolder::Ready(profiles.default_dir().to_path_buf()), uses: 0 };
    let named = named.into_iter().map(|(name, folder)| CloudProfile { uses: used.get(&name).copied().unwrap_or_default(), name: Some(name), folder });
    Ok(std::iter::once(first).chain(named).collect())
}

impl DesktopCore {
    /// Every profile the person can choose or still has to set up on this computer.
    pub fn cloud_profiles(&self) -> Result<Vec<CloudProfile>, String> {
        listed(&self.terminal_services().google, &self.cloud_state()?).map_err(|error| error.to_string())
    }

    /// The accounts of every profile, read at the same time: one that answers slowly, or not at all, holds up no other.
    pub fn cloud_sign_ins(&self, runtime: &tokio::runtime::Handle, relocate: bool) -> Result<CloudSignIns, String> {
        if relocate {
            cli::relocate();
        }
        self.sign_ins(runtime, cli::installed)
    }

    /// The same with the gcloud that `gcloud` finds, which is asked while the accounts are read.
    fn sign_ins(&self, runtime: &tokio::runtime::Handle, gcloud: impl FnOnce() -> Option<Installed> + Send) -> Result<CloudSignIns, String> {
        let profiles = self.cloud_profiles()?;
        let read = |profile: &CloudProfile| self.cloud_accounts(runtime, profile.name.as_deref(), false).map(|CloudAccounts { accounts, .. }| accounts);
        Ok(std::thread::scope(|scope| {
            let gcloud = scope.spawn(gcloud);
            let reading: Vec<_> = profiles
                .into_iter()
                .map(|profile| {
                    let accounts = profile.ready().then(|| {
                        let profile = profile.clone();
                        scope.spawn(move || read(&profile))
                    });
                    (profile, accounts)
                })
                .collect();
            let profiles = reading
                .into_iter()
                .map(|(profile, accounts)| ProfileAccounts {
                    profile,
                    accounts: accounts.map(|read| read.join().unwrap_or_else(|_| Err("The accounts could not be read.".into()))),
                })
                .collect();
            CloudSignIns { cli: gcloud.join().unwrap_or_default(), profiles }
        }))
    }

    /// Saves, on this computer only, the typed `folder` as the gcloud configuration folder of a new profile `name`, or with `replace` of the
    /// one this computer already has. Nothing in the folder is read, copied or changed.
    pub fn save_cloud_profile(&self, name: &str, folder: &str, replace: bool) -> Result<(), String> {
        self.terminal_services().google.save(name, &typed_folder(folder, dirs::home_dir().as_deref()), replace)
    }

    /// Forgets the folder of the profile `name` on this computer. The folder, its sign-ins and the records that use the profile stay.
    pub fn remove_cloud_profile(&self, name: &str) -> Result<(), String> {
        self.terminal_services().google.remove(name)
    }
}

#[cfg(test)]
#[path = "profiles_tests.rs"]
mod tests;
