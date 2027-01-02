//! Google Cloud profiles: separate gcloud configuration directories used side by side from one Lunport. A record of the library (a host's
//! route, a saved database, a PAM search scope) names a profile, and that name syncs with it. Which directory the name stands for is
//! this computer's own choice, kept in a private file that never syncs; no credential is copied or moved.
//!
//! No profile is the default one: gcloud's own directory (`CLOUDSDK_CONFIG`, `~/.config/gcloud`, `%APPDATA%\gcloud`), as before there
//! were profiles. A named profile this computer has no directory for is an error everywhere (`AuthError::ProfileNotSetUp`): falling back
//! to the default one would sign in as somebody else.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use serde::{Deserialize, Serialize};

use super::auth::{self, AuthError};
use crate::fsutil;

/// The longest profile name, in characters.
pub const MAX_NAME_CHARS: usize = 64;
/// The most profiles one computer keeps.
pub const MAX_PROFILES: usize = 64;
const FILE: &str = "google-cloud-profiles.json";
const SCHEMA: u32 = 1;

/// Who a Google call is made as: the profile whose gcloud directory holds the credentials, and the account in it. The same email can be
/// signed in under two profiles, so neither half names a sign-in alone.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GoogleIdentity {
    /// `None` for the default profile.
    pub profile: Option<String>,
    /// `None` for the profile's active account.
    pub account: Option<String>,
}

impl GoogleIdentity {
    pub fn new(profile: Option<&str>, account: Option<&str>) -> GoogleIdentity {
        GoogleIdentity { profile: profile.map(str::to_string), account: account.map(str::to_string) }
    }

    /// `account` of the same profile.
    pub fn with_account(&self, account: Option<String>) -> GoogleIdentity {
        GoogleIdentity { profile: self.profile.clone(), account }
    }

    /// How a sentence names the account: its email, else the active one, with the profile unless it is the default one.
    pub fn label(&self) -> String {
        match (&self.account, &self.profile) {
            (Some(account), None) => account.clone(),
            (Some(account), Some(profile)) => format!("{account} (profile “{profile}”)"),
            (None, None) => "the active gcloud account".to_string(),
            (None, Some(profile)) => format!("the active account of profile “{profile}”"),
        }
    }
}

/// The sentence for a profile name that is not acceptable, else `Ok`. A name syncs inside records, so every computer applies the same rule.
/// “Default” is the profile that has no name.
pub fn validate_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.trim() != name || name.chars().count() > MAX_NAME_CHARS || name.chars().any(|c| c.is_control() || is_invisible(c)) {
        return Err(format!("Enter a Google Cloud profile name (up to {MAX_NAME_CHARS} characters)."));
    }
    if name.eq_ignore_ascii_case("default") {
        return Err("“Default” is gcloud's own folder on this computer. Choose another profile name.".into());
    }
    Ok(())
}

/// The folder a person or a client typed: a leading `~` is the home folder, as in a terminal.
pub fn typed_folder(text: &str, home: Option<&Path>) -> PathBuf {
    let text = text.trim();
    match (text.strip_prefix('~'), home) {
        (Some(""), Some(home)) => home.to_path_buf(),
        (Some(rest), Some(home)) if rest.starts_with(std::path::is_separator) => home.join(rest.trim_start_matches(std::path::is_separator)),
        _ => PathBuf::from(text),
    }
}

/// The sentence for a profile that cannot be saved for what its name or its folder is, else `Ok`.
fn acceptable(name: &str, dir: &Path) -> Result<(), String> {
    validate_name(name)?;
    if !dir.is_absolute() {
        return Err("Choose the gcloud configuration folder by its full path.".into());
    }
    if !dir.is_dir() {
        return Err("That gcloud configuration folder does not exist on this computer.".into());
    }
    if dir.to_str().is_none() {
        return Err("Lunport cannot save that folder's path.".into());
    }
    Ok(())
}

/// Whether one more profile fits beside `profiles`.
fn room(profiles: &BTreeMap<String, PathBuf>) -> Result<(), String> {
    if profiles.len() >= MAX_PROFILES {
        return Err(format!("This computer keeps at most {MAX_PROFILES} Google Cloud profiles."));
    }
    Ok(())
}

/// Characters that change how a name reads without being seen.
fn is_invisible(c: char) -> bool {
    matches!(c, '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
}

/// A named profile as this computer has it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Profile {
    pub name: String,
    /// The gcloud configuration directory the person chose for it here.
    pub dir: PathBuf,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Saved {
    schema: u32,
    profiles: BTreeMap<String, PathBuf>,
}

/// The gcloud directories of this computer: the default one and those the person chose for named profiles. The file is read at each look,
/// so that a change made in settings reaches every route at once, whoever holds a copy of this.
#[derive(Clone, Debug)]
pub struct Profiles {
    default_dir: PathBuf,
    /// `GOOGLE_APPLICATION_CREDENTIALS`, which stands in for the default profile's credentials only.
    adc_override: Option<PathBuf>,
    /// Where the named ones are kept; none keeps no named profile.
    file: Option<PathBuf>,
}

/// Held while the file is changed: each change reads it first.
static EDITING: Mutex<()> = Mutex::new(());

#[cfg(test)]
thread_local! {
    static FOR_THIS_TEST: std::cell::RefCell<Option<Profiles>> = const { std::cell::RefCell::new(None) };
}

impl Profiles {
    /// Has `of_this_computer` answer these on the test's own thread.
    #[cfg(test)]
    pub(crate) fn stand_in(self) {
        FOR_THIS_TEST.with(|profiles| *profiles.borrow_mut() = Some(self));
    }

    /// This computer's: gcloud's directory from the environment and the home directory, the named ones from Lunport's data.
    pub fn of_this_computer() -> Profiles {
        #[cfg(test)]
        if let Some(profiles) = FOR_THIS_TEST.with(|profiles| profiles.borrow().clone()) {
            return profiles;
        }
        let var = |name: &str| std::env::var(name).ok();
        Profiles {
            default_dir: auth::config_dir(&var, dirs::home_dir().as_deref(), cfg!(windows)),
            adc_override: var("GOOGLE_APPLICATION_CREDENTIALS").filter(|value| !value.is_empty()).map(PathBuf::from),
            // A test never reads the person's own profiles.
            file: if cfg!(test) { None } else { fsutil::app_data_root().ok().map(|root| root.join(FILE)) },
        }
    }

    /// `default_dir` as the default profile, and the named ones kept in the folder `data` (none keeps none).
    #[cfg(test)]
    pub fn at(default_dir: PathBuf, adc_override: Option<PathBuf>, data: Option<&Path>) -> Profiles {
        Profiles { default_dir, adc_override, file: data.map(|data| data.join(FILE)) }
    }

    pub fn default_dir(&self) -> &Path {
        &self.default_dir
    }

    pub(super) fn adc_override(&self) -> Option<&Path> {
        self.adc_override.as_deref()
    }

    fn read(&self) -> Result<BTreeMap<String, PathBuf>, AuthError> {
        let Some(file) = &self.file else { return Ok(BTreeMap::new()) };
        let text = match std::fs::read_to_string(file) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
            Err(_) => return Err(AuthError::ProfilesUnreadable),
        };
        let saved: Saved = serde_json::from_str(&text).map_err(|_| AuthError::ProfilesUnreadable)?;
        if saved.schema != SCHEMA || saved.profiles.iter().any(|(name, dir)| validate_name(name).is_err() || !dir.is_absolute()) {
            return Err(AuthError::ProfilesUnreadable);
        }
        Ok(saved.profiles)
    }

    /// The named profiles this computer has, by name.
    pub fn named(&self) -> Result<Vec<Profile>, AuthError> {
        Ok(self.read()?.into_iter().map(|(name, dir)| Profile { name, dir }).collect())
    }

    /// The gcloud directory of `profile` (none: the default one). A named profile without a directory here, or whose directory is gone, is
    /// an error; the default one's may be missing, which reads as nobody signed in, as it always did.
    pub fn dir(&self, profile: Option<&str>) -> Result<PathBuf, AuthError> {
        let Some(name) = profile else { return Ok(self.default_dir.clone()) };
        let dir = self.read()?.remove(name).ok_or_else(|| AuthError::ProfileNotSetUp { profile: name.to_string() })?;
        if !dir.is_dir() {
            return Err(AuthError::ProfileFolderMissing { profile: name.to_string() });
        }
        Ok(dir)
    }

    /// The account gcloud uses in `profile`, when it has one.
    pub fn active_account(&self, profile: Option<&str>) -> Result<Option<String>, AuthError> {
        Ok(auth::active_account(&self.dir(profile)?))
    }

    /// The sign-in `who` stands for now: the directory its credentials are in, and the account, resolved when `who` names none.
    pub fn sign_in(&self, who: &GoogleIdentity) -> Result<SignIn, AuthError> {
        let dir = self.dir(who.profile.as_deref())?;
        let account = who.account.clone().or_else(|| auth::active_account(&dir));
        Ok(SignIn { dir, account })
    }

    /// Adds the profile `name` with the gcloud directory `dir`, or, with `replace`, points the one of that name at it. Only the choice is
    /// saved: nothing under `dir` is read or changed.
    pub fn save(&self, name: &str, dir: &Path, replace: bool) -> Result<(), String> {
        acceptable(name, dir)?;
        self.edit(|profiles| {
            match profiles.contains_key(name) {
                true if !replace => return Err(format!("This computer already has a profile named {name}.")),
                false if replace => return Err("That profile is no longer on this computer.".into()),
                false => room(profiles)?,
                true => {}
            }
            profiles.insert(name.to_string(), dir.to_path_buf());
            Ok(())
        })
    }

    /// Forgets which directory `name` stands for here. The directory, its credentials and the records that name the profile stay.
    pub fn remove(&self, name: &str) -> Result<(), String> {
        self.edit(|profiles| {
            profiles.remove(name);
            Ok(())
        })
    }

    /// Whether `name` can be saved with the directory `dir`, and the one it stands for here now.
    pub fn check(&self, name: &str, dir: &Path) -> Result<Option<PathBuf>, String> {
        acceptable(name, dir)?;
        let mut profiles = self.read().map_err(|error| error.to_string())?;
        let before = profiles.remove(name);
        if before.is_none() {
            room(&profiles)?;
        }
        Ok(before)
    }

    /// Points `name` at the directory `after`, or forgets it when there is none, if it still stands for `before` here (none: for nothing).
    pub fn change(&self, name: &str, before: Option<&Path>, after: Option<&Path>) -> Result<(), String> {
        if let Some(dir) = after {
            acceptable(name, dir)?;
        }
        self.edit(|profiles| {
            if profiles.get(name).map(PathBuf::as_path) != before {
                return Err("The Google Cloud profile changed meanwhile. Look at it again and retry.".into());
            }
            match after {
                Some(dir) => {
                    if before.is_none() {
                        room(profiles)?;
                    }
                    profiles.insert(name.to_string(), dir.to_path_buf());
                }
                None => {
                    profiles.remove(name);
                }
            }
            Ok(())
        })
    }

    fn edit(&self, change: impl FnOnce(&mut BTreeMap<String, PathBuf>) -> Result<(), String>) -> Result<(), String> {
        const FAILED: &str = "Could not save the Google Cloud profiles on this computer.";
        let _editing = EDITING.lock().unwrap_or_else(PoisonError::into_inner);
        let file = self.file.as_ref().ok_or(FAILED)?;
        let mut profiles = self.read().map_err(|error| error.to_string())?;
        change(&mut profiles)?;
        let bytes = serde_json::to_vec_pretty(&Saved { schema: SCHEMA, profiles }).map_err(|_| FAILED)?;
        fsutil::ensure_private_dir(file.parent().ok_or(FAILED)?)
            .and_then(|()| fsutil::write_private(file, &bytes))
            .map_err(|_| FAILED.to_string())
    }
}

/// A sign-in as it is on this computer at a moment. Two are the same only when both the directory and the account are: what was had for
/// one (a certificate, a grant check) is not used for another.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignIn {
    pub dir: PathBuf,
    /// `None` when gcloud has no active account there, and the application default credentials decide.
    pub account: Option<String>,
}

#[cfg(test)]
#[path = "profiles_tests.rs"]
pub(crate) mod tests;
