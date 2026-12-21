//! One database connection needs its AWS identity twice, to sign the login and
//! to open the tunnel, and an app opens a whole pool of connections at once.
//! Keep a checked identity in memory for a moment so that they share one check.
use super::Identity;
use aws_config::SdkConfig;
use aws_credential_types::provider::ProvideCredentials;
use std::{
    collections::HashMap,
    future::Future,
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant, SystemTime},
};

const KEEP: Duration = Duration::from_secs(60);
// A session or login started with the keys must not outlive them at once.
const MARGIN: Duration = Duration::from_secs(300);

type Outcome = Result<(SdkConfig, Identity), String>;
type Slot = Arc<tokio::sync::Mutex<Option<Checked>>>;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct Key {
    pub profile: String,
    pub region: String,
    pub account_id: String,
}

struct Checked {
    at: Instant,
    expires: Option<SystemTime>,
    outcome: Outcome,
}

impl Checked {
    fn fresh(&self) -> bool {
        self.outcome.is_ok()
            && self.at.elapsed() < KEEP
            && self
                .expires
                .is_none_or(|expires| expires > SystemTime::now() + MARGIN)
    }
}

#[derive(Default)]
pub(super) struct Cache(Mutex<HashMap<Key, Slot>>);

impl Cache {
    fn slots(&self) -> MutexGuard<'_, HashMap<Key, Slot>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    // Drop keys nobody uses any more instead of holding them until the next call
    // for the same profile.
    fn slot(&self, key: Key) -> Slot {
        let mut slots = self.slots();
        slots.retain(|_, slot| {
            Arc::strong_count(slot) > 1
                || slot
                    .try_lock()
                    .is_ok_and(|checked| checked.as_ref().is_some_and(Checked::fresh))
        });
        slots.entry(key).or_default().clone()
    }

    /// Callers that arrive during a check share its outcome, a failure included.
    /// Later callers reuse only a success. A cancelled check passes to the next.
    pub(super) async fn get(&self, key: Key, check: impl Future<Output = Outcome>) -> Outcome {
        let asked = Instant::now();
        let slot = self.slot(key);
        let mut checked = slot.lock().await;
        if let Some(last) = checked.as_ref() {
            if last.at >= asked || last.fresh() {
                return last.outcome.clone();
            }
        }
        let outcome = check.await;
        let expires = match &outcome {
            Ok((config, _)) => match config.credentials_provider() {
                Some(keys) => keys
                    .provide_credentials()
                    .await
                    .ok()
                    .and_then(|keys| keys.expiry()),
                None => None,
            },
            Err(_) => None,
        };
        *checked = Some(Checked {
            at: Instant::now(),
            expires,
            outcome: outcome.clone(),
        });
        outcome
    }

    /// The next connection checks the profile as it is then. A check under way
    /// answers only those already waiting for it.
    pub(super) fn clear(&self) {
        self.slots().clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_credential_types::{provider::SharedCredentialsProvider, Credentials};
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn key(profile: &str) -> Key {
        Key {
            profile: profile.into(),
            region: "ap-northeast-1".into(),
            account_id: "123456789012".into(),
        }
    }

    fn identity(expires: Option<SystemTime>) -> Outcome {
        let keys = Credentials::new("synthetic", "synthetic", None, expires, "fixture");
        let config = SdkConfig::builder()
            .credentials_provider(SharedCredentialsProvider::new(keys))
            .build();
        let owner = Identity {
            account_id: "123456789012".into(),
            arn: "arn:aws:iam::123456789012:role/Operations".into(),
        };
        Ok((config, owner))
    }

    async fn ask(cache: &Cache, name: &str, checks: &AtomicUsize, outcome: Outcome) -> Outcome {
        cache
            .get(key(name), async {
                checks.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(20)).await;
                outcome
            })
            .await
    }

    #[tokio::test]
    async fn a_burst_shares_one_check_and_its_failure_is_not_kept() {
        let (cache, checks) = (Cache::default(), AtomicUsize::new(0));
        let failed = || ask(&cache, "operations", &checks, Err("expired".into()));
        let answers = futures_util::future::join_all((0..8).map(|_| failed())).await;
        assert!(answers.iter().all(|a| a.as_ref().unwrap_err() == "expired"));
        assert_eq!(checks.load(Ordering::SeqCst), 1);

        let signed_in = || ask(&cache, "operations", &checks, identity(None));
        let answers = futures_util::future::join_all((0..8).map(|_| signed_in())).await;
        assert!(answers.iter().all(Result::is_ok));
        assert_eq!(checks.load(Ordering::SeqCst), 2);
        signed_in().await.unwrap();
        assert_eq!(checks.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn profiles_expiring_keys_and_cleared_checks_are_checked_again() {
        let (cache, checks) = (Cache::default(), AtomicUsize::new(0));
        let soon = Some(SystemTime::now() + MARGIN / 2);
        for (profile, expires) in [
            ("operations", None),
            ("read-only", None),
            ("short", soon),
            ("short", soon),
        ] {
            ask(&cache, profile, &checks, identity(expires))
                .await
                .unwrap();
        }
        assert_eq!(checks.load(Ordering::SeqCst), 4);
        cache.clear();
        ask(&cache, "operations", &checks, identity(None))
            .await
            .unwrap();
        assert_eq!(checks.load(Ordering::SeqCst), 5);
    }

    #[tokio::test]
    async fn a_cancelled_check_passes_to_the_next_caller_and_a_cleared_one_is_not_reused() {
        let (cache, checks) = (Cache::default(), AtomicUsize::new(0));
        let stuck = cache.get(key("operations"), std::future::pending());
        assert!(tokio::time::timeout(Duration::from_millis(5), stuck)
            .await
            .is_err());
        let under_way = ask(&cache, "operations", &checks, identity(None));
        let clear = async {
            tokio::time::sleep(Duration::from_millis(5)).await;
            cache.clear();
        };
        let (answer, ()) = tokio::join!(under_way, clear);
        answer.unwrap();
        ask(&cache, "operations", &checks, identity(None))
            .await
            .unwrap();
        assert_eq!(checks.load(Ordering::SeqCst), 2);
    }
}
