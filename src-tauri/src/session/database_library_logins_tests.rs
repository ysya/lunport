//! The library as a store of saved passwords, with the library's reads and changes stood in for and a keychain of the test's own.

use super::*;
use crate::sync::databases::tests::{database, postgres};
use crate::sync::databases::TlsMode;
use crate::sync::testkit::MemKeychain;
use std::sync::Mutex;

const ORDERS: &str = "00000000000000a1";
const PASSWORD: &str = "s3cr3t-Pw";

/// What the stand-in for the library answers to a read.
#[derive(Clone)]
enum Holds {
    Absent,
    Removed,
    Conflict,
    /// `PASSWORD`, saved for `postgres(ORDERS)` with the token `n1`.
    Saved { settled: bool },
    /// The library cannot be opened.
    Fails,
    /// The first read is superseded by a sync round; every later one answers `Saved { settled: true }`.
    SupersededOnce,
}

/// What the stand-in saw: the reads, each `true` when read in the background, and the changes, with the binding key and password of a
/// save (`None`: a removal).
#[derive(Default)]
struct Seen {
    reads: Vec<bool>,
    changes: Vec<(String, Option<(String, String)>)>,
}

fn library(holds: Holds, keychain: Arc<MemKeychain>) -> (LibraryLogins, Arc<Mutex<Seen>>) {
    let seen = Arc::new(Mutex::new(Seen::default()));
    let reading = |background: bool| -> Read {
        let (holds, seen) = (holds.clone(), Arc::clone(&seen));
        Box::new(move |_: &str| {
            let first = {
                let mut seen = seen.lock().unwrap();
                seen.reads.push(background);
                seen.reads.len() == 1
            };
            let holds = match holds.clone() {
                Holds::SupersededOnce if first => return Err(crate::sync::runtime::superseded()),
                Holds::SupersededOnce => Holds::Saved { settled: true },
                holds => holds,
            };
            Ok(match holds {
                Holds::Absent => DatabaseLogin::Absent,
                Holds::Removed => DatabaseLogin::Removed,
                Holds::Conflict => DatabaseLogin::Conflict,
                Holds::Saved { settled } => DatabaseLogin::Saved {
                    binding: DatabaseBinding::of(&postgres(ORDERS)).unwrap(),
                    nonce: "n1".into(),
                    value: Zeroizing::new(PASSWORD.into()),
                    settled,
                },
                Holds::Fails => return Err(AppError::Other("The library is locked.".into())),
                Holds::SupersededOnce => unreachable!(),
            })
        })
    };
    let changes = Arc::clone(&seen);
    let logins = LibraryLogins {
        read: reading(false),
        read_background: reading(true),
        change: Box::new(move |id: &str, value: Option<(&DatabaseBinding, &str)>| {
            changes.lock().unwrap().changes.push((id.to_string(), value.map(|(binding, password)| (binding.key(), password.to_string()))));
            Ok(())
        }),
        keychain,
    };
    (logins, seen)
}

fn holding(holds: Holds) -> (LibraryLogins, Arc<Mutex<Seen>>) {
    library(holds, Arc::default())
}

#[test]
fn what_the_library_holds_is_the_store_answer() {
    let db = postgres(ORDERS);
    assert!(matches!(holding(Holds::Absent).0.get(&db), Ok(SavedLogin::None)));
    assert!(matches!(holding(Holds::Removed).0.get(&db), Ok(SavedLogin::Removed)));
    assert!(matches!(holding(Holds::Conflict).0.get(&db), Ok(SavedLogin::Conflict)));
    for settled in [true, false] {
        let Ok(SavedLogin::Password { binding, tls, password, token, settled: answered }) = holding(Holds::Saved { settled }).0.get(&db) else {
            panic!("a saved password is answered as one");
        };
        assert_eq!(binding, DatabaseBinding::of(&db).unwrap().key());
        assert_eq!((tls, password.as_str(), token.as_str(), answered), (TlsMode::VerifyFull, PASSWORD, "n1", settled));
    }
    assert!(holding(Holds::Absent).0.syncs());
}

#[test]
fn a_read_a_sync_round_superseded_is_read_again() {
    let db = postgres(ORDERS);
    let (logins, seen) = holding(Holds::SupersededOnce);
    let Ok(SavedLogin::Password { password, .. }) = logins.get(&db) else { panic!("the read is made again and answers the password") };
    assert_eq!(password.as_str(), PASSWORD);
    assert_eq!(seen.lock().unwrap().reads, [false, false]);
    let (logins, seen) = holding(Holds::SupersededOnce);
    assert!(matches!(logins.get_noninteractive(&db), Ok(SavedLogin::Password { .. })));
    assert_eq!(seen.lock().unwrap().reads, [true, true]);
}

#[test]
fn a_library_that_cannot_be_opened_is_locked() {
    let db = postgres(ORDERS);
    let (logins, _) = holding(Holds::Fails);
    assert!(matches!(logins.get(&db), Err(LoginError::Locked)));
    assert!(matches!(logins.get_noninteractive(&db), Err(LoginError::Locked)));
}

#[test]
fn a_read_without_interaction_reads_in_the_background() {
    let db = postgres(ORDERS);
    let (logins, seen) = holding(Holds::Saved { settled: true });
    logins.get_noninteractive(&db).unwrap();
    logins.get(&db).unwrap();
    assert_eq!(seen.lock().unwrap().reads, [true, false]);
}

#[test]
fn saving_names_the_record_settings_and_removing_names_none() {
    let db = postgres(ORDERS);
    let (logins, seen) = holding(Holds::Absent);
    logins.set(&db, PASSWORD).unwrap();
    logins.remove(ORDERS).unwrap();
    let changes = std::mem::take(&mut seen.lock().unwrap().changes);
    assert_eq!(changes, [(ORDERS.to_string(), Some((DatabaseBinding::of(&db).unwrap().key(), PASSWORD.to_string()))), (ORDERS.to_string(), None)]);
    // A database that is not signed in to with a password is refused, and the library is not changed.
    assert_eq!(logins.set(&database(ORDERS), PASSWORD), Err(NO_LOGIN.to_string()));
    assert!(seen.lock().unwrap().changes.is_empty());
}

#[test]
fn a_change_the_library_refuses_is_reported_without_the_password() {
    let (mut logins, _) = holding(Holds::Absent);
    logins.change = Box::new(|_: &str, _: Option<(&DatabaseBinding, &str)>| Err(AppError::Other("The library changed meanwhile.".into())));
    let error = logins.set(&postgres(ORDERS), PASSWORD).unwrap_err();
    assert_eq!(error, "The database's sign-in password could not be saved in the library: The library changed meanwhile.");
    assert!(!error.contains(PASSWORD));
    let error = logins.remove(ORDERS).unwrap_err();
    assert_eq!(error, "The database's sign-in password could not be removed from the library: The library changed meanwhile.");
}

#[test]
fn the_clean_up_empties_the_keychain_entry() {
    let keychain = Arc::new(MemKeychain::default());
    let account = login_account(ORDERS);
    keychain.set(&account, r#"{"binding":"b","tls":"verify_full","password":"older"}"#).unwrap();
    keychain.set(&login_account("00000000000000a2"), "another").unwrap();
    let (logins, _) = library(Holds::Absent, Arc::clone(&keychain));
    logins.clean_up(ORDERS);
    assert_eq!(keychain.entry(&account).as_deref(), Some(""), "the entry holds nothing");
    assert_eq!(keychain.entry(&login_account("00000000000000a2")).as_deref(), Some("another"), "another database's entry stays");
    // An entry that is not there stays away.
    logins.clean_up("00000000000000a3");
    assert_eq!(keychain.entry(&login_account("00000000000000a3")), None);
    // A keychain that cannot be read is left as it is.
    keychain.set(&account, "again").unwrap();
    keychain.fail_reads.store(true, std::sync::atomic::Ordering::SeqCst);
    logins.clean_up(ORDERS);
    keychain.fail_reads.store(false, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(keychain.entry(&account).as_deref(), Some("again"));
}

/// `MemKeychain`, counting the reads of its entries.
#[derive(Default)]
struct CountsReads {
    inner: MemKeychain,
    reads: std::sync::atomic::AtomicUsize,
}

impl Keychain for CountsReads {
    fn get(&self, account: &str) -> Result<Option<String>, AppError> {
        self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.get(account)
    }
    fn get_noninteractive(&self, account: &str) -> Result<Option<String>, AppError> {
        self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.get_noninteractive(account)
    }
    fn set(&self, account: &str, secret: &str) -> Result<(), AppError> {
        self.inner.set(account, secret)
    }
    fn delete(&self, account: &str) -> Result<(), AppError> {
        self.inner.delete(account)
    }
}

/// The library holding `holds`, over a keychain that holds `older` for `postgres(ORDERS)` as `KeychainLogins` saves it.
fn with_keychain_copy(holds: Holds) -> (LibraryLogins, Arc<CountsReads>) {
    let keychain = Arc::new(CountsReads::default());
    crate::session::database_secrets::KeychainLogins(&keychain.inner).set(&postgres(ORDERS), "older").unwrap();
    let (mut logins, _) = holding(holds);
    logins.keychain = Arc::clone(&keychain) as Arc<dyn Keychain>;
    (logins, keychain)
}

#[test]
fn a_keychain_copy_is_used_until_the_library_holds_a_password() {
    let db = postgres(ORDERS);
    let (logins, _) = with_keychain_copy(Holds::Absent);
    for answer in [logins.get(&db), logins.get_noninteractive(&db)] {
        let Ok(SavedLogin::Password { binding, tls, password, token, settled }) = answer else {
            panic!("the keychain copy is answered");
        };
        assert_eq!(binding, DatabaseBinding::of(&db).unwrap().key());
        assert_eq!((tls, password.as_str(), token.as_str(), settled), (TlsMode::VerifyFull, "older", "", false));
    }
    // A keychain that cannot be read: the person's own read says why, a read without interaction holds none.
    let (logins, keychain) = with_keychain_copy(Holds::Absent);
    keychain.inner.fail_reads.store(true, std::sync::atomic::Ordering::SeqCst);
    let Err(LoginError::Unreadable(reason)) = logins.get(&db) else {
        panic!("an unreadable keychain is an error");
    };
    assert!(reason.starts_with("The database's sign-in password could not be read from the keychain"), "{reason}");
    assert!(matches!(logins.get_noninteractive(&db), Ok(SavedLogin::None)));
}

#[test]
fn a_library_record_wins_over_the_keychain_copy() {
    let db = postgres(ORDERS);
    for holds in [Holds::Saved { settled: false }, Holds::Removed, Holds::Conflict] {
        let (logins, keychain) = with_keychain_copy(holds);
        let answers = [logins.get(&db), logins.get_noninteractive(&db)];
        assert!(answers.iter().all(|answer| !matches!(answer, Ok(SavedLogin::Password { token, .. }) if token.is_empty())));
        assert_eq!(keychain.reads.load(std::sync::atomic::Ordering::SeqCst), 0, "the keychain was not read");
    }
}

#[test]
fn an_emptied_keychain_copy_is_none() {
    let db = postgres(ORDERS);
    let (logins, keychain) = with_keychain_copy(Holds::Absent);
    keychain.inner.set(&login_account(ORDERS), "").unwrap();
    assert!(matches!(logins.get(&db), Ok(SavedLogin::None)));
    assert!(matches!(logins.get_noninteractive(&db), Ok(SavedLogin::None)));
    keychain.inner.delete(&login_account(ORDERS)).unwrap();
    assert!(matches!(logins.get(&db), Ok(SavedLogin::None)));
}

#[test]
fn an_empty_password_is_not_saved_in_the_library() {
    let (logins, seen) = holding(Holds::Absent);
    assert_eq!(
        logins.set(&postgres(ORDERS), ""),
        Err("An empty password cannot be saved for a database in the library. Choose Ask when connecting.".to_string())
    );
    assert!(seen.lock().unwrap().changes.is_empty(), "the library was not asked");
}

#[test]
fn a_save_for_settings_changed_meanwhile_says_so() {
    let (mut logins, _) = holding(Holds::Absent);
    logins.change = Box::new(|_: &str, _: Option<(&DatabaseBinding, &str)>| Err(crate::sync::runtime::superseded()));
    assert_eq!(logins.set(&postgres(ORDERS), PASSWORD), Err("The database's settings changed. Check them, then save the password again.".to_string()));
}

#[test]
fn a_library_that_could_not_be_read_answers_locked_and_keeps_nothing() {
    let db = postgres(ORDERS);
    let logins = UnreadLibrary;
    assert!(matches!(logins.get(&db), Err(LoginError::Locked)));
    assert!(matches!(logins.get_noninteractive(&db), Err(LoginError::Locked)));
    assert_eq!(logins.set(&db, PASSWORD), Err("The library could not be read. Try again.".to_string()));
    assert_eq!(logins.remove(ORDERS), Err("The library could not be read. Try again.".to_string()));
    assert!(logins.syncs(), "an answer is never written through it");
}
