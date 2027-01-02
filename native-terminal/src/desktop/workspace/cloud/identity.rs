//! Who a host's route, a search scope or a Cloud SQL database signs in to Google as: a Google Cloud profile, whose gcloud folder is this
//! computer's own choice, and an account in it. Every form that saves such a record holds one [`IdentityPick`]; it reads what this computer
//! has, and tells the form through [`IdentityChanged`] that what was found for the sign-in before it no longer holds.
use super::super::{SsmDraft, choices::{Choice, Choices, choice_list, choices}};
use super::form::AccountPick;
use super::words;
use crate::i18n::{message, tr};
use crate::ui;
use gpui::{AnyElement, App, Context, Div, Entity, EventEmitter, Subscription, Window, div, prelude::*, rems};
use gpui_component::{
    ActiveTheme,
    input::{Input, InputEvent},
    select::Select,
};
use lunport_service::desktop_core::{
    DesktopCore,
    cloud::{CloudProfile, GcloudAccountsView, GoogleIdentity, ProfileFolder},
};
use std::sync::Arc;
use tokio::runtime::Handle;

/// Another profile or account is chosen.
pub(crate) struct IdentityChanged;

pub(crate) struct IdentityPick {
    /// What the profiles and accounts are read with, once the form is shown.
    reader: Option<(Arc<DesktopCore>, Handle)>,
    chosen: Chosen,
    /// The profile, by name; empty is the default one.
    profile: Choices<String>,
    account: AccountPick,
    _profile: Subscription,
    _account: Subscription,
}

impl EventEmitter<IdentityChanged> for IdentityPick {}

/// The sign-in chosen and what is known of it. The fields only show this.
struct Chosen {
    /// The sign-in the form opened with. Its account comes back with its profile.
    saved: GoogleIdentity,
    now: GoogleIdentity,
    /// Why the accounts of the chosen profile cannot be read on this computer.
    problem: Option<String>,
    /// Names the read whose answer is still wanted: an answer for a profile chosen before says nothing of this one.
    read: u64,
}

impl Chosen {
    fn new(saved: GoogleIdentity) -> Self {
        Self { now: saved.clone(), saved, problem: None, read: 0 }
    }

    /// Chooses the profile `name`, empty for the default one, and tells whether it is another. Another profile holds other sign-ins, so
    /// neither the account nor an answer of the one before is carried into it.
    fn profile(&mut self, name: &str) -> bool {
        let profile = (!name.is_empty()).then(|| name.to_owned());
        if profile == self.now.profile {
            return false;
        }
        let account = (profile == self.saved.profile).then(|| self.saved.account.clone()).flatten();
        self.now = GoogleIdentity { profile, account };
        self.problem = None;
        self.read += 1;
        true
    }

    /// Chooses `account` of the profile, and tells whether it is another.
    fn account(&mut self, account: Option<String>) -> bool {
        let another = account != self.now.account;
        self.now.account = account;
        another
    }

    /// The number of a read of the chosen profile that starts now; an answer to one before it is no longer wanted.
    fn asks(&mut self) -> u64 {
        self.read += 1;
        self.read
    }

    fn awaits(&self, read: u64) -> bool {
        self.read == read
    }
}

/// The profiles as they are offered: the default one first, each with what keeps it from being used here. `chosen` is offered even when
/// nothing else knows of it, so that it is never shown as another.
fn profile_choices(profiles: &[CloudProfile], chosen: Option<&str>) -> Vec<(String, String)> {
    let mut items = vec![(tr("Default").to_owned(), String::new())];
    for profile in profiles {
        let Some(name) = &profile.name else { continue };
        let label = match profile.folder {
            ProfileFolder::Ready(_) => name.clone(),
            ProfileFolder::Missing(_) => message("{0} · folder missing", &[&name]),
            ProfileFolder::NotSetUp => message("{0} · not set up on this computer", &[&name]),
        };
        items.push((label, name.clone()));
    }
    if let Some(name) = chosen.filter(|name| !items.iter().any(|(_, value)| value == name)) {
        items.push((name.to_owned(), name.to_owned()));
    }
    items
}

impl IdentityPick {
    pub(crate) fn new(saved: GoogleIdentity, window: &mut Window, cx: &mut App) -> Entity<Self> {
        cx.new(|cx: &mut Context<Self>| {
            let items = profile_choices(&[], saved.profile.as_deref());
            let profile = choices(items, Some(&saved.profile.clone().unwrap_or_default()), window, cx);
            let _profile = cx.observe_in(&profile, window, |pick, _, window, cx| pick.profile_changed(window, cx));
            let account = AccountPick::new(None, &saved, window, cx);
            let _account = Self::watch_account(&account, cx);
            Self {
                reader: None,
                chosen: Chosen::new(saved),
                profile,
                account,
                _profile,
                _account,
            }
        })
    }

    /// The sign-in as chosen.
    pub(crate) fn value(&self) -> GoogleIdentity {
        self.chosen.now.clone()
    }

    /// Starts offering what this computer has, once the form is shown. Asked again, it reads nothing more.
    pub(crate) fn read(&mut self, core: &Arc<DesktopCore>, runtime: &Handle, window: &mut Window, cx: &mut Context<Self>) {
        // A preview and a smoke run reach neither gcloud nor Google.
        if self.reader.is_some() || SsmDraft::previewing() {
            return;
        }
        self.reader = Some((core.clone(), runtime.clone()));
        self.load(window, cx);
    }

    fn load(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some((core, runtime)) = self.reader.clone() else {
            return;
        };
        let read = self.chosen.asks();
        let profile = self.chosen.now.profile.clone();
        let listing = core.clone();
        let profiles = cx.background_executor().spawn(async move { listing.cloud_profiles() });
        let accounts = cx
            .background_executor()
            .spawn(async move { core.cloud_accounts(&runtime, profile.as_deref(), false) });
        cx.spawn_in(window, async move |pick, cx| {
            let profiles = profiles.await;
            let wanted = pick.update_in(cx, |pick, window, cx| {
                if let Ok(profiles) = profiles {
                    pick.offer_profiles(&profiles, window, cx);
                }
                pick.chosen.awaits(read)
            });
            if !wanted.unwrap_or(false) {
                return;
            }
            let accounts = accounts.await;
            let _ = pick.update_in(cx, |pick, window, cx| {
                if pick.chosen.awaits(read) {
                    pick.offer_accounts(accounts.map(|read| read.accounts), window, cx);
                }
            });
        })
        .detach();
    }

    fn offer_profiles(&mut self, profiles: &[CloudProfile], window: &mut Window, cx: &mut Context<Self>) {
        let chosen = self.chosen.now.profile.clone();
        let items: Vec<Choice<String>> = choice_list(profile_choices(profiles, chosen.as_deref()));
        self.chosen.problem = profiles.iter().find(|profile| profile.name == chosen).and_then(words::folder_problem);
        self.profile.update(cx, |profile, cx| {
            profile.set_items(items, window, cx);
            profile.set_selected_value(&chosen.unwrap_or_default(), window, cx);
            cx.notify();
        });
        cx.notify();
    }

    fn offer_accounts(&mut self, accounts: Result<GcloudAccountsView, String>, window: &mut Window, cx: &mut Context<Self>) {
        match accounts {
            Ok(accounts) => {
                self.chosen.problem = None;
                self.set_account(Some(&accounts), window, cx);
            }
            Err(problem) => {
                self.chosen.problem.get_or_insert_with(|| tr(&problem).to_owned());
            }
        }
        cx.notify();
    }

    /// The account field for the sign-in chosen now: a choice among `accounts` once they are read, else typed.
    fn set_account(&mut self, accounts: Option<&GcloudAccountsView>, window: &mut Window, cx: &mut Context<Self>) {
        self.account = AccountPick::new(accounts, &self.chosen.now, window, cx);
        self._account = Self::watch_account(&self.account, cx);
    }

    fn watch_account(account: &AccountPick, cx: &mut Context<Self>) -> Subscription {
        match account {
            AccountPick::Choose(choice) => cx.observe(choice, |pick, _, cx| pick.account_changed(cx)),
            AccountPick::Type(input) => cx.subscribe(input, |pick, _, event: &InputEvent, cx| {
                if matches!(event, InputEvent::Change) {
                    pick.account_changed(cx);
                }
            }),
        }
    }

    fn profile_changed(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let profile = self.profile.read(cx).selected_value().cloned().unwrap_or_default();
        if !self.chosen.profile(&profile) {
            return;
        }
        self.set_account(None, window, cx);
        self.load(window, cx);
        cx.emit(IdentityChanged);
        cx.notify();
    }

    fn account_changed(&mut self, cx: &mut Context<Self>) {
        if self.chosen.account(self.account.value(cx)) {
            cx.emit(IdentityChanged);
        }
        cx.notify();
    }

    /// The profile and the account side by side, with what keeps the profile from being used on this computer under them, else `hint`.
    pub(crate) fn fields(&self, locked: bool, hint: &'static str, cx: &App) -> Div {
        let account: AnyElement = match &self.account {
            AccountPick::Choose(choice) => ui::field_size(Select::new(choice)).disabled(locked).into_any_element(),
            AccountPick::Type(input) => ui::field_size(Input::new(input)).disabled(locked).into_any_element(),
        };
        div()
            .flex()
            .flex_col()
            .gap(rems(0.5))
            .child(
                ui::field_row()
                    .child(ui::field(
                        tr("Google Cloud profile"),
                        ui::field_size(Select::new(&self.profile)).disabled(locked),
                    ))
                    .child(ui::field(tr("Google account"), account)),
            )
            .child(match &self.chosen.problem {
                Some(problem) => ui::hint(crate::ai_request::reveal(problem), cx).text_color(cx.theme().warning),
                None => ui::hint(hint, cx),
            })
    }

    /// The sign-in in words, as the folded options sum it up.
    pub(crate) fn label(&self) -> String {
        words::identity(&self.chosen.now)
    }

    /// Puts synthetic profiles and accounts in the fields, for the preview.
    #[cfg(debug_assertions)]
    pub(crate) fn show(&mut self, profiles: &[CloudProfile], accounts: &GcloudAccountsView, window: &mut Window, cx: &mut Context<Self>) {
        self.offer_profiles(profiles, window, cx);
        self.offer_accounts(Ok(accounts.clone()), window, cx);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_profile_this_computer_cannot_use_says_so_and_is_never_offered_as_another() {
        let profile = |name: Option<&str>, folder| CloudProfile { name: name.map(str::to_owned), folder, uses: 0 };
        let profiles = [
            profile(None, ProfileFolder::Ready("/home/frank/.config/gcloud".into())),
            profile(Some("acme"), ProfileFolder::Ready("/home/frank/acme".into())),
            profile(Some("moved"), ProfileFolder::Missing("/home/frank/moved".into())),
            profile(Some("other"), ProfileFolder::NotSetUp),
        ];
        let offered = |chosen| profile_choices(&profiles, chosen);
        let pair = |label: &str, name: &str| (label.to_owned(), name.to_owned());
        let listed = [
            pair("Default", ""),
            pair("acme", "acme"),
            pair("moved · folder missing", "moved"),
            pair("other · not set up on this computer", "other"),
        ];
        assert_eq!(offered(None), listed);
        assert_eq!(offered(Some("other")), listed);
        // One that nothing else names, as in the copy of a host deleted meanwhile, stays what it is.
        assert_eq!(offered(Some("gone")).last(), Some(&pair("gone", "gone")));
        assert_eq!(profile_choices(&[], Some("acme")), [pair("Default", ""), pair("acme", "acme")]);
    }

    fn ops(profile: Option<&str>) -> GoogleIdentity {
        GoogleIdentity::new(profile, Some("ops@example.com"))
    }

    #[test]
    fn an_account_is_not_carried_into_another_profile_and_the_saved_one_comes_back_with_its_own() {
        let mut chosen = Chosen::new(ops(Some("acme")));
        assert!(!chosen.profile("acme"), "the same profile is no change");
        assert_eq!(chosen.now, ops(Some("acme")));

        assert!(chosen.profile(""));
        assert_eq!(chosen.now, GoogleIdentity::default());
        assert!(chosen.account(Some("frank@example.com".into())));
        assert!(!chosen.account(Some("frank@example.com".into())));
        assert!(chosen.profile("other"));
        assert_eq!(chosen.now, GoogleIdentity::new(Some("other"), None), "an account chosen in the default profile stays there");

        // The saved account belongs to the saved profile, whatever was chosen meanwhile.
        assert!(chosen.profile("acme"));
        assert_eq!(chosen.now, ops(Some("acme")));
        let mut by_default = Chosen::new(ops(None));
        assert!(by_default.profile("acme") && by_default.now.account.is_none());
        assert!(by_default.profile("") && by_default.now == ops(None));
    }

    #[test]
    fn an_answer_for_a_profile_chosen_before_is_not_taken_for_the_one_chosen_now() {
        let mut chosen = Chosen::new(ops(None));
        let default = chosen.asks();
        assert!(chosen.awaits(default));
        chosen.account(Some("frank@example.com".into()));
        assert!(chosen.awaits(default), "another account of the profile leaves its accounts what they are");

        chosen.problem = Some("The default profile's.".into());
        chosen.profile("acme");
        assert!(!chosen.awaits(default) && chosen.problem.is_none());
        let acme = chosen.asks();
        // Back at the profile of the first read: its answer is from before, and a new one is on its way.
        chosen.profile("");
        let again = chosen.asks();
        assert!(chosen.awaits(again) && !chosen.awaits(default) && !chosen.awaits(acme));
    }
}
