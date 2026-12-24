//! The Profiles tab: what this computer's files say of each profile, by the account it signs in to, with what AWS said of it
//! when it was last asked.
use super::*;
use gpui_component::select::SelectItem;

/// A profile as the scope bar offers it: chosen by its name, shown by what it is.
#[derive(Clone)]
pub(super) struct Choice {
    pub(super) name: String,
    label: SharedString,
}

impl SelectItem for Choice {
    type Value = String;

    fn title(&self) -> SharedString {
        self.label.clone()
    }

    fn value(&self) -> &String {
        &self.name
    }
}

impl Choice {
    /// The profiles a list can be read with. One whose settings cannot be used is left to the Profiles tab.
    pub(super) fn list(profiles: &[ProfileSummary]) -> Vec<Self> {
        profiles
            .iter()
            .zip(labels(profiles))
            .filter(|(profile, _)| profile.kind != ProfileKind::Unavailable)
            .map(|(profile, label)| Self {
                name: profile.name.clone(),
                label: label.into(),
            })
            .collect()
    }
}

/// What AWS said of a profile the last time it was asked.
#[derive(Clone, Debug, Default)]
pub(super) struct Check {
    /// Who the profile is, and when AWS said so in milliseconds after the epoch. It stands while a later check fails, since
    /// a sign-in that ran out does not change whose profile it is.
    pub(super) identity: Option<(Identity, u64)>,
    /// Why the latest check failed.
    pub(super) error: Option<String>,
}

/// What a profile is called beside its account: the role an enrolled one takes, since its own name is a code, and the name
/// the person gave any other.
pub(super) fn short(profile: &ProfileSummary) -> &str {
    match &profile.role {
        Some(role) if profile.enrolled => role,
        _ => &profile.name,
    }
}

/// The name IAM Identity Center gave each account, from whichever profile was enrolled with it.
pub(super) fn account_names(profiles: &[ProfileSummary]) -> HashMap<&str, &str> {
    profiles
        .iter()
        .filter_map(|profile| Some((profile.account_id.as_deref()?, profile.account_name.as_deref()?)))
        .collect()
}

/// How each profile reads where one is chosen: with the account it signs in to, as far as this computer's files say. Two
/// that would read alike keep their own names.
pub(super) fn labels(profiles: &[ProfileSummary]) -> Vec<String> {
    let names = account_names(profiles);
    let labels: Vec<String> = profiles
        .iter()
        .map(|profile| match profile.account_id.as_deref() {
            Some(account) => format!("{} · {}", short(profile), names.get(account).copied().unwrap_or(account)),
            None => profile.name.clone(),
        })
        .collect();
    let mut times: HashMap<&str, usize> = HashMap::new();
    for label in &labels {
        *times.entry(label).or_default() += 1;
    }
    labels
        .iter()
        .zip(profiles)
        .map(|(label, profile)| {
            crate::ai_request::reveal(if times[label.as_str()] > 1 { &profile.name } else { label })
        })
        .collect()
}

/// The profiles of one account, or those whose account is not known yet.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Group {
    pub(super) account: Option<String>,
    pub(super) name: Option<String>,
    /// Where its profiles are in the list it was made from.
    pub(super) members: Vec<usize>,
}

/// The profiles by the account each signs in to: accounts with a name first and by it, then by number, and last the profiles
/// whose account only AWS can tell. `verified` holds the account AWS answered for a profile.
pub(super) fn groups(profiles: &[ProfileSummary], verified: &HashMap<String, String>) -> Vec<Group> {
    let names = account_names(profiles);
    let mut groups: Vec<Group> = Vec::new();
    for (index, profile) in profiles.iter().enumerate() {
        let account = profile.account_id.clone().or_else(|| verified.get(&profile.name).cloned());
        match groups.iter_mut().find(|group| group.account == account) {
            Some(group) => group.members.push(index),
            None => groups.push(Group {
                name: account.as_deref().and_then(|id| names.get(id)).map(|name| (*name).to_owned()),
                account,
                members: vec![index],
            }),
        }
    }
    for group in &mut groups {
        group
            .members
            .sort_by_key(|index| (short(&profiles[*index]).to_lowercase(), profiles[*index].name.clone()));
    }
    groups.sort_by_key(|group| {
        (
            group.account.is_none(),
            group.name.is_none(),
            group.name.as_deref().map(str::to_lowercase),
            group.account.clone(),
        )
    });
    groups
}

/// The role or user an identity ends in, without the session a role was taken for or what IAM Identity Center adds around
/// a permission set's name.
pub(super) fn principal(arn: &str) -> &str {
    let resource = arn.splitn(6, ':').nth(5).unwrap_or(arn);
    let mut parts = resource.split('/');
    let name = match (parts.next(), parts.next()) {
        (Some("assumed-role"), Some(role)) => role,
        (Some(_), Some(_)) => resource.rsplit('/').next().unwrap_or(resource),
        _ => resource,
    };
    name.strip_prefix("AWSReservedSSO_")
        .and_then(|set| set.rsplit_once('_'))
        .map_or(name, |(set, _)| set)
}

impl AwsPage {
    /// How an account reads: the name IAM Identity Center gave it, when a profile here was enrolled with one, before its number.
    pub(super) fn account_words(&self, id: &str) -> String {
        match account_names(&self.profiles).get(id) {
            Some(name) => format!("{} · {id}", crate::ai_request::reveal(name)),
            None => id.to_owned(),
        }
    }

    /// How a profile reads where it is named, by the name it is saved under.
    pub(super) fn profile_words(&self, name: &str) -> String {
        self.profiles
            .iter()
            .position(|profile| profile.name == name)
            .map_or_else(|| crate::ai_request::reveal(name), |index| labels(&self.profiles).swap_remove(index))
    }

    /// The account a profile signs in to, as its files say or as AWS answered for it since the page opened.
    pub(super) fn account_of(&self, name: &str) -> Option<&str> {
        let stated = self
            .profiles
            .iter()
            .find(|profile| profile.name == name)
            .and_then(|profile| profile.account_id.as_deref());
        stated.or_else(|| {
            let (identity, _) = self.checks.get(name)?.identity.as_ref()?;
            Some(identity.account_id.as_str())
        })
    }

    /// Asks AWS who a profile is, after signing in to it again when asked to. Whichever list is on screen stays as it is.
    pub(super) fn check_profile(&mut self, profile: String, sign_in: bool, window: &mut Window, cx: &mut Context<Self>) {
        if self.checking.is_some() || self.pending.is_some() {
            return;
        }
        let region = self.region_for(&profile, cx);
        self.error = None;
        if self.enrolled.as_deref() != Some(profile.as_str()) {
            self.enrolled = None;
        }
        #[cfg(debug_assertions)]
        if SsmDraft::previewing() {
            let answer = if sign_in {
                Err(tr("AWS access is disabled in preview.").to_owned())
            } else {
                Ok(self.preview_identity(&profile))
            };
            self.checked(profile, sign_in, answer, window, cx);
            return;
        }
        let (stop, cancelled) = oneshot::channel();
        self.signing_in = sign_in.then_some(stop);
        let name = profile.clone();
        let work = cx.background_executor().spawn(async move {
            if sign_in {
                aws::login(&name, cancelled)?;
            }
            aws::identity(&name, &region)
        });
        let task = cx.spawn_in(window, async move |view, cx| {
            let answer = work.await;
            let _ = view.update_in(cx, |page, window, cx| {
                if let Some((profile, _)) = page.checking.take() {
                    page.signing_in = None;
                    page.checked(profile, sign_in, answer, window, cx);
                }
            });
        });
        self.checking = Some((profile, task));
        cx.notify();
    }

    fn checked(
        &mut self,
        profile: String,
        signed_in: bool,
        answer: Result<Identity, String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let check = self.checks.entry(profile.clone()).or_default();
        match answer {
            Ok(identity) => {
                check.identity = Some((identity, now()));
                check.error = None;
                // A new sign-in is the answer to a list AWS refused this profile.
                if signed_in && matches!(&self.refused, Some((_, query, _)) if query.profile == profile) {
                    self.refused = None;
                    self.read(false, window, cx);
                }
            }
            Err(error) => check.error = Some(error),
        }
        cx.notify();
    }

    /// Stops waiting for a sign-in in the browser.
    pub(super) fn cancel_sign_in(&mut self, cx: &mut Context<Self>) {
        self.signing_in = None;
        self.checking = None;
        cx.notify();
    }

    /// How many saved hosts this computer connects to with each profile.
    fn uses(&self, cx: &App) -> HashMap<String, usize> {
        let mut uses = HashMap::new();
        #[cfg(debug_assertions)]
        if SsmDraft::previewing() {
            for profile in self.preview_saved().profiles.values() {
                *uses.entry(profile.clone()).or_default() += 1;
            }
            return uses;
        }
        let Some(parent) = self.parent.upgrade() else {
            return uses;
        };
        if let Some(entries) = &parent.read(cx).entries {
            for card in &entries.hosts {
                if let Some(CloudRoute::Ssm { profile: Some(profile), .. }) = &card.cloud {
                    *uses.entry(profile.clone()).or_default() += 1;
                }
            }
        }
        uses
    }

    pub(super) fn profiles_panel(&self, cx: &mut Context<Self>) -> Div {
        let (success, danger, muted, border) = {
            let theme = cx.theme();
            (theme.success, theme.danger, theme.muted_foreground, theme.border)
        };
        let verified: HashMap<String, String> = self
            .checks
            .iter()
            .filter_map(|(name, check)| Some((name.clone(), check.identity.as_ref()?.0.account_id.clone())))
            .collect();
        let uses = self.uses(cx);
        let shown = labels(&self.profiles);
        let busy = self.checking.is_some() || self.pending.is_some();
        let mut section = ui::section(
            tr("Profiles on this computer"),
            Some(
                tr("Profiles and credentials stay on this computer and are never synced. Verifying a profile asks AWS whose it is.")
                    .into(),
            ),
            Some(self.profile_actions(cx).into_any_element()),
            cx,
        );
        let mut order = 0;
        for group in groups(&self.profiles, &verified) {
            let heading = match &group.account {
                Some(account) => div()
                    .flex()
                    .flex_wrap()
                    .items_baseline()
                    .gap(rems(0.5))
                    .child(
                        div()
                            .text_size(rems(0.8))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(match &group.name {
                                Some(name) => crate::ai_request::reveal(name),
                                None => message("Account {0}", &[account]),
                            }),
                    )
                    .children(group.name.as_ref().map(|_| ui::hint(account.clone(), cx))),
                None => div()
                    .flex()
                    .flex_wrap()
                    .items_baseline()
                    .gap(rems(0.5))
                    .child(
                        div()
                            .text_size(rems(0.8))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(tr("Other profiles")),
                    )
                    .child(ui::hint(tr("Their account is known once AWS has verified them."), cx)),
            };
            let count = group.members.len();
            let rows = group.members.iter().enumerate().map(|(place, index)| {
                let profile = &self.profiles[*index];
                let number = order as u64;
                order += 1;
                let id = move |name: &'static str| gpui::ElementId::NamedInteger(name.into(), number);
                let check = self.checks.get(&profile.name);
                let checking = matches!(&self.checking, Some((name, _)) if *name == profile.name);
                let failed = check.and_then(|check| check.error.as_deref());
                let identity = check.and_then(|check| check.identity.as_ref());
                let kind = match profile.kind {
                    ProfileKind::Sso => ui::badge("SSO", ui::Tone::Outline, cx),
                    ProfileKind::Keys => ui::badge(tr("Access keys"), ui::Tone::Outline, cx),
                    ProfileKind::Unavailable => ui::badge(tr("Not usable"), ui::Tone::Danger, cx),
                };
                let enrolled = self.enrolled.as_deref() == Some(profile.name.as_str());
                let title = div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap_x(rems(0.5))
                    .gap_y(rems(0.25))
                    .text_size(rems(0.875))
                    .font_weight(FontWeight::MEDIUM)
                    .child(ui::dot(if failed.is_some() {
                        danger
                    } else if identity.is_some() {
                        success
                    } else {
                        ui::mix(muted, gpui::transparent_black(), 0.5)
                    }))
                    .child(div().min_w_0().child(crate::ai_request::reveal(short(profile))))
                    .child(kind)
                    .when(enrolled, |title| title.child(ui::badge(tr("Just saved"), ui::Tone::Secondary, cx)));
                let used = match uses.get(&profile.name) {
                    None => None,
                    Some(1) => Some(tr("Used by 1 host on this computer").to_owned()),
                    Some(count) => Some(message("Used by {0} hosts on this computer", &[count])),
                };
                let state = if checking {
                    Some(if self.signing_in.is_some() {
                        tr("Finish signing in to AWS in your browser.").to_owned()
                    } else {
                        tr("Checking…").to_owned()
                    })
                } else if profile.kind == ProfileKind::Unavailable && identity.is_none() && failed.is_none() {
                    Some(tr("Its settings need shared access keys or IAM Identity Center. Verify it to see what is wrong.").to_owned())
                } else if failed.is_some() {
                    None
                } else {
                    Some(match identity {
                        Some((identity, at)) => message(
                            "Verified at {0} · {1}",
                            &[
                                &lunport_service::desktop_core::cloud::clock_time(*at),
                                &crate::ai_request::reveal(principal(&identity.arn)),
                            ],
                        ),
                        None => tr("Not checked").to_owned(),
                    })
                };
                let facts: Vec<String> = state.into_iter().chain(used).collect();
                let mut about = div()
                    .flex_1()
                    .min_w(rems(12.))
                    .flex()
                    .flex_col()
                    .gap(rems(0.25))
                    .child(title)
                    .children(failed.map(|error| {
                        div()
                            .text_size(rems(0.75))
                            .line_height(gpui::relative(1.5))
                            .text_color(danger)
                            .child(crate::ai_request::reveal(tr(error)))
                    }))
                    .when(!facts.is_empty(), |about| about.child(ui::hint(facts.join(" · "), cx)));
                // A profile that reads like another keeps the name it is saved under in sight.
                if profile.enrolled && shown[*index] == profile.name {
                    about = about.child(ui::hint(crate::ai_request::reveal(&profile.name), cx));
                }
                if enrolled {
                    let open = |id: &'static str, label: &'static str, tab: Tab| {
                        let name = profile.name.clone();
                        ui::small_button(id, None, tr(label))
                            .disabled(busy)
                            .on_click(cx.listener(move |page, _, window, cx| page.browse(&name, tab, window, cx)))
                    };
                    about = about
                        .child(ui::hint(
                            tr("Browse with it next. The region is set on the EC2 and RDS tabs, to where your instances or databases are."),
                            cx,
                        ))
                        .child(
                            row()
                                .mt(rems(0.25))
                                .child(open("aws-enrolled-ec2", "Browse EC2", Tab::Ec2).primary())
                                .child(open("aws-enrolled-rds", "Browse RDS", Tab::Rds).outline()),
                        );
                }
                let mut buttons = div().flex().flex_wrap().items_center().gap(rems(0.5));
                if checking && self.signing_in.is_some() {
                    buttons = buttons.child(
                        ui::small_button(id("aws-sign-in-cancel"), None, tr("Cancel"))
                            .outline()
                            .on_click(cx.listener(|page, _, _, cx| page.cancel_sign_in(cx))),
                    );
                } else {
                    if profile.kind == ProfileKind::Sso {
                        let name = profile.name.clone();
                        let sign_in = ui::small_button(id("aws-sign-in"), None, tr("Sign in again"))
                            .disabled(busy)
                            .on_click(cx.listener(move |page, _, window, cx| {
                                page.check_profile(name.clone(), true, window, cx)
                            }));
                        // Signing in again is the step to take once AWS has refused the profile.
                        buttons = buttons.child(if failed.is_some() { sign_in.primary() } else { sign_in.outline() });
                    }
                    let name = profile.name.clone();
                    buttons = buttons.child(
                        ui::small_button(id("aws-verify"), None, tr("Verify"))
                            .outline()
                            .disabled(busy)
                            .on_click(cx.listener(move |page, _, window, cx| {
                                page.check_profile(name.clone(), false, window, cx)
                            })),
                    );
                }
                div()
                    .flex()
                    .flex_wrap()
                    .items_start()
                    .justify_between()
                    .gap_x(rems(1.))
                    .gap_y(rems(0.6))
                    .py(rems(0.85))
                    .when(place + 1 < count, |row| row.border_b_1().border_color(border))
                    .child(about)
                    .child(buttons)
            });
            let rows: Vec<Div> = rows.collect();
            section = section.child(
                div()
                    .flex()
                    .flex_col()
                    .gap(rems(0.35))
                    .child(heading)
                    .child(div().flex().flex_col().border_t_1().border_b_1().border_color(border).children(rows)),
            );
        }
        section
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(name: &str, kind: ProfileKind, account: Option<&str>, role: Option<&str>) -> ProfileSummary {
        ProfileSummary {
            name: name.into(),
            kind,
            enrolled: name.starts_with("SSO "),
            account_id: account.map(str::to_owned),
            account_name: None,
            role: role.map(str::to_owned),
        }
    }

    fn sample() -> Vec<ProfileSummary> {
        vec![
            ProfileSummary {
                account_name: Some("acme-prod".into()),
                ..profile("SSO 123456789012/Admin (0123456789ab)", ProfileKind::Sso, Some("123456789012"), Some("Admin"))
            },
            profile("SSO 123456789012/ReadOnly (0123456789ab)", ProfileKind::Sso, Some("123456789012"), Some("ReadOnly")),
            profile("SSO 210987654321/ReadOnly (0123456789ab)", ProfileKind::Sso, Some("210987654321"), Some("ReadOnly")),
            profile("default", ProfileKind::Keys, None, None),
            profile("legacy", ProfileKind::Unavailable, None, None),
            profile("ops", ProfileKind::Sso, Some("210987654321"), Some("Operations")),
        ]
    }

    #[test]
    fn a_profile_is_chosen_by_its_role_and_account() {
        let profiles = sample();
        assert_eq!(
            labels(&profiles),
            [
                // The account's name stands for it wherever one of its profiles was enrolled with the name.
                "Admin · acme-prod",
                "ReadOnly · acme-prod",
                "ReadOnly · 210987654321",
                // Only AWS knows whose keys these are.
                "default",
                "legacy",
                // A profile the person named keeps that name before its account.
                "ops · 210987654321",
            ]
        );
        let offered: Vec<_> = Choice::list(&profiles).into_iter().map(|choice| choice.name).collect();
        assert!(!offered.contains(&"legacy".to_owned()));
        assert_eq!(offered.len(), 5);
    }

    #[test]
    fn two_profiles_that_would_read_alike_keep_their_own_names() {
        let mut profiles = sample();
        profiles.push(profile(
            "SSO 123456789012/Admin (ba9876543210)",
            ProfileKind::Sso,
            Some("123456789012"),
            Some("Admin"),
        ));
        let labels = labels(&profiles);
        assert_eq!(labels[0], "SSO 123456789012/Admin (0123456789ab)");
        assert_eq!(labels[6], "SSO 123456789012/Admin (ba9876543210)");
        assert_eq!(labels[1], "ReadOnly · acme-prod");
    }

    #[test]
    fn profiles_are_grouped_by_account_with_the_unknown_last() {
        let profiles = sample();
        let names = |group: &Group| -> Vec<&str> { group.members.iter().map(|index| short(&profiles[*index])).collect() };
        let found = groups(&profiles, &HashMap::new());
        let accounts: Vec<_> = found.iter().map(|group| group.account.as_deref()).collect();
        assert_eq!(accounts, [Some("123456789012"), Some("210987654321"), None]);
        assert_eq!(found[0].name.as_deref(), Some("acme-prod"));
        assert_eq!(names(&found[0]), ["Admin", "ReadOnly"]);
        assert_eq!(names(&found[1]), ["ops", "ReadOnly"]);
        assert_eq!(names(&found[2]), ["default", "legacy"]);
        // Once AWS has said whose keys they are, the profile stands with that account.
        let verified = HashMap::from([("default".to_owned(), "210987654321".to_owned())]);
        let found = groups(&profiles, &verified);
        assert_eq!(names(&found[1]), ["default", "ops", "ReadOnly"]);
        assert_eq!(names(&found[2]), ["legacy"]);
    }

    #[test]
    fn an_identity_is_named_by_its_role_or_user() {
        assert_eq!(principal("arn:aws:iam::123456789012:role/ops"), "ops");
        assert_eq!(principal("arn:aws:iam::123456789012:user/team/frank"), "frank");
        assert_eq!(principal("arn:aws:iam::123456789012:root"), "root");
        assert_eq!(principal("arn:aws:sts::123456789012:assumed-role/Deploy/session"), "Deploy");
        assert_eq!(
            principal("arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_AdministratorAccess_0123456789abcdef/frank@example.com"),
            "AdministratorAccess"
        );
        assert_eq!(principal("not an arn"), "not an arn");
    }
}
