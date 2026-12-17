//! Signing in, the account service, and the sync unlock password.
use crate::i18n::tr;
use super::*;

impl SyncDocument {
    /// The service the page signs in to: the configured one, or the address typed for a new account.
    pub(super) fn origin(&self, s: &Status, cx: &App) -> String {
        s.service.clone().unwrap_or_else(|| {
            self.service
                .read(cx)
                .value()
                .trim()
                .trim_end_matches('/')
                .into()
        })
    }

    /// The server address typed in the settings of a configured library, when it is not the library's own.
    pub(super) fn new_origin(&self, cx: &App) -> Option<String> {
        self.change_origin
            .as_ref()
            .map(|field| field.read(cx).value().trim().trim_end_matches('/').to_owned())
    }

    /// Whether the settings name another server than the library's.
    pub(super) fn server_changed(&self, s: &Status, cx: &App) -> bool {
        s.service.is_some() && self.new_origin(cx).is_some_and(|origin| Some(&origin) != s.service.as_ref())
    }

    /// Signs in to a new account with `method`, first asking the server which methods it offers when that is not known yet.
    pub(super) fn sign_in(
        &mut self,
        status: Status,
        method: LoginMethod,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let origin = self.origin(&status, cx);
        if let Some((known, passkey, oidc)) = self.methods.clone().filter(|m| m.0 == origin) {
            let offered = match method {
                LoginMethod::Passkey => passkey,
                LoginMethod::Oidc => oidc,
            };
            if offered {
                self.request_login(status, known, Some(method), window, cx);
            } else {
                self.set_error(tr("This server does not offer that sign-in method."), true);
                cx.notify();
            }
            return;
        }
        self.methods = None;
        self.sign_in_after_discovery = Some((window.window_handle(), method));
        self.run(status, SyncAction::Discover(origin), cx);
    }

    /// The field of the library's account service in its settings, which changes server when it names another.
    pub(super) fn server_settings(
        &mut self,
        area: gpui::Div,
        s: &Status,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> gpui::Div {
        let Some(service) = s.service.clone().filter(|_| s.configured) else {
            return area;
        };
        let field = self
            .change_origin
            .get_or_insert_with(|| {
                let field = cx.new(|cx| {
                    InputState::new(window, cx)
                        .placeholder("https://sync.example.com")
                        .default_value(service)
                });
                cx.subscribe(&field, |_, _, event: &InputEvent, cx| {
                    if matches!(event, InputEvent::Change) {
                        cx.notify();
                    }
                })
                .detach();
                field
            })
            .clone();
        let locked = self.busy() || s.login_pending || self.browser.is_some();
        area.child(
            ui::field(tr("Account service"), ui::field_size(Input::new(&field)).disabled(locked)).w_full(),
        )
    }

    /// The sync unlock password: set on the first device, entered on the others.
    pub(super) fn password_form(
        &mut self,
        card: gpui::Div,
        s: &Status,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> gpui::Div {
        let phase = s.automatic_phase;
        let setup = phase == "password_setup";
        let unlock = phase == "password_unlock" || phase == "password_recovery";
        let login = self.browser.is_some() || s.login_pending;
        if !(setup || unlock) || login || self.server_changed(s, cx) {
            return card;
        }
        let recovering = phase == "password_recovery" || (phase == "connecting" && attention(s));
        let net = self.busy() || s.cooldown_seconds > 0 || s.login_pending;
        let (first, second) = self
            .passwords
            .get_or_insert_with(|| {
                let fields = (
                    cx.new(|cx| InputState::new(window, cx).masked(true)),
                    cx.new(|cx| InputState::new(window, cx).masked(true)),
                );
                for field in [&fields.0, &fields.1] {
                    cx.subscribe(field, |_, _, event: &InputEvent, cx| {
                        if matches!(event, InputEvent::Change) {
                            cx.notify();
                        }
                    })
                    .detach();
                }
                fields
            })
            .clone();
        let password = first.read(cx).value().to_string();
        let confirmation = second.read(cx).value().to_string();
        // A new password says why it cannot be set yet; an existing one is only entered.
        let blocked = setup.then(|| super::password_block(&password, &confirmation)).flatten();
        let ready = !password.is_empty() && blocked.is_none();
        let expected = s.clone();
        // As wide as the web interface's form, and narrower only in a narrower card. A width of its own, rather than one
        // taken from the card, lets its notes wrap at the width they are drawn at.
        let mut form = div()
            .w(rems(32.))
            .max_w_full()
            .flex()
            .flex_col()
            .gap(rems(0.75))
            .child(ui::field(tr("Sync unlock password"), ui::field_size(Input::new(&first)).disabled(net)));
        if setup {
            form = form.child(ui::field(tr("Confirm sync unlock password"), ui::field_size(Input::new(&second)).disabled(net)));
        }
        form = form.child(text(
            if setup {
                tr("Use at least 12 characters. Enter this same password once on each new device. It is processed in Lunport and never sent to your server.")
            } else if recovering {
                tr("Your local library stays here. If local changes need merging, you can review them before sync resumes.")
            } else {
                tr("After unlocking, this device will sync automatically.")
            },
            true,
            cx,
        ));
        if setup {
            form = form.child(small(tr("Save this password in a password manager. Passkey sign-in cannot recover a forgotten sync password."), cx));
        }
        card.child(div().child(
            form.child(div().flex().flex_wrap().items_center().gap(rems(0.75)).child(
                ui::button(
                    "submit-password",
                    None,
                    if setup {
                        tr("Set password and sync")
                    } else if recovering {
                        tr("Reconnect and sync")
                    } else {
                        tr("Unlock and sync")
                    },
                )
                .primary()
                .disabled(net || !ready)
                .on_click(cx.listener(move |view, _, _, cx| view.submit_password(expected.clone(), cx))),
            )
            .children(blocked.map(|reason| small(reason, cx)))),
        ))
    }
}
