//! The Access grants of a database's details, as the web interface's: the database's own Privileged Access Manager grant and the
//! grant of the host it is reached through, each on a line of its own with Request grant beside it when one can be requested.
use crate::i18n::{message, tr};
use super::DatabasesPage;
use crate::{ui, workspace::shown};
use gpui::{Context, Div, FontWeight, Hsla, Task, div, prelude::*, rems};
use gpui_component::{ActiveTheme, Disableable, Sizable};
use lunport_service::desktop_core::{
    cloud::{PamCheck, PamStatusView, clock_time},
    sql::grants::DatabaseGrants,
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// A held grant with this long left or less says how many minutes are left.
const ENDING_SOON_MS: u64 = 5 * 60_000;
/// How many seconds pass between reads of the grants while the details are shown.
const REREAD_SECONDS: u32 = 60;

/// What the details read of the grants of the shown database.
pub(super) struct GrantRead {
    id: String,
    needs: Option<Result<DatabaseGrants, String>>,
    own: Option<Result<PamStatusView, String>>,
    route: Option<Result<PamStatusView, String>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tone {
    /// In force.
    Held,
    /// Missing, or about to end.
    Warning,
    /// Nothing to act on: waiting for an approver, or could not be checked.
    Plain,
}

/// One grant line: what it says, in which tone, whether Request grant is beside it, and what it says under itself.
#[derive(Debug, PartialEq, Eq)]
struct Line {
    text: String,
    tone: Tone,
    request: bool,
    note: Option<&'static str>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_millis() as u64)
}

/// The API's active state can outlive a grant's deadline while a refresh is pending.
fn expired(status: &PamStatusView, now: u64) -> bool {
    status.state == "active" && status.active_until_ms.is_some_and(|until| until <= now)
}

/// Active before its deadline, or activating: a request already in flight.
fn held(status: &PamStatusView, now: u64) -> bool {
    status.state == "activating" || (status.state == "active" && !expired(status, now))
}

/// Held, or waiting for an approver, since PAM refuses another request while one waits.
fn busy(status: &PamStatusView, now: u64) -> bool {
    held(status, now) || status.state == "approval_awaited"
}

fn state_line(status: &PamStatusView, now: u64) -> String {
    if expired(status, now) {
        return tr("Expired").into();
    }
    match status.state.as_str() {
        "active" => status
            .active_until_ms
            .map_or_else(|| tr("Active").into(), |until| message("Active until {0}", &[&clock_time(until)])),
        "activating" => tr("Activating…").into(),
        "approval_awaited" => tr("Awaiting approval").into(),
        _ => tr("No active grant").into(),
    }
}

/// The entitlement holding the grant and its state, or the API's sentence when it could not be checked.
fn grant_line(status: &PamStatusView, now: u64) -> String {
    if status.state == "error" {
        return status
            .message
            .clone()
            .unwrap_or_else(|| tr("The grant could not be checked.").into());
    }
    let line = state_line(status, now);
    match &status.entitlement {
        Some(entitlement) => format!("{entitlement} · {line}"),
        None => line,
    }
}

/// The line of a grant whose check is `pam`, from the grant that was read. A held grant reads as the host's Access grant says it
/// until it has five minutes left, then as how many minutes are left, rounded up; PAM takes no request while a grant is active, so it
/// offers none. A missing grant offers Request grant; one that waits for its approver, or could not be read, offers none.
fn database_line(status: &PamStatusView, pam: &PamCheck, now: u64) -> Line {
    let text = if busy(status, now) || status.state == "error" {
        grant_line(status, now)
    } else {
        message("Needs a grant: {0}", &[&pam.entitlements.join(", ")])
    };
    if held(status, now) {
        let left = (status.state == "active")
            .then_some(status.active_until_ms)
            .flatten()
            .map(|until| until.saturating_sub(now));
        if let Some(left) = left.filter(|left| *left <= ENDING_SOON_MS) {
            return Line {
                text: message("Grant ends in {0} min", &[&left.div_ceil(60_000)]),
                tone: Tone::Warning,
                request: false,
                note: Some(tr("You can request a new grant when this one ends.")),
            };
        }
        return Line { text, tone: Tone::Held, request: false, note: None };
    }
    let missing = status.state != "approval_awaited" && status.state != "error";
    Line {
        text,
        tone: if missing { Tone::Warning } else { Tone::Plain },
        request: missing,
        note: None,
    }
}

impl DatabasesPage {
    /// Reads the grants of database `id` now and every minute while its details are shown; none stops the reads.
    pub(super) fn read_grants(&mut self, id: Option<String>, cx: &mut Context<Self>) {
        self.grants = None;
        self.grant_reads = Task::ready(());
        let Some(id) = id else {
            return;
        };
        #[cfg(debug_assertions)]
        if let Some(read) = self.preview_grants(&id) {
            self.grants = Some(read);
            return;
        }
        let Some((core, _)) = &self.core else {
            return;
        };
        self.grants = Some(GrantRead { id: id.clone(), needs: None, own: None, route: None });
        let core = core.clone();
        self.grant_reads = cx.spawn(async move |page, cx| {
            loop {
                let (asked, which) = (core.clone(), id.clone());
                let needs = cx
                    .background_executor()
                    .spawn(async move { asked.database_grants(&which) })
                    .await;
                let wanted = page.update(cx, |page, cx| {
                    let read = page.grants.as_mut().filter(|read| read.id == id)?;
                    read.needs = Some(needs.clone());
                    cx.notify();
                    Some(())
                });
                if !matches!(wanted, Ok(Some(()))) {
                    break;
                }
                if let Ok(needs) = needs
                    && (needs.own.is_some() || needs.route.is_some())
                {
                    let (asked, which) = (core.clone(), id.clone());
                    let (own, route) = cx
                        .background_executor()
                        .spawn(async move {
                            let own = needs.own.is_some().then(|| asked.database_grant_status(&which));
                            let route = needs.route.map(|route| asked.host_grant_status(&route.host_id));
                            (own, route)
                        })
                        .await;
                    let _ = page.update(cx, |page, cx| {
                        if let Some(read) = page.grants.as_mut().filter(|read| read.id == id) {
                            read.own = own;
                            read.route = route;
                            cx.notify();
                        }
                    });
                }
                // The line counts the minutes a grant has left, so the details are drawn again each second until the next read.
                for _ in 0..REREAD_SECONDS {
                    cx.background_executor().timer(Duration::from_secs(1)).await;
                    if page.update(cx, |_, cx| cx.notify()).is_err() {
                        return;
                    }
                }
            }
        });
    }

    /// Asks for the shown database's own grant, or with `route` the grant of the host it is reached through, then reads the grants
    /// again so that the line shows what was requested.
    fn request_grant(&mut self, route: bool, cx: &mut Context<Self>) {
        let (Some(read), Some(ports)) = (&self.grants, &self.ports) else {
            return;
        };
        if self.busy {
            return;
        }
        let id = read.id.clone();
        let job = ports.update(cx, |ports, cx| ports.request_grant(&id, route, cx));
        self.busy = true;
        self.error = None;
        cx.spawn(async move |page, cx| {
            let result = job.await;
            let _ = page.update(cx, |page, cx| {
                page.busy = false;
                if let Err(error) = result {
                    page.error = Some(shown(&error));
                }
                if page.selected.as_deref() == Some(id.as_str()) {
                    page.read_grants(Some(id), cx);
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    /// Whether the host database `id` is reached through is dialled over Google Cloud IAP, as the grants read found.
    pub(super) fn iap(&self, id: &str) -> bool {
        self.grants
            .as_ref()
            .filter(|read| read.id == id)
            .and_then(|read| read.needs.as_ref())
            .is_some_and(|needs| needs.as_ref().is_ok_and(|needs| needs.iap))
    }

    /// The Access grants box of database `id`'s details, when it needs a grant of its own or its host's first hop does.
    pub(super) fn grants_section(&self, id: &str, cx: &mut Context<Self>) -> Option<Div> {
        let read = self.grants.as_ref().filter(|read| read.id == id)?;
        let needs = read.needs.as_ref()?.as_ref().ok()?;
        if needs.own.is_none() && needs.route.is_none() {
            return None;
        }
        let theme = cx.theme();
        let tones = (theme.primary, theme.warning, theme.muted_foreground);
        let mut section = div()
            .flex()
            .flex_col()
            .gap(rems(0.5))
            .p(rems(0.75))
            .border_1()
            .border_color(theme.border)
            .rounded(rems(0.5))
            .child(
                div()
                    .text_size(rems(0.75))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(theme.muted_foreground)
                    .child(tr("Access grants")),
            );
        if let Some(pam) = &needs.own {
            section = section.child(self.line("database-request-grant", "", read.own.as_ref(), pam, false, tones, cx));
        }
        if let Some(route) = &needs.route {
            let led = format!("{}: ", shown(&route.alias));
            section = section.child(self.line("database-request-route-grant", &led, read.route.as_ref(), &route.pam, true, tones, cx));
        }
        Some(section)
    }

    #[allow(clippy::too_many_arguments)]
    fn line(
        &self,
        id: &'static str,
        led: &str,
        read: Option<&Result<PamStatusView, String>>,
        pam: &PamCheck,
        route: bool,
        (held, warning, plain): (Hsla, Hsla, Hsla),
        cx: &mut Context<Self>,
    ) -> Div {
        let line = match read {
            Some(Ok(status)) => Some(database_line(status, pam, now_ms())),
            _ => None,
        };
        let text = match (&line, read) {
            (Some(line), _) => line.text.clone(),
            (None, Some(Err(error))) => shown(error),
            (None, _) => tr("Checking the grant…").into(),
        };
        let color = match line.as_ref().map(|line| line.tone) {
            Some(Tone::Held) => held,
            Some(Tone::Warning) => warning,
            _ => plain,
        };
        let request = line.as_ref().is_some_and(|line| line.request);
        let note = line.as_ref().and_then(|line| line.note);
        div()
            .child(
                div()
                    .mt(rems(0.25))
                    .flex()
                    .items_center()
                    .gap(rems(0.25))
                    .min_w_0()
                    .text_size(rems(0.75))
                    .text_color(color)
                    .child(ui::icon("lock-keyhole").size(rems(0.75)).flex_none())
                    .child(div().min_w_0().truncate().child(format!("{led}{text}")))
                    .when(request, |line| {
                        line.child(
                            div().ml(rems(0.25)).flex_none().child(
                                gpui_component::button::Button::new(id)
                                    .xsmall()
                                    .outline()
                                    .label(tr("Request grant"))
                                    .disabled(self.busy)
                                    .on_click(cx.listener(move |page, _, _, cx| page.request_grant(route, cx))),
                            ),
                        )
                    }),
            )
            .children(note.map(|note| ui::hint(note, cx).mt(rems(0.125))))
    }
}

/// The grant states the interface preview shows, never asking Google.
#[cfg(debug_assertions)]
impl DatabasesPage {
    fn preview_grants(&self, id: &str) -> Option<GrantRead> {
        use lunport_service::desktop_core::sql::grants::RouteGrant;
        const ORDERS: &str = "00000000000000d1";
        const WAREHOUSE: &str = "00000000000000d3";
        const WEB_1: &str = "00000000000000a1";
        if !self.preview.grants {
            return None;
        }
        let pam = |entitlement: &str| PamCheck {
            entitlements: vec![entitlement.into()],
            location: "global".into(),
            duration_secs: 1800,
            justification: None,
        };
        let status = |entitlement: Option<&str>, state: &str, until: Option<u64>| PamStatusView {
            entitlement: entitlement.map(str::to_owned),
            state: state.into(),
            active_until_ms: until,
            message: None,
        };
        let read = |needs: DatabaseGrants, own, route| GrantRead {
            id: id.to_owned(),
            needs: Some(Ok(needs)),
            own,
            route,
        };
        match id {
            // A Cloud SQL database that holds no grant yet.
            ORDERS => Some(read(
                DatabaseGrants { own: Some(pam("read-orders")), route: None, iap: false },
                Some(Ok(status(None, "none", None))),
                None,
            )),
            // A server reached through an IAP host whose grant ends in a few minutes.
            WAREHOUSE => Some(read(
                DatabaseGrants {
                    own: None,
                    route: Some(RouteGrant { host_id: WEB_1.into(), alias: "web-1".into(), pam: pam("ssh-web") }),
                    iap: true,
                },
                None,
                Some(Ok(status(Some("ssh-web"), "active", Some(now_ms() + 4 * 60_000)))),
            )),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pam() -> PamCheck {
        PamCheck {
            entitlements: vec!["read-orders".into(), "write-orders".into()],
            location: "global".into(),
            duration_secs: 1800,
            justification: None,
        }
    }

    fn status(entitlement: Option<&str>, state: &str, until: Option<u64>, message: Option<&str>) -> PamStatusView {
        PamStatusView {
            entitlement: entitlement.map(str::to_owned),
            state: state.into(),
            active_until_ms: until,
            message: message.map(str::to_owned),
        }
    }

    #[test]
    fn a_grant_line_says_what_the_web_interface_says_for_each_state() {
        let now = 1_000_000_000;
        let missing = database_line(&status(None, "none", None, None), &pam(), now);
        assert_eq!(
            missing,
            Line { text: "Needs a grant: read-orders, write-orders".into(), tone: Tone::Warning, request: true, note: None }
        );
        let waiting = database_line(&status(Some("read-orders"), "approval_awaited", None, None), &pam(), now);
        assert_eq!(waiting.text, "read-orders · Awaiting approval");
        assert_eq!((waiting.tone, waiting.request), (Tone::Plain, false));
        let failed = database_line(&status(None, "error", None, Some("Permission denied.")), &pam(), now);
        assert_eq!((failed.text.as_str(), failed.tone, failed.request), ("Permission denied.", Tone::Plain, false));
        let activating = database_line(&status(Some("read-orders"), "activating", None, None), &pam(), now);
        assert_eq!((activating.text.as_str(), activating.tone), ("read-orders · Activating…", Tone::Held));
        let held = database_line(&status(Some("read-orders"), "active", Some(now + 30 * 60_000), None), &pam(), now);
        assert!(held.text.starts_with("read-orders · Active until "), "{}", held.text);
        assert_eq!((held.tone, held.request), (Tone::Held, false));
        let ending = database_line(&status(Some("read-orders"), "active", Some(now + 4 * 60_000 + 1), None), &pam(), now);
        assert_eq!(
            ending,
            Line {
                text: "Grant ends in 5 min".into(),
                tone: Tone::Warning,
                request: false,
                note: Some("You can request a new grant when this one ends.")
            }
        );
        let ended = database_line(&status(Some("read-orders"), "active", Some(now), None), &pam(), now);
        assert_eq!(
            (ended.text.as_str(), ended.tone, ended.request),
            ("Needs a grant: read-orders, write-orders", Tone::Warning, true)
        );
    }
}
