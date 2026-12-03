//! The page's states for the preview, with synthetic accounts, routes, scopes and grants built in memory. The preview reaches
//! neither gcloud nor Google.
use super::*;

/// Whether the program runs as the preview.
pub(super) fn previewing() -> bool {
    std::env::args_os().nth(1).is_some_and(|flag| flag == "--preview")
}

const FRANK: &str = "frank@example.com";
const OPS: &str = "ops@example.com";

fn gcloud(found: bool) -> CloudAccounts {
    let account = |account: &str, state: &str| GcloudAccountView {
        account: account.into(),
        state: state.into(),
        message: None,
    };
    CloudAccounts {
        cli: found.then(|| "/opt/homebrew/bin/gcloud".into()),
        accounts: GcloudAccountsView {
            config_found: found,
            active: found.then(|| FRANK.into()),
            accounts: if found {
                vec![account(OPS, "expired"), account(FRANK, "signed_in")]
            } else {
                Vec::new()
            },
        },
    }
}

/// The preview's library, with a route on each host when `routes`: the first synced, the second kept on this computer.
fn library(core: &DesktopCore, routes: bool) -> Option<CloudLibrary> {
    let mut library = core.cloud_library().ok()?;
    // A library that uses central sync, so that the route kept on this computer says so.
    library.central = true;
    if routes {
        for (index, host) in library.hosts.iter_mut().take(2).enumerate() {
            let first = index == 0;
            host.route = Some(HostTransport {
                host_id: host.host.id.clone(),
                kind: TransportKind::GcpIap {
                    project: if first { "acme-prod-123456" } else { "acme-dev-654321" }.into(),
                    zone: "asia-east1-b".into(),
                    instance: host.host.draft.alias.clone(),
                    interface: "nic0".into(),
                    account: first.then(|| FRANK.into()),
                    os_login: first,
                    pam: first.then(|| PamCheck {
                        entitlements: vec!["prod-operate".into()],
                        location: "global".into(),
                        duration_secs: 1800,
                        justification: None,
                    }),
                },
            });
            host.route_storage = Some(if first {
                "Synced with library"
            } else {
                "On this computer · library is full"
            });
        }
    }
    library.scopes = vec![PamScope {
        id: "00000000000000c1".into(),
        parent: "projects/acme-dev-654321".into(),
        location: "global".into(),
        account: Some(OPS.into()),
    }];
    Some(library)
}

fn overview(library: Option<&CloudLibrary>) -> PamOverview {
    let first = library
        .and_then(|library| library.hosts.first())
        .map(|host| vec![host.host.id.clone()])
        .unwrap_or_default();
    let role = |role: &str| PamRoleView {
        role: role.into(),
        resource: "projects/acme-prod-123456".into(),
    };
    let entitlement = |name: &str, state: &str| PamEntitlementView {
        account: Some(FRANK.into()),
        name: format!("projects/acme-prod-123456/locations/global/entitlements/{name}"),
        parent: "projects/acme-prod-123456".into(),
        location: "global".into(),
        entitlement: name.into(),
        max_duration_secs: Some(3600),
        needs_approval: false,
        roles: vec![role("roles/compute.osAdminLogin")],
        state: state.into(),
        active_until_ms: None,
        message: None,
        host_ids: first.clone(),
        memory: None,
        default_duration_secs: 1800,
    };
    let mut operate = entitlement("prod-operate", "active");
    operate.active_until_ms = Some(words::now_ms() + 40 * 60_000);
    let mut admin = entitlement("prod-admin", "none");
    admin.needs_approval = true;
    admin.max_duration_secs = Some(7200);
    admin.roles.push(role("roles/iap.tunnelResourceAccessor"));
    let mut debug = entitlement("dev-debug", "error");
    debug.account = Some(OPS.into());
    debug.name = "projects/acme-dev-654321/locations/global/entitlements/dev-debug".into();
    debug.parent = "projects/acme-dev-654321".into();
    debug.roles.clear();
    debug.host_ids.clear();
    debug.message = Some("Google refused to read this grant: the account lacks permission on the entitlement.".into());
    PamOverview {
        scopes: vec![
            PamScopeView {
                id: None,
                parent: "projects/acme-prod-123456".into(),
                location: "global".into(),
                account: Some(FRANK.into()),
                from_routes: true,
                host_ids: first.clone(),
                message: None,
            },
            PamScopeView {
                id: Some("00000000000000c1".into()),
                parent: "projects/acme-dev-654321".into(),
                location: "global".into(),
                account: Some(OPS.into()),
                from_routes: false,
                host_ids: Vec::new(),
                message: None,
            },
        ],
        entitlements: vec![operate, admin, debug],
    }
}

/// A call that never ends, for the states that wait.
fn waiting(cancellable: bool, url: Option<&str>) -> Pending {
    Pending {
        cancel: Arc::new(AtomicBool::new(false)),
        cancellable,
        url: Arc::new(Mutex::new(url.map(str::to_owned))),
    }
}

/// Reads a tab of the preview's page again: the synthetic data of that tab.
pub(super) fn load(doc: &mut CloudDocument, page: Page, cx: &mut Context<CloudDocument>) {
    doc.library = library(&doc.core, true);
    match page {
        Page::Accounts => doc.accounts = Some(gcloud(true)),
        Page::Pam => doc.overview = Some(overview(doc.library.as_ref())),
        Page::Hosts => {}
    }
    cx.notify();
}

/// Puts the page in the state `state` names: `cloud`, then `-` and the state.
pub(super) fn show(doc: &mut CloudDocument, state: &str, w: &mut Window, cx: &mut Context<CloudDocument>) {
    let state = state.strip_prefix("cloud").unwrap_or(state).trim_start_matches('-');
    doc.form = None;
    doc._watch.clear();
    doc.pending = None;
    doc.running = None;
    doc.error = None;
    doc.page = match state {
        name if name.starts_with("access") || matches!(name, "roles" | "scope" | "grant" | "grant-requested") => Page::Pam,
        name if name.starts_with("hosts") || name.starts_with("route") || name == "new-iap" => Page::Hosts,
        _ => Page::Accounts,
    };
    doc.accounts = Some(gcloud(true));
    doc.library = library(&doc.core, state != "hosts-empty");
    doc.overview = Some(overview(doc.library.as_ref()));
    match state {
        "no-gcloud" => doc.accounts = Some(gcloud(false)),
        "loading" => {
            doc.accounts = None;
            doc.pending = Some(waiting(false, None));
        }
        "error" => {
            doc.accounts = None;
            doc.error = Some("gcloud's accounts could not be read: its configuration folder is not readable.".into());
        }
        "signing-in" => {
            doc.running = Some(Running {
                action: AccountAction::SignIn { account: OPS.into() },
                ended: None,
            });
            doc.pending = Some(waiting(true, Some("https://accounts.google.com/o/oauth2/auth")));
        }
        "signed-in" => {
            doc.running = Some(Running {
                action: AccountAction::SignIn { account: OPS.into() },
                ended: Some(Ok(format!("Signed in as {OPS}."))),
            });
        }
        "access-empty" => {
            doc.overview = Some(PamOverview {
                scopes: Vec::new(),
                entitlements: Vec::new(),
            })
        }
        "access-loading" => {
            doc.overview = None;
            doc.pending = Some(waiting(false, None));
        }
        "access-error" => {
            doc.overview = None;
            doc.error = Some("Google Cloud could not be reached. Check the network and try again.".into());
        }
        "roles" => {
            if let Some(overview) = &doc.overview {
                doc.roles = overview.entitlements.iter().map(words::entitlement_key).collect();
            }
        }
        "scope" => {
            let form = Form::scope(doc.accounts.as_ref().map(|a| &a.accounts), w, cx);
            doc.open_form(form, w, cx);
        }
        "grant" | "grant-requested" => {
            let Some(row) = doc.overview.as_ref().and_then(|o| o.entitlements.get(1)).cloned() else {
                return;
            };
            let mut form = Form::grant(row, w, cx);
            if state == "grant-requested" {
                if let Form::Grant { reason, answer, .. } = &mut form {
                    reason.update(cx, |input, cx| input.set_value("Rotate the deploy key on web-1", w, cx));
                    *answer = Some(PamStatusView {
                        entitlement: Some("prod-admin".into()),
                        state: "approval_awaited".into(),
                        active_until_ms: None,
                        message: None,
                    });
                }
            }
            doc.open_form(form, w, cx);
        }
        "hosts-empty" => doc.library = library(&doc.core, false),
        "route" | "route-end" => {
            let host = doc.library.as_ref().and_then(|library| library.hosts.first()).cloned();
            doc.entry_host = host.as_ref().map(|host| host.host.id.clone());
            doc.open_route(host, w, cx);
            if let Some(Form::Route(form)) = &mut doc.form {
                form.options = true;
                form.suggestions = Some(vec!["prod-operate".into(), "prod-deploy".into()]);
                form.os_note = Some("OS Login username: frank_example_com.".into());
                form.checked = Some("IAP reachable (182 ms).".into());
            }
            if state == "route-end" {
                doc.scroll.scroll_to_bottom();
            }
        }
        "new-iap" => doc.open_route(None, w, cx),
        _ => {}
    }
    cx.notify();
}
