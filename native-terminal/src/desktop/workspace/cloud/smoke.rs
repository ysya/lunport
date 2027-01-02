//! Render the accounts, the IAP hosts list and the grant form with synthetic inputs and an isolated library.
use super::*;
use gpui::Focusable;
pub(in super::super) fn smoke(w: &mut Window, cx: &mut App) {
    let (core, dir) = lunport_service::desktop_core::sync_ui::isolated_sync_smoke().unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let doc = cx.new(|cx| CloudDocument::new(core.clone(), runtime.handle().clone(), w, cx));
    doc.update(cx, |v, _| {
        // The same account under two profiles, and a profile this computer has no folder for.
        let held = |name: Option<&str>, folder: ProfileFolder| ProfileAccounts {
            accounts: matches!(folder, ProfileFolder::Ready(_)).then(|| {
                Ok(GcloudAccountsView {
                    config_found: true,
                    active: Some("frank@example.com".into()),
                    accounts: vec![GcloudAccountView {
                        account: "frank@example.com".into(),
                        state: "signed_in".into(),
                        message: None,
                    }],
                })
            }),
            profile: CloudProfile { name: name.map(str::to_owned), folder, uses: 1 },
        };
        v.accounts = Some(CloudSignIns {
            cli: Some(InstalledGcloud { path: "gcloud".into(), starts: Ok(None) }),
            profiles: vec![
                held(None, ProfileFolder::Ready("/home/frank/.config/gcloud".into())),
                held(Some("acme"), ProfileFolder::Ready("/home/frank/acme/gcloud".into())),
                held(Some("partner"), ProfileFolder::NotSetUp),
            ],
        });
        v.library = Some(core.cloud_library().unwrap());
    });
    w.replace_root(cx, |w, cx| gpui_component::Root::new(doc.clone(), w, cx));
    w.on_next_frame(move|w,cx|{
        doc.update(cx,|v,cx|{assert_eq!(v.accounts.as_ref().unwrap().profiles.len(),3);v.page=Page::Hosts;cx.notify();});
        w.on_next_frame(move|w,cx|{
            doc.update(cx, |v, cx| {
                v.page = Page::Pam;
                let form = Form::scope(w, cx);
                let Form::Scope { kind, .. } = &form else { unreachable!() };
                w.focus(&kind.focus_handle(cx));
                v.form = Some(form);
                cx.notify();
            });
            w.on_next_frame(move |w, cx| {
                let closed = w.focused(cx).unwrap();
                w.dispatch_keystroke(gpui::Keystroke::parse("enter").unwrap(), cx);
                w.on_next_frame(move |w, cx| {
                    let Some(Form::Scope { kind, .. }) = &doc.read(cx).form else { unreachable!() };
                    assert_ne!(kind.focus_handle(cx), closed);
                    assert!(kind.focus_handle(cx).contains_focused(w, cx));
                    doc.update(cx,|v,cx|{
                        v.form=Some(Form::grant(PamEntitlementView{profile:None,account:Some("frank@example.com".into()),name:"projects/acme-dev-654321/locations/global/entitlements/maintenance".into(),parent:"projects/acme-dev-654321".into(),location:"global".into(),entitlement:"maintenance".into(),max_duration_secs:Some(1800),needs_approval:true,roles:vec![],state:"none".into(),active_until_ms:None,message:None,host_ids:vec![],memory:None,default_duration_secs:600},w,cx));
                        cx.notify();
                    });
                    w.on_next_frame(move|w,cx|{
                        let Some(Form::Grant{duration,..})=&doc.read(cx).form else{panic!("expected grant review")};
                        assert_eq!(form::minutes(duration,cx).unwrap(),600);
                        println!("Rendered native Google accounts, the IAP hosts list and the human PAM grant form with synthetic data.");
                        crate::workspace::sync::smoke(w,cx);drop((dir,runtime));
                    });
                });
            });
        });
    });
}
