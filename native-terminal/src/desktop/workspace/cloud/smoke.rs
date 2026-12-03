//! Render account, route and grant forms with synthetic inputs and an isolated library.
use super::*;
pub(in super::super) fn smoke(w: &mut Window, cx: &mut App) {
    let (core, dir) = lunport_service::desktop_core::sync_ui::isolated_sync_smoke().unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let doc = cx.new(|cx| CloudDocument::new(core.clone(), runtime.handle().clone(), w, cx));
    doc.update(cx, |v, _| {
        v.accounts = Some(CloudAccounts {
            cli: Some("gcloud".into()),
            accounts: GcloudAccountsView {
                config_found: true,
                active: Some("frank@example.com".into()),
                accounts: vec![GcloudAccountView {
                    account: "frank@example.com".into(),
                    state: "signed_in".into(),
                    message: None,
                }],
            },
        });
        v.library = Some(core.cloud_library().unwrap());
    });
    w.replace_root(cx, |w, cx| gpui_component::Root::new(doc.clone(), w, cx));
    w.on_next_frame(move|w,cx|{
        doc.update(cx,|v,cx|{assert_eq!(v.accounts.as_ref().unwrap().accounts.accounts.len(),1);v.page=Page::Hosts;v.form=Some(Form::Route(RouteForm::new(None,w,cx)));cx.notify();});
        w.on_next_frame(move|w,cx|{
            doc.update(cx,|v,cx|{
                let Some(Form::Route(f))=&v.form else{panic!("expected IAP fields")};
                let (_,kind)=f.read(cx).unwrap();
                assert!(matches!(kind,TransportKind::GcpIap{interface,account:None,pam:None,..} if interface=="nic0"));
                v.page=Page::Pam;
                v.form=Some(Form::grant(PamEntitlementView{account:Some("frank@example.com".into()),name:"projects/acme-dev-654321/locations/global/entitlements/maintenance".into(),parent:"projects/acme-dev-654321".into(),location:"global".into(),entitlement:"maintenance".into(),max_duration_secs:Some(1800),needs_approval:true,roles:vec![],state:"none".into(),active_until_ms:None,message:None,host_ids:vec![],memory:None,default_duration_secs:600},w,cx));
                cx.notify();
            });
            w.on_next_frame(move|w,cx|{
                let Some(Form::Grant{duration,..})=&doc.read(cx).form else{panic!("expected grant review")};
                assert_eq!(form::minutes(duration,cx).unwrap(),600);
                println!("Rendered native Google accounts, IAP route fields and the human PAM grant form with synthetic data.");
                crate::workspace::sync::smoke(w,cx);drop((dir,runtime));
            });
        });
    });
}
