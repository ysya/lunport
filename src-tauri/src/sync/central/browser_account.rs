//! The two desktop frontends share browser authorization, cancellation and account binding.
use super::{
    account_access, api::Api, authentication::Method, browser::BrowserLogin, controller, crypto,
    devices, joining, oidc::BoundedHttp, server_change,
};
use crate::{
    error::AppError,
    sync::{env::SyncEnv, record_runtime, runtime::SyncRuntime},
};

#[derive(serde::Serialize)]
pub struct Capabilities {
    pub passkey: bool,
    pub oidc: bool,
}

pub(crate) fn capabilities(service: &str) -> Result<Capabilities, AppError> {
    controller::require_enabled()?;
    let info = Api::new(service)?.info()?;
    // Untrusted discovery only enables a method after its advertised configuration validates.
    let supports = |method| info.login_for_method(service, None, Some(method)).is_ok();
    Ok(Capabilities {
        passkey: info.passkey.is_some() && supports(Method::Passkey),
        oidc: info.oidc.is_some() && supports(Method::Oidc),
    })
}

pub(crate) fn reserve(runtime: &SyncRuntime) -> Result<String, AppError> {
    controller::require_enabled()?;
    let operation = crypto::random_id(16)?;
    let mut pending = runtime.central_login.lock().unwrap();
    if pending.is_some() {
        return Err(AppError::Other(
            "A sign-in is already in progress. Finish or cancel it first.".into(),
        ));
    }
    *pending = Some((operation.clone(), None));
    Ok(operation)
}

pub(crate) fn cancel(runtime: &SyncRuntime, operation: Option<&str>) -> bool {
    let mut pending = runtime.central_login.lock().unwrap();
    if pending
        .as_ref()
        .is_none_or(|(id, _)| operation.is_some_and(|expected| expected != id))
    {
        return false;
    }
    if let Some((_, Some(cancel))) = pending.take() {
        cancel.cancel();
    }
    true
}

fn open_login(
    env: &SyncEnv,
    operation: &str,
    login: &BrowserLogin,
    url: String,
    open: impl FnOnce(String) -> Result<(), AppError>,
) -> Result<(), AppError> {
    let mut pending = env.runtime.central_login.lock().unwrap();
    let (_, callback) = pending
        .as_mut()
        .filter(|(id, _)| id == operation)
        .ok_or_else(|| AppError::Other("Sign-in was cancelled.".into()))?;
    *callback = Some(login.cancellation());
    drop(pending);
    open(url)
}

pub(crate) fn sign_in(
    env: &SyncEnv,
    service: &str,
    method: Option<Method>,
    operation: &str,
    open: impl FnOnce(String) -> Result<(), AppError>,
) -> Result<controller::Status, AppError> {
    env.events.status();
    let result = (|| {
        if server_change::service_for(&env.state_path).is_some_and(|selected| selected != service) {
            return Err(AppError::Other(
                "Apply the new server and restart before signing in.".into(),
            ));
        }
        let info = Api::new(service)?.info()?;
        let state = record_runtime::snapshot(env)?.0;
        let owner = state.local.central.as_ref();
        let config = info.login_for_method(service, owner.map(|w| &w.control.profile), method)?;
        controller::checked_config(env, service, &config)?;
        let expected = owner.map(|w| w.control.profile.locator.clone());
        let http = BoundedHttp::new()?;
        let (login, url) = BrowserLogin::begin_for(config.clone(), expected, &http)?;
        open_login(env, operation, &login, url, open)?;
        let tokens = login.finish(&http)?;
        controller::establish(env, service, config, tokens, Some(operation))
    })();
    if cancel(env.runtime, Some(operation)) {
        if let Err(error) = &result {
            env.runtime.core.lock().unwrap().central_user_action = Some(error.to_string());
        }
        env.events.status();
    }
    result?;
    joining::initialize(env)?;
    controller::status(env)
}

pub(crate) fn revoke(
    env: &SyncEnv,
    prepared: account_access::Prepared,
    operation: &str,
    open: impl FnOnce(String) -> Result<(), AppError>,
) -> Result<devices::RevokeResult, AppError> {
    let result = (|| {
        let http = BoundedHttp::new()?;
        let (login, url) = BrowserLogin::begin_fresh_for(
            prepared.profile.login.clone(),
            &prepared.profile.locator,
            &http,
        )?;
        open_login(env, operation, &login, url, open)?;
        let fresh = login.finish_fresh(&http)?;
        account_access::complete_revoke(env, prepared, fresh, operation)
    })();
    cancel(env.runtime, Some(operation));
    env.events.status();
    result
}
