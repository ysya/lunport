//! User-facing account commands. Browser authorization and all token exchange remain native.
use super::{
    browser_account,
    controller::{self, Status},
};
use crate::{error::AppError, state::AppState, sync::engine};
use tauri::{AppHandle, Manager};
use tauri_plugin_opener::OpenerExt;

#[tauri::command]
pub async fn central_automatic_status(
    app: AppHandle,
) -> Result<super::automatic::Progress, AppError> {
    tauri::async_runtime::spawn_blocking(move || engine::with_env(&app, super::automatic::status)?)
        .await
        .map_err(engine::join_error)?
}
#[tauri::command]
pub async fn central_automatic_start(
    app: AppHandle,
) -> Result<super::automatic::Progress, AppError> {
    tauri::async_runtime::spawn_blocking(move || engine::with_env(&app, super::automatic::start)?)
        .await
        .map_err(engine::join_error)?
}
#[tauri::command]
pub async fn central_automatic_step(
    app: AppHandle,
) -> Result<super::automatic::Progress, AppError> {
    tauri::async_runtime::spawn_blocking(move || engine::with_env(&app, super::automatic::step)?)
        .await
        .map_err(engine::join_error)?
}
#[tauri::command]
pub async fn central_unlock_password(
    app: AppHandle,
    password: String,
) -> Result<super::automatic::Progress, AppError> {
    let password = zeroize::Zeroizing::new(password);
    tauri::async_runtime::spawn_blocking(move || {
        engine::with_env(&app, |env| super::automatic::password(env, &password))?
    })
    .await
    .map_err(engine::join_error)?
}
#[tauri::command]
pub async fn central_server_capabilities(
    service: String,
) -> Result<browser_account::Capabilities, AppError> {
    tauri::async_runtime::spawn_blocking(move || browser_account::capabilities(&service))
        .await
        .map_err(engine::join_error)?
}
#[tauri::command]
pub async fn central_status(app: AppHandle) -> Result<Status, AppError> {
    tauri::async_runtime::spawn_blocking(move || engine::with_env(&app, controller::status)?)
        .await
        .map_err(engine::join_error)?
}
/// The selected path is process-pinned. Restart, rather than replacing a live runtime,
/// so an in-flight save can never cross into the new server's workspace.
#[tauri::command]
pub async fn central_change_server(app: AppHandle, service: String) -> Result<(), AppError> {
    controller::require_enabled()?;
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        let _lifecycle = state.sync.lifecycle.lock().unwrap();
        if !engine::engine_active() {
            return Err(AppError::Other("This workspace is read-only. Close other Lunport instances before changing servers.".into()));
        }
        super::server_change::select(service.trim())?;
        app.restart();
    })
    .await
    .map_err(engine::join_error)?
}
#[tauri::command]
pub async fn central_sign_in(
    app: AppHandle,
    service: String,
    method: Option<super::authentication::Method>,
) -> Result<Status, AppError> {
    controller::require_enabled()?;
    if super::server_change::service().is_some_and(|selected| selected != service) {
        return Err(AppError::Other(
            "Apply the new server and restart before signing in.".into(),
        ));
    }
    let operation = browser_account::reserve(&app.state::<AppState>().sync)?;
    tauri::async_runtime::spawn_blocking(move || {
        let result = engine::with_env(&app, |env| {
            browser_account::sign_in(env, &service, method, &operation, |url| {
                app.opener().open_url(url, None::<&str>).map_err(|_| {
                    AppError::Other("Could not open the system browser for sign-in.".into())
                })
            })
        });
        // Environment creation can fail before the browser worker gets its reservation.
        if result.is_err() {
            browser_account::cancel(&app.state::<AppState>().sync, Some(&operation));
        }
        result?
    })
    .await
    .map_err(engine::join_error)?
}
#[tauri::command]
pub fn central_cancel_sign_in(app: AppHandle) -> Result<(), AppError> {
    controller::require_enabled()?;
    if browser_account::cancel(&app.state::<AppState>().sync, None) {
        tauri::async_runtime::spawn_blocking(move || {
            let _ = engine::with_env(&app, |env| env.events.status());
        });
    }
    Ok(())
}
#[tauri::command]
pub async fn central_refresh(app: AppHandle) -> Result<Status, AppError> {
    tauri::async_runtime::spawn_blocking(move || {
        engine::with_env(&app, |env| {
            controller::refresh(env)?;
            super::joining::initialize(env)?;
            super::round::sync_once(env)?;
            controller::status(env)
        })?
    })
    .await
    .map_err(engine::join_error)?
}
#[tauri::command]
pub async fn central_sign_out(app: AppHandle) -> Result<Status, AppError> {
    tauri::async_runtime::spawn_blocking(move || engine::with_env(&app, controller::sign_out)?)
        .await
        .map_err(engine::join_error)?
}

#[tauri::command]
pub async fn central_devices(app: AppHandle) -> Result<super::devices::Registry, AppError> {
    tauri::async_runtime::spawn_blocking(move || engine::with_env(&app, super::devices::registry)?)
        .await
        .map_err(engine::join_error)?
}

#[tauri::command]
pub async fn central_revoke_device(
    app: AppHandle,
    device: String,
    membership_head: String,
    authorization_epoch: String,
    fingerprint: String,
) -> Result<super::devices::RevokeResult, AppError> {
    tauri::async_runtime::spawn_blocking(move || {
        engine::with_env(&app, |env| {
            super::devices::revoke(
                env,
                &device,
                &membership_head,
                &authorization_epoch,
                &fingerprint,
            )
        })?
    })
    .await
    .map_err(engine::join_error)?
}

#[tauri::command]
pub async fn central_account_access(
    app: AppHandle,
) -> Result<super::account_access::Registry, AppError> {
    tauri::async_runtime::spawn_blocking(move || {
        engine::with_env(&app, super::account_access::registry)?
    })
    .await
    .map_err(engine::join_error)?
}

#[tauri::command]
pub async fn central_revoke_account_device(
    app: AppHandle,
    selection: super::account_access::Selection,
) -> Result<super::devices::RevokeResult, AppError> {
    controller::require_enabled()?;
    let prepared = {
        let app = app.clone();
        let _ = engine::with_env(&app, |env| env.events.status());
        tauri::async_runtime::spawn_blocking(move || {
            engine::with_env(&app, |env| {
                super::account_access::prepare_revoke(env, selection)
            })?
        })
        .await
        .map_err(engine::join_error)??
    };
    let operation = browser_account::reserve(&app.state::<AppState>().sync)?;
    tauri::async_runtime::spawn_blocking(move || {
        let result = engine::with_env(&app, |env| {
            browser_account::revoke(env, prepared, &operation, |url| {
                app.opener().open_url(url, None::<&str>).map_err(|_| {
                    AppError::Other(
                        "Could not open the system browser for account authentication.".into(),
                    )
                })
            })
        });
        // Environment creation can fail before the browser worker gets its reservation.
        if result.is_err() {
            browser_account::cancel(&app.state::<AppState>().sync, Some(&operation));
        }
        result?
    })
    .await
    .map_err(engine::join_error)?
}

// UI commands accept exact native invocation fences; convenience flow methods are not IPC APIs.

#[tauri::command]
pub async fn central_migration_status(
    app: AppHandle,
    expected: super::migration_flow::Scope,
) -> Result<super::migration_flow::Progress, AppError> {
    tauri::async_runtime::spawn_blocking(move || {
        engine::with_env(&app, |env| super::migration_flow::status(env, &expected))?
    })
    .await
    .map_err(engine::join_error)?
}
#[tauri::command]
pub async fn central_migration_prepare(
    app: AppHandle,
    expected: super::migration_flow::Scope,
) -> Result<super::migration_flow::Preparation, AppError> {
    tauri::async_runtime::spawn_blocking(move || {
        engine::with_env(&app, |env| super::migration_flow::prepare(env, &expected))?
    })
    .await
    .map_err(engine::join_error)?
}
#[tauri::command]
pub async fn central_migration_confirm(
    app: AppHandle,
    expected: super::migration_flow::Scope,
    ticket: String,
) -> Result<super::migration_flow::Progress, AppError> {
    tauri::async_runtime::spawn_blocking(move || {
        engine::with_env(&app, |env| {
            super::migration_flow::confirm(env, &expected, &ticket)
        })?
    })
    .await
    .map_err(engine::join_error)?
}
#[tauri::command]
pub async fn central_migration_continue(
    app: AppHandle,
    expected: super::migration_flow::Scope,
) -> Result<super::migration_flow::Progress, AppError> {
    tauri::async_runtime::spawn_blocking(move || {
        engine::with_env(&app, |env| super::migration_flow::advance(env, &expected))?
    })
    .await
    .map_err(engine::join_error)?
}
