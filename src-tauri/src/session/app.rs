//! The broker in the app: built in `setup` from the app's state, the same way on every platform, and listening on
//! `<app data>/ipc/sock` on macOS and Linux and on the user's named pipe on Windows (`session::pipe_name`), its lock in `<app data>/ipc`
//! either way. Its sessions keep the app running when the window is closed, quitting the app ends them, and a second launch with the host
//! flag (a client that found nobody listening) starts the listener again if it is down. A restart of the app (an update) ends every
//! session; the clients say so and exit.

use std::sync::Arc;

use zeroize::Zeroizing;

use super::auth::{KeyStore, VaultKey};
use super::broker::{Broker, QUIT_WAIT};
use super::hostkey_window::{WindowConfirmer, HOSTKEY_TIMEOUT};
use crate::error::AppError;
use crate::sync::env::{Keychain, OsKeychain};

/// Whether the broker listens.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum BrokerStatus {
    #[default]
    NotStarted,
    Running,
    /// Another Lunport holds the broker's lock (a debug build next to the installed app).
    OtherInstance,
    Failed(String),
}

/// The vault key `key_id` as the sync state lists it: a key "Only in Lunport", named as the agent names it (the slot's name, else its

/// The SSH config the window loaded; when it has not loaded one within `wait` (an app started in the background by a client), the one

/// Whether closing the main window hides it instead of quitting: the tray setting, a host started for a client, or open sessions (which
/// quitting would end).
pub fn hides_on_close(close_to_tray: bool, host_keep_alive: bool, sessions: bool) -> bool {
    close_to_tray || host_keep_alive || sessions
}

/// The active library and its interactive credential source, shared by the desktop frontends.
pub(crate) trait RecordContext: Clone + Send + Sync + 'static {
    fn interactive_credentials(&self) -> &dyn Keychain;
    fn read_env<T>(&self, read: impl FnOnce(&crate::sync::env::SyncEnv) -> T) -> Result<T, AppError>;
}


pub(crate) struct AppKeyStore<C> {
    pub(crate) app: C,
}

impl<C: RecordContext> KeyStore for AppKeyStore<C> {
    fn key(&self, key_id: &str) -> Option<VaultKey> {
        self.app.read_env(|env| {
            let core = env.runtime.core.lock().unwrap();
            let key = crate::sync::record_repository::resolve_key(core.records.as_ref()?, key_id).ok()?;
            if core.format != crate::sync::record_runtime::RuntimeFormat::Records || key.status != crate::sync::record_repository::KeyStatus::Available {
                return None;
            }
            let public = key.public?;
            Some(VaultKey { name: public.name, public_key: public.public_key })
        }).ok().flatten()
    }
    fn private_text(&self,key_id:&str)->Result<Option<Zeroizing<String>>,String>{self.read_private(key_id,true)}
    fn private_text_noninteractive(&self,key_id:&str)->Result<Option<Zeroizing<String>>,String>{self.read_private(key_id,false)}

}

impl<C: RecordContext> AppKeyStore<C> {
    fn read_private(&self,key_id:&str,interactive:bool)->Result<Option<Zeroizing<String>>,String>{
        if !interactive && !cfg!(windows) {return Err("needs interaction: this credential source has no verified noninteractive read".into());}
        self.app.read_env(|env|{
            let _lifecycle=env.runtime.lifecycle.lock().unwrap();
            let noninteractive=crate::sync::env::NonInteractiveKeychain(env.keychain);
            let read_keychain:&dyn Keychain=if interactive {self.app.interactive_credentials()}else{&noninteractive};
            let format=env.runtime.core.lock().unwrap().format;
            match format {
                crate::sync::record_runtime::RuntimeFormat::Records=>{
                    drop(_lifecycle);
                    let _vault=env.runtime.vault.lock().unwrap();
                    let(s,_)=crate::sync::record_runtime::snapshot(env).map_err(|e|e.to_string())?;
                    let key=crate::sync::record_repository::resolve_key(&s,key_id).map_err(|e|e.to_string())?;
                    let Some(vault_id)=&key.vault_id else{return Ok(None);};
                    let vault=crate::vault::store::read_vault(&crate::vault::store::vault_path(&env.state_path),read_keychain).map_err(|_|"The vault is unavailable; its original file was retained.".to_string())?;
                    let Some(entry)=vault.get(vault_id).map_err(|_|"The saved key cannot be read.".to_string())? else{return Ok(None);};
                    super::record_material::verify(&key,&entry).map_err(str::to_owned)?;
                    Ok(Some(Zeroizing::new(entry.private_key.clone())))
                }
                _=>Err("The workspace is blocked.".into()),
            }
        }).map_err(|e|e.to_string()).and_then(|r|r)
        }
}

pub(crate) fn record_directory<C: RecordContext>(app:&C, gcp:Arc<dyn crate::gcp::rest::GcpClient>)->super::record_directory::RecordDirectory{
    let(for_state,for_material,for_pin)=(app.clone(),app.clone(),app.clone());
    let sources=super::record_directory::RecordSources{
        snapshot:Box::new(move||for_state.read_env(|env|crate::sync::record_runtime::snapshot(env).map(|(s,_)|s)).map_err(|e|super::directory::DirectoryError::Failed(e.to_string()))?.map_err(|e|super::directory::DirectoryError::Failed(e.to_string()))),
        material:Box::new(move|key|for_material.read_env(|env|{
            let Some(id)=&key.vault_id else{return Ok(false);};let _vault=env.runtime.vault.lock().unwrap();
            let vault=crate::vault::store::read_vault(&crate::vault::store::vault_path(&env.state_path),for_material.interactive_credentials()).map_err(|_|super::directory::DirectoryError::Failed("The vault is unavailable; its original file was retained.".into()))?;
            let entry=vault.get(id).map_err(|_|super::directory::DirectoryError::Failed("The saved key cannot be read.".into()))?;
            super::record_material::available(key,entry.as_ref()).map_err(|message|super::directory::DirectoryError::Unsupported(message.into()))
        }).map_err(|e|super::directory::DirectoryError::Failed(e.to_string()))?),
        username:Box::new(||super::os_identity::current_username().map_err(|_|super::directory::DirectoryError::Failed("Cannot read this device's operating system username.".into()))),
        pin:Box::new(move|id,endpoint,previous,candidate|for_pin.read_env(|env|{
            let now=env.now();
            let(s,_)=crate::sync::record_runtime::snapshot(env)?;
            crate::sync::record_repository::get_host(&s,id.as_str()).map_err(|e|AppError::Other(e.to_string()))?;
                        crate::sync::record_runtime::mutate_records(env,|s|crate::sync::record_repository::pin_host_key(s,id.as_str(),endpoint,previous,candidate.clone(),now).map_err(|e|AppError::Other(e.to_string())))?;
            env.events.wake_after_edit();Ok::<_,AppError>(())
        }).map_err(|e|super::directory::DirectoryError::Failed(e.to_string()))?.map_err(|e|super::directory::DirectoryError::Failed(e.to_string()))),
    };
    let for_password = app.clone();
    let for_grant = app.clone();
    let app = app.clone();
    // Google Cloud IAP transports: OS Login and PAM through the app's one client.
    super::record_directory::RecordDirectory::new(sources).with_password_reader(Box::new(move |hop,keychain| {
        for_password.read_env(|env| {
            let safe=crate::sync::env::SyncEnv{runtime:env.runtime,ssh_dir:env.ssh_dir.clone(),state_path:env.state_path.clone(),home:env.home.clone(),keychain,events:env.events,clock:env.clock,platform:env.platform};
            crate::sync::central::passwords::read(&safe,hop.id.as_str())
        }).map_err(|_|super::directory::DirectoryError::Failed("The saved password is unavailable.".into()))?
          .map_err(|_|super::directory::DirectoryError::Failed("Unlock your library to use its saved password.".into()))
    })).with_confirmed_pin(Box::new(
        move |hop, previous, key, cancel, guard| {
            // Native host-key trust authorizes this one credential read, without lifting the
            // background gate. Which questions an AI client's call may ask is the MCP
            // confirmer's (`mcp::records::ClientConfirmer`).
            app.read_env(|env| {
                super::record_pin::confirm(env, hop, previous, key, cancel, guard)
            })
            .map_err(|e| super::directory::DirectoryError::Failed(e.to_string()))?
            .map_err(|e| super::directory::DirectoryError::Failed(e.to_string()))
        },
    ))
    .with_gcp(gcp)
    // A grant the person requested from a connection: its justification and duration are remembered for its entitlement (the library's
    // grant memory) and offered next time; what an earlier release remembered for the host goes.
    .with_grant_memory(Box::new(move |host, name, justification, duration_secs| for_grant.read_env(|env| {
        let now = env.now();
        crate::sync::record_runtime::mutate_records(env, |s| Ok(crate::sync::pam_records::remember(s, name, justification, duration_secs, Some(host.as_str()), now).unwrap_or_else(|| s.clone())))?;
        env.events.wake_after_edit();
        Ok::<_, AppError>(())
    }).map_err(|e| super::directory::DirectoryError::Failed(e.to_string()))?.map_err(|e| super::directory::DirectoryError::Failed(e.to_string()))))
}


/// Whether `start` has a listener to start: not when the broker listens already; after a failure, or while another Lunport held the
/// lock, it tries again.
fn needs_start(status: &BrokerStatus) -> bool {
    !matches!(status, BrokerStatus::Running)
}


/// The broker's endpoint: the socket `<dir>/sock` on macOS and Linux.
#[cfg(unix)]
pub(crate) fn listen_on(dir: &std::path::Path, handler: crate::ipc::server::Handler) -> Result<crate::ipc::server::Started, AppError> {
    crate::ipc::server::listen_unix(dir, handler)
}

/// The broker's endpoint: the user's named pipe on Windows, with the lock in `dir` as on the other platforms.
#[cfg(windows)]
pub(crate) fn listen_on(dir: &std::path::Path, handler: crate::ipc::server::Handler) -> Result<crate::ipc::server::Started, AppError> {
    crate::ipc::pipe_windows::listen(dir, &super::pipe_name()?, &crate::identity::thread_name("session"), handler)
}



#[cfg(test)]
mod tests {
    use super::*;

    /// A start is a no-op for a broker that listens already; every other status is worth another try.
    #[test]
    fn only_a_broker_that_does_not_listen_is_started() {
        assert!(!needs_start(&BrokerStatus::Running));
        for status in [BrokerStatus::NotStarted, BrokerStatus::OtherInstance, BrokerStatus::Failed("the socket path is too long".into())] {
            assert!(needs_start(&status), "{status:?}");
        }
    }

    #[test]
    fn closing_the_window_hides_it_while_sessions_are_open() {
        assert!(!hides_on_close(false, false, false), "nothing keeps the app: closing quits it");
        assert!(hides_on_close(false, false, true), "open sessions keep it");
        assert!(hides_on_close(true, false, false) && hides_on_close(false, true, false));
    }
}
