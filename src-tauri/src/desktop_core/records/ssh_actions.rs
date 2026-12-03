use super::*;
use crate::desktop_core::terminal::{Approvals, Interaction, Prompt};
use crate::session::{
    connect::CancelToken,
    deploy::{self, Deployments},
    protocol::HostQuery,
    verify,
};
use std::sync::{Arc, Mutex, OnceLock, Weak};

pub use crate::session::deploy::{
    DeployPreview as DeploymentPreview, DeployResult as DeploymentResult, Outcome,
};

/// Questions and cancellation are scoped to one verification or deployment.
#[derive(Clone)]
pub struct HostOperation {
    interaction: Interaction,
    approvals: Approvals,
    cancel: CancelToken,
    prompt: Arc<Mutex<Option<Prompt>>>,
}
impl HostOperation {
    pub fn new() -> Self {
        let prompt = Arc::new(Mutex::new(None));
        let out = prompt.clone();
        let (approvals, interaction) = Interaction::new(
            "host-management",
            Arc::new(move |p| *out.lock().unwrap() = p),
        );
        Self {
            approvals,
            interaction,
            cancel: CancelToken::default(),
            prompt,
        }
    }
    pub fn cancel(&self) {
        self.cancel.cancel();
    }
    pub fn prompt(&self) -> Option<Prompt> {
        self.prompt.lock().unwrap().clone()
    }
    pub fn answer(&self, prompt: &Prompt, answer: Option<String>) -> Result<(), String> {
        if self.cancel.is_cancelled() {
            return Err("The operation has ended.".into());
        }
        self.approvals.answer(prompt, answer)
    }
    pub(in crate::desktop_core) fn interaction(&self) -> &Interaction {
        &self.interaction
    }
    pub(in crate::desktop_core) fn cancel_token(&self) -> &CancelToken {
        &self.cancel
    }
}

fn deployments() -> &'static Deployments {
    static DEPLOYS: OnceLock<Deployments> = OnceLock::new();
    DEPLOYS.get_or_init(Deployments::default)
}
pub struct ReviewedDeployment {
    preview: DeploymentPreview,
    pub operation: HostOperation,
    account: Option<String>,
    invocation: Option<Invocation>,
    owner: Weak<DesktopCore>,
    generation: u64,
}
impl ReviewedDeployment {
    pub fn preview(&self) -> &DeploymentPreview {
        &self.preview
    }
    pub fn cancel(&self) {
        self.operation.cancel();
        deployments().cancel(&self.preview.id);
    }
}
impl Drop for ReviewedDeployment {
    fn drop(&mut self) {
        self.cancel();
    }
}
impl DesktopCore {
    fn check_selected_host(&self, host: &EditableHost) -> Result<Option<String>, String> {
        self.with_edit_env(|env| {
            let (state, generation) = record_runtime::snapshot(env)?;
            central_local::check_request(&state, generation, host.invocation.as_ref())?;
            let current =
                repo::get_host(&state, &host.id).map_err(|e| AppError::Other(e.to_string()))?;
            if generation != host.generation || current.revision != host.revision {
                return Err(AppError::Other(
                    "The SSH host or library changed. Reopen the editor to review the destination."
                        .into(),
                ));
            }
            Ok(state.account.map(|a| a.chain_id))
        })
        .map_err(|e| e.to_string())
    }
    pub fn verify_saved_fingerprint(
        self: &Arc<Self>,
        host: &EditableHost,
        operation: &HostOperation,
    ) -> Result<String, String> {
        let account = self.check_selected_host(host)?;
        let invocation = host.invocation.clone().map(|i| i.with_generation(0));
        let host_id = host.id.clone();
        let expected_route = self
            .with_env(|env| {
                let (state, generation) = record_runtime::snapshot(env)?;
                if generation != host.generation {
                    return Err(crate::sync::runtime::superseded());
                }
                Ok(crate::sync::transports::get(&state, &host_id))
            })
            .map_err(|e| e.to_string())?;
        let destination = host.effective_address.clone();
        let port = host.effective_port;
        let guard = Arc::new(move |state: &SyncStateV3| {
            let row = repo::get_host(state, &host_id)
                .map_err(|e| crate::session::directory::DirectoryError::Failed(e.to_string()))?;
            if state.account.as_ref().map(|a| &a.chain_id) != account.as_ref()
                || central_local::invocation(state) != invocation
                || row.effective_payload.hostname != destination
                || row.effective_payload.port != port
                || crate::sync::transports::get(state, &host_id) != expected_route
            {
                return Err(crate::session::directory::DirectoryError::Failed(
                    "The saved verification target changed.".into(),
                ));
            }
            Ok(())
        });
        let broker = self.human_broker(&operation.interaction, Some((guard, Arc::new(|_, _| {}))));
        let _registered = broker.register_deployment(operation.cancel.clone())?;
        let owner = operation.interaction.owner(operation.cancel.clone());
        let verified = verify::verify(
            &broker.connector(),
            &HostQuery::Id(host.id.clone()),
            &owner,
            &operation.cancel,
        )?;
        Ok(format!(
            "Verified {}:{} · {} · {}",
            verified.hostname, verified.port, verified.algorithm, verified.fingerprint
        ))
    }
    pub fn preview_public_key(
        self: &Arc<Self>,
        host: &EditableHost,
        key: &KeySummary,
    ) -> Result<ReviewedDeployment, String> {
        let account = self.check_selected_host(host)?;
        let operation = HostOperation::new();
        let broker = self.human_broker(&operation.interaction, None);
        let preview = deployments().preview(&broker.connector(), &host.id, &key.id)?;
        if preview.fingerprint != key.fingerprint
            || preview.key_name != key.name
            || preview.hostname != host.effective_address
            || preview.port != host.effective_port
        {
            deployments().cancel(&preview.id);
            return Err("The saved host or key changed. Reopen the key editor.".into());
        }
        Ok(ReviewedDeployment {
            preview,
            operation,
            account,
            owner: Arc::downgrade(self),
            generation: host.generation,
            invocation: host
                .invocation
                .clone()
                .map(|scope| scope.with_generation(0)),
        })
    }
    pub fn confirm_public_key(
        self: &Arc<Self>,
        review: &ReviewedDeployment,
        authorized: bool,
    ) -> Result<DeploymentResult, String> {
        if !review.owner.ptr_eq(&Arc::downgrade(self)) {
            return Err("This deployment belongs to another library.".into());
        }
        let generation = self.runtime.core.lock().unwrap().generation;
        let broker = self.human_broker(&review.operation.interaction, None);
        deployments()
            .confirm(&review.preview.id, authorized, |r, cancel| {
                let _registered = broker
                    .register_deployment(cancel.clone())
                    .map_err(AppError::Other)?;
                let owner = review.operation.interaction.owner(cancel.clone());
                let current = || {
                    self.with_edit_env(|env| {
                        let _guard = env.runtime.lifecycle.lock().unwrap();
                        crate::sync::record_round::require_no_pending_migration(env)?;
                        let state = record_runtime::snapshot(env)?.0;
                        if generation != review.generation
                            || state.account.as_ref().map(|a| &a.chain_id)
                                != review.account.as_ref()
                            || central_local::invocation(&state) != review.invocation
                        {
                            return Err(AppError::Other("The active library changed.".into()));
                        }
                        Ok(())
                    })
                    .map_err(|e| e.to_string())
                };
                Ok(deploy::execute_recorded(
                    r,
                    &broker.connector(),
                    &owner,
                    cancel,
                    &current,
                    self.ai_runtime().map_err(AppError::Other)?,
                ))
            })
            .map_err(|e| e.to_string())
    }
}
