use super::*;
pub use crate::vault::generate::KeyAlgorithm;

#[derive(Clone)]
pub struct KeyDeletion {
    key: KeySummary,
    token: String,
    generation: u64,
    pub affected_hosts: Vec<String>,
    pub affected_groups: Vec<String>,
}
impl DesktopCore {
    pub fn review_key_deletion(&self, key: &KeySummary) -> Result<KeyDeletion, String> {
        self.with_edit_env(|env| {
            let (state, generation) = record_runtime::snapshot(env)?;
            let current =
                repo::resolve_key(&state, &key.id).map_err(|e| AppError::Other(e.to_string()))?;
            if current.public.as_ref() != Some(&key.expected) {
                return Err(AppError::Other(
                    "The SSH key changed. Reopen the key editor.".into(),
                ));
            }
            central_local::check_request(&state, generation, key.invocation.as_ref())?;
            let snapshot = repo::snapshot(&state).map_err(|e| AppError::Other(e.to_string()))?;
            let token = crate::sync::record_groups::deletion_snapshot_token(&snapshot)
                .map_err(|e| AppError::Other(e.to_string()))?;
            let affected_hosts = snapshot
                .hosts
                .iter()
                .filter(|h| {
                    h.effective_payload.key_id.as_ref() == Some(&key.id)
                        || h.host.payload.key_id.as_ref() == Some(&key.id)
                })
                .map(|h| h.host.payload.alias.clone())
                .collect();
            let affected_groups = snapshot
                .groups
                .iter()
                .filter(|g| {
                    g.group
                        .payload
                        .defaults
                        .authentication
                        .as_ref()
                        .and_then(|a| a.key_id.as_ref())
                        == Some(&key.id)
                })
                .map(|g| g.group.payload.name.clone())
                .collect();
            Ok(KeyDeletion {
                key: key.clone(),
                token,
                generation,
                affected_hosts,
                affected_groups,
            })
        })
        .map_err(|e| e.to_string())
    }
    pub fn delete_reviewed_key(&self, review: &KeyDeletion, force: bool) -> Result<(), String> {
        self.with_edit_env(|env| {
            crate::sync::record_keys::delete_scoped(
                env,
                &review.key.id,
                &review.key.expected,
                &review.token,
                force,
                review.generation,
                review.key.invocation.as_ref(),
            )
        })
        .map(|_| ())
        .map_err(|e| e.to_string())
    }
}
