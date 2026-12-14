//! Manually launched SSH tunnels owned by the desktop across workspace tabs.
use super::{
    terminal::{Approvals, Interaction, Prompt},
    DesktopCore,
};
pub use crate::session::tunnels::{TunnelPhase, TunnelRule, TunnelView};
pub use crate::ssh::forward::{ForwardKind, ForwardSpec};
use crate::{
    error::AppError,
    session::tunnels::{self as live, Entry, Tunnels, Watch},
    sync::{record_commands, record_repository, record_runtime, transports, tunnel_rules},
};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

#[derive(Default)]
pub(super) struct NativeTunnels {
    pub(super) live: Tunnels,
    sessions: Mutex<HashMap<String, Session>>,
    closing: std::sync::atomic::AtomicBool,
}

struct Session {
    account: Option<String>,
    rule: TunnelRule,
    generation: u64,
    approvals: Approvals,
    prompt: Arc<Mutex<Option<Prompt>>>,
}

/// Who starts a tunnel: the person in the panel, or an AI client whose request was allowed.
enum Starter {
    Person,
    Ai {
        asker: crate::session::protocol::AiAsker,
        work: live::Work,
        approvals: Approvals,
        interaction: Interaction,
        ended: Ended,
    },
}

/// Runs once when the tunnel it belongs to is over, however that came about.
struct Ended(Option<Box<dyn FnOnce() + Send>>);
impl Drop for Ended {
    fn drop(&mut self) {
        if let Some(ended) = self.0.take() {
            ended();
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct TunnelRow {
    pub view: TunnelView,
    pub prompt: Option<Prompt>,
    generation: Option<u64>,
}

#[derive(PartialEq, Eq)]
pub struct TunnelCatalog {
    pub hosts: Vec<(String, String)>,
    pub rows: Vec<TunnelRow>,
    pub editable: bool,
}

impl DesktopCore {
    pub fn stop_tunnels_on_quit(&self) {
        let _editing = self.tunnels.live.editing();
        self.tunnels
            .closing
            .store(true, std::sync::atomic::Ordering::Release);
        for id in self.tunnels.sessions.lock().unwrap().keys() {
            self.tunnels.live.stop(id);
        }
    }

    pub fn active_tunnels(&self) -> usize {
        self.tunnels.live.active_count()
    }

    pub fn tunnel_catalog(&self) -> Result<TunnelCatalog, String> {
        let _editing = self.tunnels.live.editing();
        self.with_env(|env| {
            let state = record_runtime::snapshot(env)?.0;
            let editable = !crate::sync::central::controller::read_only(env)?
                && !(state.account.is_some()
                    && crate::sync::records_v3::account_writes_blocked(&state));
            let hosts = record_repository::list_hosts(&state)
                .map_err(|e| AppError::Other(e.to_string()))?
                .into_iter()
                .map(|h| (h.host.id, h.host.payload.alias))
                .collect();
            let sessions = self.tunnels.sessions.lock().unwrap();
            let rows = self
                .tunnels
                .live
                .list(&state)
                .into_iter()
                .map(|view| {
                    let session = sessions.get(&view.rule.id);
                    TunnelRow {
                        prompt: session.and_then(|s| s.prompt.lock().unwrap().clone()),
                        generation: session.map(|s| s.generation),
                        view,
                    }
                })
                .collect();
            Ok(TunnelCatalog {
                hosts,
                rows,
                editable,
            })
        })
        .map_err(|e| e.to_string())
    }

    pub fn save_tunnel(
        &self,
        original: Option<&TunnelRule>,
        mut rule: TunnelRule,
    ) -> Result<(), String> {
        if let Some(original) = original {
            if original.id != rule.id {
                return Err("The tunnel identity changed.".into());
            }
        } else if rule.id.is_empty() {
            rule.id = record_commands::new_host_id()
                .map_err(|_| "Could not create a tunnel identity.")?;
        } else {
            return Err("A new tunnel must be assigned a new identity.".into());
        }
        self.edit_tunnel(&rule.id.clone(), original, Some(rule))
    }

    pub fn delete_tunnel(&self, original: &TunnelRule) -> Result<(), String> {
        self.edit_tunnel(&original.id, Some(original), None)
    }

    fn edit_tunnel(
        &self,
        id: &str,
        expected: Option<&TunnelRule>,
        rule: Option<TunnelRule>,
    ) -> Result<(), String> {
        self.tunnels.live.edit(id, || {
            self.with_edit_env(|env| {
                let keys = env.runtime.core.lock().unwrap().account_keys.clone();
                record_commands::edit_records(env, |state, now| {
                    if let Some(rule) = &rule {
                        if !expected.is_some_and(|old| old.host_id == rule.host_id) {
                            record_repository::get_host(state, &rule.host_id).map_err(|_| {
                                AppError::Other("The selected host is unavailable.".into())
                            })?;
                        }
                    }
                    tunnel_rules::set(state, keys.as_ref(), id, expected, rule.clone(), now)
                        .map_err(|e| AppError::Other(transports::refusal(e)))
                })
                .map(|_| ())
            })
            .map_err(|e| e.to_string())
        })
    }

    pub fn start_tunnel(self: &Arc<Self>, expected: &TunnelRule) -> Result<(), String> {
        self.launch_tunnel(expected, Starter::Person).map(drop)
    }

    /// An AI client's start: `work` guards the connection, the questions on the way name the client in `interaction`'s windows, and
    /// `ended` runs once the tunnel is over or could not start.
    pub(super) fn start_tunnel_for_ai(
        self: &Arc<Self>,
        expected: &TunnelRule,
        asker: crate::session::protocol::AiAsker,
        work: live::Work,
        (approvals, interaction): (Approvals, Interaction),
        ended: Box<dyn FnOnce() + Send>,
    ) -> Result<Arc<Entry>, String> {
        self.launch_tunnel(
            expected,
            Starter::Ai {
                asker,
                work,
                approvals,
                interaction,
                ended: Ended(Some(ended)),
            },
        )
    }

    fn launch_tunnel(
        self: &Arc<Self>,
        expected: &TunnelRule,
        starter: Starter,
    ) -> Result<Arc<Entry>, String> {
        let _editing = self.tunnels.live.editing();
        if self
            .tunnels
            .closing
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return Err("The desktop is closing.".into());
        }
        let started_by = match &starter {
            Starter::Person => None,
            Starter::Ai { asker, .. } => Some(asker.client.clone()),
        };
        let ((rule, entry, generation), account_id) = self
            .with_edit_env(|env| {
                let (state, _) = record_runtime::snapshot(env)?;
                let keys = env.runtime.core.lock().unwrap().account_keys.clone();
                self.tunnels
                    .live
                    .prepare(&state, expected, keys.as_ref(), started_by)
                    .map(|prepared| {
                        (
                            prepared,
                            state
                                .account
                                .as_ref()
                                .map(|account| account.chain_id.clone()),
                        )
                    })
                    .map_err(AppError::Other)
            })
            .map_err(|e| e.to_string())?;
        let prompt = Arc::new(Mutex::new(None));
        let (approvals, interaction, ai) = match starter {
            Starter::Person => {
                let output = prompt.clone();
                let (approvals, interaction) = Interaction::new(
                    "tunnel",
                    Arc::new(move |question| *output.lock().unwrap() = question),
                );
                (approvals, interaction, None)
            }
            Starter::Ai {
                asker,
                work,
                approvals,
                interaction,
                ended,
            } => (approvals, interaction, Some((asker, work, ended))),
        };
        let broker = self.human_broker(&interaction, None);
        let activity = broker
            .register_tunnel(entry.cancel_token())
            .inspect_err(|e| live::finish(&entry, Err(e.clone())))?;
        self.tunnels.sessions.lock().unwrap().insert(
            rule.id.clone(),
            Session {
                account: account_id.clone(),
                rule: rule.clone(),
                generation,
                approvals,
                prompt,
            },
        );
        let core = self.clone();
        let worker = entry.clone();
        let id = rule.id.clone();
        let spawned = std::thread::Builder::new()
            .name(crate::identity::thread_name("tunnel"))
            .spawn(move || {
                let mut owner = interaction.owner(worker.cancel_token());
                let account = || {
                    core.runtime
                        .core
                        .lock()
                        .unwrap()
                        .records
                        .as_ref()
                        .and_then(|state| state.account.as_ref().map(|a| a.chain_id.clone()))
                };
                let grant = |host: &str| {
                    core.runtime
                        .core
                        .lock()
                        .unwrap()
                        .records
                        .as_ref()
                        .is_some_and(|s| live::route_needs_grant(s, host))
                };
                let (result, ended) = match ai {
                    Some((asker, work, ended)) => {
                        owner.ai = Some(asker);
                        let result = work(&rule, &worker, &broker.connector(), &owner, &account, &grant);
                        (result, Some(ended))
                    }
                    None => (
                        live::run(
                            &rule,
                            &worker,
                            &broker.connector(),
                            &owner,
                            &Watch {
                                account: &account,
                                needs_grant: &grant,
                                connected: &|_| core.check_tunnel_target(&rule, account_id.as_deref()),
                            },
                        ),
                        None,
                    ),
                };
                core.finish_tunnel(&rule.id, generation, &worker, result);
                drop(activity);
                drop(ended);
            });
        if spawned.is_err() {
            self.tunnels.sessions.lock().unwrap().remove(&id);
            live::finish(&entry, Err("Could not start the tunnel worker.".into()));
            return Err("Could not start the tunnel worker.".into());
        }
        self.library_events.send_replace(());
        Ok(entry)
    }

    fn finish_tunnel(&self, id: &str, generation: u64, entry: &Entry, result: Result<(), String>) {
        let _editing = self.tunnels.live.editing();
        live::finish(entry, result);
        let mut sessions = self.tunnels.sessions.lock().unwrap();
        if sessions.get(id).is_some_and(|s| s.generation == generation) {
            sessions.remove(id);
        }
        self.library_events.send_replace(());
    }

    pub fn stop_tunnel(&self, row: &TunnelRow) -> Result<(), String> {
        let _editing = self.tunnels.live.editing();
        let sessions = self.tunnels.sessions.lock().unwrap();
        if !sessions
            .get(&row.view.rule.id)
            .is_some_and(|s| Some(s.generation) == row.generation)
        {
            return Err("This tunnel session has already ended.".into());
        }
        self.tunnels.live.stop(&row.view.rule.id);
        self.library_events.send_replace(());
        Ok(())
    }

    fn check_tunnel_target(&self, rule: &TunnelRule, account: Option<&str>) -> Result<(), String> {
        self.with_edit_env(|env| {
            let state = record_runtime::snapshot(env)?.0;
            let keys = env.runtime.core.lock().unwrap().account_keys.clone();
            let current_account = state.account.as_ref().map(|a| a.chain_id.as_str());
            if current_account == account
                && !tunnel_rules::blocked_by_opaque(
                    &state,
                    keys.as_ref(),
                    &tunnel_rules::wire_id(&rule.id),
                )
                && tunnel_rules::view(&state)
                    .into_iter()
                    .any(|r| !r.blocked && &r.rule == rule)
            {
                return Ok(());
            }
            Err(AppError::Other(
                "The tunnel settings or account changed. Review the saved rule and start it again."
                    .into(),
            ))
        })
        .map_err(|e| e.to_string())
    }

    pub fn answer_tunnel(
        &self,
        row: &TunnelRow,
        prompt: &Prompt,
        answer: Option<String>,
    ) -> Result<(), String> {
        let _editing = self.tunnels.live.editing();
        let sessions = self.tunnels.sessions.lock().unwrap();
        let session = sessions
            .get(&row.view.rule.id)
            .filter(|s| Some(s.generation) == row.generation)
            .ok_or("This tunnel session has already ended.")?;
        if answer.is_some() {
            if let Err(error) = self.check_tunnel_target(&session.rule, session.account.as_deref())
            {
                self.tunnels.live.stop(&row.view.rule.id);
                let _ = session.approvals.answer(prompt, None);
                return Err(error);
            }
        }
        session.approvals.answer(prompt, answer)
    }
}

#[cfg(test)]
mod tests;
