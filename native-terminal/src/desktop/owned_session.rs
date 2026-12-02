//! Human-initiated session to the Records owner in this process.
use super::backend::{Event, Session};
use async_channel::Receiver;
use lunport_service::desktop_core::{
    DesktopCore,
    terminal::{Approvals, Prompt},
};
use std::sync::Arc;

pub(super) struct Owned {
    connection: lunport_service::desktop_core::terminal::TerminalStream,
    approvals: Approvals,
}
impl Drop for Owned {
    fn drop(&mut self) {
        #[cfg(unix)]
        let _ = self.connection.shutdown(std::net::Shutdown::Both);
        #[cfg(windows)]
        self.connection.hang_up();
    }
}

impl Session {
    pub fn open_owned(
        core: Arc<DesktopCore>,
        host: &str,
        cols: u16,
        rows: u16,
    ) -> Result<(Self, Receiver<Event>), String> {
        Self::start_owned(core, host, Some((cols, rows)))
    }
    pub fn open_owned_tmux(
        core: Arc<DesktopCore>,
        host: &str,
    ) -> Result<(Self, Receiver<Event>), String> {
        Self::start_owned(core, host, None)
    }
    pub fn answer_prompt(&self, prompt: &Prompt, value: Option<String>) -> Result<(), String> {
        self.owned
            .as_ref()
            .ok_or("Terminal ended")?
            .approvals
            .answer(prompt, value)
    }
    fn start_owned(
        core: Arc<DesktopCore>,
        host: &str,
        dimensions: Option<(u16, u16)>,
    ) -> Result<(Self, Receiver<Event>), String> {
        use std::{
            sync::{Mutex, mpsc},
            thread,
        };
        let (send, events) = async_channel::bounded(8);
        let notify = send.clone();
        let (connection, approvals) = core.open_terminal(
            host,
            dimensions,
            Arc::new(move |prompt| {
                let _ = notify.send_blocking(Event::Prompt(prompt.map(Box::new)));
            }),
        )?;
        let reader = connection.try_clone().map_err(|e| e.to_string())?;
        let writer = connection.try_clone().map_err(|e| e.to_string())?;
        let (input, queue) = mpsc::sync_channel(32);
        let session = Self {
            child: Arc::new(Mutex::new(None)),
            events: send.clone(),
            input,
            owned: Some(Owned {
                connection,
                approvals,
            }),
        };
        thread::Builder::new()
            .name("desktop-ssh-input".into())
            .spawn(move || super::backend::write_input(writer, queue))
            .map_err(|e| e.to_string())?;
        thread::Builder::new()
            .name("desktop-ssh-output".into())
            .spawn(move || {
                let reason = super::backend::relay(reader, &send).unwrap_or_else(|e| e);
                let _ = send.send_blocking(Event::Ended(reason));
                send.close();
            })
            .map_err(|e| e.to_string())?;
        Ok((session, events))
    }
}
