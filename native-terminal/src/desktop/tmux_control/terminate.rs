//! Ending a window or the attached session. tmux stops the processes of whatever it closes.
use super::{Control, Kind, id};

impl Control {
    /// The ID of the session this client is attached to.
    pub fn attached_session(&self) -> Option<&str> {
        self.session.as_ref().map(|session| session.0.as_str())
    }

    /// Closes `window` in every session linked to it. The session ends with its last window.
    pub fn kill_window(&mut self, window: &str) -> Result<Vec<u8>, String> {
        let window = id(window, b'@')?;
        let session = self.session_id()?;
        self.enqueue(
            Kind::Layout,
            vec![format!("kill-window -t '{session}:{window}'")],
        )
    }

    /// Ends the attached session. Its reply arrives before the client is told to exit.
    pub fn kill_session(&mut self) -> Result<Vec<u8>, String> {
        let session = self.session_id()?;
        self.enqueue(
            Kind::EndSession,
            vec![format!("kill-session -t '{session}'")],
        )
    }
}

#[cfg(test)]
mod tests {
    use super::super::Update;
    use super::*;

    fn attached() -> Control {
        let mut control = Control::new();
        control.feed(b"%begin 2 1 0\n%end 2 1 0\n%session-changed $3 scratch\n");
        control.snapshot().unwrap();
        let layout =
            b"%begin 2 2 1\n$3|2|4:5|@12|0|1|80|24|0|%0|0|0|80|24|1|0|off|shell\n%end 2 2 1\n";
        assert!(matches!(&control.feed(layout)[..], [Update::Snapshot(_)]));
        control
    }

    fn reply(kind: &str) -> Vec<u8> {
        format!("%begin 2 7 1\nsession not found\n%{kind} 2 7 1\n").into_bytes()
    }

    #[test]
    fn a_closed_window_refreshes_the_layout_and_only_takes_a_window_of_this_session() {
        let mut control = attached();
        assert_eq!(control.attached_session(), Some("$3"));
        for invalid in ["%1", "@1\nkill-server", "@1'; kill-server; '", "1", ""] {
            assert!(control.kill_window(invalid).is_err());
        }
        assert!(control.requests.is_empty());
        assert_eq!(
            control.kill_window("@12").unwrap(),
            b"kill-window -t '$3:@12'\n"
        );
        assert!(matches!(
            &control.feed(&reply("end"))[..],
            [Update::Topology]
        ));
        control.kill_window("@12").unwrap();
        assert!(
            matches!(&control.feed(&reply("error"))[..], [Update::Error(reason)] if reason == "session not found")
        );
    }

    #[test]
    fn an_ended_session_is_reported_before_the_client_exits() {
        let mut control = attached();
        assert_eq!(control.kill_session().unwrap(), b"kill-session -t '$3'\n");
        let mut wire = reply("end");
        wire.extend_from_slice(b"%exit\n");
        assert!(matches!(
            &control.feed(&wire)[..],
            [Update::CloseWorkspace]
        ));
        assert!(control.kill_session().is_err());

        let mut control = attached();
        control.kill_session().unwrap();
        assert!(
            matches!(&control.feed(&reply("error"))[..], [Update::Error(reason)] if reason == "session not found")
        );
        assert!(!control.closed);
    }

    #[test]
    fn losing_the_last_window_closes_the_attached_workspace() {
        let mut control = attached();
        control.kill_window("@12").unwrap();
        assert!(matches!(&control.feed(&reply("end"))[..], [Update::Topology]));
        control.snapshot().unwrap();
        assert!(control.feed(b"%ex").is_empty());
        assert!(matches!(&control.feed(b"it\n")[..], [Update::CloseWorkspace]));
        assert!(control.tick().is_empty());
        assert!(control.kill_session().is_err());

        let mut control = attached();
        assert!(matches!(&control.feed(b"%exit\n")[..], [Update::CloseWorkspace]));
    }

    #[test]
    fn moving_to_another_session_closes_the_original_workspace() {
        let mut control = attached();
        let updates = control.feed(b"%session-changed $7 other\n%sessions-changed\n");
        assert!(matches!(&updates[..], [Update::CloseWorkspace]));
        assert!(control.kill_session().is_err());
    }

    #[test]
    fn an_exit_with_a_protocol_error_keeps_the_reason() {
        let mut control = attached();
        assert!(matches!(&control.feed(b"%exit too far behind\n")[..],
            [Update::Exit(reason)] if reason == "too far behind"));
    }

    #[test]
    fn nothing_is_ended_before_the_client_is_attached() {
        let mut control = Control::new();
        assert_eq!(control.attached_session(), None);
        assert!(control.kill_window("@0").is_err());
        assert!(control.kill_session().is_err());
        assert!(control.requests.is_empty());
    }
}
