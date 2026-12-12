//! Bounded, typed tmux operations on the remote account's default server.
use crate::{
    connect::shell_quote,
    session::{
        auth::{is_deceptive_format, label, printable},
        tmux::{tmux_shell_command, valid_identity},
    },
    ssh::{Ended, ExecResult},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fmt::Write;

const ROW_LIMIT: usize = 128;
const OUTPUT_LIMIT: usize = 128 * 1024;
const READ_LIMIT: usize = 64 * 1024;
const DEFAULT_LINES: usize = 100;
const MAX_LINES: usize = 1000;
const SESSION_FORMAT: &str =
    "#{session_id}\t#{session_created}\t#{pid}:#{start_time}\t#{destroy-unattached}\t#{session_name}";
const PANE_FORMAT: &str = "#{session_id}\t#{session_created}\t#{pid}:#{start_time}\t#{window_id}\t#{pane_id}\t#{window_active}\t#{window_index}\t#{pane_index}\t#{pane_active}\t#{pane_dead}\t#{window_name}";
const READ: &str = "LUNPORT_TMUX_READ";
const SENT: &str = "LUNPORT_TMUX_SENT";
const STALE: &str = "LUNPORT_TMUX_STALE";
const BLOCKED: &str = "LUNPORT_TMUX_BLOCKED";
const MALFORMED: &str = "The remote tmux response was invalid.";
pub(super) const UNKNOWN_WRITE: &str =
    "The tmux write could not be confirmed. Check the remote state before trying again.";

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Identity {
    session_id: String,
    session_created: String,
    server: String,
}

impl Identity {
    fn validate(&self) -> Result<(), String> {
        if valid_identity(&self.session_id, &self.session_created, &self.server) {
            Ok(())
        } else {
            Err("Use the tmux session identity returned by discovery.".into())
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(super) struct Target {
    #[serde(flatten)]
    session: Identity,
    window_id: String,
    pane_id: String,
}

impl Target {
    fn validate(&self) -> Result<(), String> {
        self.session.validate()?;
        if valid_id(&self.window_id, '@') && valid_id(&self.pane_id, '%') {
            Ok(())
        } else {
            Err("Use the tmux pane target returned by discovery.".into())
        }
    }

    fn address(&self) -> String {
        // Supplying the window part makes tmux resolve it separately from the
        // global pane ID. Let tmux derive the window from that pane instead.
        format!("{}:.{}", self.session.session_id, self.pane_id)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TargetFields {
    session_id: String,
    session_created: String,
    server: String,
    window_id: String,
    pane_id: String,
}

impl From<TargetFields> for Target {
    fn from(fields: TargetFields) -> Self {
        Self {
            session: Identity {
                session_id: fields.session_id,
                session_created: fields.session_created,
                server: fields.server,
            },
            window_id: fields.window_id,
            pane_id: fields.pane_id,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListSessions {
    alias: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListPanes {
    alias: String,
    session: Identity,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadPane {
    alias: String,
    target: TargetFields,
    #[serde(default = "default_lines")]
    lines: usize,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateSession {
    alias: String,
    name: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SendInput {
    alias: String,
    target: TargetFields,
    text: String,
    #[serde(default)]
    enter: bool,
}

fn default_lines() -> usize {
    DEFAULT_LINES
}

#[derive(Debug)]
pub(super) enum Operation {
    ListSessions {
        alias: String,
    },
    ListPanes {
        alias: String,
        session: Identity,
    },
    ReadPane {
        alias: String,
        target: Target,
        lines: usize,
    },
    CreateSession {
        alias: String,
        name: String,
    },
    SendInput {
        alias: String,
        target: Target,
        text: String,
        enter: bool,
    },
}

impl Operation {
    pub(super) fn parse(method: &str, params: &Value) -> Result<Self, String> {
        fn fields<'a, T: Deserialize<'a>>(params: &'a Value) -> Result<T, String> {
            T::deserialize(params).map_err(|_| "Invalid tmux tool parameters.".to_owned())
        }
        let operation = match method {
            "list_tmux_sessions" => {
                let ListSessions { alias } = fields(params)?;
                Self::ListSessions { alias }
            }
            "list_tmux_panes" => {
                let ListPanes { alias, session } = fields(params)?;
                session.validate()?;
                Self::ListPanes { alias, session }
            }
            "read_tmux_pane" => {
                let ReadPane {
                    alias,
                    target,
                    lines,
                } = fields(params)?;
                let target = Target::from(target);
                target.validate()?;
                if !(1..=MAX_LINES).contains(&lines) {
                    return Err(format!(
                        "Request between 1 and {MAX_LINES} tmux pane lines."
                    ));
                }
                Self::ReadPane {
                    alias,
                    target,
                    lines,
                }
            }
            "create_tmux_session" => {
                let CreateSession { alias, name } = fields(params)?;
                if !valid_line(&name, 128)
                    || name.trim() != name
                    || name.contains('\\')
                    || name.ends_with(';')
                {
                    return Err("Use a tmux session name of 1–128 UTF-8 bytes without outer whitespace, controls, backslashes or a trailing semicolon.".into());
                }
                Self::CreateSession { alias, name }
            }
            "send_tmux_input" => {
                let SendInput {
                    alias,
                    target,
                    text,
                    enter,
                } = fields(params)?;
                let target = Target::from(target);
                target.validate()?;
                if !valid_line(&text, 1024) {
                    return Err(
                        "Enter one nonempty printable line of at most 1024 UTF-8 bytes.".into(),
                    );
                }
                Self::SendInput {
                    alias,
                    target,
                    text,
                    enter,
                }
            }
            _ => return Err("Unknown tmux operation.".into()),
        };
        if !valid_line(operation.alias(), 128) || operation.alias().trim().is_empty() {
            return Err("Use a saved host alias of 1–128 UTF-8 bytes.".into());
        }
        Ok(operation)
    }

    pub(super) fn alias(&self) -> &str {
        match self {
            Self::ListSessions { alias }
            | Self::ListPanes { alias, .. }
            | Self::ReadPane { alias, .. }
            | Self::CreateSession { alias, .. }
            | Self::SendInput { alias, .. } => alias,
        }
    }

    pub(super) fn requires_review(&self) -> bool {
        matches!(self, Self::CreateSession { .. } | Self::SendInput { .. })
    }

    pub(super) fn review(&self) -> (Vec<(String, String)>, String) {
        fn record(rows: &mut Vec<(String, String)>, session: &Identity) {
            rows.extend([
                ("Session ID".into(), session.session_id.clone()),
                ("Session created".into(), session.session_created.clone()),
                ("Server".into(), session.server.clone()),
            ]);
        }
        fn pane(rows: &mut Vec<(String, String)>, target: &Target) {
            record(rows, &target.session);
            rows.extend([
                ("Window ID".into(), target.window_id.clone()),
                ("Pane ID".into(), target.pane_id.clone()),
            ]);
        }
        let mut rows = Vec::new();
        let mut text = String::new();
        match self {
            Self::ListSessions { .. } => {}
            Self::ListPanes { session, .. } => record(&mut rows, session),
            Self::ReadPane { target, lines, .. } => {
                pane(&mut rows, target);
                rows.push(("Lines".into(), lines.to_string()));
            }
            Self::CreateSession { name, .. } => rows.push(("Session name".into(), name.clone())),
            Self::SendInput {
                target,
                text: input,
                enter,
                ..
            } => {
                pane(&mut rows, target);
                rows.push((
                    "Send Enter".into(),
                    (if *enter { "Yes" } else { "No" }).into(),
                ));
                text = input.clone();
            }
        }
        (rows, text)
    }

    pub(super) fn summary(&self) -> String {
        fn identity(session: &Identity) -> String {
            format!(
                "{} (created {}, server {})",
                session.session_id, session.session_created, session.server
            )
        }
        fn pane(target: &Target) -> String {
            format!(
                "{} {}.{}",
                identity(&target.session),
                target.window_id,
                target.pane_id
            )
        }
        match self {
            Self::ListSessions { .. } => "List tmux sessions".into(),
            Self::ListPanes { session, .. } => format!("List tmux panes in {}", identity(session)),
            Self::ReadPane { target, lines, .. } => {
                format!("Read up to {lines} lines from tmux pane {}", pane(target))
            }
            Self::CreateSession { name, .. } => format!("Create detached tmux session “{name}”"),
            Self::SendInput { target, enter, .. } => {
                let submission = if *enter {
                    "with Enter"
                } else {
                    "without Enter"
                };
                format!("Send input to tmux pane {} {submission}", pane(target))
            }
        }
    }

    pub(super) fn max_bytes(&self) -> usize {
        OUTPUT_LIMIT
    }

    pub(super) fn command(&self) -> String {
        let arguments = match self {
            Self::ListSessions { .. } => {
                format!("list-sessions -F {}", shell_quote(SESSION_FORMAT))
            }
            Self::ListPanes { session, .. } => {
                let address = shell_quote(&format!("{}:", session.session_id));
                guard(
                    session,
                    None,
                    &format!("list-panes -s -t {address} -F {}", tmux_quote(PANE_FORMAT)),
                )
            }
            Self::ReadPane { target, lines, .. } => guard(
                &target.session,
                Some(target),
                &format!(
                    "display-message -p {READ} ; capture-pane -p -S -{lines} -t {}",
                    target.pane_id
                ),
            ),
            Self::CreateSession { name, .. } => format!(
                "new-session -d -P -F {} -s {}",
                shell_quote(SESSION_FORMAT),
                shell_quote(&name.replace('#', "##"))
            ),
            Self::SendInput {
                target,
                text,
                enter,
                ..
            } => {
                let mut send = format!("send-keys -H -t {}", target.pane_id);
                for byte in text.bytes() {
                    write!(&mut send, " {byte:02x}").unwrap();
                }
                if *enter {
                    write!(&mut send, " ; send-keys -t {} Enter", target.pane_id).unwrap();
                }
                write!(&mut send, " ; display-message -p {SENT}").unwrap();
                let safe = "#{==:#{pane_dead}:#{pane_in_mode}:#{synchronize-panes}:#{pane_input_off},0:0:0:0}";
                let checked = format!(
                    "if-shell -F -t {} {} {} {}",
                    tmux_quote(&target.address()),
                    tmux_quote(safe),
                    tmux_quote(&send),
                    tmux_quote(&format!("display-message -p {BLOCKED}"))
                );
                guard(&target.session, Some(target), &checked)
            }
        };
        // A new session may start the server, and a server keeps its starting
        // client's environment for every later shell, so creation leaves the locale alone.
        let locale = if matches!(self, Self::CreateSession { .. }) {
            ""
        } else {
            "LC_ALL=C "
        };
        // An SSH environment may carry TMUX from elsewhere. An explicit socket name
        // selects the target account's default server rather than the inherited socket.
        tmux_shell_command(&format!("{locale}exec tmux -u -L default {arguments}"))
    }

    pub(super) fn parse_output(&self, result: ExecResult) -> Result<Value, String> {
        let completed = result.ended == Ended::Exited && result.exit_code == Some(0);
        if result.ended == Ended::Exited && result.exit_code == Some(127) {
            return Err("Lunport could not find tmux on the remote SSH PATH. Install tmux or add it to the SSH login's PATH.".into());
        }
        if no_server(&result) {
            return if matches!(self, Self::ListSessions { .. }) {
                Ok(json!({ "sessions": [], "limit": ROW_LIMIT, "truncated": false }))
            } else {
                Err(
                    "The remote tmux server or target no longer exists. Discover the target again."
                        .into(),
                )
            };
        }
        // The guard names its target first, so tmux refusing that target means nothing ran.
        if !matches!(self, Self::ListSessions { .. } | Self::CreateSession { .. })
            && missing_target(&result)
        {
            return Err("The tmux target changed or ended. Discover it again.".into());
        }
        if completed && result.stderr.is_empty() {
            match result.stdout.as_slice() {
                b"LUNPORT_TMUX_STALE\n" | b"LUNPORT_TMUX_STALE\r\n" => {
                    return Err("The tmux target changed or ended. Discover it again.".into());
                }
                b"LUNPORT_TMUX_BLOCKED\n" | b"LUNPORT_TMUX_BLOCKED\r\n" => {
                    return Err("Input is unavailable for an exited pane, a pane in tmux mode, a synchronized window, or a pane with input disabled.".into());
                }
                _ => {}
            }
        }
        if matches!(self, Self::CreateSession { .. })
            && result.ended == Ended::Exited
            && result.exit_code == Some(1)
            && result.stdout.is_empty()
            && String::from_utf8_lossy(&result.stderr)
                .trim_end()
                .starts_with("duplicate session: ")
        {
            return Err("A tmux session already has that name.".into());
        }
        let cut = result.ended == Ended::Truncated && result.truncated;
        if cut && matches!(self, Self::ReadPane { .. }) {
            return Err("The remote tmux capture exceeded the SSH output limit. Request fewer lines or use a narrower pane.".into());
        }
        if !result.stderr.is_empty() || !(completed || cut && !self.requires_review()) {
            return Err(if self.requires_review() {
                UNKNOWN_WRITE.into()
            } else if matches!(result.ended, Ended::TimedOut) {
                "The remote tmux operation timed out.".into()
            } else {
                "The remote tmux operation failed. Check the remote tmux server and discover the target again.".into()
            });
        }
        match self {
            Self::ListSessions { .. } => {
                let (sessions, truncated) = rows(&result.stdout, cut, session_row)?;
                Ok(json!({ "sessions": sessions, "limit": ROW_LIMIT, "truncated": truncated }))
            }
            Self::ListPanes { session, .. } => {
                let (panes, truncated) = rows(&result.stdout, cut, |row| pane_row(row, session))?;
                Ok(json!({ "panes": panes, "limit": ROW_LIMIT, "truncated": truncated }))
            }
            Self::ReadPane { lines, .. } => capture(&result.stdout, *lines),
            Self::CreateSession { .. } => {
                let output = std::str::from_utf8(&result.stdout).map_err(|_| UNKNOWN_WRITE)?;
                let mut lines = output.lines();
                let session = lines.next().and_then(|row| session_row(row).ok());
                match session {
                    Some(session) if lines.next().is_none() => Ok(session),
                    _ => Err(UNKNOWN_WRITE.into()),
                }
            }
            Self::SendInput { enter, .. } if marker(&result.stdout, SENT) == Some(&[]) => {
                Ok(json!({ "sent": true, "enter": enter }))
            }
            Self::SendInput { .. } => Err(UNKNOWN_WRITE.into()),
        }
    }
}

fn valid_line(value: &str, limit: usize) -> bool {
    !value.is_empty()
        && value.len() <= limit
        && !value
            .chars()
            .any(|c| c.is_control() || is_deceptive_format(c))
}

fn valid_id(value: &str, prefix: char) -> bool {
    value.strip_prefix(prefix).is_some_and(|digits| {
        (1..=10).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit())
    })
}

// This delimiter separates only generated IDs and counters. User text is excluded
// from the guard and the nested command is run on the same server without a shell.
fn guard(session: &Identity, target: Option<&Target>, command: &str) -> String {
    let mut actual = "#{session_id}:#{session_created}:#{pid}:#{start_time}".to_owned();
    let mut expected = format!(
        "{}:{}:{}",
        session.session_id, session.session_created, session.server
    );
    let address = if let Some(target) = target {
        actual.push_str(":#{window_id}:#{pane_id}");
        write!(&mut expected, ":{}:{}", target.window_id, target.pane_id).unwrap();
        target.address()
    } else {
        format!("{}:", session.session_id)
    };
    format!(
        "if-shell -F -t {} {} {} {}",
        shell_quote(&address),
        shell_quote(&format!("#{{==:{actual},{expected}}}")),
        shell_quote(command),
        shell_quote(&format!("display-message -p {STALE}")),
    )
}

fn tmux_quote(value: &str) -> String {
    let mut quoted = String::from("\"");
    for ch in value.chars() {
        match ch {
            '\t' => quoted.push_str("\\t"),
            '\\' | '"' | '$' | '~' => {
                quoted.push('\\');
                quoted.push(ch);
            }
            _ => quoted.push(ch),
        }
    }
    quoted.push('"');
    quoted
}

fn no_server(result: &ExecResult) -> bool {
    result.ended == Ended::Exited
        && result.exit_code == Some(1)
        && result.stdout.is_empty()
        && String::from_utf8_lossy(&result.stderr).lines().any(|line| {
            line.starts_with("no server running on ")
                || (line.starts_with("error connecting to ")
                    && line.ends_with(" (No such file or directory)"))
        })
}

fn missing_target(result: &ExecResult) -> bool {
    let stderr = String::from_utf8_lossy(&result.stderr);
    result.ended == Ended::Exited
        && result.exit_code == Some(1)
        && result.stdout.is_empty()
        && !stderr.trim().is_empty()
        && stderr.lines().all(|line| {
            ["can't find session: ", "can't find window: ", "can't find pane: "]
                .iter()
                .any(|prefix| line.starts_with(prefix))
        })
}

fn rows(
    bytes: &[u8],
    cut: bool,
    parse: impl Fn(&str) -> Result<Value, String>,
) -> Result<(Vec<Value>, bool), String> {
    let bytes = if cut {
        bytes
            .iter()
            .rposition(|byte| *byte == b'\n')
            .map_or(&[][..], |i| &bytes[..=i])
    } else {
        bytes
    };
    let text = std::str::from_utf8(bytes).map_err(|_| MALFORMED)?;
    let mut result = Vec::new();
    for row in text.lines() {
        if result.len() == ROW_LIMIT {
            return Ok((result, true));
        }
        result.push(parse(row)?);
    }
    Ok((result, cut))
}

fn metadata_name(value: &str) -> String {
    label(&value.replace("\\\\", "\\"))
}

fn row_identity(id: &str, created: &str, server: &str) -> Result<Identity, String> {
    let identity = Identity {
        session_id: id.into(),
        session_created: created.into(),
        server: server.into(),
    };
    identity.validate().map_err(|_| MALFORMED)?;
    Ok(identity)
}

fn session_row(row: &str) -> Result<Value, String> {
    let fields: Vec<&str> = row.splitn(5, '\t').collect();
    let [id, created, server, destroy, name] = fields.as_slice() else {
        return Err(MALFORMED.into());
    };
    let session = row_identity(id, created, server)?;
    Ok(json!({
        "session": session,
        "name": metadata_name(name),
        "destroy_unattached": !matches!(*destroy, "" | "0" | "off" | "false"),
    }))
}

fn flag(value: &str) -> Result<bool, String> {
    match value {
        "0" => Ok(false),
        "1" => Ok(true),
        _ => Err(MALFORMED.into()),
    }
}

fn pane_row(row: &str, session: &Identity) -> Result<Value, String> {
    let fields: Vec<&str> = row.splitn(11, '\t').collect();
    let [id, created, server, window, pane, window_active, window_index, pane_index, active, dead, name] =
        fields.as_slice()
    else {
        return Err(MALFORMED.into());
    };
    let target = Target {
        session: row_identity(id, created, server)?,
        window_id: (*window).into(),
        pane_id: (*pane).into(),
    };
    target.validate().map_err(|_| MALFORMED)?;
    if &target.session != session {
        return Err(MALFORMED.into());
    }
    Ok(json!({
        "target": target,
        "window_name": metadata_name(name),
        "window_active": flag(window_active)?,
        "window_index": window_index.parse::<u32>().map_err(|_| MALFORMED)?,
        "pane_index": pane_index.parse::<u32>().map_err(|_| MALFORMED)?,
        "pane_active": flag(active)?,
        "pane_dead": flag(dead)?,
    }))
}

fn marker<'a>(data: &'a [u8], expected: &str) -> Option<&'a [u8]> {
    let newline = data.iter().position(|byte| *byte == b'\n')?;
    let marker = &data[..newline];
    (marker.strip_suffix(b"\r").unwrap_or(marker) == expected.as_bytes())
        .then(|| &data[newline + 1..])
}

fn capture(data: &[u8], lines: usize) -> Result<Value, String> {
    let captured = marker(data, READ).ok_or(MALFORMED)?;
    let text = printable(&String::from_utf8_lossy(captured));
    // tmux includes unused screen rows at the bottom of the pane.
    let content = text.trim_end_matches('\n');
    let keep_newline = !content.is_empty() && content.len() < text.len();
    let text = &text[..content.len() + usize::from(keep_newline)];
    let start = text
        .strip_suffix('\n')
        .unwrap_or(&text)
        .rmatch_indices('\n')
        .nth(lines - 1)
        .map_or(0, |(index, _)| index + 1);
    let mut truncated = start > 0;
    let mut text = &text[start..];
    if text.len() > READ_LIMIT {
        let mut start = text.len() - READ_LIMIT;
        while !text.is_char_boundary(start) {
            start += 1;
        }
        text = &text[start..];
        truncated = true;
    }
    Ok(json!({ "text": text, "lines": lines, "byte_limit": READ_LIMIT, "truncated": truncated }))
}

#[cfg(test)]
mod tests;
