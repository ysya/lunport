//! Line-oriented tmux -C protocol. Only typed operations can produce command bytes.
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt::Write;
use std::time::{Duration, Instant};

mod actions;
mod terminate;

const LINE_LIMIT: usize = 1024 * 1024;
const REPLY_LIMIT: usize = 8 * LINE_LIMIT;
// Only the selected window materializes terminal views. Budget both vt100 grids and
// each pane's possible scrollback before a snapshot can reach the view.
const MAX_VISIBLE_PANES: usize = 16;
const MAX_WINDOW_CELLS: usize = 1_048_576;
const MAX_WINDOW_BYTES: usize = 144 * 1024 * 1024;
const MAX_SNAPSHOT_ROWS: usize = 4096;
const PANE_POLL_INTERVAL: Duration = Duration::from_secs(2);
const TIMEOUT: Duration = Duration::from_secs(30);
const SNAPSHOT_FORMAT: &str = "#{session_id}|#{session_created}|#{pid}:#{start_time}|#{window_id}|#{window_index}|#{window_active}|#{window_width}|#{window_height}|#{window_zoomed_flag}|#{pane_id}|#{pane_left}|#{pane_top}|#{pane_width}|#{pane_height}|#{pane_active}|#{pane_dead}|#{destroy-unattached}|#{window_name}";
const MODE_FORMAT: &str = "#{cursor_x}|#{cursor_y}|#{alternate_saved_x}|#{alternate_saved_y}|#{alternate_on}|#{cursor_flag}|#{keypad_cursor_flag}|#{keypad_flag}|#{bracket_paste_flag}|#{mouse_any_flag}|#{mouse_button_flag}|#{mouse_standard_flag}|#{mouse_sgr_flag}|#{mouse_utf8_flag}|#{origin_flag}|#{insert_flag}|#{wrap_flag}";

#[derive(Debug, Clone)]
pub struct Pane {
    pub id: String,
    pub left: u16,
    pub top: u16,
    pub width: u16,
    pub height: u16,
    pub active: bool,
    pub visible: bool,
    pub dead: bool,
}
#[derive(Debug, Clone)]
pub struct Window {
    pub id: String,
    pub name: String,
    pub active_pane_id: String,
    pub index: u32,
    pub width: u16,
    pub height: u16,
    pub panes: Vec<Pane>,
    pub zoomed: bool,
}
#[derive(Debug, Clone)]
pub struct Snapshot {
    pub session_id: String,
    pub session_name: String,
    pub session_created: String,
    pub server: String,
    pub destroy_unattached: bool,
    pub active_window_id: String,
    pub windows: Vec<Window>,
}
fn within_window_budget(count: usize, cells: usize) -> bool {
    count <= MAX_VISIBLE_PANES
        && cells <= MAX_WINDOW_CELLS
        && cells * 2 * size_of::<vt100::Cell>()
            + count * lunport_terminal_replay::HISTORY_CELL_BYTES
            <= MAX_WINDOW_BYTES
}

impl Snapshot {
    pub fn can_extend_layout(&self, window: &Window, split: bool) -> bool {
        if self
            .windows
            .iter()
            .map(|window| window.panes.len())
            .sum::<usize>()
            >= MAX_SNAPSHOT_ROWS
        {
            return false;
        }
        !split
            || within_window_budget(
                window.panes.len() + 1,
                usize::from(window.width) * usize::from(window.height),
            )
    }
}

#[derive(Debug)]
pub enum Update {
    Topology,
    Snapshot(Snapshot),
    NewWindow(String),
    Capture(String, Vec<u8>),
    CaptureError(String, String),
    SnapshotError(String),
    Output(String, Vec<u8>),
    Error(String),
    CloseWorkspace,
    Exit(String),
}

fn id(value: &str, prefix: u8) -> Result<&str, String> {
    let bytes = value.as_bytes();
    if (2..=11).contains(&bytes.len())
        && bytes[0] == prefix
        && bytes[1..].iter().all(u8::is_ascii_digit)
    {
        Ok(value)
    } else {
        Err("Invalid tmux target ID.".into())
    }
}
fn number<T: std::str::FromStr>(value: &str) -> Result<T, String> {
    if value.bytes().all(|b| b.is_ascii_digit())
        && let Ok(n) = value.parse()
    {
        return Ok(n);
    }
    Err("Invalid number in tmux response.".into())
}
fn dimensions(w: u16, h: u16) -> Result<(), String> {
    if (1..=4096).contains(&w)
        && (1..=4096).contains(&h)
        && u32::from(w) * u32::from(h) <= 2_097_152
    {
        Ok(())
    } else {
        Err("Unsupported tmux viewport.".into())
    }
}
type Lines = Vec<Vec<u8>>;
fn snapshot(lines: &[Vec<u8>], session: &(String, String)) -> Result<Snapshot, String> {
    if lines.len() > MAX_SNAPSHOT_ROWS {
        return Err("Too many tmux snapshot rows.".into());
    }
    let mut windows = BTreeMap::new();
    let mut membership = HashMap::new();
    let mut current = None;
    let mut identity = None;
    let mut destroy_unattached = false;
    for bytes in lines {
        let row = String::from_utf8_lossy(bytes);
        let f: Vec<_> = row.splitn(18, '|').collect();
        if f.len() != 18
            || f[0] != session.0
            || number::<u64>(f[1]).is_err()
            || !f[2]
                .split_once(':')
                .is_some_and(|(a, b)| number::<u64>(a).is_ok() && number::<u64>(b).is_ok())
        {
            return Err("Invalid tmux snapshot.".into());
        }
        let row_identity = (f[1], f[2]);
        let (created, server) = identity.get_or_insert_with(|| {
            (row_identity.0.to_owned(), row_identity.1.to_owned())
        });
        if (created.as_str(), server.as_str()) != row_identity {
            return Err("Invalid tmux snapshot.".into());
        }
        destroy_unattached |= !matches!(f[16], "" | "off" | "0" | "false");
        let wid = id(f[3], b'@')?;
        let pid = id(f[9], b'%')?;
        let index = number(f[4])?;
        let width = number(f[6])?;
        let height = number(f[7])?;
        dimensions(width, height)?;
        let window = windows.entry(wid.to_owned()).or_insert_with(|| Window {
            id: wid.into(),
            name: display_name(f[17]),
            zoomed: f[8] == "1",
            index,
            width,
            height,
            panes: vec![],
            active_pane_id: String::new(),
        });
        if f[5] == "1" {
            current = Some(wid.to_owned());
            window.index = index;
        }
        if let Some(existing) = membership.insert(pid.to_owned(), wid.to_owned()) {
            if existing == wid {
                continue;
            }
            return Err("Invalid tmux pane membership.".into());
        }
        let pane = Pane {
            id: pid.into(),
            left: number(f[10])?,
            top: number(f[11])?,
            width: number(f[12])?,
            height: number(f[13])?,
            active: f[14] == "1",
            visible: !window.zoomed || f[14] == "1",
            dead: f[15] == "1",
        };
        dimensions(pane.width, pane.height)?;
        if pane.visible
            && (u32::from(pane.left) + u32::from(pane.width) > u32::from(window.width)
                || u32::from(pane.top) + u32::from(pane.height) > u32::from(window.height))
        {
            return Err("Pane outside tmux window.".into());
        }
        if pane.active {
            window.active_pane_id = pid.into()
        }
        window.panes.push(pane);
    }
    for window in windows.values() {
        let mut visible: Vec<&Pane> = Vec::new();
        let mut cells = 0usize;
        for pane in window.panes.iter().filter(|p| p.visible) {
            let count = visible.len() + 1;
            cells += usize::from(pane.width) * usize::from(pane.height);
            if !within_window_budget(count, cells) {
                return Err("Tmux window exceeds the terminal memory limit.".into());
            }
            if visible.iter().any(|p| {
                pane.left < p.left + p.width
                    && p.left < pane.left + pane.width
                    && pane.top < p.top + p.height
                    && p.top < pane.top + pane.height
            }) {
                return Err("Overlapping visible tmux panes.".into());
            }
            visible.push(pane);
        }
    }
    let mut windows: Vec<_> = windows.into_values().collect();
    windows.sort_by_key(|w| w.index);
    if windows.iter().any(|w| w.active_pane_id.is_empty()) {
        return Err("Missing active tmux pane.".into());
    }
    let (session_created, server) = identity.ok_or("Missing active tmux window.")?;
    Ok(Snapshot {
        session_id: session.0.clone(),
        session_name: session.1.clone(),
        session_created,
        server,
        destroy_unattached,
        active_window_id: current.ok_or("Missing active tmux window.")?,
        windows,
    })
}
// tmux stores a doubled backslash in window and session names.
fn display_name(name: &str) -> String {
    name.replace("\\\\", "\\")
}

fn unescape(input: &[u8], capture: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'\\' {
            if capture && input.get(i + 1) == Some(&b'\\') {
                out.push(b'\\');
                i += 2;
                continue;
            }
            if let Some([a @ b'0'..=b'3', b @ b'0'..=b'7', c @ b'0'..=b'7']) =
                input.get(i + 1..i + 4)
            {
                out.push((a - b'0') * 64 + (b - b'0') * 8 + (c - b'0'));
                i += 4;
                continue;
            }
        }
        out.push(input[i]);
        i += 1;
    }
    out
}
fn rows(out: &mut Vec<u8>, lines: &Lines) {
    for (i, line) in lines.iter().enumerate() {
        if i > 0 {
            out.extend_from_slice(b"\r\n")
        }
        out.extend(unescape(line, true));
    }
}
fn capture(replies: &[Lines]) -> Result<Vec<u8>, String> {
    let [meta, saved, screen, pending] = replies else {
        return Err("Missing tmux capture replies.".into());
    };
    let modes = std::str::from_utf8(meta.first().ok_or("Missing tmux pane modes.")?)
        .map_err(|_| "Invalid tmux modes.")?;
    let f: Vec<_> = modes.split('|').collect();
    if f.len() != 17 {
        return Err("Invalid tmux modes.".into());
    }
    let position = |x: u32, y: u32| format!("\x1b[{};{}H", u64::from(y) + 1, u64::from(x) + 1);
    let mut out = vec![];
    if f[4] == "1" {
        rows(&mut out, saved);
        let (x, y) = (number(f[2])?, number(f[3])?);
        let saved_pos = if x < 65536 && y < 65536 {
            position(x, y)
        } else {
            position(0, 0)
        };
        out.extend(saved_pos.bytes());
        out.extend_from_slice(b"\x1b[?1049h");
    }
    rows(&mut out, screen);
    if f[14] == "1" {
        out.extend_from_slice(b"\x1b[?6h")
    }
    out.extend(position(number(f[0])?, number(f[1])?).bytes());
    for (i, val, seq) in [
        (5, "0", "\x1b[?25l"),
        (6, "1", "\x1b[?1h"),
        (7, "1", "\x1b="),
        (8, "1", "\x1b[?2004h"),
    ] {
        if f[i] == val {
            out.extend(seq.bytes())
        }
    }
    for group in [
        &[(9, "\x1b[?1003h"), (10, "\x1b[?1002h"), (11, "\x1b[?1000h")][..],
        &[(12, "\x1b[?1006h"), (13, "\x1b[?1005h")][..],
    ] {
        if let Some((_, seq)) = group.iter().find(|(i, _)| f[*i] == "1") {
            out.extend(seq.bytes())
        }
    }
    if f[15] == "1" {
        out.extend_from_slice(b"\x1b[4h")
    }
    if f[16] == "0" {
        out.extend_from_slice(b"\x1b[?7l")
    }
    if let Some(line) = pending.first() {
        out.extend(unescape(line, true))
    }
    Ok(out)
}

#[derive(Clone, Copy)]
pub enum Split {
    Horizontal,
    Vertical,
}

enum Kind {
    Layout,
    NewWindow,
    Snapshot,
    Capture(String),
    Action,
    EndSession,
    SubscribePaneState,
}
#[derive(PartialEq, Eq)]
enum PaneWatch {
    Unrequested,
    Pending,
    Subscribed,
    Poll,
}
struct Request {
    kind: Kind,
    expected: usize,
    replies: Vec<Lines>,
    bytes: usize,
    started: Instant,
}
struct Reply {
    guard: String,
    requested: bool,
    startup: bool,
    lines: Lines,
    size: usize,
}
pub struct Control {
    session: Option<(String, String)>,
    startup: Instant,
    startup_message: String,
    closed: bool,
    line: Vec<u8>,
    reply: Option<Reply>,
    requests: VecDeque<Request>,
    queued_bytes: usize,
    topology_announced: bool,
    dirty: bool,
    pane_watch: PaneWatch,
    last_snapshot: Instant,
}
impl Control {
    pub fn new() -> Self {
        Self {
            session: None,
            startup: Instant::now(),
            startup_message: String::new(),
            closed: false,
            line: vec![],
            reply: None,
            requests: VecDeque::new(),
            queued_bytes: 0,
            topology_announced: false,
            dirty: false,
            pane_watch: PaneWatch::Unrequested,
            last_snapshot: Instant::now(),
        }
    }
    pub fn dispatch(
        &mut self,
        command: impl FnOnce(&mut Self) -> Result<Vec<u8>, String>,
        send: impl FnOnce(&[u8]) -> Result<(), String>,
    ) -> Result<(), String> {
        let wire = command(self)?;
        if wire.is_empty() {
            return Ok(());
        }
        if let Err(reason) = send(&wire) {
            // Nonempty wire corresponds to exactly one newly queued request.
            // The transport rejected this whole frame before any bytes were sent.
            let unsent = self.requests.pop_back().expect("queued tmux command");
            self.queued_bytes -= unsent.bytes;
            match unsent.kind {
                Kind::Snapshot => {
                    self.dirty = true;
                    self.topology_announced = false;
                }
                Kind::SubscribePaneState => self.pane_watch = PaneWatch::Poll,
                _ => {}
            }
            return Err(reason);
        }
        Ok(())
    }

    fn enqueue(&mut self, kind: Kind, commands: Vec<String>) -> Result<Vec<u8>, String> {
        if self.closed || self.session.is_none() {
            return Err("The tmux client is not attached.".into());
        }
        let size = commands.iter().map(|c| c.len() + 3).sum::<usize>();
        if self.requests.len() >= 128 || self.queued_bytes + size > 400 * 1024 {
            return Err("Too many pending tmux commands.".into());
        }
        self.queued_bytes += size;
        self.requests.push_back(Request {
            kind,
            expected: commands.len(),
            replies: vec![],
            bytes: size,
            started: Instant::now(),
        });
        let mut wire = commands.join(" ; ").into_bytes();
        wire.push(b'\n');
        Ok(wire)
    }
    fn session_id(&self) -> Result<&str, String> {
        self.session
            .as_ref()
            .map(|s| s.0.as_str())
            .ok_or_else(|| "Waiting for tmux attachment.".into())
    }
    pub fn subscribe_pane_state(&mut self) -> Result<Vec<u8>, String> {
        if self.pane_watch != PaneWatch::Unrequested {
            return Ok(vec![]);
        }
        let wire = self.enqueue(
            Kind::SubscribePaneState,
            vec!["refresh-client -B 'lunport-pane-state:%*:#{pane_dead}'".into()],
        )?;
        self.pane_watch = PaneWatch::Pending;
        Ok(wire)
    }
    pub fn snapshot(&mut self) -> Result<Vec<u8>, String> {
        if self
            .requests
            .iter()
            .any(|r| matches!(r.kind, Kind::Snapshot))
        {
            return Ok(vec![]);
        }
        let sid = self.session_id()?;
        let result = self.enqueue(
            Kind::Snapshot,
            vec![format!("list-panes -s -t '{sid}:' -F '{SNAPSHOT_FORMAT}'")],
        );
        if result.is_ok() {
            self.last_snapshot = Instant::now();
        }
        self.topology_announced = false;
        self.dirty = result.is_err();
        result
    }
    pub fn capture(&mut self, pane: &str) -> Result<Vec<u8>, String> {
        let p = id(pane, b'%')?;
        self.enqueue(
            Kind::Capture(p.into()),
            vec![
                format!("display-message -p -t {p} '{MODE_FORMAT}'"),
                format!("capture-pane -p -a -q -e -C -N -t {p}"),
                format!("capture-pane -p -e -C -N -S -300 -t {p}"),
                format!("capture-pane -p -P -C -t {p}"),
            ],
        )
    }
    pub fn new_window(&mut self) -> Result<Vec<u8>, String> {
        let session = self.session_id()?;
        self.enqueue(Kind::NewWindow, vec![format!("new-window -P -F '#{{window_id}}' -t '{session}:'")])
    }

    pub fn split_pane(&mut self, pane: &str, direction: Split) -> Result<Vec<u8>, String> {
        let pane = id(pane, b'%')?;
        let flag = match direction {
            Split::Horizontal => "-h",
            Split::Vertical => "-v",
        };
        self.enqueue(Kind::Layout, vec![format!("split-window {flag} -t {pane}")])
    }

    pub fn select_window(&mut self, window: &str) -> Result<Vec<u8>, String> {
        let w = id(window, b'@')?;
        let s = self.session_id()?;
        self.enqueue(Kind::Action, vec![format!("select-window -t '{s}:{w}'")])
    }
    pub fn select_pane(&mut self, pane: &str) -> Result<Vec<u8>, String> {
        let p = id(pane, b'%')?;
        self.enqueue(Kind::Action, vec![format!("select-pane -t {p}")])
    }
    pub fn resize(&mut self, width: u16, height: u16) -> Result<Vec<u8>, String> {
        dimensions(width, height)?;
        self.enqueue(
            Kind::Action,
            vec![format!("refresh-client -C {width}x{height}")],
        )
    }
    pub fn send_input(&mut self, pane: &str, input: &[u8]) -> Result<Vec<u8>, String> {
        let p = id(pane, b'%')?;
        if input.len() > 128 * 1024 {
            return Err("Tmux input too large.".into());
        }
        if input.is_empty() {
            return Ok(vec![]);
        }
        let commands = input
            .chunks(1024)
            .map(|chunk| {
                let mut s = format!("send-keys -H -t {p}");
                for b in chunk {
                    write!(s, " {b:02x}").unwrap()
                }
                s
            })
            .collect();
        self.enqueue(Kind::Action, commands)
    }
    fn exit(&mut self, update: Update, out: &mut Vec<Update>) {
        if !self.closed {
            self.closed = true;
            self.requests.clear();
            self.reply = None;
            self.line.clear();
            out.push(update)
        }
    }
    pub fn tick(&mut self) -> Vec<Update> {
        let mut out = vec![];
        if !self.closed
            && (self.session.is_none() && self.startup.elapsed() >= TIMEOUT
                || self
                    .requests
                    .front()
                    .is_some_and(|r| r.started.elapsed() >= TIMEOUT))
        {
            self.exit(Update::Exit("The tmux client stopped responding.".into()), &mut out)
        }
        if self.pane_watch == PaneWatch::Poll
            && self.last_snapshot.elapsed() >= PANE_POLL_INTERVAL
            && !self
                .requests
                .iter()
                .any(|r| matches!(r.kind, Kind::Snapshot))
        {
            self.dirty = true;
        }
        self.announce(&mut out);
        out
    }
    fn announce(&mut self, out: &mut Vec<Update>) {
        if !self.closed
            && self.session.is_some()
            && self.dirty
            && !self.topology_announced
            && !self
                .requests
                .iter()
                .any(|r| matches!(r.kind, Kind::Snapshot))
        {
            self.topology_announced = true;
            out.push(Update::Topology)
        }
    }
    pub fn feed(&mut self, bytes: &[u8]) -> Vec<Update> {
        let mut out = vec![];
        for chunk in bytes.split_inclusive(|b| *b == b'\n') {
            if self.closed {
                break;
            }
            let part = chunk.strip_suffix(b"\n");
            let fragment = part.unwrap_or(chunk);
            if self.line.len() + fragment.len() > LINE_LIMIT {
                self.exit(Update::Exit("A tmux control line is too large.".into()), &mut out);
                break;
            }
            self.line.extend_from_slice(fragment);
            if part.is_some() {
                let mut line = std::mem::take(&mut self.line);
                self.accept(&line, &mut out);
                line.clear();
                self.line = line;
            }
        }
        self.announce(&mut out);
        out
    }
    fn accept(&mut self, line: &[u8], out: &mut Vec<Update>) {
        let guard = guard(line);
        if let Some(reply) = self.reply.as_mut() {
            if let Some((typ, key, _)) = guard
                && typ != "%begin"
                && key == reply.guard
            {
                let reply = self.reply.take().unwrap();
                self.finish(reply, typ == "%error", out);
            } else if reply.requested || reply.startup {
                reply.size += line.len() + 1;
                if reply.size > REPLY_LIMIT || reply.lines.len() >= 32768 {
                    self.exit(Update::Exit("A tmux command response is too large.".into()), out)
                } else {
                    reply.lines.push(line.to_vec())
                }
            }
            return;
        }
        if let Some(("%begin", key, flags)) = guard {
            self.reply = Some(Reply {
                guard: key.into(),
                requested: flags & 1 != 0 && !self.requests.is_empty(),
                startup: self.session.is_none(),
                lines: vec![],
                size: 0,
            });
            return;
        }
        let (event, rest) = split(line);
        match event {
            b"%exit" => {
                // After attachment, tmux uses a bare %exit for a clean detach,
                // including when the last pane in the last window exits.
                let update = if !rest.is_empty() {
                    Update::Exit(short(rest))
                } else if self.session.is_some() {
                    Update::CloseWorkspace
                } else if !self.startup_message.is_empty() {
                    Update::Exit(self.startup_message.clone())
                } else {
                    Update::Exit("The tmux client detached.".into())
                };
                self.exit(update, out)
            }
            b"%session-changed" | b"%session-renamed" => {
                let (raw, name) = split(rest);
                let Ok(s) = std::str::from_utf8(raw) else {
                    return;
                };
                if id(s, b'$').is_err() {
                    return;
                }
                if event == b"%session-renamed" && !self.session.as_ref().is_some_and(|v| v.0 == s)
                {
                    return;
                }
                if self.session.as_ref().is_some_and(|v| v.0 != s) {
                    // With detach-on-destroy off, tmux can move this client to a sibling session.
                    self.exit(Update::CloseWorkspace, out);
                    return;
                }
                self.session = Some((s.into(), display_name(&String::from_utf8_lossy(name))));
                self.dirty = true;
            }
            b"%output" | b"%extended-output" => {
                let Some(space) = rest.iter().position(|b| *b == b' ') else {
                    return;
                };
                let Ok(p) = std::str::from_utf8(&rest[..space]) else {
                    return;
                };
                if id(p, b'%').is_err() {
                    return;
                }
                let mut data = &rest[space + 1..];
                if event == b"%extended-output" {
                    let (age, _) = split(data);
                    if age.is_empty() || !age.iter().all(u8::is_ascii_digit) {
                        return;
                    }
                    let Some(i) = data.windows(3).position(|s| s == b" : ") else {
                        return;
                    };
                    data = &data[i + 3..];
                }
                out.push(Update::Output(p.into(), unescape(data, false)))
            }
            b"%subscription-changed" => {
                let (name, rest) = split(rest);
                let (session, _) = split(rest);
                if name == b"lunport-pane-state"
                    && self.session.as_ref().is_some_and(|s| s.0.as_bytes() == session)
                {
                    self.dirty = true;
                }
            }
            b"%layout-change"
            | b"%session-window-changed"
            | b"%sessions-changed"
            | b"%window-add"
            | b"%window-close"
            | b"%window-pane-changed"
            | b"%window-renamed"
            | b"%unlinked-window-close" => self.dirty = true,
            _ => {}
        }
    }
    fn finish(&mut self, mut reply: Reply, failed: bool, out: &mut Vec<Update>) {
        if reply.startup && !reply.lines.is_empty() {
            self.startup_message = short(&reply.lines[0]);
        }
        if !reply.requested {
            return;
        }
        let Some(req) = self.requests.front_mut() else {
            return;
        };
        if !failed {
            if matches!(
                req.kind,
                Kind::Action | Kind::Layout | Kind::EndSession | Kind::SubscribePaneState
            ) {
                // Input batches can have 128 replies. Only their completion matters.
                req.replies.push(Vec::new());
            } else {
                req.replies.push(std::mem::take(&mut reply.lines));
            }
            if req.replies.len() < req.expected {
                return;
            }
        }
        let req = self.requests.pop_front().unwrap();
        self.queued_bytes -= req.bytes;
        if failed {
            let reason = reply
                .lines
                .first()
                .map(|l| short(l))
                .unwrap_or_else(|| "The tmux command failed.".into());
            out.push(match req.kind {
                Kind::Capture(pane) => Update::CaptureError(pane, reason),
                Kind::Snapshot => Update::SnapshotError(reason),
                Kind::Action | Kind::Layout | Kind::NewWindow | Kind::EndSession => Update::Error(reason),
                Kind::SubscribePaneState => {
                    // Older tmux servers may reject -B. Keep the attachment and poll.
                    self.pane_watch = PaneWatch::Poll;
                    return;
                }
            });
            return;
        }
        let update = match req.kind {
            Kind::Snapshot => match snapshot(&req.replies[0], self.session.as_ref().unwrap()) {
                Ok(snapshot) => Update::Snapshot(snapshot),
                Err(reason) => Update::SnapshotError(reason),
            },
            Kind::Capture(p) => match capture(&req.replies) {
                Ok(bytes) => Update::Capture(p, bytes),
                Err(reason) => Update::CaptureError(p, reason),
            },
            Kind::Layout => {
                self.dirty = true;
                return;
            }
            Kind::NewWindow => {
                self.dirty = true;
                match req.replies[0].as_slice() {
                    [row] => std::str::from_utf8(row).ok().and_then(|value| id(value, b'@').ok()),
                    _ => None,
                }.map_or_else(|| Update::Error("Could not identify the new tmux window.".into()), |id| Update::NewWindow(id.to_owned()))
            }
            Kind::Action => return,
            Kind::SubscribePaneState => {
                self.pane_watch = PaneWatch::Subscribed;
                return;
            }
            Kind::EndSession => {
                self.exit(Update::CloseWorkspace, out);
                return;
            }
        };
        out.push(update);
    }
}
fn short(line: &[u8]) -> String {
    String::from_utf8_lossy(&line[..line.len().min(1024)]).into()
}
fn split(input: &[u8]) -> (&[u8], &[u8]) {
    input
        .iter()
        .position(|b| *b == b' ')
        .map_or((input, &[]), |i| (&input[..i], &input[i + 1..]))
}
fn guard(line: &[u8]) -> Option<(&str, &str, u32)> {
    if line.len() > 128 {
        return None;
    }
    let (kind, key) = std::str::from_utf8(line).ok()?.split_once(' ')?;
    if !matches!(kind, "%begin" | "%end" | "%error") {
        return None;
    }
    let mut fields = key.split(' ');
    number::<u64>(fields.next()?).ok()?;
    number::<u64>(fields.next()?).ok()?;
    let flags = number(fields.next()?).ok()?;
    fields.next().is_none().then_some((kind, key, flags))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn attached() -> Control {
        let mut c = Control::new();
        assert!(matches!(
            &c.feed(b"%begin 2 1 0\n%end 2 1 0\n%session-changed $0 scratch\n")[..],
            [Update::Topology]
        ));
        c
    }
    fn frame(seq: u32, text: &[u8]) -> Vec<u8> {
        let mut data = format!("%begin 2 {seq} 1\n").into_bytes();
        data.extend(text);
        data.extend(format!("%end 2 {seq} 1\n").bytes());
        data
    }
    #[test]
    fn rejects_rows_from_different_tmux_session_instances() {
        let session = ("$3".to_owned(), "main".to_owned());
        let first = b"$3|2|4:5|@12|0|1|80|24|0|%0|0|0|80|24|1|0|off|shell".to_vec();
        let other = |created, server| {
            format!("$3|{created}|{server}|@13|1|0|80|24|0|%1|0|0|80|24|1|0|off|logs")
                .into_bytes()
        };
        assert!(snapshot(&[first.clone(), other("2", "4:5")], &session).is_ok());
        assert!(snapshot(&[first.clone(), other("3", "4:5")], &session).is_err());
        assert!(snapshot(&[first, other("2", "6:5")], &session).is_err());
    }

    #[test]
    fn bounds_visible_layouts_before_constructing_terminals() {
        let session = ("$1".to_string(), "test".to_string());
        let row = |id, left, width, height, zoom, active| {
            format!(
                "$1|1|1:1|@1|1|1|4096|512|{zoom}|%{id}|{left}|0|{width}|{height}|{active}|0|off|test"
            )
            .into_bytes()
        };
        assert!(
            snapshot(
                &[row(0, 0, 80, 24, 0, 1), row(1, 0, 80, 24, 0, 0)],
                &session
            )
            .is_err()
        );
        assert!(
            snapshot(
                &(0..17)
                    .map(|i| row(i, i, 1, 1, 0, (i == 0) as u8))
                    .collect::<Vec<_>>(),
                &session
            )
            .is_err()
        );
        assert!(snapshot(&[row(0, 0, 4096, 512, 0, 1)], &session).is_err());
        let expensive = (0..16)
            .map(|i| row(i, i * 128, 128, 512, 0, (i == 0) as u8))
            .collect::<Vec<_>>();
        assert!(snapshot(&expensive, &session).is_err());
        let zoomed = row(0, 0, 4096, 24, 1, 1);
        assert!(snapshot(&[zoomed.clone(), row(1, 0, 80, 24, 1, 0), zoomed], &session).is_ok());
    }

    #[test]
    fn rejected_input_keeps_the_client_and_queued_replies_intact() {
        let mut c = attached();
        c.select_pane("%1").unwrap();
        let before = c.queued_bytes;
        let (tx, _rx) = std::sync::mpsc::sync_channel(1);
        tx.send(()).unwrap();
        assert!(
            c.dispatch(
                |c| c.send_input("%1", &[0; 131073]),
                |_| panic!("oversize frame reached transport")
            )
            .is_err()
        );
        assert_eq!(
            c.dispatch(
                |c| c.send_input("%1", b"x"),
                |_| tx.try_send(()).map_err(|_| "queue full".to_owned())
            )
            .unwrap_err(),
            "queue full"
        );
        assert_eq!(c.queued_bytes, before);
        assert_eq!(c.requests.len(), 1);
        assert!(c.feed(&frame(2, b"")).is_empty());
        assert!(c.requests.is_empty());
        assert!(
            c.dispatch(Control::snapshot, |_| Err("full".into()))
                .is_err()
        );
        assert!(matches!(&c.tick()[..], [Update::Topology]));
        c.dispatch(|c| c.send_input("%1", b"y"), |_| Ok(()))
            .unwrap();
        assert!(c.feed(&frame(3, b"")).is_empty());
        assert!(!c.closed && c.requests.is_empty());
    }
    #[test]
    fn layout_actions_are_typed_bounded_and_refresh_on_success() {
        let mut c = attached();
        c.snapshot().unwrap();
        c.feed(&frame(
            1,
            b"$0|2|4:5|@0|0|1|80|24|0|%0|0|0|80|24|1|0|off|shell\n",
        ));
        assert!(c.split_pane("@1", Split::Horizontal).is_err());
        assert_eq!(c.new_window().unwrap(), b"new-window -P -F '#{window_id}' -t '$0:'\n");
        assert!(matches!(&c.feed(&frame(1, b"@2\n"))[..], [Update::NewWindow(id), Update::Topology] if id == "@2"));
        assert_eq!(
            c.split_pane("%12", Split::Horizontal).unwrap(),
            b"split-window -h -t %12\n"
        );
        assert_eq!(
            c.split_pane("%12", Split::Vertical).unwrap(),
            b"split-window -v -t %12\n"
        );
        for _ in 2..128 {
            c.new_window().unwrap();
        }
        assert!(c.new_window().is_err());
        assert!(c.split_pane("%12", Split::Vertical).is_err());
        assert!(Control::new().new_window().is_err());
    }

    #[test]
    fn splitting_at_the_pane_limit_keeps_the_existing_layout_accessible() {
        let mut c = attached();
        c.snapshot().unwrap();
        let updates = c.feed(&frame(
            1,
            b"$0|2|4:5|@0|0|1|80|24|0|%0|0|0|80|24|1|0|off|shell\n",
        ));
        let Update::Snapshot(mut model) = updates.into_iter().next().unwrap() else {
            panic!()
        };
        assert!(model.can_extend_layout(&model.windows[0], true));
        let pane = model.windows[0].panes[0].clone();
        model.windows[0]
            .panes
            .resize(MAX_VISIBLE_PANES, pane.clone());
        assert!(!model.can_extend_layout(&model.windows[0], true));
        assert!(model.can_extend_layout(&model.windows[0], false));
        model.windows[0].panes.resize(MAX_SNAPSHOT_ROWS, pane);
        assert!(!model.can_extend_layout(&model.windows[0], false));
    }

    #[test]
    fn targets_and_binary_input() {
        let mut c = attached();
        assert!(c.send_input("%0;kill-session", b"key").is_err());
        assert!(c.select_window("@1\n").is_err());
        assert_eq!(
            c.send_input("%12", b"\xff\n;").unwrap(),
            b"send-keys -H -t %12 ff 0a 3b\n"
        );
        assert!(c.feed(b"%extended-out").is_empty());
        assert!(
            matches!(&c.feed(b"put %12 2 future : \\377\\134\\012\n")[..],[Update::Output(id,b)] if id=="%12" && b==b"\xff\\\n")
        );
    }
    #[test]
    fn snapshots_coalesce_and_keep_zoom_and_window_names() {
        let mut c = attached();
        c.snapshot().unwrap();
        assert!(c.feed(b"%layout-change @0\n%window-add @2\n").is_empty());
        let data=frame(4,b"$0|2|4:5|@0|0|1|80|24|1|%0|0|0|80|24|1|0|on|a|b\n$0|2|4:5|@0|0|1|80|24|1|%1|41|0|39|24|0|1|off|a|b\n");
        let updates = c.feed(&data);
        assert!(
            matches!(&updates[..],[Update::Snapshot(s),Update::Topology] if s.destroy_unattached && s.windows[0].name=="a|b" && s.windows[0].zoomed && !s.windows[0].panes[1].visible && s.windows[0].panes[1].dead)
        );
    }
    #[test]
    fn capture_keeps_guard_like_rows_and_applies_pending_before_later_output() {
        let mut c = attached();
        c.capture("%0").unwrap();
        let mut bytes = frame(3, b"4|2|0|0|1|0|1|1|1|1|1|1|1|1|0|0|1\n");
        bytes.extend(frame(4, b"history\n"));
        bytes.extend(frame(5, b"%output %0 text\n%end 2 99 1\n\\377\n"));
        bytes.extend(frame(6, b"\\033[\n"));
        bytes.extend_from_slice(b"%output %0 31m\n");
        let updates = c.feed(&bytes);
        let [Update::Capture(_, data), Update::Output(_, next)] = &updates[..] else {
            panic!()
        };
        assert!(
            data.starts_with(b"history\x1b[1;1H\x1b[?1049h%output %0 text\r\n%end 2 99 1\r\n\xff")
        );
        assert!(data.ends_with(b"\x1b[?1006h\x1b["));
        assert_eq!(next, b"31m");
    }
    #[test]
    fn failure_bounds_and_deadlines() {
        let mut c = Control::new();
        assert!(
            matches!(&c.feed(b"%begin 1 2 0\nmissing target\n%error 1 2 0\n%exit\n")[..],[Update::Exit(s)] if s=="missing target")
        );
        let mut c = attached();
        c.capture("%0").unwrap();
        c.select_pane("%1").unwrap();
        assert!(
            matches!(&c.feed(b"%begin 1 2 1\ngone\n%error 1 2 1\n")[..],[Update::CaptureError(p,s)] if p=="%0" && s=="gone")
        );
        assert!(c.feed(&frame(3, b"")).is_empty());
        assert!(c.requests.is_empty());
        c.select_pane("%0").unwrap();
        c.requests.front_mut().unwrap().started -= TIMEOUT;
        assert!(matches!(&c.tick()[..], [Update::Exit(_)]));
        let mut c = Control::new();
        assert!(matches!(
            &c.feed(&vec![0; LINE_LIMIT + 1])[..],
            [Update::Exit(_)]
        ));
    }
}

#[cfg(test)]
mod action_tests {
    use super::*;

    fn attached() -> Control {
        let mut control = Control::new();
        control.feed(b"%begin 2 1 0\n%end 2 1 0\n%session-changed $0 scratch\n");
        control.snapshot().unwrap();
        control.feed(
            b"%begin 2 2 1\n$0|2|4:5|@0|0|1|80|24|1|%0|0|0|80|24|1|1|off|shell\n%end 2 2 1\n",
        );
        control
    }

    #[test]
    fn polls_quiet_panes_and_coalesces_with_in_flight_snapshots() {
        let mut control = attached();
        assert!(control.tick().is_empty());
        control.subscribe_pane_state().unwrap();
        assert!(control.feed(b"%begin 2 3 1\nunknown flag\n%error 2 3 1\n").is_empty());
        control.last_snapshot -= Duration::from_secs(3);
        assert!(matches!(&control.tick()[..], [Update::Topology]));
        assert!(control.tick().is_empty());
        control.snapshot().unwrap();
        assert!(control.tick().is_empty());
        assert!(matches!(
            &control.feed(
                b"%begin 2 3 1\n$0|2|4:5|@0|0|1|80|24|0|%0|0|0|80|24|1|0|off|shell\n%end 2 3 1\n"
            )[..],
            [Update::Snapshot(model)] if !model.windows[0].zoomed && !model.windows[0].panes[0].dead
        ));
    }

    #[test]
    fn subscription_refreshes_only_for_the_attached_session() {
        let mut control = attached();
        control.subscribe_pane_state().unwrap();
        assert!(control.feed(b"%begin 2 3 1\n%end 2 3 1\n").is_empty());
        assert!(control.subscribe_pane_state().unwrap().is_empty());
        control.last_snapshot -= Duration::from_secs(3);
        assert!(control.tick().is_empty());
        assert!(control.feed(b"%subscription-changed unrelated $0 @0 0 %0 : 0\n").is_empty());
        assert!(control.feed(b"%subscription-changed lunport-pane-state $7 @0 0 %0 : 0\n").is_empty());
        assert!(matches!(
            &control.feed(b"%subscription-changed lunport-pane-state $0 @0 0 %0 : 1\n")[..],
            [Update::Topology]
        ));
    }

    #[test]
    fn actions_scope_targets_to_the_attached_session_and_reject_invalid_input() {
        let mut control = attached();
        for invalid in ["", "  ", "bad\nname", "bad\tname", "bad\x7fname"] {
            assert!(control.rename_window("@1", invalid).is_err());
            assert!(control.rename_session(invalid).is_err());
        }
        assert!(control.rename_window("%1", "valid").is_err());
        assert!(control.swap_windows("@1", "@2; display").is_err());
        assert!(control.select_layout("@1", "main-horizontal").is_err());
        assert!(control.toggle_zoom("@1").is_err());
        assert!(control.kill_pane("%2; display").is_err());
        assert!(control.requests.is_empty());
        assert_eq!(control.toggle_zoom("%2").unwrap(), b"resize-pane -Z -t '$0:.%2'\n");
        assert_eq!(control.kill_pane("%2").unwrap(), b"kill-pane -t '$0:.%2'\n");
        assert_eq!(control.respawn_pane("%2").unwrap(), b"respawn-pane -t '$0:.%2'\n");
        assert_eq!(control.select_layout("@1", "tiled").unwrap(), b"select-layout -t '$0:@1' tiled\n");
        assert_eq!(control.swap_windows("@1", "@2").unwrap(), b"swap-window -d -s '$0:@1' -t '$0:@2'\n");
    }

    #[test]
    fn break_pane_returns_the_new_window_id() {
        let mut control = attached();
        assert_eq!(
            control.break_pane("%2").unwrap(),
            b"break-pane -P -F '#{window_id}' -s '$0:.%2' -t '$0:'\n"
        );
        assert!(matches!(
            &control.feed(b"%begin 2 3 1\n@12\n%end 2 3 1\n")[..],
            [Update::NewWindow(id), Update::Topology] if id == "@12"
        ));
    }
}
