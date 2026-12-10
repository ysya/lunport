use serde_json::{json, Value};

const SESSION_FIELDS: &[&str] = &["session_id", "session_created", "server"];
const PANE_FIELDS: &[&str] = &[
    "session_id",
    "session_created",
    "server",
    "window_id",
    "pane_id",
];

pub(super) fn tool_definitions() -> Vec<Value> {
    let alias = json!({
        "type": "string", "minLength": 1, "maxLength": 128,
        "description": "AI-approved stable host ID or exact unambiguous host alias, at most 128 UTF-8 bytes."
    });
    let mut session_fields = json!({
        "session_id": { "type": "string", "pattern": "^\\$[0-9]{1,10}$" },
        "session_created": { "type": "string", "pattern": "^[0-9]{1,20}$" },
        "server": { "type": "string", "pattern": "^[0-9]{1,10}:[0-9]{1,20}$" }
    });
    let session = json!({
        "type": "object", "properties": session_fields.clone(), "required": SESSION_FIELDS,
        "additionalProperties": false,
        "description": "Copy the session object returned by list_tmux_sessions or create_tmux_session."
    });
    session_fields["window_id"] = json!({ "type": "string", "pattern": "^@[0-9]{1,10}$" });
    session_fields["pane_id"] = json!({ "type": "string", "pattern": "^%[0-9]{1,10}$" });
    let target = json!({
        "type": "object", "properties": session_fields, "required": PANE_FIELDS,
        "additionalProperties": false,
        "description": "Copy the target object for this pane from list_tmux_panes. Rediscover if the target is stale."
    });
    let tool = |name, title, description, properties, required: &[&str], read_only, destructive| {
        json!({
            "name": name, "title": title, "description": description,
            "inputSchema": {
                "type": "object", "properties": properties, "required": required, "additionalProperties": false
            },
            "annotations": {
                "readOnlyHint": read_only, "destructiveHint": destructive,
                "idempotentHint": read_only, "openWorldHint": true
            }
        })
    };
    vec![
        tool(
            "list_tmux_sessions",
            "List remote tmux sessions",
            "List sessions on the SSH account's default tmux server. Each result includes a copyable session object. Returns up to 128 entries and reports whether the list was truncated. Follows Ask or Auto-log on an AI-approved host.",
            json!({ "alias": alias }),
            &["alias"],
            true,
            false,
        ),
        tool(
            "list_tmux_panes",
            "List panes in a remote tmux session",
            "List the windows and panes of the exact tmux session, including active and dead state. Each row includes a copyable target object. Returns up to 128 entries and reports whether the list was truncated. Follows Ask or Auto-log.",
            json!({ "alias": alias, "session": session }),
            &["alias", "session"],
            true,
            false,
        ),
        tool(
            "read_tmux_pane",
            "Read text from a remote tmux pane",
            "Read bounded plain text from this pane without attaching or changing the selected pane. Returns up to 64 KiB, with the byte limit and whether the capture was truncated. Follows Ask or Auto-log.",
            json!({ "alias": alias, "target": target, "lines": {
                "type": "integer", "minimum": 1, "maximum": 1000, "default": 100,
                "description": "Maximum number of most recent lines to return."
            } }),
            &["alias", "target"],
            true,
            false,
        ),
        tool(
            "create_tmux_session",
            "Create a detached remote tmux session",
            "Create a named, detached session on the SSH account's default tmux server with its default startup behavior. Returns a copyable session object. Always requires fresh native approval, including in Auto-log. Lunport never retries the creation automatically.",
            json!({ "alias": alias, "name": {
                "type": "string", "minLength": 1, "maxLength": 128,
                "description": "At most 128 UTF-8 bytes. No surrounding whitespace, control or hidden formatting characters, backslashes, or trailing semicolon."
            } }),
            &["alias", "name"],
            false,
            false,
        ),
        tool(
            "send_tmux_input",
            "Send one line to a remote tmux pane",
            "Send literal text and optionally press Enter in this exact pane. The native review shows the text, target and whether Enter will be sent, including in Auto-log. The pane must be live and outside tmux modes. Pane synchronization must be off. Lunport never retries the send automatically.",
            json!({ "alias": alias, "target": target, "text": {
                "type": "string", "minLength": 1, "maxLength": 1024,
                "description": "One nonempty printable line, at most 1024 UTF-8 bytes. Never send a password or other secret."
            }, "enter": { "type": "boolean", "default": false } }),
            &["alias", "target", "text"],
            false,
            true,
        ),
    ]
}
