use super::*;

fn op(name: &str, params: Value) -> Operation {
    Operation::parse(name, &params).unwrap()
}

fn target() -> Value {
    json!({ "session_id": "$0", "session_created": "12", "server": "34:56", "window_id": "@0", "pane_id": "%0" })
}

fn exited(code: u32, stdout: &[u8], stderr: &[u8]) -> ExecResult {
    ExecResult {
        ended: Ended::Exited,
        exit_code: Some(code),
        signal: None,
        stdout: stdout.to_vec(),
        stderr: stderr.to_vec(),
        truncated: false,
    }
}

#[test]
fn malformed_targets_lines_and_multiline_input_are_rejected() {
    for bad in [
        json!({"target": {"session_id":"$0"}, "text": "text"}),
        json!({"target": target(), "text": "text\u{202e}hide"}),
        json!({"target": target(), "text": "text\nnext"}),
        json!({"target": target(), "text": "é".repeat(513)}),
        json!({"target": target(), "text": ""}),
        json!({"target": target(), "text": "text", "enter": null}),
        json!({"target": target(), "text": "text", "command": "text"}),
    ] {
        let mut parameters = bad;
        parameters["alias"] = json!("web-1");
        assert!(Operation::parse("send_tmux_input", &parameters).is_err());
    }
    for lines in [0, MAX_LINES + 1] {
        assert!(Operation::parse(
            "read_tmux_pane",
            &json!({"alias":"web-1","target":target(),"lines":lines})
        )
        .is_err());
    }
}

#[test]
fn review_contains_literal_input_but_audit_only_contains_target_metadata() {
    let literal = "  phrase 中文 \\ '#S';";
    let operation = op(
        "send_tmux_input",
        json!({"alias":"web-1","target":target(),"text":literal}),
    );
    let (rows, input) = operation.review();
    assert_eq!(input, literal);
    assert!(rows.contains(&("Send Enter".into(), "No".into())));
    assert!(rows.contains(&("Pane ID".into(), "%0".into())));
    assert!(operation.requires_review());
    assert!(!operation.summary().contains("phrase"));
    assert!(!operation.command().contains("phrase"));
    assert!(!operation.command().contains(" Enter"));
}

#[test]
fn empty_server_is_distinct_from_missing_tmux_and_denied_sockets() {
    let operation = op("list_tmux_sessions", json!({"alias":"web-1"}));
    let parsed = operation
        .parse_output(exited(
            1,
            b"",
            b"no server running on /tmp/tmux-1000/default\n",
        ))
        .unwrap();
    assert_eq!(parsed["sessions"], json!([]));
    assert!(operation
        .parse_output(exited(127, b"", b"tmux: not found\n"))
        .unwrap_err()
        .contains("Install tmux"));
    assert!(operation
        .parse_output(exited(
            1,
            b"",
            b"error connecting to /tmp/tmux-1000/default (Permission denied)\n"
        ))
        .is_err());
}

#[test]
fn capture_discloses_line_and_byte_truncation_and_sanitizes_plain_text() {
    let operation = op(
        "read_tmux_pane",
        json!({"alias":"web-1","target":target(),"lines":1}),
    );
    let large = format!("{READ}\nold\n{}\u{202e}\x1b end\n", "前".repeat(30_000));
    let parsed = operation
        .parse_output(exited(0, large.as_bytes(), b""))
        .unwrap();
    let text = parsed["text"].as_str().unwrap();
    assert!(text.len() <= READ_LIMIT);
    assert!(!text.contains("old"));
    assert!(text.ends_with("?? end\n"));
    assert_eq!(parsed["truncated"], true);
    assert_eq!(parsed["lines"], 1);
    let cut = ExecResult {
        ended: Ended::Truncated,
        exit_code: None,
        truncated: true,
        ..exited(0, b"LUNPORT_TMUX_READ\npartial", b"")
    };
    assert!(operation
        .parse_output(cut)
        .unwrap_err()
        .contains("output limit"));
    assert!(operation
        .parse_output(exited(
            0,
            b"shell startup noise\nLUNPORT_TMUX_READ\ntext\n",
            b""
        ))
        .is_err());
}

#[test]
fn uncertain_writes_do_not_report_success_or_echo_transport_output() {
    let operation = op(
        "send_tmux_input",
        json!({"alias":"web-1","target":target(),"text":"private"}),
    );
    assert_eq!(
        operation
            .parse_output(exited(1, b"", b"private"))
            .unwrap_err(),
        UNKNOWN_WRITE
    );
    let lost = ExecResult {
        ended: Ended::Disconnected,
        exit_code: None,
        ..exited(0, b"LUNPORT_TMUX_SENT\n", b"")
    };
    assert_eq!(operation.parse_output(lost).unwrap_err(), UNKNOWN_WRITE);
}

#[test]
fn an_ended_target_is_reported_as_not_sent_rather_than_uncertain() {
    let operation = op(
        "send_tmux_input",
        json!({"alias":"web-1","target":target(),"text":"private"}),
    );
    for stderr in [&b"can't find pane: %0\n"[..], b"can't find session: $0\n"] {
        assert_eq!(
            operation.parse_output(exited(1, b"", stderr)).unwrap_err(),
            "The tmux target changed or ended. Discover it again."
        );
    }
    assert_eq!(
        operation
            .parse_output(exited(1, b"", b"can't find pane: %0\nother\n"))
            .unwrap_err(),
        UNKNOWN_WRITE
    );
}

#[test]
fn creating_a_session_keeps_the_remote_locale_for_a_server_it_may_start() {
    let create = op(
        "create_tmux_session",
        json!({"alias":"web-1","name":"work"}),
    );
    assert!(!create.command().contains("LC_ALL"));
    let list = op("list_tmux_sessions", json!({"alias":"web-1"}));
    assert!(list.command().contains("LC_ALL=C"));
}

#[test]
#[cfg(unix)]
fn real_tmux_guards_targets_and_sends_only_the_reviewed_literal_bytes() {
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        path::{Path, PathBuf},
        process::{Command, Output},
        thread,
        time::{Duration, Instant},
    };

    let Some(tmux) = std::env::var_os("PATH").and_then(|path| {
        std::env::split_paths(&path)
            .map(|dir| dir.join("tmux"))
            .find(|path| path.is_file())
    }) else {
        eprintln!("skipped: tmux is unavailable");
        return;
    };
    struct Fixture {
        directory: tempfile::TempDir,
        path: PathBuf,
    }
    impl Fixture {
        fn shell(&self, script: &str) -> Output {
            Command::new("/bin/sh")
                .args(["-c", script])
                .env("PATH", &self.path)
                .env("HOME", self.directory.path())
                .env("SHELL", "/bin/sh")
                .env("TMUX", "/unused/tmux-test,1,1")
                .output()
                .unwrap()
        }
        fn tmux(&self, arguments: &str) {
            let output = self.shell(&format!("tmux -L default {arguments}"));
            assert!(
                output.status.success(),
                "{arguments}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        fn execute(&self, op: &Operation) -> Result<Value, String> {
            let output = self.shell(&op.command());
            op.parse_output(exited(
                output.status.code().unwrap() as u32,
                &output.stdout,
                &output.stderr,
            ))
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = self.shell("tmux -L default kill-server");
        }
    }
    fn until(mut condition: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !condition() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        assert!(condition());
    }
    fn quoted(path: &Path) -> String {
        shell_quote(path.to_str().unwrap())
    }

    let directory = tempfile::tempdir_in("/tmp").unwrap();
    let tmux_dir = directory.path().join("tmux");
    fs::write(
        &tmux_dir,
        format!(
            "#!/bin/sh\nTMUX_TMPDIR={} exec {} -f /dev/null \"$@\"\n",
            quoted(directory.path()),
            quoted(&tmux),
        ),
    )
    .unwrap();
    fs::set_permissions(tmux_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let path = PathBuf::from(format!("{}:/usr/bin:/bin", directory.path().display()));
    let fixture = Fixture { directory, path };

    let list = op("list_tmux_sessions", json!({"alias":"web-1"}));
    assert_eq!(fixture.execute(&list).unwrap()["sessions"], json!([]));
    let create_name = "scratch 中文 #S 'quoted'";
    let create = op(
        "create_tmux_session",
        json!({"alias":"web-1","name":create_name}),
    );
    let created = fixture.execute(&create).unwrap();
    assert_eq!(created["name"], create_name);
    assert_eq!(
        fixture.execute(&create).unwrap_err(),
        "A tmux session already has that name."
    );
    assert_eq!(fixture.execute(&list).unwrap()["sessions"][0], created);
    let session = created["session"].clone();

    let input_path = fixture.directory.path().join("input");
    let ready_path = fixture.directory.path().join("ready");
    let shell = format!(
        "stty -echo; touch {}; exec cat >{}",
        quoted(&ready_path),
        quoted(&input_path),
    );
    fixture.tmux(&format!(
        "new-window -d -t '$0:' -n report {}",
        shell_quote(&shell)
    ));
    until(|| input_path.exists() && ready_path.exists());
    let panes = op(
        "list_tmux_panes",
        json!({"alias":"web-1","session":session}),
    );
    let listed = fixture.execute(&panes).unwrap();
    let pane = &listed["panes"][1];
    assert_eq!(pane["window_name"], "report");
    assert_eq!(pane["window_active"], false);
    let target = pane["target"].clone();

    let mut mismatched = target.clone();
    mismatched["window_id"] = json!("@0");
    let read = |target: &Value| {
        op(
            "read_tmux_pane",
            json!({"alias":"web-1","target":target,"lines":8}),
        )
    };
    let send = |target: &Value, text: &str, enter: bool| {
        op(
            "send_tmux_input",
            json!({"alias":"web-1","target":target,"text":text,"enter":enter}),
        )
    };
    assert!(fixture.execute(&read(&mismatched)).is_err());
    assert!(fixture
        .execute(&send(&mismatched, "rejected", true))
        .is_err());
    let mut restarted = target.clone();
    restarted["server"] = json!("1234:5678");
    assert!(fixture
        .execute(&send(&restarted, "rejected", true))
        .is_err());
    let mut gone = target.clone();
    gone["pane_id"] = json!("%999");
    assert_eq!(
        fixture.execute(&send(&gone, "rejected", true)).unwrap_err(),
        "The tmux target changed or ended. Discover it again."
    );

    let literal = "  中文 ñ 'quote' \"quote\" $HOME #S #{session_name} \\ ;";
    assert_eq!(
        fixture.execute(&send(&target, literal, false)).unwrap(),
        json!({"sent":true,"enter":false})
    );
    assert!(fs::read(&input_path).unwrap().is_empty());
    assert_eq!(
        fixture.execute(&send(&target, " suffix", true)).unwrap(),
        json!({"sent":true,"enter":true})
    );
    until(|| fs::read_to_string(&input_path).unwrap() == format!("{literal} suffix\n"));
    assert_eq!(
        fixture.execute(&panes).unwrap()["panes"][0]["window_active"],
        true
    );

    fixture.tmux("set-option -w -t '@1' synchronize-panes on");
    assert!(fixture
        .execute(&send(&target, "rejected", true))
        .unwrap_err()
        .contains("synchronized"));
    fixture.tmux("set-option -w -t '@1' synchronize-panes off");
    fixture.tmux("copy-mode -t '%1'");
    assert!(fixture
        .execute(&send(&target, "rejected", true))
        .unwrap_err()
        .contains("tmux mode"));
    fixture.tmux("send-keys -X -t '%1' cancel");

    fixture.tmux("set-option -gw remain-on-exit on");
    fixture.tmux("new-window -d -t '$0:' -n finished 'printf \"test success\\n\"'");
    let mut dead = Value::Null;
    let deadline = Instant::now() + Duration::from_secs(5);
    while dead.is_null() && Instant::now() < deadline {
        let listed = fixture.execute(&panes).unwrap();
        if let Some(pane) = listed["panes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|pane| pane["window_name"] == "finished" && pane["pane_dead"] == true)
        {
            dead = pane["target"].clone();
        } else {
            thread::sleep(Duration::from_millis(20));
        }
    }
    assert!(!dead.is_null());
    assert!(!fixture.execute(&read(&dead)).unwrap()["text"]
        .as_str()
        .unwrap()
        .trim_end()
        .is_empty());
    let capture = op(
        "read_tmux_pane",
        json!({"alias":"web-1","target":dead,"lines":100}),
    );
    assert!(fixture.execute(&capture).unwrap()["text"]
        .as_str()
        .unwrap()
        .contains("test success"));
    assert!(fixture
        .execute(&send(&dead, "rejected", true))
        .unwrap_err()
        .contains("exited pane"));
    let payload = r#"awk 'BEGIN { for (i = 1; i <= 900; i++) {
        printf "%04d ", i; for (j = 0; j < 70; j++) printf "x"; print "";
    } }'"#;
    fixture.tmux(&format!(
        "new-window -d -t '$0:' -n long {}",
        shell_quote(payload)
    ));
    let deadline = Instant::now() + Duration::from_secs(5);
    let long = loop {
        let listed = fixture.execute(&panes).unwrap();
        if let Some(pane) = listed["panes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|pane| pane["window_name"] == "long" && pane["pane_dead"] == true)
        {
            break pane["target"].clone();
        }
        assert!(
            Instant::now() < deadline,
            "the long-output fixture did not finish"
        );
        thread::sleep(Duration::from_millis(20));
    };
    let latest = fixture.execute(&read(&long)).unwrap();
    let text = latest["text"].as_str().unwrap();
    assert!(text.contains("0900 "));
    assert!(!text.contains("0892 "));
    assert_eq!(latest["truncated"], true);
    let full = op(
        "read_tmux_pane",
        json!({"alias":"web-1","target":long,"lines":1000}),
    );
    let bounded = fixture.execute(&full).unwrap();
    let text = bounded["text"].as_str().unwrap();
    assert!(text.len() <= READ_LIMIT);
    assert!(text.contains("0900 "));
    assert!(!text.contains("0001 "));
    assert_eq!(bounded["truncated"], true);

    assert_eq!(
        fs::read_to_string(&input_path).unwrap(),
        format!("{literal} suffix\n")
    );
}
