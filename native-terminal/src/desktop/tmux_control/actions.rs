use super::{Control, Kind, id};

impl Control {
    pub fn rename_window(&mut self, window_id: &str, name: &str) -> Result<Vec<u8>, String> {
        let window = id(window_id, b'@')?;
        let session = self.session_id()?;
        let name = literal_name(name)?;
        self.enqueue(
            Kind::Layout,
            vec![format!("rename-window -t '{session}:{window}' -- {name}")],
        )
    }

    pub fn rename_session(&mut self, name: &str) -> Result<Vec<u8>, String> {
        let session = self.session_id()?;
        let name = literal_name(name)?;
        self.enqueue(
            Kind::Layout,
            vec![format!("rename-session -t '{session}' -- {name}")],
        )
    }

    pub fn swap_windows(&mut self, first_id: &str, second_id: &str) -> Result<Vec<u8>, String> {
        let first = id(first_id, b'@')?;
        let second = id(second_id, b'@')?;
        let session = self.session_id()?;
        self.enqueue(
            Kind::Layout,
            vec![format!(
                "swap-window -d -s '{session}:{first}' -t '{session}:{second}'"
            )],
        )
    }

    pub fn select_layout(&mut self, window_id: &str, layout: &str) -> Result<Vec<u8>, String> {
        let window = id(window_id, b'@')?;
        if !matches!(layout, "tiled" | "even-horizontal" | "even-vertical") {
            return Err("Unsupported tmux layout.".into());
        }
        let session = self.session_id()?;
        self.enqueue(
            Kind::Layout,
            vec![format!("select-layout -t '{session}:{window}' {layout}")],
        )
    }

    pub fn toggle_zoom(&mut self, pane_id: &str) -> Result<Vec<u8>, String> {
        self.pane_action("resize-pane -Z", pane_id)
    }

    pub fn kill_pane(&mut self, pane_id: &str) -> Result<Vec<u8>, String> {
        self.pane_action("kill-pane", pane_id)
    }

    pub fn respawn_pane(&mut self, pane_id: &str) -> Result<Vec<u8>, String> {
        self.pane_action("respawn-pane", pane_id)
    }

    pub fn break_pane(&mut self, pane_id: &str) -> Result<Vec<u8>, String> {
        let pane = id(pane_id, b'%')?;
        let session = self.session_id()?;
        self.enqueue(
            Kind::NewWindow,
            vec![format!(
                "break-pane -P -F '#{{window_id}}' -s '{session}:.{pane}' -t '{session}:'"
            )],
        )
    }

    fn pane_action(&mut self, command: &str, pane_id: &str) -> Result<Vec<u8>, String> {
        let pane = id(pane_id, b'%')?;
        let session = self.session_id()?;
        self.enqueue(
            Kind::Layout,
            vec![format!("{command} -t '{session}:.{pane}'")],
        )
    }
}

fn literal_name(name: &str) -> Result<String, String> {
    if name.trim().is_empty() {
        return Err("Enter a tmux name.".into());
    }
    if name.len() > 1024 {
        return Err("The tmux name cannot exceed 1024 bytes.".into());
    }
    if name.chars().any(char::is_control) {
        return Err("The tmux name cannot contain control characters.".into());
    }

    let mut quoted = String::from("\"");
    for character in name.chars() {
        match character {
            // Both rename commands expand tmux formats after parsing the quoted argument.
            '#' => quoted.push('#'),
            '\\' | '"' | '$' | '~' => quoted.push('\\'),
            _ => {}
        }
        quoted.push(character);
    }
    quoted.push('"');
    Ok(quoted)
}

#[cfg(test)]
mod tests {
    use super::literal_name;

    #[test]
    fn names_escape_the_command_parser_and_rename_format_expansion() {
        let name = r#"  名稱 | #S #{session_name} #(abc) "$USER" 'quote' \ ~ ;  "#;
        assert_eq!(
            literal_name(name).unwrap(),
            r#""  名稱 | ##S ##{session_name} ##(abc) \"\$USER\" 'quote' \\ \~ ;  ""#
        );
    }

    #[test]
    fn names_limit_the_encoded_input_by_utf8_bytes() {
        assert!(literal_name(&"é".repeat(512)).is_ok());
        assert!(literal_name(&"é".repeat(513)).is_err());
    }
}
