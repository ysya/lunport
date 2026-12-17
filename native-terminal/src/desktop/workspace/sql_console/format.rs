//! How the console writes what a server sends: counts with separators, values with every character that could hide or reorder
//! them written out, and JSON indented.

/// The characters of a value the grid and the details show before they cut it short.
pub(super) const CELL_CHARS: usize = 2_000;
const JSON_FORMAT_CHARS: usize = 65_536;

/// `value` with en-US thousands separators, as the web console writes counts and milliseconds.
pub(super) fn count(value: impl Into<u64>) -> String {
    let digits = value.into().to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index) % 3 == 0 {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

fn hidden(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{061C}' | '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}')
}

fn reveal_into(out: &mut String, c: char) {
    if hidden(c) {
        out.push_str(&format!("⟨U+{:04X}⟩", c as u32));
    } else {
        out.push(c);
    }
}

/// A name or a value on one line, as a grid cell or a heading shows it: line breaks and tabs as spaces, every other character that
/// could hide or reorder the text written out, and at most `limit` characters, with an ellipsis when there were more.
pub(super) fn line(text: &str, limit: usize) -> String {
    let mut out = String::new();
    for (index, c) in text.chars().enumerate() {
        if index == limit {
            out.push('…');
            break;
        }
        match c {
            '\n' | '\r' | '\t' => out.push(' '),
            c => reveal_into(&mut out, c),
        }
    }
    out
}

/// A value as the record details show it: its lines and tabs kept, every other character that could hide or reorder it written out,
/// and at most `limit` characters when it has one.
pub(super) fn block(text: &str, limit: Option<usize>) -> String {
    let mut out = String::new();
    for (index, c) in text.chars().enumerate() {
        if limit == Some(index) {
            out.push('…');
            break;
        }
        match c {
            '\n' | '\t' => out.push(c),
            c => reveal_into(&mut out, c),
        }
    }
    out
}

/// A JSON value indented two spaces a level, its numbers and duplicate keys as they were written; none when it is not JSON or too
/// long to indent.
pub(super) fn json(value: &str) -> Option<String> {
    if value.chars().nth(JSON_FORMAT_CHARS).is_some()
        || serde_json::from_str::<serde_json::Value>(value).is_err()
    {
        return None;
    }
    let mut tokens = Vec::new();
    let mut chars = value.char_indices().peekable();
    while let Some((start, c)) = chars.next() {
        match c {
            '"' => {
                let mut escaped = false;
                let mut end = value.len();
                for (at, c) in chars.by_ref() {
                    match c {
                        _ if escaped => escaped = false,
                        '\\' => escaped = true,
                        '"' => {
                            end = at + 1;
                            break;
                        }
                        _ => {}
                    }
                }
                tokens.push(&value[start..end]);
            }
            '{' | '}' | '[' | ']' | ',' | ':' => tokens.push(&value[start..start + 1]),
            ' ' | '\t' | '\r' | '\n' => {}
            _ => {
                let mut end = value.len();
                while let Some(&(at, c)) = chars.peek() {
                    if "\"{}[],: \t\r\n".contains(c) {
                        end = at;
                        break;
                    }
                    chars.next();
                }
                tokens.push(&value[start..end]);
            }
        }
    }
    let mut depth = 0usize;
    let mut previous = "";
    let mut formatted = String::with_capacity(value.len() * 2);
    for token in tokens {
        let closing = token == "}" || token == "]";
        let after_opening = previous == "{" || previous == "[";
        if closing {
            depth = depth.saturating_sub(1);
        }
        let line_break = if closing {
            !after_opening
        } else {
            after_opening || previous == ","
        };
        if line_break {
            formatted.push('\n');
            formatted.push_str(&"  ".repeat(depth.min(20)));
        } else if previous == ":" {
            formatted.push(' ');
        }
        formatted.push_str(token);
        if token == "{" || token == "[" {
            depth += 1;
        }
        previous = token;
    }
    Some(formatted)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_take_separators_by_thousands() {
        assert_eq!(count(0u32), "0");
        assert_eq!(count(999u32), "999");
        assert_eq!(count(1_000u32), "1,000");
        assert_eq!(count(1_234_567u32), "1,234,567");
    }

    #[test]
    fn hidden_characters_are_written_out_and_lines_kept_only_in_blocks() {
        assert_eq!(line("a\nb\u{202E}c", 10), "a b⟨U+202E⟩c");
        assert_eq!(line("abcdef", 3), "abc…");
        assert_eq!(block("a\n\tb\u{200B}", None), "a\n\tb⟨U+200B⟩");
        assert_eq!(block("abcdef", Some(2)), "ab…");
    }

    #[test]
    fn json_is_indented_without_changing_its_numbers_or_keys() {
        assert_eq!(
            json(r#"{"id":9007199254740993,"a":[1,{}],"a":"x, y"}"#).unwrap(),
            "{\n  \"id\": 9007199254740993,\n  \"a\": [\n    1,\n    {}\n  ],\n  \"a\": \"x, y\"\n}"
        );
        assert_eq!(json("[]").unwrap(), "[]");
        assert!(json("{not json").is_none());
    }
}
