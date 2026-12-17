//! PostgreSQL statement boundaries in UTF-8 byte offsets of the editor document.
use crate::i18n::tr;
use std::ops::Range;

const MAX_BATCH: usize = 50;

fn quoted(bytes: &[u8], mut i: usize, quote: u8, escapes: bool) -> usize {
    while i < bytes.len() {
        let byte = bytes[i];
        i += 1;
        if byte == quote {
            if bytes.get(i) != Some(&quote) {
                break;
            }
            i += 1;
        } else if escapes && byte == b'\\' {
            i += usize::from(i < bytes.len());
        }
    }
    i
}

fn block_comment(bytes: &[u8], mut i: usize) -> usize {
    let mut depth = 1;
    while i < bytes.len() && depth > 0 {
        if bytes[i..].starts_with(b"/*") {
            depth += 1;
            i += 2;
        } else if bytes[i..].starts_with(b"*/") {
            depth -= 1;
            i += 2;
        } else {
            i += 1;
        }
    }
    i
}

fn identifier_start(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || byte == b'_' || byte >= 128
}

fn dollar_quote(text: &str, start: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut i = start + 1;
    if bytes.get(i).is_some_and(|b| identifier_start(*b)) {
        while bytes
            .get(i)
            .is_some_and(|b| identifier_start(*b) || b.is_ascii_digit())
        {
            i += 1;
        }
    }
    if bytes.get(i) != Some(&b'$') {
        return None;
    }
    let tag = &text[start..=i];
    let body = i + 1;
    Some(
        text[body..]
            .find(tag)
            .map_or(text.len(), |n| body + n + tag.len()),
    )
}

fn split(text: &str, offset: usize) -> impl Iterator<Item = Range<usize>> + '_ {
    let bytes = text.as_bytes();
    let mut i = 0;
    std::iter::from_fn(move || {
        let mut start = None;
        let mut end = i;
        let mut depth = 0usize;
        while i < bytes.len() {
            let at = i;
            let byte = bytes[i];
            i += 1;
            match byte {
                b if b.is_ascii_whitespace() => continue,
                b'-' if bytes.get(i) == Some(&b'-') => {
                    i = bytes[i..]
                        .iter()
                        .position(|b| *b == b'\n')
                        .map_or(bytes.len(), |n| i + n);
                    continue;
                }
                b'/' if bytes.get(i) == Some(&b'*') => {
                    i = block_comment(bytes, i + 1);
                    continue;
                }
                b';' if depth == 0 => {
                    if let Some(start) = start {
                        return Some(offset + start..offset + i);
                    }
                    continue;
                }
                b'\'' | b'"' => i = quoted(bytes, i, byte, false),
                b'E' | b'e' if bytes.get(i) == Some(&b'\'') => {
                    i = quoted(bytes, i + 1, b'\'', true)
                }
                b'$' => i = dollar_quote(text, at).unwrap_or(i),
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => depth = depth.saturating_sub(1),
                b if identifier_start(b) => {
                    while bytes
                        .get(i)
                        .is_some_and(|b| identifier_start(*b) || b.is_ascii_digit())
                    {
                        i += 1;
                    }
                }
                _ => {}
            }
            start.get_or_insert(at);
            end = i;
        }
        start.map(|from| offset + from..offset + end)
    })
}

pub(super) fn to_run(
    text: &str,
    selection: Range<usize>,
    all: bool,
) -> Result<Vec<Range<usize>>, &'static str> {
    const NONE: &str = "Place the cursor in a statement.";
    let selected = text.get(selection.clone()).ok_or(tr(NONE))?;
    let found: Vec<_> = if all {
        split(text, 0).take(MAX_BATCH + 1).collect()
    } else if !selection.is_empty() {
        split(selected, selection.start)
            .take(MAX_BATCH + 1)
            .collect()
    } else {
        let cursor = selection.start;
        let mut before = None;
        for range in split(text, 0) {
            if range.start <= cursor && cursor <= range.end {
                return Ok(vec![range]);
            }
            if range.end < cursor {
                before = Some(range);
                continue;
            }
            if before
                .as_ref()
                .is_some_and(|r| !text[r.end..cursor].contains('\n'))
            {
                break;
            }
            return if text[cursor..range.end].contains('\n') {
                Err(tr(NONE))
            } else {
                Ok(vec![range])
            };
        }
        before
            .filter(|r| !text[r.end..cursor].contains('\n'))
            .into_iter()
            .collect()
    };
    match found.len() {
        0 => Err(tr(NONE)),
        n if n > MAX_BATCH => Err(tr("Run all runs at most 50 statements. Select fewer and run them.")),
        _ => Ok(found),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn postgresql_boundaries_preserve_quoted_content_and_drop_nonstatements() {
        let statements = [
            r#"SELECT 'a'';b', E'it\'s;', "column;""name";"#,
            "SELECT $$BEGIN; END$$, $body$one; two$body$;",
            "SELECT /* outer /* inner */ ; */ 1 -- trailing ;\n;",
            "SELECT (1;2), array[1;2];",
            "SELECT 魚, $1, name_1;",
            "SELECT 2",
        ];
        let script = format!(
            " ; -- front ;\n/* before */   {}  /* end */ ",
            statements.join("\n  -- next\n ")
        );
        let found: Vec<_> = split(&script, 0).map(|r| &script[r]).collect();
        assert_eq!(found, statements);
        assert!(to_run(" --x;\n /*x*/ ; ", 0..0, true).is_err());
    }

    #[test]
    fn unfinished_dollar_bodies_match_the_editor_and_do_not_split_into_extra_runs() {
        let script = "select 1 as name$tag$; select 2";
        assert_eq!(to_run(script, 0..0, true).unwrap(), [0..script.len()]);
    }

    #[test]
    fn current_selection_and_all_use_document_offsets_and_the_same_cap() {
        let text = "  SELECT '🐟';  SELECT 2;\n\nSELECT 3;";
        let first = 2..text.find(';').unwrap() + 1;
        let second = text.find("SELECT 2").unwrap()..text.find(";\n").unwrap() + 1;
        let third = text.find("SELECT 3").unwrap()..text.len();
        for cursor in [0, first.start, first.end, first.end + 1] {
            assert_eq!(
                to_run(text, cursor..cursor, false).unwrap(),
                [first.clone()]
            );
        }
        let blank = second.end + 1;
        assert!(to_run(text, blank..blank, false).is_err());
        assert_eq!(
            to_run(text, first.end..text.len(), false).unwrap(),
            [second.clone(), third.clone()]
        );
        assert_eq!(to_run(text, 0..0, true).unwrap(), [first, second, third]);
        let fifty = "SELECT 1;".repeat(50);
        let over = format!("{fifty}SELECT 2;");
        assert_eq!(to_run(&fifty, 0..0, true).unwrap().len(), 50);
        assert!(to_run(&over, 0..0, true).is_err());
        assert!(to_run(&over, 0..over.len(), false).is_err());
        assert_eq!(to_run(&over, 0..0, false).unwrap().len(), 1);
    }
}
