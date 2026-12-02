//! What the SQL editor offers at the cursor: PostgreSQL keywords, and the schemas, relations and columns the console has read.
use lunport_service::desktop_core::sql::SchemaTree;
use std::ops::Range;

/// The schema whose relations are offered without naming it.
const DEFAULT_SCHEMA: &str = "public";
const MAX_SUGGESTIONS: usize = 50;

/// Words PostgreSQL reserves: a name spelled like one is written in quotes.
const RESERVED: &str = "\
    ALL ANALYSE ANALYZE AND ANY ARRAY AS ASC ASYMMETRIC AUTHORIZATION BINARY BOTH CASE CAST CHECK \
    COLLATE COLLATION COLUMN CONCURRENTLY CONSTRAINT CREATE CROSS CURRENT_CATALOG CURRENT_DATE \
    CURRENT_ROLE CURRENT_SCHEMA CURRENT_TIME CURRENT_TIMESTAMP CURRENT_USER DEFAULT DEFERRABLE DESC \
    DISTINCT DO ELSE END EXCEPT FALSE FETCH FOR FOREIGN FREEZE FROM FULL GRANT GROUP HAVING ILIKE IN \
    INITIALLY INNER INTERSECT INTO IS ISNULL JOIN LATERAL LEADING LEFT LIKE LIMIT LOCALTIME \
    LOCALTIMESTAMP NATURAL NOT NOTNULL NULL OFFSET ON ONLY OR ORDER OUTER OVERLAPS PLACING PRIMARY \
    REFERENCES RETURNING RIGHT SELECT SESSION_USER SIMILAR SOME SYMMETRIC SYSTEM_USER TABLE \
    TABLESAMPLE THEN TO TRAILING TRUE UNION UNIQUE USER USING VARIADIC VERBOSE WHEN WHERE WINDOW \
    WITH";

/// Other words of PostgreSQL statements and its common types, offered like the reserved ones.
const UNRESERVED: &str = "\
    ABORT ADD ALTER BEGIN BETWEEN BIGINT BIGSERIAL BOOLEAN BY BYTEA CASCADE CHAR CLOSE COALESCE \
    COMMENT COMMIT CONFLICT COPY CURRENT CURSOR DATABASE DATE DEALLOCATE DECIMAL DECLARE DELETE \
    DOMAIN DOUBLE DROP ESCAPE EXCLUDE EXECUTE EXISTS EXPLAIN EXTENSION EXTRACT FILTER FIRST \
    FOLLOWING FUNCTION GREATEST GROUPS IF INDEX INHERITS INSERT INT INTEGER INTERVAL JSON JSONB KEY \
    LANGUAGE LAST LEAST LISTEN LOCK LOCKED MATERIALIZED MOVE NO NOTHING NOTIFY NOWAIT NULLIF NULLS \
    NUMERIC ORDINALITY OTHERS OVER OWNER PARTITION PRECEDING PRECISION PREPARE PRIVILEGES RANGE REAL \
    RECURSIVE RELEASE RENAME REPLACE RESET RETURNS REVOKE ROLE ROLLBACK ROW ROWS SAVEPOINT SCHEMA \
    SEQUENCE SERIAL SET SHARE SHOW SKIP SMALLINT START TEMPORARY TEXT TIES TIME TIMESTAMP \
    TIMESTAMPTZ TRANSACTION TRIGGER TRUNCATE TYPE UNBOUNDED UPDATE UUID VACUUM VALID VALIDATE VALUES \
    VARCHAR VIEW WITHIN WITHOUT ZONE";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    Keyword,
    Schema,
    Relation,
    Column,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Suggestion {
    /// The name as the catalog holds it, or the keyword.
    pub(super) label: String,
    /// A column's type, or what kind of object a name is.
    pub(super) detail: Option<String>,
    pub(super) kind: Kind,
    /// What replaces the typed text: the name, in quotes when PostgreSQL needs them.
    pub(super) insert: String,
    /// How many bytes at the start of `label` the typed text matched.
    pub(super) matched: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Token {
    Word(String),
    /// A name in double quotes, without them, and whether its closing quote was typed.
    Quoted(String, bool),
    Dot,
    Comma,
    Semicolon,
    Other,
}

fn is_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'$' || byte >= 128
}

/// The end of a quoted run opened before `i`, and whether its closing quote was found.
fn quoted(bytes: &[u8], mut i: usize, quote: u8, escapes: bool) -> (usize, bool) {
    while i < bytes.len() {
        let byte = bytes[i];
        i += 1;
        if byte == quote {
            if bytes.get(i) != Some(&quote) {
                return (i, true);
            }
            i += 1;
        } else if escapes && byte == b'\\' {
            i += usize::from(i < bytes.len());
        }
    }
    (i, false)
}

/// The end of the dollar-quoted body whose opening tag starts at `start`, and whether it is closed; none when no tag opens there.
fn dollar_quoted(text: &str, start: usize) -> Option<(usize, bool)> {
    let bytes = text.as_bytes();
    let mut i = start + 1;
    while bytes
        .get(i)
        .is_some_and(|b| is_word(*b) && *b != b'$' && (i > start + 1 || !b.is_ascii_digit()))
    {
        i += 1;
    }
    if bytes.get(i) != Some(&b'$') {
        return None;
    }
    let tag = &text[start..=i];
    let body = i + 1;
    Some(match text[body..].find(tag) {
        Some(n) => (body + n + tag.len(), true),
        None => (text.len(), false),
    })
}

/// The tokens of `text` with their byte ranges; none when `cursor` is inside a string, a dollar-quoted body or a comment,
/// where nothing is offered.
fn tokens(text: &str, cursor: usize) -> Option<Vec<(Token, Range<usize>)>> {
    let bytes = text.as_bytes();
    let inside = |start: usize, end: usize, closed: bool| {
        start < cursor && (cursor < end || (!closed && cursor == end))
    };
    let mut found = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let at = i;
        let byte = bytes[i];
        i += 1;
        let token = match byte {
            b if b.is_ascii_whitespace() => continue,
            b'-' if bytes.get(i) == Some(&b'-') => {
                i = bytes[i..]
                    .iter()
                    .position(|b| *b == b'\n')
                    .map_or(bytes.len(), |n| i + n);
                if inside(at, i, false) {
                    return None;
                }
                continue;
            }
            b'/' if bytes.get(i) == Some(&b'*') => {
                let mut depth = 1;
                i += 1;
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
                if inside(at, i, depth == 0) {
                    return None;
                }
                continue;
            }
            b'\'' => {
                let (end, closed) = quoted(bytes, i, b'\'', false);
                i = end;
                if inside(at, i, closed) {
                    return None;
                }
                Token::Other
            }
            b'E' | b'e' if bytes.get(i) == Some(&b'\'') => {
                let (end, closed) = quoted(bytes, i + 1, b'\'', true);
                i = end;
                if inside(at, i, closed) {
                    return None;
                }
                Token::Other
            }
            b'$' => match dollar_quoted(text, at) {
                Some((end, closed)) => {
                    i = end;
                    if inside(at, i, closed) {
                        return None;
                    }
                    Token::Other
                }
                None => Token::Other,
            },
            b'"' => {
                let (end, closed) = quoted(bytes, i, b'"', false);
                i = end;
                let name = &text[at + 1..if closed { end - 1 } else { end }];
                Token::Quoted(name.replace("\"\"", "\""), closed)
            }
            b'.' => Token::Dot,
            b',' => Token::Comma,
            b';' => Token::Semicolon,
            b if is_word(b) && !b.is_ascii_digit() => {
                while bytes.get(i).is_some_and(|b| is_word(*b)) {
                    i += 1;
                }
                Token::Word(text[at..i].to_owned())
            }
            _ => {
                // Stay on a character boundary after punctuation outside ASCII.
                while !text.is_char_boundary(i) {
                    i += 1;
                }
                Token::Other
            }
        };
        found.push((token, at..i));
    }
    Some(found)
}

fn reserved(word: &str) -> bool {
    RESERVED
        .split_ascii_whitespace()
        .any(|known| known.eq_ignore_ascii_case(word))
}

fn keywords() -> impl Iterator<Item = &'static str> {
    RESERVED
        .split_ascii_whitespace()
        .chain(UNRESERVED.split_ascii_whitespace())
}

fn keyword(word: &str) -> bool {
    keywords().any(|known| known.eq_ignore_ascii_case(word))
}

/// A name as it is written in a statement: bare when PostgreSQL reads it back unchanged, else in double quotes.
pub(super) fn identifier(name: &str) -> String {
    let mut bytes = name.bytes();
    let bare = bytes
        .next()
        .is_some_and(|b| b.is_ascii_lowercase() || b == b'_')
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        && !reserved(name);
    if bare {
        name.to_owned()
    } else {
        format!("\"{}\"", name.replace('"', "\"\""))
    }
}

/// A name typed before a dot: an unquoted one matches without regard to case, as PostgreSQL folds it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Typed {
    text: String,
    quoted: bool,
}

impl Typed {
    fn of(token: &Token) -> Option<Self> {
        match token {
            Token::Word(text) => Some(Self {
                text: text.clone(),
                quoted: false,
            }),
            Token::Quoted(text, _) => Some(Self {
                text: text.clone(),
                quoted: true,
            }),
            _ => None,
        }
    }

    fn names(&self, name: &str) -> bool {
        if self.quoted {
            self.text == name
        } else {
            self.text.eq_ignore_ascii_case(name)
        }
    }

    /// How many bytes of `name` this text matches as its start, if it does.
    fn starts(&self, name: &str) -> Option<usize> {
        let head = name.get(..self.text.len())?;
        head.eq_ignore_ascii_case(&self.text)
            .then_some(self.text.len())
    }
}

/// The aliases a statement gives its relations: `FROM orders o`, `JOIN "Sales".items AS i`.
fn aliases(statement: &[(Token, Range<usize>)]) -> Vec<(Typed, Vec<Typed>)> {
    let mut found = Vec::new();
    let mut i = 0;
    while i < statement.len() {
        let introduces = matches!(&statement[i].0, Token::Word(word)
            if ["FROM", "JOIN", "UPDATE", "INTO"].iter().any(|k| word.eq_ignore_ascii_case(k)));
        i += 1;
        if !introduces {
            continue;
        }
        loop {
            let mut path = Vec::new();
            while let Some(name) = statement.get(i).and_then(|(token, _)| Typed::of(token)) {
                if !name.quoted && keyword(&name.text) {
                    break;
                }
                path.push(name);
                i += 1;
                if statement.get(i).map(|(token, _)| token) != Some(&Token::Dot) {
                    break;
                }
                i += 1;
            }
            if path.is_empty() {
                break;
            }
            if matches!(statement.get(i), Some((Token::Word(word), _)) if word.eq_ignore_ascii_case("AS"))
            {
                i += 1;
            }
            if let Some(alias) = statement
                .get(i)
                .and_then(|(token, _)| Typed::of(token))
                .filter(|alias| alias.quoted || !keyword(&alias.text))
            {
                found.push((alias, path));
                i += 1;
            }
            if statement.get(i).map(|(token, _)| token) != Some(&Token::Comma) {
                break;
            }
            i += 1;
        }
    }
    found
}

fn relation_kind(kind: lunport_service::desktop_core::sql::RelationKind) -> &'static str {
    use lunport_service::desktop_core::sql::RelationKind::*;
    match kind {
        Table => "table",
        View => "view",
        MaterializedView => "materialized view",
        ForeignTable => "foreign table",
    }
}

/// The text to replace before `cursor` (a byte offset in `text`) and what to offer in its place. Nothing is offered inside a
/// string or a comment, after a number, or before anything was typed of an unqualified name.
pub(super) fn suggest(
    text: &str,
    cursor: usize,
    schema: Option<&SchemaTree>,
) -> Option<(Range<usize>, Vec<Suggestion>)> {
    if !text.is_char_boundary(cursor) {
        return None;
    }
    let all = tokens(text, cursor)?;
    // The token the cursor ends, or is inside of.
    let at = all
        .iter()
        .position(|(_, range)| range.start < cursor && cursor <= range.end)?;
    let (typed, replace, mut before) = match &all[at] {
        (Token::Word(_), range) => (
            Typed {
                text: text[range.start..cursor].to_owned(),
                quoted: false,
            },
            range.start..cursor,
            at,
        ),
        // After its closing quote a name is finished.
        (Token::Quoted(_, true), range) if cursor == range.end => return None,
        (Token::Quoted(_, closed), range) => {
            let partial = &text[range.start + 1..cursor];
            (
                Typed {
                    text: partial.replace("\"\"", "\""),
                    quoted: true,
                },
                range.start..if *closed { range.end } else { cursor },
                at,
            )
        }
        (Token::Dot, range) if range.end == cursor => (
            Typed {
                text: String::new(),
                quoted: false,
            },
            cursor..cursor,
            at + 1,
        ),
        _ => return None,
    };
    // The names before the typed one, each followed by a dot.
    let mut qualifiers = Vec::new();
    while before >= 2 && all[before - 1].0 == Token::Dot {
        let Some(name) = Typed::of(&all[before - 2].0) else {
            return None;
        };
        qualifiers.insert(0, name);
        before -= 2;
    }
    let first = all[..at]
        .iter()
        .rposition(|(token, _)| *token == Token::Semicolon)
        .map_or(0, |i| i + 1);
    let last = all[at..]
        .iter()
        .position(|(token, _)| *token == Token::Semicolon)
        .map_or(all.len(), |i| at + i);
    let aliases = aliases(&all[first..last]);

    let schemas = schema.map_or(&[][..], |tree| &tree.schemas[..]);
    let mut names: Vec<Suggestion> = Vec::new();
    let mut offer = |name: &str, detail: Option<String>, kind: Kind| {
        if let Some(matched) = typed.starts(name)
            && !names.iter().any(|s| s.kind == kind && s.label == name)
        {
            names.push(Suggestion {
                label: name.to_owned(),
                detail,
                kind,
                insert: identifier(name),
                matched,
            });
        }
    };
    let columns_of = |path: &[Typed], offer: &mut dyn FnMut(&str, Option<String>, Kind)| {
        let (schema, relation) = match path {
            [relation] => (None, relation),
            [schema, relation] => (Some(schema), relation),
            _ => return,
        };
        // Without its schema a relation is the default schema's, else the first of that name.
        let mut owners: Vec<_> = schemas
            .iter()
            .filter(|node| schema.is_none_or(|schema| schema.names(&node.name)))
            .collect();
        owners.sort_by_key(|node| node.name != DEFAULT_SCHEMA);
        if let Some(found) = owners
            .iter()
            .flat_map(|node| &node.relations)
            .find(|node| relation.names(&node.name))
        {
            for column in &found.columns {
                offer(&column.name, Some(column.type_name.clone()), Kind::Column);
            }
        }
    };
    match &qualifiers[..] {
        [] => {
            if typed.text.is_empty() {
                return None;
            }
            for node in schemas.iter().filter(|node| node.name == DEFAULT_SCHEMA) {
                for relation in &node.relations {
                    let kind = relation_kind(relation.kind);
                    offer(&relation.name, Some(kind.into()), Kind::Relation);
                }
            }
            for node in schemas {
                offer(&node.name, Some("schema".into()), Kind::Schema);
            }
        }
        [one] => {
            if let Some((_, path)) = aliases.iter().find(|(alias, _)| one.names(&alias.text)) {
                columns_of(path, &mut offer);
            } else {
                for node in schemas.iter().filter(|node| one.names(&node.name)) {
                    for relation in &node.relations {
                        let kind = relation_kind(relation.kind);
                        offer(&relation.name, Some(kind.into()), Kind::Relation);
                    }
                }
                columns_of(std::slice::from_ref(one), &mut offer);
            }
        }
        path @ [_, _] => columns_of(path, &mut offer),
        _ => return None,
    }
    if qualifiers.is_empty() {
        // An alias is offered as it was written, ahead of the catalog's names.
        for (alias, _) in aliases.iter().rev() {
            if let Some(matched) = typed.starts(&alias.text)
                && !names.iter().any(|s| s.label == alias.text)
            {
                let insert = if alias.quoted {
                    identifier(&alias.text)
                } else {
                    alias.text.clone()
                };
                names.insert(
                    0,
                    Suggestion {
                        label: alias.text.clone(),
                        detail: Some("alias".into()),
                        kind: Kind::Relation,
                        insert,
                        matched,
                    },
                );
            }
        }
    }
    if qualifiers.is_empty() && !typed.quoted {
        for word in keywords() {
            if let Some(matched) = typed.starts(word) {
                names.push(Suggestion {
                    label: word.to_owned(),
                    detail: None,
                    kind: Kind::Keyword,
                    insert: word.to_owned(),
                    matched,
                });
            }
        }
    }
    // Nothing is offered that would leave the text as it is.
    names.retain(|s| s.insert != text[replace.clone()]);
    // What was typed in full comes first; names stay ahead of keywords otherwise.
    names.sort_by_key(|s| !s.label.eq_ignore_ascii_case(&typed.text));
    names.truncate(MAX_SUGGESTIONS);
    (!names.is_empty()).then_some((replace, names))
}

#[cfg(test)]
mod tests;
