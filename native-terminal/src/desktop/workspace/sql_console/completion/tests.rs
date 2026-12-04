use super::*;
use lunport_service::desktop_core::sql::{ColumnNode, RelationKind, RelationNode, SchemaNode};

fn relation(name: &str, kind: RelationKind, columns: &[(&str, &str)]) -> RelationNode {
    RelationNode {
        name: name.into(),
        kind,
        columns: columns
            .iter()
            .map(|(name, type_name)| ColumnNode {
                name: (*name).into(),
                type_name: (*type_name).into(),
                primary_key: false,
            })
            .collect(),
    }
}

fn tree() -> SchemaTree {
    SchemaTree {
        truncated: false,
        schemas: vec![
            SchemaNode {
                name: "public".into(),
                functions: Vec::new(),
                relations: vec![
                    relation(
                        "orders",
                        RelationKind::Table,
                        &[
                            ("id", "bigint"),
                            ("Order Total", "numeric"),
                            ("user", "text"),
                        ],
                    ),
                    relation("order_items", RelationKind::View, &[("order_id", "bigint")]),
                ],
            },
            SchemaNode {
                name: "Sales Ops".into(),
                functions: Vec::new(),
                relations: vec![relation(
                    "regions",
                    RelationKind::Table,
                    &[("code", "text")],
                )],
            },
        ],
    }
}

/// The suggestions at the `|` in `text`, as `(replaced text, [inserted text])`.
fn at(text: &str) -> Option<(String, Vec<String>)> {
    let cursor = text.find('|').unwrap();
    let text = text.replace('|', "");
    let tree = tree();
    let (range, found) = suggest(&text, cursor, Some(&tree))?;
    Some((
        text[range].to_owned(),
        found.into_iter().map(|s| s.insert).collect(),
    ))
}

fn inserts(text: &str) -> Vec<String> {
    at(text).map(|(_, inserts)| inserts).unwrap_or_default()
}

#[test]
fn keywords_and_default_schema_names_complete_an_unqualified_word() {
    assert_eq!(
        at("sel|").unwrap(),
        ("sel".to_owned(), vec!["SELECT".to_owned()])
    );
    // Names come before keywords, and what was typed in full before both.
    assert_eq!(
        inserts("SELECT * FROM ord|"),
        ["orders", "order_items", "ORDER", "ORDINALITY"]
    );
    assert_eq!(inserts("SELECT 1 or|")[0], "OR");
    assert_eq!(inserts("SELECT * FROM sal|"), ["\"Sales Ops\""]);
    // Only the text before the cursor is replaced.
    assert_eq!(at("SELECT * FROM ord|xyz").unwrap().0, "ord");
    assert!(at("SELECT * FROM |").is_none());
    // A word typed in full, as it would be written, leaves nothing to complete.
    assert!(at("SELECT * FROM orders|").is_none());
    assert_eq!(inserts("select|"), ["SELECT"]);
    assert!(at("SELECT|").is_none());
    assert!(at("SELECT 12|").is_none());
    assert!(suggest("sel", 3, None).is_some());
    assert!(
        suggest("ord", 3, None)
            .is_some_and(|(_, found)| found.iter().all(|s| s.kind == Kind::Keyword))
    );
}

#[test]
fn a_dot_offers_the_relations_of_a_schema_and_the_columns_of_a_relation() {
    assert_eq!(inserts("SELECT * FROM public.|"), ["orders", "order_items"]);
    assert_eq!(inserts("SELECT * FROM PUBLIC.order_|"), ["order_items"]);
    assert_eq!(inserts("SELECT * FROM \"Sales Ops\".|"), ["regions"]);
    assert_eq!(inserts("SELECT \"Sales Ops\".regions.|"), ["code"]);
    // A column that needs quotes, or is spelled like a reserved word, is written in them.
    assert_eq!(
        inserts("SELECT orders.| FROM orders"),
        ["id", "\"Order Total\"", "\"user\""]
    );
    assert_eq!(inserts("SELECT regions.| FROM x"), ["code"]);
    assert!(at("SELECT missing.|").is_none());
    assert!(at("SELECT a.b.c.|").is_none());
}

#[test]
fn aliases_of_the_statement_at_the_cursor_name_their_relations() {
    assert_eq!(
        inserts("SELECT o.| FROM orders AS o JOIN \"Sales Ops\".regions r ON true"),
        ["id", "\"Order Total\"", "\"user\""]
    );
    assert_eq!(
        inserts("SELECT r.c| FROM orders o, \"Sales Ops\".regions r"),
        ["code"]
    );
    assert_eq!(
        inserts("SELECT 1 FROM orders o; SELECT o.| FROM order_items o"),
        ["order_id"]
    );
    // A keyword after the relation is not its alias.
    assert!(at("SELECT where.| FROM orders WHERE true").is_none());
    assert_eq!(
        inserts("SELECT 1 FROM orders Ord WHERE or|")[..3],
        ["OR", "Ord", "orders"]
    );
    // The alias being typed is not offered to itself.
    assert!(!inserts("SELECT 1 FROM orders o|").contains(&"o".to_owned()));
    assert!(at("SELECT 1 FROM \"Sales Ops\"|").is_none());
}

#[test]
fn quoted_names_complete_and_strings_and_comments_offer_nothing() {
    assert_eq!(
        at("SELECT * FROM \"Sal|").unwrap(),
        ("\"Sal".to_owned(), vec!["\"Sales Ops\"".to_owned()])
    );
    assert_eq!(
        at("SELECT orders.\"Ord|\" FROM orders").unwrap(),
        ("\"Ord\"".to_owned(), vec!["\"Order Total\"".to_owned()])
    );
    for text in [
        "SELECT 'sel|",
        "SELECT 'it''s sel|' FROM orders",
        "SELECT E'a\\'sel|'",
        "SELECT 1 -- sel|",
        "SELECT /* sel| */ 1",
        "SELECT $body$ sel| $body$",
        "SELECT $$ sel|",
    ] {
        assert!(at(text).is_none(), "{text}");
    }
    assert_eq!(inserts("SELECT 'x' -- note\nfro|"), ["FROM"]);
    assert_eq!(inserts("SELECT $1, 魚 fro|"), ["FROM"]);
}

#[test]
fn names_are_written_bare_only_when_postgresql_reads_them_back_unchanged() {
    assert_eq!(identifier("orders_2"), "orders_2");
    assert_eq!(identifier("Orders"), "\"Orders\"");
    assert_eq!(identifier("2fast"), "\"2fast\"");
    assert_eq!(identifier("select"), "\"select\"");
    assert_eq!(identifier("say \"hi\""), "\"say \"\"hi\"\"\"");
    assert_eq!(identifier("name"), "name");
}

#[test]
fn only_columns_show_a_detail_by_their_name() {
    let tree = tree();
    let text = "SELECT orders.O";
    let (_, found) = suggest(text, text.len(), Some(&tree)).unwrap();
    assert_eq!(found[0].detail.as_deref(), Some("numeric"));
    let text = "SELECT * FROM public.ord";
    let (_, found) = suggest(text, text.len(), Some(&tree)).unwrap();
    assert_eq!(found.len(), 2);
    assert!(found.iter().all(|name| name.detail.is_none()));
}
