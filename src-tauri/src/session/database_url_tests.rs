use super::*;

const PASSWORD: &str = "s3cr3t-Pw";

fn ok(text: &str) -> ParsedUrl {
    parse(text, CaFiles::Refuse).unwrap_or_else(|error| panic!("{text}: {error}"))
}

fn err(text: &str) -> String {
    parse(text, CaFiles::Refuse).unwrap_err()
}

const CERT: &str = "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUQ0Fh\n-----END CERTIFICATE-----\n";

/// A directory the test owns, removed when it ends.
struct TempDir(std::path::PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("lunport-database-url-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn file(&self, name: &str, content: &str) -> String {
        let path = self.0.join(name);
        std::fs::write(&path, content).unwrap();
        path.to_string_lossy().into_owned()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn plain_url() {
    let parsed = ok("postgresql://app:pw@db.example.com:6432/orders");
    assert_eq!(parsed.engine, DatabaseEngine::Postgres);
    assert_eq!(parsed.server.host, "db.example.com");
    assert_eq!(parsed.server.port, 6432);
    assert_eq!(parsed.server.user, "app");
    assert_eq!(parsed.server.tls, TlsMode::Prefer);
    assert_eq!(parsed.server.ca_pem, None);
    assert_eq!(parsed.server.options, None);
    assert_eq!(parsed.database, "orders");
    assert_eq!(parsed.password.as_deref().map(String::as_str), Some("pw"));
    assert!(parsed.notes.is_empty());
    assert_eq!(ok("postgres://app@db.example.com/orders").password.is_none(), true);
    assert_eq!(ok("  POSTGRESQL://app@db.example.com/orders\n").server.host, "db.example.com");
}

#[test]
fn percent_encoded_parts() {
    let parsed = ok("postgresql://app%40x:p%40ss%2Fw@db.example.com/or%20ders");
    assert_eq!(parsed.server.user, "app@x");
    assert_eq!(parsed.password.as_deref().map(String::as_str), Some("p@ss/w"));
    assert_eq!(parsed.database, "or ders");
    assert_eq!(ok("postgresql://app:a%3Ab@db.example.com/orders").password.as_deref().map(String::as_str), Some("a:b"));
    assert!(err("postgresql://app@db.example.com/or%zz").contains("percent"));
    assert!(err("postgresql://app@db.example.com/or%2").contains("percent"));
}

#[test]
fn ipv6_host() {
    let parsed = ok("postgres://app@[2001:db8::1]:6432/orders");
    assert_eq!(parsed.server.host, "2001:db8::1");
    assert_eq!(parsed.server.port, 6432);
    assert_eq!(ok("postgres://app@[2001:db8::1]/orders").server.port, 5432);
    assert!(parse("postgres://app@[2001:db8::1/orders", CaFiles::Refuse).is_err());
}

#[test]
fn defaults() {
    let parsed = ok("postgresql://app@db.example.com");
    assert_eq!(parsed.server.port, 5432);
    assert_eq!(parsed.database, "app");
    assert_eq!(ok("postgresql://app@db.example.com/").database, "app");
    assert_eq!(ok("postgresql://app@db.example.com?sslmode=require").server.tls, TlsMode::Require);
    assert_eq!(err("postgresql://db.example.com/orders"), "The URL names no user.");
    assert_eq!(err("postgresql://:pw@db.example.com/orders"), "The URL names no user.");
    assert_eq!(err("postgresql://app@/orders"), "The URL names no host.");
    assert!(err("postgresql://app@db.example.com:0/orders").contains("port"));
    assert!(err("postgresql://app@db.example.com:70000/orders").contains("port"));
    assert!(err("postgresql://app@db.example.com:x/orders").contains("port"));
}

#[test]
fn query_names_user_password_and_database() {
    let parsed = ok("postgresql://db.example.com?user=app&password=pw&dbname=orders");
    assert_eq!(parsed.server.user, "app");
    assert_eq!(parsed.password.as_deref().map(String::as_str), Some("pw"));
    assert_eq!(parsed.database, "orders");
}

#[test]
fn each_sslmode() {
    for (value, mode) in [
        ("disable", TlsMode::Disable),
        ("prefer", TlsMode::Prefer),
        ("require", TlsMode::Require),
        ("verify-ca", TlsMode::VerifyCa),
        ("verify-full", TlsMode::VerifyFull),
    ] {
        let parsed = ok(&format!("postgresql://app@db.example.com/orders?sslmode={value}"));
        assert_eq!(parsed.server.tls, mode, "{value}");
        assert!(parsed.notes.is_empty(), "{value}");
    }
    assert_eq!(err("postgresql://app@db.example.com/orders?sslmode=sometimes"), "sslmode=sometimes is not supported.");
}

#[test]
fn allow_becomes_prefer() {
    let parsed = ok("postgresql://app@db.example.com/orders?sslmode=allow");
    assert_eq!(parsed.server.tls, TlsMode::Prefer);
    assert_eq!(parsed.notes, vec!["sslmode=allow is treated as prefer."]);
}

#[test]
fn ca_file_is_read() {
    let dir = TempDir::new("read");
    let path = dir.file("root.pem", CERT);
    let url = format!("postgresql://app@db.example.com/orders?sslmode=verify-full&sslrootcert={path}");
    let parsed = parse(&url, CaFiles::Read).unwrap();
    assert_eq!(parsed.server.ca_pem.as_deref(), Some(CERT));
    assert!(parsed.notes.is_empty());
    assert!(parsed.server.ca_pem.as_deref().is_some_and(is_ca_pem));
    let system = parse("postgresql://app@db.example.com/orders?sslrootcert=system", CaFiles::Read).unwrap();
    assert_eq!(system.server.ca_pem, None);
    assert!(system.notes.is_empty());
}

#[test]
fn a_mode_that_does_not_check_the_certificate_beside_a_ca_is_a_note() {
    let dir = TempDir::new("unchecked");
    let path = dir.file("root.pem", CERT);
    // The CA may come before the mode or after it; the note names the mode the URL gave, which is kept.
    for (query, mode, tls) in [
        (format!("sslmode=require&sslrootcert={path}"), "require", TlsMode::Require),
        (format!("sslrootcert={path}&sslmode=prefer"), "prefer", TlsMode::Prefer),
    ] {
        let parsed = parse(&format!("postgresql://app@db.example.com/orders?{query}"), CaFiles::Read).unwrap();
        assert_eq!(parsed.server.tls, tls);
        assert_eq!(parsed.server.ca_pem.as_deref(), Some(CERT));
        assert_eq!(parsed.notes, vec![format!("sslmode={mode} does not check the certificate. Choose Verify CA to check it against this CA.")]);
    }
    // A mode that checks it, or no CA, has no such note.
    for query in [format!("sslmode=verify-ca&sslrootcert={path}"), "sslmode=require".to_string(), "sslmode=require&sslrootcert=system".to_string()] {
        assert!(parse(&format!("postgresql://app@db.example.com/orders?{query}"), CaFiles::Read).unwrap().notes.is_empty(), "{query}");
    }
}

#[test]
fn ca_file_refused_for_ai() {
    let dir = TempDir::new("refuse");
    let path = dir.file("root.pem", CERT);
    let sentence = "A CA certificate file path is not accepted here. Give the certificate itself.";
    assert_eq!(parse(&format!("postgresql://app@db.example.com/orders?sslrootcert={path}"), CaFiles::Refuse).unwrap_err(), sentence);
    assert_eq!(err("postgresql://app@db.example.com/orders?sslrootcert=~/root.pem"), sentence);
    assert!(parse("postgresql://app@db.example.com/orders?sslrootcert=system", CaFiles::Refuse).is_ok());
}

#[test]
fn oversized_ca_file_is_a_note() {
    let dir = TempDir::new("oversized");
    let big = dir.file("big.pem", &CERT.repeat(MAX_CA_PEM_BYTES / CERT.len() + 2));
    let junk = dir.file("junk.pem", "not a certificate");
    let missing = dir.0.join("missing.pem").to_string_lossy().into_owned();
    for path in [big, junk, missing, "~/root.pem".to_string()] {
        let parsed = parse(&format!("postgresql://app@db.example.com/orders?sslrootcert={path}"), CaFiles::Read).unwrap();
        assert_eq!(parsed.server.ca_pem, None, "{path}");
        assert_eq!(parsed.notes, vec![format!("Could not use the CA file {path}. Paste the certificate under Advanced.")]);
    }
}

#[test]
fn options_are_kept() {
    let parsed = ok("postgresql://app@db.example.com/orders?options=-c%20search_path%3Dapp");
    assert_eq!(parsed.server.options.as_deref(), Some("-c search_path=app"));
    assert_eq!(ok("postgresql://app@db.example.com/orders?options=").server.options, None);
}

#[test]
fn accepted_parameters() {
    let parsed = ok("postgresql://app@db.example.com/orders?application_name=x&connect_timeout=5&keepalives=1&keepalives_idle=5&keepalives_interval=5&keepalives_count=3&tcp_user_timeout=9&load_balance_hosts=disable&gssencmode=disable&channel_binding=prefer&sslnegotiation=postgres&target_session_attrs=any");
    assert_eq!(
        parsed.notes,
        vec!["application_name is not used: Lunport sets its own.", "connect_timeout is not used: Lunport sets its own."]
    );
}

/// Each URL the parser refuses and the sentence it refuses with.
fn refused() -> Vec<(&'static str, &'static str)> {
    vec![
        ("postgresql://app@a.example.com,b.example.com/orders", "More than one host is not supported."),
        ("postgresql://app@a.example.com:5432,b.example.com:5433/orders", "More than one host is not supported."),
        ("postgresql://app@[::1],[::2]/orders", "More than one host is not supported."),
        ("postgresql://app@%2Fvar%2Frun%2Fpostgresql/orders", "A socket directory as the host is not supported."),
        ("postgresql://app@db.example.com/orders?sslcert=/c.pem", "sslcert is not supported."),
        ("postgresql://app@db.example.com/orders?sslkey=/k.pem", "sslkey is not supported."),
        ("postgresql://app@db.example.com/orders?sslpassword=x", "sslpassword is not supported."),
        ("postgresql://app@db.example.com/orders?gssencmode=require", "gssencmode=require is not supported."),
        ("postgresql://app@db.example.com/orders?service=x", "service is not supported."),
        ("postgresql://app@db.example.com/orders?passfile=/p", "passfile is not supported."),
        ("postgresql://app@db.example.com/orders?requirepeer=x", "requirepeer is not supported."),
        ("postgresql://app@db.example.com/orders?channel_binding=require", "channel_binding=require is not supported."),
        ("postgresql://app@db.example.com/orders?sslnegotiation=direct", "sslnegotiation=direct is not supported."),
        ("postgresql://app@db.example.com/orders?target_session_attrs=read-write", "target_session_attrs=read-write is not supported."),
        ("postgresql://app@db.example.com/orders?host=other.example.com", "host is not supported."),
        ("postgresql://app@db.example.com/orders?port=1", "port is not supported."),
    ]
}

#[test]
fn each_refused_parameter() {
    for (url, sentence) in refused() {
        assert_eq!(err(url), sentence, "{url}");
        assert_eq!(parse(url, CaFiles::Read).unwrap_err(), sentence, "{url}");
    }
}

#[test]
fn unknown_parameter() {
    assert_eq!(err("postgresql://app@db.example.com/orders?frobnicate=1"), "frobnicate is not a connection parameter Lunport knows.");
}

#[test]
fn jdbc_form() {
    let parsed = ok("jdbc:postgresql://db.example.com:6432/orders?user=app&password=p%40ss+w&sslmode=require&options=-c%20search_path%3Dapp&loginTimeout=5");
    assert_eq!(parsed.server.host, "db.example.com");
    assert_eq!(parsed.server.port, 6432);
    assert_eq!(parsed.server.user, "app");
    assert_eq!(parsed.password.as_deref().map(String::as_str), Some("p@ss w"));
    assert_eq!(parsed.database, "orders");
    assert_eq!(parsed.server.tls, TlsMode::Require);
    assert_eq!(parsed.server.options.as_deref(), Some("-c search_path=app"));
    assert_eq!(parsed.notes, vec!["The URL has a parameter Lunport does not know. If the password holds &, write it as %26."]);
    assert_eq!(ok("jdbc:postgresql://db.example.com/orders?user=app&loginTimeout=5").notes, vec!["loginTimeout is ignored."]);
    assert_eq!(ok("JDBC:postgresql://db.example.com/orders?user=app").server.user, "app");
    assert_eq!(err("jdbc:postgresql://db.example.com/orders"), "The URL names no user.");
    assert!(parse("jdbc:postgresql://app:pw@db.example.com/orders", CaFiles::Refuse).is_err());
    assert_eq!(err("jdbc:postgresql://a.example.com,b.example.com/orders?user=app"), "More than one host is not supported.");
    assert_eq!(err("jdbc:postgresql://db.example.com/orders?user=app&sslcert=/c.pem"), "sslcert is not supported.");
}

#[test]
fn jdbc_ssl_flag() {
    let base = "jdbc:postgresql://db.example.com/orders?user=app";
    assert_eq!(ok(&format!("{base}&ssl=true")).server.tls, TlsMode::VerifyFull);
    assert_eq!(ok(&format!("{base}&ssl")).server.tls, TlsMode::VerifyFull);
    assert_eq!(ok(&format!("{base}&ssl=")).server.tls, TlsMode::VerifyFull);
    assert_eq!(ok(&format!("{base}&ssl=false")).server.tls, TlsMode::Prefer);
    assert_eq!(ok(&format!("{base}&ssl=true&sslmode=require")).server.tls, TlsMode::Require);
    assert_eq!(ok(&format!("{base}&sslmode=disable&ssl=true")).server.tls, TlsMode::Disable);
    assert_eq!(err(&format!("{base}&ssl=maybe")), "ssl=maybe is not supported.");
}

#[test]
fn not_a_postgres_url() {
    for text in ["mysql://app@db.example.com/orders", "https://db.example.com", "", "   ", "postgresql:app", "jdbc:mysql://db.example.com/x", "jdbc:postgresql:orders"] {
        assert_eq!(err(text), "This is not a PostgreSQL connection URL.", "{text:?}");
    }
}

#[test]
fn what_the_record_refuses_is_a_sentence() {
    assert!(err(&format!("postgresql://app@{}/orders", "h".repeat(254))).contains("host"));
    assert!(err(&format!("postgresql://{}@db.example.com/orders", "u".repeat(129))).contains("user"));
    assert!(err(&format!("postgresql://app@db.example.com/{}", "d".repeat(64))).contains("database"));
    assert!(err(&format!("postgresql://app@db.example.com/orders?options={}", "o".repeat(1025))).contains("options"));
}

#[test]
fn no_sentence_holds_the_password() {
    let dir = TempDir::new("password");
    let missing = dir.0.join("missing.pem").to_string_lossy().into_owned();
    let tails = [
        "db.example.com/orders?sslcert=/c.pem",
        "db.example.com/orders?frobnicate=1",
        "db.example.com/orders?sslmode=sometimes",
        "db.example.com/orders?sslrootcert=/root.pem",
        "db.example.com/orders?gssencmode=require",
        "a.example.com,b.example.com/orders",
        "db.example.com:0/orders",
        "db.example.com/or%zz",
        "db.example.com/orders?sslmode=allow&application_name=x",
        "[::1/orders",
        "%2Fvar%2Frun/orders",
    ];
    for (url, _) in refused() {
        let url = url.replacen("app@", &format!("app:{PASSWORD}@"), 1);
        for files in [CaFiles::Read, CaFiles::Refuse] {
            assert!(!parse(&url, files).unwrap_err().contains(PASSWORD), "{url}");
        }
    }
    for tail in tails {
        for files in [CaFiles::Read, CaFiles::Refuse] {
            let url = format!("postgresql://app:{PASSWORD}@{tail}");
            match parse(&url, files) {
                Err(error) => assert!(!error.contains(PASSWORD), "{url}: {error}"),
                Ok(parsed) => assert!(parsed.notes.iter().all(|note| !note.contains(PASSWORD)), "{url}"),
            }
        }
    }
    let url = format!("postgresql://app:{PASSWORD}@db.example.com/orders?sslmode=allow&sslrootcert={missing}");
    let parsed = parse(&url, CaFiles::Read).unwrap();
    assert!(parsed.notes.iter().all(|note| !note.contains(PASSWORD)));
    assert!(!format!("{parsed:?}").contains(PASSWORD));
    let jdbc = format!("jdbc:postgresql://db.example.com/orders?user=app&password={PASSWORD}&bogus=1&ssl=maybe");
    assert!(!err(&jdbc).contains(PASSWORD));
    let jdbc = format!("jdbc:postgresql://db.example.com/orders?user=app&password={PASSWORD}&bogus=1");
    assert!(parse(&jdbc, CaFiles::Refuse).unwrap().notes.iter().all(|note| !note.contains(PASSWORD)));
}

#[test]
fn a_password_with_an_ampersand_is_never_echoed() {
    for base in ["postgresql://db.example.com/orders?user=app", "jdbc:postgresql://db.example.com/orders?user=app"] {
        for query in ["password=abxx&cdxx", "cdxx&password=abxx", "password=abxx&cdxx=efxx", "cdxx=efxx&password=abxx"] {
            let url = format!("{base}&{query}");
            for files in [CaFiles::Read, CaFiles::Refuse] {
                let said = match parse(&url, files) {
                    Err(error) => vec![error],
                    Ok(parsed) => parsed.notes,
                };
                assert!(!said.is_empty(), "{url}");
                for sentence in said {
                    assert!(!["abxx", "cdxx", "efxx"].iter().any(|part| sentence.contains(part)), "{url}: {sentence}");
                }
            }
        }
    }
    assert_eq!(ok("jdbc:postgresql://db.example.com/orders?user=app&ssl").server.tls, TlsMode::VerifyFull);
    assert!(err("postgresql://app@db.example.com/orders?frobnicate=1").contains("frobnicate"));
}

#[test]
fn no_value_is_echoed_beside_a_password_in_the_query() {
    let queries = [
        "password=abxx&sslmode=zzxx",
        "sslmode=zzxx&password=abxx",
        "password=abxx&ssl=zzxx",
        "password=abxx&gssencmode=zzxx",
        "password=abxx&channel_binding=zzxx",
        "password=abxx&sslnegotiation=zzxx",
        "password=abxx&target_session_attrs=zzxx",
        "password=abxx&sslrootcert=/tmp/zzxx",
        "pass%77ord=abxx&cdxx=efxx",
        "pass%77ord=abxx&cdxx",
    ];
    for base in ["postgresql://db.example.com/orders?user=app", "jdbc:postgresql://db.example.com/orders?user=app"] {
        for query in queries {
            let url = format!("{base}&{query}");
            for files in [CaFiles::Read, CaFiles::Refuse] {
                let said = match parse(&url, files) {
                    Err(error) => vec![error],
                    Ok(parsed) => parsed.notes,
                };
                // `ssl` is a JDBC parameter only; the URI form has already said something about the unknown name.
                assert!(!said.is_empty(), "{url} {files:?}");
                for sentence in said {
                    assert!(!["abxx", "zzxx", "cdxx", "efxx"].iter().any(|part| sentence.contains(part)), "{url}: {sentence}");
                }
            }
        }
    }
    assert_eq!(err("postgresql://app@db.example.com/orders?sslmode=zzxx"), "sslmode=zzxx is not supported.");
    assert_eq!(err("postgresql://app@db.example.com/orders?sslmode=zzxx&password=abxx"), "sslmode has a value Lunport does not support.");
    assert_eq!(err("jdbc:postgresql://db.example.com/orders?user=app&ssl=zzxx"), "ssl=zzxx is not supported.");
    let parsed = parse("postgresql://app@db.example.com/orders?sslrootcert=/tmp/zzxx-missing", CaFiles::Read).unwrap();
    assert_eq!(parsed.notes, vec!["Could not use the CA file /tmp/zzxx-missing. Paste the certificate under Advanced."]);
    let parsed = parse("postgresql://app@db.example.com/orders?password=abxx&sslrootcert=/tmp/zzxx-missing", CaFiles::Read).unwrap();
    assert_eq!(parsed.notes, vec!["Could not use the CA file the URL names. Paste the certificate under Advanced."]);
}

#[test]
fn nothing_is_quoted_when_the_userinfo_may_have_been_cut() {
    for scheme in ["postgresql", "jdbc:postgresql"] {
        for tail in [
            "app:12?sslmode=zzxx@db.example.com/orders",
            "app:12?cdxx=efxx@db.example.com/orders",
            "app:1?cdxx=efxx#ghxx@db.example.com/orders",
        ] {
            let url = format!("{scheme}://{tail}");
            for files in [CaFiles::Read, CaFiles::Refuse] {
                let said = match parse(&url, files) {
                    Err(error) => vec![error],
                    Ok(parsed) => parsed.notes,
                };
                assert!(!said.is_empty(), "{url} {files:?}");
                for sentence in said {
                    assert!(!["zzxx", "cdxx", "efxx", "ghxx"].iter().any(|part| sentence.contains(part)), "{url}: {sentence}");
                }
            }
        }
    }
    assert_eq!(err("postgresql://app@db.example.com/orders?sslmode=zzxx"), "sslmode=zzxx is not supported.");
}
