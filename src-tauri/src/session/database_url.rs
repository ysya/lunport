//! Turns a pasted PostgreSQL connection URL (`postgresql://`, `postgres://` or `jdbc:postgresql://`) into the fields of a saved
//! database. Pure: no network connection, nothing saved. A CA file the URL names is read only when the caller allows it.

use std::io::Read;

use zeroize::Zeroizing;

use crate::sync::databases::{is_ca_pem, is_host_name, DatabaseEngine, ServerTarget, TlsMode, MAX_CA_PEM_BYTES};

/// Whether a `sslrootcert` path in the URL may be read from this device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CaFiles {
    /// The person's own editor reads a CA file the URL names; an AI client's URL never does.
    Read,
    Refuse,
}

/// What a connection URL says, in the fields of a saved database.
pub(crate) struct ParsedUrl {
    pub engine: DatabaseEngine,
    pub server: ServerTarget,
    pub database: String,
    pub password: Option<Zeroizing<String>>,
    /// Sentences about parameters that were accepted without effect, or a CA file that could not be read.
    pub notes: Vec<String>,
}

impl std::fmt::Debug for ParsedUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParsedUrl")
            .field("engine", &self.engine)
            .field("server", &self.server)
            .field("database", &self.database)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("notes", &self.notes)
            .finish()
    }
}

/// The URL's parts before any parameter is read.
struct Parts<'a> {
    jdbc: bool,
    authority: &'a str,
    path: &'a str,
    query: &'a str,
    /// Whether an `@` follows the authority, so that the userinfo may have been cut at a `?`, `/` or `#` in a password.
    cut_userinfo: bool,
}

/// What the parameters say.
#[derive(Default)]
struct Params {
    user: Option<String>,
    password: Option<Zeroizing<String>>,
    dbname: Option<String>,
    tls: Option<TlsMode>,
    /// The `sslmode` value as the URL gave it, which a note names.
    sslmode: Option<String>,
    ssl: Option<bool>,
    ca_pem: Option<String>,
    options: Option<String>,
    notes: Vec<String>,
    /// Whether a sentence may quote text of the URL beyond a known parameter name. Not when the query holds a password, or the userinfo
    /// may have been cut: an unencoded `&`, `?` or `#` in a password leaves a piece of it where a parameter would be.
    quote_url: bool,
}

pub(crate) fn parse(text: &str, files: CaFiles) -> Result<ParsedUrl, String> {
    let parts = split(text.trim())?;
    let (userinfo, hostport) = match parts.authority.rsplit_once('@') {
        Some((userinfo, hostport)) => (Some(userinfo), hostport),
        None => (None, parts.authority),
    };
    if parts.jdbc && userinfo.is_some() {
        return Err("A JDBC URL names the user and password in its parameters.".into());
    }
    let (host, port) = host_and_port(hostport)?;
    let mut params = read_params(&parts, files)?;
    if let Some(userinfo) = userinfo {
        let (user, password) = match userinfo.split_once(':') {
            Some((user, password)) => (user, Some(password)),
            None => (userinfo, None),
        };
        params.user = Some(decode(user, false)?);
        if let Some(password) = password {
            params.password = Some(Zeroizing::new(decode(password, false)?));
        }
    }
    let user = params.user.filter(|user| !user.is_empty()).ok_or("The URL names no user.")?;
    let user_length = user.chars().count();
    if user_length > 128 || user.chars().any(char::is_control) {
        return Err("The user name is not one Lunport can save.".into());
    }
    let path = decode(parts.path.strip_prefix('/').unwrap_or(parts.path), false)?;
    let database = if !path.is_empty() { path } else { params.dbname.filter(|name| !name.is_empty()).unwrap_or_else(|| user.clone()) };
    if database.trim().is_empty() || database.chars().count() > 63 || database.chars().any(char::is_control) {
        return Err("The database name is not one Lunport can save.".into());
    }
    let mut notes = params.notes;
    // libpq checks the certificate against a CA the URL names even in these modes; Lunport keeps the mode the URL says, and says so.
    if let Some(mode) = params.sslmode.as_deref().filter(|mode| matches!(*mode, "require" | "prefer")).filter(|_| params.ca_pem.is_some()) {
        notes.push(format!("sslmode={mode} does not check the certificate. Choose Verify CA to check it against this CA."));
    }
    let tls = params.tls.or(params.ssl.filter(|on| *on).map(|_| TlsMode::VerifyFull)).unwrap_or(TlsMode::Prefer);
    notes.dedup();
    Ok(ParsedUrl {
        engine: DatabaseEngine::Postgres,
        server: ServerTarget { rds: None, host, port, user, tls, ca_pem: params.ca_pem, options: params.options },
        database,
        password: params.password.filter(|password| !password.is_empty()),
        notes,
    })
}

/// The scheme, then the authority, path and query.
fn split(text: &str) -> Result<Parts<'_>, String> {
    const NOT_POSTGRES: &str = "This is not a PostgreSQL connection URL.";
    let (jdbc, rest) = match strip_prefix_ignore_case(text, "jdbc:") {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let rest = ["postgresql://", "postgres://"].iter().find_map(|scheme| strip_prefix_ignore_case(rest, scheme));
    let rest = rest.ok_or(NOT_POSTGRES)?;
    let whole = rest;
    let rest = rest.split('#').next().unwrap_or("");
    let (before_query, query) = rest.split_once('?').unwrap_or((rest, ""));
    let (authority, path) = match before_query.find('/') {
        Some(at) => before_query.split_at(at),
        None => (before_query, ""),
    };
    let cut_userinfo = whole[authority.len()..].contains('@');
    Ok(Parts { jdbc, authority, path, query, cut_userinfo })
}

fn strip_prefix_ignore_case<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix).then(|| &text[prefix.len()..])
}

/// The host (an IPv6 literal without its brackets) and the port (5432 when the URL names none).
fn host_and_port(hostport: &str) -> Result<(String, u16), String> {
    if hostport.contains(',') {
        return Err("More than one host is not supported.".into());
    }
    let (host, port) = if let Some(inner) = hostport.strip_prefix('[') {
        let (host, after) = inner.split_once(']').ok_or("The host in the URL is not valid.")?;
        (host.to_string(), after.strip_prefix(':').or(if after.is_empty() { Some("") } else { None }).ok_or("The host in the URL is not valid.")?)
    } else {
        match hostport.split_once(':') {
            Some((host, port)) => (decode(host, false)?, port),
            None => (decode(hostport, false)?, ""),
        }
    };
    if host.is_empty() {
        return Err("The URL names no host.".into());
    }
    if host.contains(',') {
        return Err("More than one host is not supported.".into());
    }
    if host.starts_with('/') {
        return Err("A socket directory as the host is not supported.".into());
    }
    if !is_host_name(&host) {
        return Err("The host in the URL is not one Lunport can save.".into());
    }
    let port = if port.is_empty() {
        5432
    } else {
        port.parse::<u16>().ok().filter(|port| *port != 0).ok_or("The port in the URL is not valid.")?
    };
    Ok((host, port))
}

fn read_params(parts: &Parts<'_>, files: CaFiles) -> Result<Params, String> {
    let has_password = parts.query.split('&').any(|pair| decode(pair.split('=').next().unwrap_or(""), parts.jdbc).is_ok_and(|name| name == "password"));
    let mut params = Params { quote_url: !has_password && !parts.cut_userinfo, ..Params::default() };
    for pair in parts.query.split('&').filter(|pair| !pair.is_empty()) {
        let Some((name, value)) = pair.split_once('=') else {
            if parts.jdbc && pair == "ssl" {
                apply(&mut params, "ssl", String::new(), true, files)?;
                continue;
            }
            return Err("The URL has a parameter without a value. If the password holds &, write it as %26.".into());
        };
        let name = decode(name, parts.jdbc)?;
        let value = decode(value, parts.jdbc)?;
        apply(&mut params, &name, value, parts.jdbc, files)?;
    }
    Ok(params)
}

fn apply(params: &mut Params, name: &str, value: String, jdbc: bool, files: CaFiles) -> Result<(), String> {
    match name {
        "user" => params.user = Some(value),
        "password" => params.password = Some(Zeroizing::new(value)),
        "dbname" if !jdbc => params.dbname = Some(value),
        "options" => params.options = Some(value).filter(|options| !options.is_empty()).map(checked_options).transpose()?,
        "sslmode" => {
            params.tls = Some(tls_mode(&value, params.quote_url, &mut params.notes)?);
            params.sslmode = Some(value);
        }
        "sslrootcert" => params.ca_pem = root_cert(&value, files, params.quote_url, &mut params.notes)?,
        "ssl" if jdbc => {
            params.ssl = match value.as_str() {
                "" | "true" => Some(true),
                "false" => Some(false),
                _ => return Err(unsupported_value(name, &value, params.quote_url)),
            }
        }
        "application_name" | "connect_timeout" => params.notes.push(format!("{name} is not used: Lunport sets its own.")),
        "keepalives" | "keepalives_idle" | "keepalives_interval" | "keepalives_count" | "tcp_user_timeout" | "load_balance_hosts" => {}
        "sslcert" | "sslkey" | "sslpassword" | "service" | "passfile" | "requirepeer" | "host" | "hostaddr" | "port" => {
            return Err(format!("{name} is not supported."));
        }
        "gssencmode" | "channel_binding" | "sslnegotiation" | "target_session_attrs" => refuse_value(name, &value, params.quote_url)?,
        _ if !params.quote_url => {
            let sentence = "The URL has a parameter Lunport does not know. If the password holds &, write it as %26.";
            if jdbc {
                params.notes.push(sentence.into());
            } else {
                return Err(sentence.into());
            }
        }
        _ if jdbc => params.notes.push(format!("{name} is ignored.")),
        _ => return Err(format!("{name} is not a connection parameter Lunport knows.")),
    }
    Ok(())
}

/// The values of a parameter that Lunport cannot honour, and the ones it can without doing anything.
fn refuse_value(name: &str, value: &str, quote_url: bool) -> Result<(), String> {
    let accepted: &[&str] = match name {
        "gssencmode" => &["disable", "prefer"],
        "channel_binding" => &["disable", "prefer"],
        "sslnegotiation" => &["postgres"],
        _ => &["any"],
    };
    if value.is_empty() || accepted.contains(&value) {
        Ok(())
    } else {
        Err(unsupported_value(name, value, quote_url))
    }
}

/// The sentence for a value Lunport cannot honour; it quotes the value only when `quote_url` allows.
fn unsupported_value(name: &str, value: &str, quote_url: bool) -> String {
    if quote_url {
        format!("{name}={value} is not supported.")
    } else {
        format!("{name} has a value Lunport does not support.")
    }
}

fn checked_options(options: String) -> Result<String, String> {
    if options.trim().is_empty() || options.chars().count() > 1024 || options.chars().any(char::is_control) {
        return Err("The connection options in the URL are not ones Lunport can save.".into());
    }
    Ok(options)
}

fn tls_mode(value: &str, quote_url: bool, notes: &mut Vec<String>) -> Result<TlsMode, String> {
    Ok(match value {
        "disable" => TlsMode::Disable,
        "prefer" => TlsMode::Prefer,
        "allow" => {
            notes.push("sslmode=allow is treated as prefer.".into());
            TlsMode::Prefer
        }
        "require" => TlsMode::Require,
        "verify-ca" => TlsMode::VerifyCa,
        "verify-full" => TlsMode::VerifyFull,
        _ => return Err(unsupported_value("sslmode", value, quote_url)),
    })
}

/// The CA certificates a `sslrootcert` path holds, or a note why they cannot be used.
fn root_cert(value: &str, files: CaFiles, quote_url: bool, notes: &mut Vec<String>) -> Result<Option<String>, String> {
    if value.is_empty() || value == "system" {
        return Ok(None);
    }
    if files == CaFiles::Refuse {
        return Err("A CA certificate file path is not accepted here. Give the certificate itself.".into());
    }
    match read_ca_file(value) {
        Some(pem) => Ok(Some(pem)),
        None => {
            notes.push(if quote_url {
                format!("Could not use the CA file {value}. Paste the certificate under Advanced.")
            } else {
                "Could not use the CA file the URL names. Paste the certificate under Advanced.".into()
            });
            Ok(None)
        }
    }
}

fn read_ca_file(path: &str) -> Option<String> {
    let mut text = String::new();
    let limit = MAX_CA_PEM_BYTES as u64 + 1;
    std::fs::File::open(path).ok()?.take(limit).read_to_string(&mut text).ok()?;
    is_ca_pem(&text).then_some(text)
}

/// Percent-decodes a URL part. A `+` is a space in a JDBC query only.
fn decode(text: &str, plus_is_space: bool) -> Result<String, String> {
    const INVALID: &str = "The URL has a percent sign that is not followed by two hexadecimal digits.";
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        match bytes[at] {
            b'%' => {
                let digits = text.get(at + 1..at + 3).ok_or(INVALID)?;
                out.push(u8::from_str_radix(digits, 16).map_err(|_| INVALID)?);
                at += 3;
            }
            b'+' if plus_is_space => {
                out.push(b' ');
                at += 1;
            }
            byte => {
                out.push(byte);
                at += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| "The URL has text that is not valid UTF-8.".to_string())
}

#[cfg(test)]
#[path = "database_url_tests.rs"]
mod tests;
