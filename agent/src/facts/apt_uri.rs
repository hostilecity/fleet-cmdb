//! The host of an apt source, read so that no part of its credentials can be taken for one (review of #497).
//!
//! A source's URI may hold a user name and a password, and a password that is not percent-encoded can hold
//! any character: `s3://KEY:[abc/DEF]@host/`, `https://user:12/34@host/`. Cutting such a URI at the first `/`
//! or the last `@` makes part of the password the host. So a host is given only when the whole URI has one
//! reading: plain characters, at most one `@`, before the first `/`, and a host that is a host name or an
//! address. Anything else is `None`, and the caller's reason quotes nothing.

use std::net::Ipv6Addr;

/// apt's methods that name a server, and are read for its name.
const HOSTED: &[&str] = &[
    "http",
    "https",
    "ftp",
    "mirror",
    "mirror+http",
    "mirror+https",
    "mirror+ftp",
    "tor",
    "tor+http",
    "tor+https",
    "tor+mirror",
    "tor+mirror+http",
    "tor+mirror+https",
];
/// Methods named by the method alone: no server, or a form of URI this agent does not take apart.
const UNNAMED: &[&str] = &[
    "file",
    "copy",
    "cdrom",
    "mirror+file",
    "mirror+copy",
    "rsh",
    "ssh",
    "s3",
    "gs",
    "ar+http",
    "ar+https",
];

/// Where a source's packages come from, as reported: `mirror.example.lan:3142`, `mirror+http:mirror.example.lan`,
/// `file:`; and the URI's path without slashes around it (empty for a method without a host).
///
/// A method not listed above is `None`: it could be the middle of a password.
pub fn place(uri: &str) -> Option<(String, String)> {
    let (method, rest) = uri.split_once(':')?;
    let method = method.to_ascii_lowercase();
    if UNNAMED.contains(&method.as_str()) {
        return Some((format!("{method}:"), String::new()));
    }
    if !HOSTED.contains(&method.as_str()) || !uri.bytes().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    let rest = rest.strip_prefix("//")?;
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    // An `@` in the path, plain or encoded, may end a password that holds a `/`.
    if has_at(path) || path.contains(['\\', '#', '?', '[', ']']) {
        return None;
    }
    let host = match authority.split_once('@') {
        Some((user, host)) if user.bytes().all(user_byte) => host,
        Some(_) => return None,
        None => authority,
    };
    let host = server(host)?;
    let place = match method.as_str() {
        "http" | "https" | "ftp" => host,
        _ => format!("{method}:{host}"),
    };
    Some((place, path.trim_matches('/').to_owned()))
}

/// Whether the text has an `@`, plain or percent-encoded (once or more): the end of a password, perhaps.
pub fn has_at(text: &str) -> bool {
    text.contains('@') || text.contains("%40") || text.contains("%25")
}

/// What RFC 3986 allows in a user name and password.
fn user_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:%".contains(&b)
}

/// `HOST[:PORT]` in lower case, where the host is a host name, an IPv4 address or `[IPv6]`.
fn server(text: &str) -> Option<String> {
    let (host, port) = match text.strip_prefix('[') {
        Some(rest) => {
            let (address, port) = rest.split_once(']')?;
            address.parse::<Ipv6Addr>().ok()?;
            (&text[..address.len() + 2], port)
        }
        None => {
            let (host, port) = text.split_at(text.find(':').unwrap_or(text.len()));
            if !host_name(host) {
                return None;
            }
            (host, port)
        }
    };
    if !port.is_empty() {
        let digits = port.strip_prefix(':')?;
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        digits.parse::<u16>().ok()?;
    }
    Some(format!("{host}{port}").to_ascii_lowercase())
}

/// RFC 1123's names, and the `_` that names on a private network can have.
fn host_name(text: &str) -> bool {
    text.len() <= 253
        && text.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
}

/// Whether a suite or component is made of the characters archives use. Never one with an `@`: it may be the
/// rest of a password that holds a blank.
pub fn plain_word(word: &str) -> bool {
    !word.is_empty()
        && word
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._~+/:-$()".contains(&b))
}
