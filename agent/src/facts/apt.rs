//! Package sources (UB-AGENT-EVIDENCE, ADR 0036 decision 10), on Debian and Ubuntu: `apt.sources` and
//! `apt.vendor_packages`.
//!
//! # `apt.sources`
//!
//! Every enabled binary (`deb`) entry of `/etc/apt/sources.list` and `/etc/apt/sources.list.d/`, in the
//! one-line and the deb822 form, as `<host> <suite> <components>`: one string for each URI and suite. A file
//! apt would ignore for its name is ignored. A source that is not fetched over HTTP(S) or FTP has no archive
//! host, so its method is part of the name: `file:`, `cdrom:`, `mirror+file:`, `mirror+http:example.lan`.
//! A user name and password in a URI never leave the parser, and no reason quotes a line.
//!
//! # `apt.vendor_packages`
//!
//! The installed packages whose exact name, architecture and version one of the manifest's repositories for
//! this distribution offers, as `<name> <arch> <version> <repository host>`. The manifest gives a
//! repository's host, path, suite and components ([`Repository`], each checked); the agent builds the name
//! apt gives its index under `/var/lib/apt/lists/` from them and opens only those files. Each is streamed: at
//! most [`MAX_INDEX_BYTES`], lines over [`crate::fsx::MAX_LINE`] skipped, and only the three fields wanted kept.
//!
//! A repository that is switched on but has never been fetched is `unreadable`, not "no packages": without
//! its index nobody can tell. So is a compressed index, which this agent does not read.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::io;

use serde_json::json;

use super::manifest::{FactType, ManifestFact, Repository};
use super::{Ctx, Outcome, io_reason};

const MAIN: &str = "/etc/apt/sources.list";
const PARTS: &str = "/etc/apt/sources.list.d";
const LISTS: &str = "/var/lib/apt/lists";
const MAX_SOURCES_BYTES: u64 = 1024 * 1024;
const MAX_PARTS: usize = 512;
/// PGDG's index for one suite was 1.3 MB compressed on 2026-12-22 (UB-SPIKE).
pub const MAX_INDEX_BYTES: u64 = 64 * 1024 * 1024;

pub const SOURCES_KEYS: &[(&str, FactType)] = &[("apt.sources", FactType::StringList)];
pub const VENDOR_KEYS: &[(&str, FactType)] = &[("apt.vendor_packages", FactType::StringList)];

/// What an index offers: name, architecture, version.
type Offers = HashSet<(String, String, String)>;

/// One enabled archive: a URI with one suite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The archive's host, or the method of a source that has none.
    pub host: String,
    /// The URI's path, without slashes around it.
    path: String,
    suite: String,
    components: Vec<String>,
}

impl Entry {
    fn line(&self) -> String {
        std::iter::once(self.host.as_str())
            .chain([self.suite.as_str()])
            .chain(self.components.iter().map(String::as_str))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

pub fn read_sources(ctx: &Ctx) -> HashMap<&'static str, Outcome> {
    let outcome = match ctx.apt_sources() {
        Ok(entries) => {
            let mut seen = HashSet::new();
            let lines: Vec<String> = entries
                .iter()
                .map(Entry::line)
                .filter(|line| seen.insert(line.clone()))
                .collect();
            Outcome::Ok(json!(lines))
        }
        Err(reason) => Outcome::Unreadable(reason.clone()),
    };
    HashMap::from([("apt.sources", outcome)])
}

/// The enabled entries of every file apt reads, or why one could not be read.
pub fn sources(ctx: &Ctx) -> Result<Vec<Entry>, String> {
    let main = read_text(ctx, MAIN)?;
    let parts = match ctx.list(PARTS, MAX_PARTS) {
        Ok(names) => Some(names),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(io_reason(PARTS, &e)),
    };
    if main.is_none() && parts.is_none() {
        return Err(format!("neither {MAIN} nor {PARTS} exists"));
    }
    let mut entries = Vec::new();
    if let Some(text) = main {
        entries.extend(one_line(&text).map_err(|line| malformed(MAIN, line))?);
    }
    for name in parts.unwrap_or_default() {
        let path = format!("{PARTS}/{name}");
        let parse = match name.rsplit_once('.') {
            _ if !counts(&name) => continue,
            Some((_, "list")) => one_line,
            Some((_, "sources")) => deb822,
            _ => continue,
        };
        // Listed a moment ago, so a missing file is a dangling link or a race: not known, not empty.
        let text = read_text(ctx, &path)?.ok_or_else(|| format!("{path} does not exist"))?;
        entries.extend(parse(&text).map_err(|line| malformed(&path, line))?);
    }
    Ok(entries)
}

fn malformed(path: &str, line: usize) -> String {
    format!("{path} line {line} could not be parsed")
}

/// The file names apt reads in a parts directory: letters, digits, `_`, `-` and `.`, not hidden.
fn counts(name: &str) -> bool {
    !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn read_text(ctx: &Ctx, path: &str) -> Result<Option<String>, String> {
    match ctx.read(path, MAX_SOURCES_BYTES) {
        Ok(bytes) => String::from_utf8(bytes)
            .map(Some)
            .map_err(|_| format!("{path} is not UTF-8")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(io_reason(path, &e)),
    }
}

/// `deb [options] URI SUITE [COMPONENT...]`. An error is the number of the line that is not that.
fn one_line(text: &str) -> Result<Vec<Entry>, usize> {
    let mut entries = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let entry = one_line_entry(line).ok_or(index + 1)?;
        entries.extend(entry);
    }
    Ok(entries)
}

/// `Some(None)` for a source package entry; `None` for a line that cannot be parsed.
fn one_line_entry(line: &str) -> Option<Option<Entry>> {
    let (kind, mut rest) = line.split_once(char::is_whitespace)?;
    rest = rest.trim_start();
    if let Some(options) = rest.strip_prefix('[') {
        rest = options.split_once(']')?.1.trim_start();
    }
    // `cdrom:[Debian GNU/Linux 13]/`: blanks inside the brackets belong to the URI.
    let start = match rest.split(char::is_whitespace).next()?.find('[') {
        Some(open) => open + rest[open..].find(']')?,
        None => 0,
    };
    let end = start + rest[start..].find(char::is_whitespace)?;
    let mut words = rest[end..].split_whitespace().map(str::to_owned);
    let entry = entry(&rest[..end], &words.next()?, words.collect())?;
    match kind {
        "deb" => Some(Some(entry)),
        "deb-src" => Some(None),
        _ => None,
    }
}

/// Stanzas of `Field: value` lines, a value going on in lines that start with a blank.
fn deb822(text: &str) -> Result<Vec<Entry>, usize> {
    let mut entries = Vec::new();
    let mut fields: HashMap<String, String> = HashMap::new();
    let mut first = 1;
    let mut last = String::new();
    for (index, line) in text.lines().chain([""]).enumerate() {
        if line.starts_with('#') {
            continue;
        }
        if line.trim().is_empty() {
            if !fields.is_empty() {
                entries.extend(stanza(&std::mem::take(&mut fields)).ok_or(first)?);
            }
            continue;
        }
        if line.starts_with([' ', '\t']) {
            let value = fields.get_mut(&last).ok_or(index + 1)?;
            value.push(' ');
            value.push_str(line.trim());
            continue;
        }
        let (name, value) = line.split_once(':').ok_or(index + 1)?;
        if fields.is_empty() {
            first = index + 1;
        }
        last = name.trim().to_ascii_lowercase();
        fields.insert(last.clone(), value.trim().to_owned());
    }
    Ok(entries)
}

fn stanza(fields: &HashMap<String, String>) -> Option<Vec<Entry>> {
    let words = |name: &str| -> Vec<&str> {
        fields
            .get(name)
            .map(|value| value.split_whitespace().collect())
            .unwrap_or_default()
    };
    if words("enabled").first().is_some_and(|v| is_no(v)) {
        return Some(Vec::new());
    }
    let (types, uris, suites) = (words("types"), words("uris"), words("suites"));
    if types.is_empty() || uris.is_empty() || suites.is_empty() {
        return None;
    }
    if types.iter().any(|t| !matches!(*t, "deb" | "deb-src")) {
        return None;
    }
    if !types.contains(&"deb") {
        return Some(Vec::new());
    }
    let components: Vec<String> = words("components")
        .iter()
        .map(|c| (*c).to_owned())
        .collect();
    uris.iter()
        .flat_map(|uri| suites.iter().map(move |suite| (uri, suite)))
        .map(|(uri, suite)| entry(uri, suite, components.clone()))
        .collect()
}

/// The words apt reads as "no" (`StringToBool`).
fn is_no(value: &str) -> bool {
    ["no", "false", "without", "off", "disable", "0"]
        .iter()
        .any(|no| value.eq_ignore_ascii_case(no))
}

/// `None` when the URI has no method, or when components are missing where apt requires them.
fn entry(uri: &str, suite: &str, components: Vec<String>) -> Option<Entry> {
    let (method, rest) = uri.split_once(':')?;
    // A suite that ends in a slash is an exact path and takes no components; any other needs one.
    if method.is_empty() || suite.ends_with('/') != components.is_empty() {
        return None;
    }
    let method = method.to_ascii_lowercase();
    let (authority, path) = match rest.strip_prefix("//") {
        Some(rest) => rest.split_once('/').unwrap_or((rest, "")),
        None => ("", rest),
    };
    // Everything up to the last `@` is a user name and password.
    let host = authority
        .rsplit('@')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let host = match method.as_str() {
        "http" | "https" | "ftp" if host.is_empty() => return None,
        "http" | "https" | "ftp" => host,
        _ => format!("{method}:{host}"),
    };
    Some(Entry {
        host,
        path: path.trim_matches('/').to_owned(),
        suite: suite.to_owned(),
        components,
    })
}

pub fn read_vendor_packages(ctx: &Ctx, fact: &ManifestFact) -> HashMap<&'static str, Outcome> {
    let outcome = match vendor_packages(ctx, fact) {
        Ok(lines) => Outcome::Ok(json!(lines)),
        Err(reason) => Outcome::Unreadable(reason),
    };
    HashMap::from([("apt.vendor_packages", outcome)])
}

fn vendor_packages(ctx: &Ctx, fact: &ManifestFact) -> Result<BTreeSet<String>, String> {
    let distribution = ctx.distribution().as_ref().map_err(Clone::clone)?;
    let repositories = match &fact.repositories {
        None => return Err("the manifest names no repositories for this fact".into()),
        Some(Err(problem)) => return Err(problem.clone()),
        Some(Ok(all)) => all
            .get(distribution)
            .ok_or_else(|| format!("the manifest names no repositories for {distribution}"))?,
    };
    let sources = ctx.apt_sources().as_ref().map_err(Clone::clone)?;
    let mut offers: Vec<(Offers, &str)> = Vec::new();
    for repository in repositories {
        for component in &repository.components {
            let enabled = sources.iter().any(|s| {
                s.host == repository.host
                    && s.path == repository.path
                    && s.suite == repository.suite
                    && s.components.contains(component)
            });
            let index = index(ctx, repository, component, enabled)?;
            if !index.is_empty() {
                offers.push((index, &repository.host));
            }
        }
    }
    if offers.is_empty() {
        return Ok(BTreeSet::new());
    }
    let packages = ctx.packages().as_ref().map_err(Clone::clone)?;
    Ok(packages
        .iter()
        .filter_map(|p| {
            let key = (p.name.clone(), p.architecture.clone(), p.version.clone());
            let (_, host) = offers.iter().find(|(index, _)| index.contains(&key))?;
            Some(format!(
                "{} {} {} {host}",
                p.name, p.architecture, p.version
            ))
        })
        .collect())
}

/// What one component of a repository offers this host: its amd64 index and, where the repository has a
/// separate one, its index of architecture-independent packages.
fn index(
    ctx: &Ctx,
    repository: &Repository,
    component: &str,
    enabled: bool,
) -> Result<Offers, String> {
    let base = [&repository.host, &repository.path]
        .into_iter()
        .filter(|part| !part.is_empty())
        .map(|part| part.replace('/', "_"))
        .collect::<Vec<_>>()
        .join("_");
    let release = format!(
        "{LISTS}/{base}_dists_{}",
        repository.suite.replace('/', "_")
    );
    let mut offered = HashSet::new();
    let mut found = false;
    for architecture in ["amd64", "all"] {
        let path = format!("{release}_{component}_binary-{architecture}_Packages");
        match ctx.filter_lines(&path, MAX_INDEX_BYTES, wanted_field) {
            Ok(kept) => {
                parse_index(&kept, &mut offered);
                found = true;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if ["lz4", "gz", "xz", "zst", "bz2"]
                    .iter()
                    .any(|end| ctx.stat(&format!("{path}.{end}")).is_ok())
                {
                    return Err(format!(
                        "{path} is compressed, which this agent does not read"
                    ));
                }
            }
            Err(e) => return Err(io_reason(&path, &e)),
        }
    }
    // apt keeps no file for an empty index, so a fetched repository without one offers nothing.
    let fetched = || {
        ["InRelease", "Release"]
            .iter()
            .any(|name| ctx.stat(&format!("{release}_{name}")).is_ok())
    };
    if enabled && !found && !fetched() {
        return Err(format!(
            "the package index of {} {} has not been fetched (apt-get update)",
            repository.host, repository.suite
        ));
    }
    Ok(offered)
}

/// The index lines kept: the three fields that identify a package, and the blank line between packages.
fn wanted_field(line: &[u8]) -> bool {
    line.is_empty()
        || [&b"Package:"[..], b"Version:", b"Architecture:"]
            .iter()
            .any(|field| line.starts_with(field))
}

fn parse_index(kept: &[u8], offered: &mut Offers) {
    let (mut name, mut version, mut architecture) = (None, None, None);
    for line in kept.split(|b| *b == b'\n').chain([&b""[..]]) {
        let Ok(line) = std::str::from_utf8(line) else {
            continue;
        };
        match line.split_once(':') {
            Some(("Package", value)) => name = Some(value.trim().to_owned()),
            Some(("Version", value)) => version = Some(value.trim().to_owned()),
            Some(("Architecture", value)) => architecture = Some(value.trim().to_owned()),
            _ => {
                if let (Some(n), Some(v), Some(a)) =
                    (name.take(), version.take(), architecture.take())
                {
                    offered.insert((n, a, v));
                }
            }
        }
    }
}
