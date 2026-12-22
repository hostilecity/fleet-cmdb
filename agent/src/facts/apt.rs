//! Package sources (UB-AGENT-EVIDENCE, ADR 0036 decision 10), on Debian and Ubuntu: `apt.sources` and
//! `apt.vendor_packages`.
//!
//! # `apt.sources`
//!
//! Every enabled binary (`deb`) entry of `/etc/apt/sources.list` and `/etc/apt/sources.list.d/`, in the
//! one-line and the deb822 form, as `<host> <suite> <components>`: one string for each URI and suite. A file
//! apt would ignore for its name is ignored. A source that is not fetched over HTTP(S) or FTP has no archive
//! host, so its method is part of the name: `file:`, `cdrom:`, `s3:`, `mirror+http:example.lan`. A user name
//! and password in a URI never leave the parser ([`super::apt_uri`]): a source that can be read in two ways
//! makes the fact unreadable, and no reason quotes a line.
//!
//! # `apt.vendor_packages`
//!
//! The installed packages whose exact name, architecture and version one of the manifest's repositories for
//! this distribution offers, as `<name> <arch> <version> <repository host>`. The manifest gives a
//! repository's host, path, suite and components ([`Repository`], each checked); the agent builds the name
//! apt gives its index under `/var/lib/apt/lists/` from them and opens only those files. Each is streamed, at
//! most [`MAX_INDEX_BYTES`]. What is held does not grow with the index (review of #497): one line, three
//! fields of one package ([`MAX_FIELD`]), and of what it offers only the packages this host has installed.
//!
//! A repository that is switched on but has never been fetched is `unreadable`, not "no packages": without
//! its index nobody can tell. So is a compressed index, which this agent does not read.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::io;
use std::sync::{Arc, Mutex, PoisonError};

use serde_json::json;

use super::manifest::{FactType, ManifestFact, Repository};
use super::{Ctx, Outcome, apt_uri, io_reason};

const MAIN: &str = "/etc/apt/sources.list";
const PARTS: &str = "/etc/apt/sources.list.d";
const LISTS: &str = "/var/lib/apt/lists";
const MAX_SOURCES_BYTES: u64 = 1024 * 1024;
const MAX_PARTS: usize = 512;
/// PGDG's index for one suite was 1.3 MB compressed on 2026-12-22 (UB-SPIKE).
pub const MAX_INDEX_BYTES: u64 = 64 * 1024 * 1024;

/// The longest `Package`, `Version` or `Architecture` line looked at: no installed package has a longer one.
const MAX_FIELD: usize = 1024;

pub const SOURCES_KEYS: &[(&str, FactType)] = &[("apt.sources", FactType::StringList)];
pub const VENDOR_KEYS: &[(&str, FactType)] = &[("apt.vendor_packages", FactType::StringList)];

/// Packages by name, architecture and version.
type Packages = HashSet<(String, String, String)>;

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
        entries.extend(parse(MAIN, &text)?);
    }
    for name in parts.unwrap_or_default() {
        let path = format!("{PARTS}/{name}");
        if !counts(&name) || !(name.ends_with(".list") || name.ends_with(".sources")) {
            continue;
        }
        // Listed a moment ago, so a missing file is a dangling link or a race: not known, not empty.
        let text = read_text(ctx, &path)?.ok_or_else(|| format!("{path} does not exist"))?;
        entries.extend(parse(&path, &text)?);
    }
    Ok(entries)
}

/// The enabled entries of one file, in the form its name says, or which line is not understood.
pub(super) fn parse(path: &str, text: &str) -> Result<Vec<Entry>, String> {
    let entries = if path.ends_with(".sources") {
        deb822(text)
    } else {
        one_line(text)
    };
    entries.map_err(|(line, problem)| match problem {
        Problem::Malformed => format!("{path} line {line} could not be parsed"),
        Problem::Comment => format!(
            "{path} line {line}: a comment after the source has an @, which this agent cannot tell from part of a password; put the comment on a line of its own"
        ),
        Problem::SeveralUris => format!(
            "{path} line {line}: this stanza has several URIs and an @, which this agent cannot tell from a password with a space in it; give each URI a stanza of its own"
        ),
    })
}

/// Why a line, or the stanza that starts there, gives no entry. The last two are sources apt reads and this
/// agent refuses to guess about, so their reasons say what to change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Problem {
    Malformed,
    Comment,
    SeveralUris,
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

/// `deb [options] URI SUITE [COMPONENT...]`. An error names the line that is not that.
fn one_line(text: &str) -> Result<Vec<Entry>, (usize, Problem)> {
    let mut entries = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let (line, comment) = line.split_once('#').unwrap_or((line, ""));
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let entry = one_line_entry(line).ok_or((index + 1, Problem::Malformed))?;
        // Not a comment but the rest of a URI whose password holds a `#`, perhaps.
        if apt_uri::has_at(comment) {
            return Err((index + 1, Problem::Comment));
        }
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
fn deb822(text: &str) -> Result<Vec<Entry>, (usize, Problem)> {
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
                if fields.iter().any(|(name, value)| astray(name, value)) {
                    return Err((first, Problem::Malformed));
                }
                entries.extend(stanza(&std::mem::take(&mut fields)).map_err(|p| (first, p))?);
            }
            continue;
        }
        if line.starts_with([' ', '\t']) {
            let value = fields
                .get_mut(&last)
                .ok_or((index + 1, Problem::Malformed))?;
            value.push(' ');
            value.push_str(line.trim());
            continue;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or((index + 1, Problem::Malformed))?;
        if fields.is_empty() {
            first = index + 1;
        }
        last = name.trim().to_ascii_lowercase();
        fields.insert(last.clone(), value.trim().to_owned());
    }
    Ok(entries)
}

/// sources.list(5)'s fields.
const FIELDS: &[&str] = &[
    "types",
    "uris",
    "suites",
    "components",
    "enabled",
    "architectures",
    "languages",
    "targets",
    "pdiffs",
    "by-hash",
    "allow-insecure",
    "allow-weak",
    "allow-downgrade-to-insecure",
    "trusted",
    "signed-by",
    "check-valid-until",
    "valid-until-min",
    "valid-until-max",
    "check-date",
    "date-max-future",
    "inrelease-path",
    "snapshot",
    "include",
    "exclude",
];

/// A line apt has no field for, with an `@`: perhaps the rest of a URI whose password holds a line break.
fn astray(name: &str, value: &str) -> bool {
    !FIELDS.contains(&name)
        && !name.starts_with("x-")
        && (apt_uri::has_at(name) || apt_uri::has_at(value))
}

fn stanza(fields: &HashMap<String, String>) -> Result<Vec<Entry>, Problem> {
    let words = |name: &str| -> Vec<&str> {
        fields
            .get(name)
            .map(|value| value.split_whitespace().collect())
            .unwrap_or_default()
    };
    if words("enabled").first().is_some_and(|v| is_no(v)) {
        return Ok(Vec::new());
    }
    let (types, uris, suites) = (words("types"), words("uris"), words("suites"));
    if types.is_empty() || uris.is_empty() || suites.is_empty() {
        return Err(Problem::Malformed);
    }
    if types.iter().any(|t| !matches!(*t, "deb" | "deb-src")) {
        return Err(Problem::Malformed);
    }
    if !types.contains(&"deb") {
        return Ok(Vec::new());
    }
    let components: Vec<String> = words("components")
        .iter()
        .map(|c| (*c).to_owned())
        .collect();
    let entries = uris
        .iter()
        .flat_map(|uri| suites.iter().map(move |suite| (uri, suite)))
        .map(|(uri, suite)| entry(uri, suite, components.clone()))
        .collect::<Option<_>>()
        .ok_or(Problem::Malformed)?;
    // Several URIs, or one whose password holds a blank: only a person can tell.
    if uris.len() > 1 && uris.iter().any(|uri| apt_uri::has_at(uri)) {
        return Err(Problem::SeveralUris);
    }
    Ok(entries)
}

/// The words apt reads as "no" (`StringToBool`).
fn is_no(value: &str) -> bool {
    ["no", "false", "without", "off", "disable", "0"]
        .iter()
        .any(|no| value.eq_ignore_ascii_case(no))
}

/// `None` when the URI does not say one place only ([`apt_uri::place`]), when a word has a character no archive
/// uses, or when components are missing where apt requires them.
fn entry(uri: &str, suite: &str, components: Vec<String>) -> Option<Entry> {
    let (host, path) = apt_uri::place(uri)?;
    if !apt_uri::plain_word(suite) || !components.iter().all(|c| apt_uri::plain_word(c)) {
        return None;
    }
    // A suite that ends in a slash is an exact path and takes no components; any other needs one.
    if suite.ends_with('/') != components.is_empty() {
        return None;
    }
    Some(Entry {
        host,
        path,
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
    let mut installed: Option<Arc<Packages>> = None;
    let mut lines = BTreeSet::new();
    let mut named = Packages::new();
    for repository in repositories {
        for component in &repository.components {
            let enabled = sources.iter().any(|s| {
                s.host == repository.host
                    && s.path == repository.path
                    && s.suite == repository.suite
                    && s.components.contains(component)
            });
            let offered = offered(ctx, repository, component, enabled, &mut installed)?;
            // The first repository that offers it.
            for package in offered.difference(&named) {
                let (name, architecture, version) = package;
                lines.insert(format!(
                    "{name} {architecture} {version} {}",
                    repository.host
                ));
            }
            named.extend(offered);
        }
    }
    Ok(lines)
}

/// The installed packages, listed only once an index is there to compare them with.
fn installed_packages(
    ctx: &Ctx,
    installed: &mut Option<Arc<Packages>>,
) -> Result<Arc<Packages>, String> {
    if installed.is_none() {
        let packages = ctx.packages().as_ref().map_err(Clone::clone)?;
        *installed = Some(Arc::new(
            packages
                .iter()
                .map(|p| (p.name.clone(), p.architecture.clone(), p.version.clone()))
                .collect(),
        ));
    }
    Ok(installed.clone().unwrap_or_default())
}

/// The installed packages that one component of a repository offers: in its amd64 index and, where the
/// repository has a separate one, its index of architecture-independent packages.
fn offered(
    ctx: &Ctx,
    repository: &Repository,
    component: &str,
    enabled: bool,
    installed: &mut Option<Arc<Packages>>,
) -> Result<Packages, String> {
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
    let offered = Arc::new(Mutex::new(Packages::new()));
    let mut found = false;
    for architecture in ["amd64", "all"] {
        let path = format!("{release}_{component}_binary-{architecture}_Packages");
        let read = match ctx.stat(&path) {
            Ok(_) => {
                let mut index =
                    Index::new(installed_packages(ctx, installed)?, Arc::clone(&offered));
                ctx.each_line(
                    &path,
                    MAX_INDEX_BYTES,
                    Box::new(move |line| index.line(line)),
                )
            }
            Err(e) => Err(e),
        };
        match read {
            Ok(()) => found = true,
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
    let offered = std::mem::take(&mut *offered.lock().unwrap_or_else(PoisonError::into_inner));
    Ok(offered)
}

/// Reads an index line by line, holding the three fields of the package it is in.
struct Index {
    installed: Arc<Packages>,
    offered: Arc<Mutex<Packages>>,
    name: Option<String>,
    version: Option<String>,
    architecture: Option<String>,
}

impl Index {
    fn new(installed: Arc<Packages>, offered: Arc<Mutex<Packages>>) -> Self {
        Self {
            installed,
            offered,
            name: None,
            version: None,
            architecture: None,
        }
    }

    /// One line, or an empty one after the last.
    fn line(&mut self, line: &[u8]) {
        if line.is_empty() {
            self.package();
            return;
        }
        for (field, held) in [
            (&b"Package:"[..], &mut self.name),
            (b"Version:", &mut self.version),
            (b"Architecture:", &mut self.architecture),
        ] {
            if let Some(value) = line.strip_prefix(field) {
                *held = (line.len() <= MAX_FIELD)
                    .then(|| std::str::from_utf8(value).ok())
                    .flatten()
                    .map(|value| value.trim().to_owned());
            }
        }
    }

    fn package(&mut self) {
        let fields = (
            self.name.take(),
            self.architecture.take(),
            self.version.take(),
        );
        if let (Some(name), Some(architecture), Some(version)) = fields {
            let package = (name, architecture, version);
            if self.installed.contains(&package) {
                self.offered
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(package);
            }
        }
    }
}

/// How many of `installed` the index at `path` offers, read as on a real host.
#[cfg(test)]
pub(super) fn offers_of(path: &std::path::Path, installed: &[(&str, &str, &str)]) -> usize {
    use super::Host;
    let installed = installed
        .iter()
        .map(|(n, a, v)| ((*n).into(), (*a).into(), (*v).into()))
        .collect();
    let offered = Arc::new(Mutex::new(Packages::new()));
    let mut index = Index::new(Arc::new(installed), Arc::clone(&offered));
    super::host::RealHost::new()
        .each_line(
            path,
            MAX_INDEX_BYTES,
            Box::new(move |line| index.line(line)),
        )
        .unwrap();
    offered.lock().unwrap().len()
}
