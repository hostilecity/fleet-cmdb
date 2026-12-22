//! Configuration facts (FR-2.1, AC-2.1, AC-2.5; P2-A01, P2-A02, P2-A03).
//!
//! [`collect`] takes the server's fact manifest ([`manifest::Manifest`]) and returns one [`Fact`] for
//! every fact in it, so a report never silently leaves one out:
//!
//! - `ok` with a value of the type the manifest gives the fact;
//! - `unreadable` with a reason: the agent knows the fact but could not read it here (the program is
//!   missing, permission was denied, a timeout, output it could not parse, a value the manifest's
//!   limits do not allow);
//! - `unsupported` with a reason: this agent has no reader for the key (a fact added to the manifest
//!   after this agent was built), reads a different type than the manifest now says, or will not look
//!   at the path or unit the manifest names.
//!
//! # The manifest names keys, never commands
//!
//! The agent decides how to read each key it knows, from the table below. The manifest chooses which
//! keys are asked for and, for `file:` and `service:` facts, which path to `stat` and which unit to
//! ask systemd about; it never supplies a program, an argument, or a path to read. A path is only
//! `stat`ed ([`files`]); a unit name is only passed to `systemctl show` after it has passed
//! [`systemd::valid_unit`], after `--` ([`systemd`]); every other command is fixed in the reader.
//! A hostile manifest is also bounded: at most [`manifest::MAX_FACTS`] facts, limits clamped to the
//! agent's own caps, at most [`MAX_FILE_FACTS`] files and [`MAX_UNIT_FACTS`] units looked at, and the
//! whole collection within [`BUDGET`] of command time.
//!
//! # Sources
//!
//! | Facts | Reader | Source |
//! |---|---|---|
//! | `sshd.*` (20) | [`sshd`] | `sshd -T`; `systemctl show` of the SSH units and their environment files, for options outside its configuration |
//! | `login_defs.*` (5) | [`policy`] | `/etc/login.defs` |
//! | `useradd.inactive` | [`policy`] | `/etc/default/useradd` |
//! | `pwquality.*` (8) | [`policy`] | `pwquality.conf`, `pwquality.conf.d/*.conf`, the `pam_pwquality.so` line of `/etc/pam.d/common-password` |
//! | `auto_updates.*` (2) | [`updates`] | `/usr/bin/unattended-upgrade`, `apt-config dump`, `systemctl show` of the apt timers |
//! | `firewall.*` (2) | [`firewall`] | `systemctl show` of the firewall units, `/etc/ufw/ufw.conf` |
//! | `services.running`, `services.enabled` | [`systemd`] | `systemctl list-units`, `systemctl list-unit-files` |
//! | `users.*` (3) | [`users`] | `/etc/passwd` |
//! | `apt.*` (2) | [`apt`] | `/etc/apt/sources.list{,.d}`; the allow-listed repositories' indexes in `/var/lib/apt/lists/`, `dpkg-query` |
//! | `pro.*` (3) | [`pro`] | `/var/lib/ubuntu-advantage/status.json` |
//! | `needrestart.mode` | [`needrestart`] | `/etc/needrestart/`, `/etc/apt/apt.conf.d/99needrestart` |
//! | `snaps.count`, `livepatch.state`, `kernel.metapackage` | [`software`] | the names in `/var/lib/snapd/snaps`; `systemctl show`, `/sys/kernel/livepatch`; `dpkg-query` |
//! | `services.telnet_rsh_servers` | [`remote_login`] | `dpkg-query`; `systemctl show` of `telnet.socket` and `rsh.socket` |
//! | `file:<path>` | [`files`] | `stat(2)` |
//! | `service:<unit>` | [`systemd`] | `systemctl show` |
//!
//! A fact the manifest limits to other distributions (`applies_to`, by `os-release` ID) is not read: it is
//! `unsupported`, "not applicable to this host's operating system".
//!
//! Each source is read at most once per collection, and only when the manifest has a fact for it.
//! Reading is separate from parsing: the parsers are pure functions over bytes, tested with fixture
//! files in `tests/fixtures/facts/debian13/`.
//!
//! # Values the server accepts
//!
//! The server refuses a whole report for one value outside the manifest's limits, so [`finalize`]
//! checks every value the readers produce against the fact's type and limits (string and entry
//! lengths, list sizes, integer range, no control characters) and turns one that does not fit into
//! `unreadable` with the reason, rather than truncating it (a cut list or path would be a wrong
//! value). Reasons are made safe for a log line and cut to the contract's 512 characters.
//!
//! # Secrets
//!
//! No reader opens a file that holds secrets: [`host::read_file`] refuses them, the real host also
//! refuses a path that resolves to one through a symlink, and the readers do not ask. `/etc/shadow` and `/etc/gshadow` are only `stat`ed; `/etc/passwd` is read for names, ids,
//! homes, and shells; `sshd -T` output is reduced to the listed keywords.

pub mod apt;
mod apt_uri;
#[cfg(test)]
pub(crate) mod fake;
pub mod files;
pub mod firewall;
pub mod host;
pub mod manifest;
pub mod needrestart;
pub mod policy;
pub mod pro;
pub mod remote_login;
pub mod software;
pub mod sshd;
mod sshd_options;
pub mod systemd;
pub mod updates;
pub mod users;

use std::cell::OnceCell;
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::Value;

pub use host::Host;
use host::{Command, RunError, Stat};

use crate::packages::{self, Collected, Listing, Package};
use crate::shutdown::Shutdown;
use crate::tasks::fleet_profile::OS_RELEASE;
use manifest::{FactType, Manifest, ManifestFact};

/// Longest a collection may spend running commands in all. Each command also has its own limit.
pub const BUDGET: Duration = Duration::from_secs(60);
/// The most `file:` facts looked at in one collection; the rest are `unsupported`.
pub const MAX_FILE_FACTS: usize = 512;
/// The most `service:` facts looked at in one collection; the rest are `unsupported`.
pub const MAX_UNIT_FACTS: usize = 512;
/// The longest reason the contract allows.
pub const MAX_REASON_CHARS: usize = 512;

/// What a reader found for one fact, before it is checked against the manifest's limits.
#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    Ok(Value),
    Unreadable(String),
    Unsupported(String),
}

/// A fact's state in a report (`config.request`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Ok,
    Unreadable,
    Unsupported,
}

/// One entry of a report's `facts`, after [`finalize`]: a value that fits the manifest, or a reason.
/// An enum, so a value with a reason, or a non-`ok` state with a value, cannot be built (Rust
/// practice review of #114). It serializes as the contract's `{state, value, reason}`: `value` is
/// `null` and `reason` set unless the state is `ok`, where it is the other way round.
///
/// [`Outcome`] has the same shape but is what a reader found, not yet checked against the manifest's
/// limits; build a `Fact` with [`Fact::unreadable`] or [`Fact::unsupported`] (which make the reason
/// safe and short) or from [`finalize`].
#[derive(Debug, Clone, PartialEq)]
pub enum Fact {
    Ok(Value),
    Unreadable(String),
    Unsupported(String),
}

impl Fact {
    pub(crate) fn unreadable(reason: &str) -> Self {
        Self::Unreadable(clip_reason(reason))
    }

    pub(crate) fn unsupported(reason: &str) -> Self {
        Self::Unsupported(clip_reason(reason))
    }

    pub fn state(&self) -> State {
        match self {
            Self::Ok(_) => State::Ok,
            Self::Unreadable(_) => State::Unreadable,
            Self::Unsupported(_) => State::Unsupported,
        }
    }

    /// The value; `null` unless the state is `ok`.
    pub fn value(&self) -> &Value {
        const NULL: &Value = &Value::Null;
        match self {
            Self::Ok(value) => value,
            Self::Unreadable(_) | Self::Unsupported(_) => NULL,
        }
    }

    /// The reason; `None` exactly when the state is `ok`.
    pub fn reason(&self) -> Option<&str> {
        match self {
            Self::Ok(_) => None,
            Self::Unreadable(reason) | Self::Unsupported(reason) => Some(reason),
        }
    }
}

impl Serialize for Fact {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut out = serializer.serialize_struct("Fact", 3)?;
        out.serialize_field("state", &self.state())?;
        out.serialize_field("value", self.value())?;
        out.serialize_field("reason", &self.reason())?;
        out.end()
    }
}

/// A reason for the report: control characters become spaces, it is cut to
/// [`MAX_REASON_CHARS`], and it is never empty (the contract requires at least one character).
pub fn clip_reason(reason: &str) -> String {
    let clean = crate::logging::sanitize(reason, MAX_REASON_CHARS);
    let clean = clean.trim();
    if clean.is_empty() {
        "no reason was given".to_owned()
    } else {
        clean.to_owned()
    }
}

/// A sentence for a failed file operation on `path`.
pub fn io_reason(path: &str, error: &io::Error) -> String {
    match error.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory => format!("{path} does not exist"),
        io::ErrorKind::PermissionDenied => format!("permission denied reading {path}"),
        io::ErrorKind::TimedOut => format!("reading {path} timed out: {error}"),
        _ => format!(
            "cannot read {path}: {}",
            crate::logging::sanitize(&error.to_string(), 200)
        ),
    }
}

/// What a reader may use: the host, the time left, and whether the agent is stopping.
pub struct Ctx<'a> {
    host: &'a dyn Host,
    deadline: Instant,
    stop: Option<&'a Shutdown>,
    /// What more than one reader uses, read once, when first asked for.
    distribution: OnceCell<Result<String, String>>,
    apt_sources: OnceCell<Result<Vec<apt::Entry>, String>>,
    packages: OnceCell<Result<Listing, String>>,
}

impl<'a> Ctx<'a> {
    pub fn new(host: &'a dyn Host, budget: Duration) -> Self {
        Self {
            host,
            deadline: Instant::now() + budget,
            stop: None,
            distribution: OnceCell::new(),
            apt_sources: OnceCell::new(),
            packages: OnceCell::new(),
        }
    }

    /// The host's `os-release` ID, or why it is not known.
    pub fn distribution(&self) -> &Result<String, String> {
        self.distribution.get_or_init(|| {
            let mut problem = String::new();
            for path in OS_RELEASE {
                match self.read(path, 64 * 1024) {
                    Ok(bytes) => {
                        return crate::collect::parse_os_release(&bytes)
                            .map_err(|e| format!("{path} {e}"))?
                            .id
                            .ok_or_else(|| format!("{path} gives no ID"));
                    }
                    Err(e) => problem = io_reason(path, &e),
                }
            }
            Err(problem)
        })
    }

    /// The enabled apt sources ([`apt::sources`]).
    pub fn apt_sources(&self) -> &Result<Vec<apt::Entry>, String> {
        self.apt_sources.get_or_init(|| apt::sources(self))
    }

    /// The installed packages, as the package report lists them.
    pub fn packages(&self) -> Result<&[Package], &String> {
        self.listing().as_ref().map(|l| l.packages.as_slice())
    }

    /// The whole dpkg listing, with what it skipped.
    pub fn listing(&self) -> &Result<Listing, String> {
        self.packages
            .get_or_init(|| match packages::collect_with(self, self.stop) {
                Collected::Dpkg(listing) => Ok(listing),
                Collected::Unsupported(reason) | Collected::Unreadable(reason) => Err(reason),
                Collected::Stopping => Err("not read: the agent is stopping".into()),
            })
    }

    /// [`Host::each_line`], within the budget; refuses secret files.
    pub fn each_line(
        &self,
        path: &str,
        max_bytes: u64,
        visit: crate::fsx::LineVisitor,
    ) -> io::Result<()> {
        self.in_time()?;
        if host::is_secret_path(path) {
            return Err(host::refused());
        }
        self.host
            .each_line(std::path::Path::new(path), max_bytes, visit)
    }

    /// No command or filesystem call starts once `stop` is requested (Rust practice review of
    /// #114), so a collection that SIGTERM interrupts ends with the one call in flight: at most a
    /// command's own limit (10 s) or one [`host::IO_TIMEOUT`].
    pub fn stopping_on(mut self, stop: &'a Shutdown) -> Self {
        self.stop = Some(stop);
        self
    }

    fn stopping(&self) -> bool {
        self.stop.is_some_and(Shutdown::is_requested)
    }

    /// Runs `command`, shortening its time limit to what is left of the budget.
    pub fn run(&self, mut command: Command) -> Result<Vec<u8>, RunError> {
        if self.stopping() {
            return Err(RunError::Stopping);
        }
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(RunError::OutOfTime);
        }
        command.timeout = command.timeout.min(left);
        self.host.run(&command)
    }

    /// A bounded read; refuses secret files ([`host::is_secret_path`]).
    pub fn read(&self, path: &str, max_bytes: u64) -> io::Result<Vec<u8>> {
        self.in_time()?;
        host::read_file(self.host, path, max_bytes)
    }

    pub fn stat(&self, path: &str) -> io::Result<Stat> {
        self.in_time()?;
        self.host.stat(std::path::Path::new(path))
    }

    pub fn list(&self, dir: &str, max_entries: usize) -> io::Result<Vec<String>> {
        self.in_time()?;
        self.host.list(std::path::Path::new(dir), max_entries)
    }

    /// [`Host::link`], within the budget, as a string; a target that is not UTF-8 is an error.
    pub fn link(&self, path: &str) -> io::Result<String> {
        self.in_time()?;
        self.host
            .link(std::path::Path::new(path))?
            .into_os_string()
            .into_string()
            .map_err(|_| io::Error::other("the link's target is not UTF-8"))
    }

    /// [`Host::own_socket_fdinfo`], within the budget.
    pub fn own_socket_fdinfo(&self) -> io::Result<String> {
        self.in_time()?;
        self.host.own_socket_fdinfo()
    }

    /// [`Host::head`], within the budget; refuses secret files.
    pub fn head(&self, path: &str, bytes: usize) -> io::Result<Vec<u8>> {
        self.in_time()?;
        if host::is_secret_path(path) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refused: a secret file",
            ));
        }
        self.host.head(std::path::Path::new(path), bytes)
    }

    /// [`Host::identity`], within the budget.
    pub fn identity(&self, path: &str) -> io::Result<(u64, u64)> {
        self.in_time()?;
        self.host.identity(std::path::Path::new(path))
    }

    /// [`Host::socket_cgroups`], within the budget.
    pub fn socket_cgroups(&self, max: usize) -> io::Result<Vec<host::SocketCgroup>> {
        self.in_time()?;
        self.host.socket_cgroups(max)
    }

    /// [`Host::directories`], within the budget.
    pub fn directories(&self, root: &str, max: usize) -> io::Result<Vec<(u64, String)>> {
        self.in_time()?;
        self.host.directories(std::path::Path::new(root), max)
    }

    /// Filesystem calls share the budget with commands (review of #114): none starts once it is used
    /// up, so 512 paths on a dead mount cost at most the budget plus one [`host::IO_TIMEOUT`], not
    /// 512 of them.
    fn in_time(&self) -> io::Result<()> {
        if self.stopping() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "not read: the agent is stopping",
            ));
        }
        if Instant::now() >= self.deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "not read: the collection's time budget was used up",
            ));
        }
        Ok(())
    }
}

/// The readers that answer a fixed set of manifest keys at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Source {
    Sshd,
    LoginDefs,
    Useradd,
    Pwquality,
    AutoUpdates,
    Firewall,
    Services,
    Users,
    AptSources,
    VendorPackages,
    Pro,
    Needrestart,
    Snaps,
    Livepatch,
    Kernel,
    RemoteLogin,
}

const SOURCES: [Source; 16] = [
    Source::Sshd,
    Source::LoginDefs,
    Source::Useradd,
    Source::Pwquality,
    Source::AutoUpdates,
    Source::Firewall,
    Source::Services,
    Source::Users,
    Source::AptSources,
    Source::VendorPackages,
    Source::Pro,
    Source::Needrestart,
    Source::Snaps,
    Source::Livepatch,
    Source::Kernel,
    Source::RemoteLogin,
];

impl Source {
    /// The keys this reader answers, and the type it produces for each.
    fn keys(self) -> Vec<(&'static str, FactType)> {
        match self {
            Self::Sshd => sshd::keys().collect(),
            Self::LoginDefs => policy::login_defs_keys().collect(),
            Self::Useradd => policy::useradd_keys().collect(),
            Self::Pwquality => policy::pwquality_keys().collect(),
            Self::AutoUpdates => updates::KEYS.to_vec(),
            Self::Firewall => firewall::KEYS.to_vec(),
            Self::Services => SERVICE_KEYS.to_vec(),
            Self::Users => users::KEYS.to_vec(),
            Self::AptSources => apt::SOURCES_KEYS.to_vec(),
            Self::VendorPackages => apt::VENDOR_KEYS.to_vec(),
            Self::Pro => pro::KEYS.to_vec(),
            Self::Needrestart => needrestart::KEYS.to_vec(),
            Self::Snaps => software::SNAP_KEYS.to_vec(),
            Self::Livepatch => software::LIVEPATCH_KEYS.to_vec(),
            Self::Kernel => software::KERNEL_KEYS.to_vec(),
            Self::RemoteLogin => remote_login::KEYS.to_vec(),
        }
    }

    /// `fact` is the manifest's entry that asked first; only [`Source::VendorPackages`], which answers one
    /// key, takes parameters from it.
    fn read(self, ctx: &Ctx, fact: &ManifestFact) -> HashMap<&'static str, Outcome> {
        match self {
            Self::Sshd => sshd::read(ctx),
            Self::LoginDefs => policy::read_login_defs(ctx),
            Self::Useradd => policy::read_useradd(ctx),
            Self::Pwquality => policy::read_pwquality(ctx),
            Self::AutoUpdates => updates::read(ctx),
            Self::Firewall => firewall::read(ctx),
            Self::Services => read_services(ctx),
            Self::Users => users::read(ctx),
            Self::AptSources => apt::read_sources(ctx),
            Self::VendorPackages => apt::read_vendor_packages(ctx, fact),
            Self::Pro => pro::read(ctx),
            Self::Needrestart => needrestart::read(ctx),
            Self::Snaps => software::read_snaps(ctx),
            Self::Livepatch => software::read_livepatch(ctx),
            Self::Kernel => software::read_kernel(ctx),
            Self::RemoteLogin => remote_login::read(ctx),
        }
    }
}

const SERVICE_KEYS: &[(&str, FactType)] = &[
    ("services.running", FactType::StringList),
    ("services.enabled", FactType::StringList),
];

fn read_services(ctx: &Ctx) -> HashMap<&'static str, Outcome> {
    let outcome = |listing: Result<Vec<String>, String>| match listing {
        Ok(names) => Outcome::Ok(serde_json::json!(names)),
        Err(reason) => Outcome::Unreadable(reason),
    };
    HashMap::from([
        ("services.running", outcome(systemd::running(ctx))),
        ("services.enabled", outcome(systemd::enabled(ctx))),
    ])
}

/// The keys this agent knows how to read, with their types: every named key of every [`Source`].
/// (`file:` and `service:` facts are read for whatever path or unit the manifest lists.)
#[cfg(test)]
pub fn known_keys() -> BTreeMap<&'static str, FactType> {
    SOURCES.iter().flat_map(|s| s.keys()).collect()
}

/// Every named key, with its reader and type. It never changes, so it is built once.
static KNOWN: LazyLock<HashMap<&'static str, (Source, FactType)>> = LazyLock::new(|| {
    SOURCES
        .iter()
        .flat_map(|s| s.keys().into_iter().map(move |(k, ty)| (k, (*s, ty))))
        .collect()
});

/// How a manifest fact is read.
enum Plan {
    Named(Source, FactType),
    File,
    Unit,
    Unknown,
}

fn plan(fact: &ManifestFact, known: &HashMap<&'static str, (Source, FactType)>) -> Plan {
    if fact.key.starts_with("file:") {
        Plan::File
    } else if fact.key.starts_with("service:") {
        Plan::Unit
    } else if let Some((source, ty)) = known.get(fact.key.as_str()) {
        Plan::Named(*source, ty.clone())
    } else {
        Plan::Unknown
    }
}

/// Collects every fact of `manifest`. Runs in a few seconds on a normal host; commands are bounded by
/// [`BUDGET`] and their own limits, filesystem calls by [`host::IO_TIMEOUT`] each and by the same
/// budget in all (none starts after it), so a collection ends within the budget plus one call's limit.
pub fn collect(host: &dyn Host, manifest: &Manifest) -> BTreeMap<String, Fact> {
    collect_within(host, manifest, BUDGET, None)
}

/// [`collect`], starting nothing new once `stop` is requested; the facts not read then are
/// `unreadable` ("the agent is stopping"), and the caller drops such a report rather than send it.
pub fn collect_until(
    host: &dyn Host,
    manifest: &Manifest,
    stop: &Shutdown,
) -> BTreeMap<String, Fact> {
    collect_within(host, manifest, BUDGET, Some(stop))
}

pub fn collect_within(
    host: &dyn Host,
    manifest: &Manifest,
    budget: Duration,
    stop: Option<&Shutdown>,
) -> BTreeMap<String, Fact> {
    let mut ctx = Ctx::new(host, budget);
    if let Some(stop) = stop {
        ctx = ctx.stopping_on(stop);
    }
    let known = &*KNOWN;

    let mut outcomes: HashMap<&str, Outcome> = HashMap::new();
    let mut read: HashMap<Source, HashMap<&'static str, Outcome>> = HashMap::new();
    let mut files: Vec<&ManifestFact> = Vec::new();
    let mut units: Vec<&ManifestFact> = Vec::new();

    for fact in &manifest.facts {
        if let Some(outcome) = not_for_this_host(&ctx, fact) {
            outcomes.insert(&fact.key, outcome);
            continue;
        }
        let outcome = match plan(fact, known) {
            Plan::Unknown => {
                Outcome::Unsupported("this agent version has no reader for this fact".to_owned())
            }
            Plan::Named(_, ty) if ty != fact.ty => Outcome::Unsupported(format!(
                "the manifest gives this fact the type {}, but this agent version reads {}",
                fact.ty.name(),
                ty.name()
            )),
            Plan::Named(source, _) => {
                let answers = read
                    .entry(source)
                    .or_insert_with(|| source.read(&ctx, fact));
                answers.remove(fact.key.as_str()).unwrap_or_else(|| {
                    Outcome::Unreadable("the reader gave no answer for this fact".to_owned())
                })
            }
            Plan::File if fact.ty != FactType::FileAttributes => {
                Outcome::Unsupported(type_mismatch(fact, "file_attributes"))
            }
            Plan::File if files.len() >= MAX_FILE_FACTS => Outcome::Unsupported(format!(
                "the manifest lists more than {MAX_FILE_FACTS} files; this agent looks at the first {MAX_FILE_FACTS}"
            )),
            Plan::File => {
                files.push(fact);
                continue;
            }
            Plan::Unit if fact.ty != FactType::ServiceState => {
                Outcome::Unsupported(type_mismatch(fact, "service_state"))
            }
            Plan::Unit if units.len() >= MAX_UNIT_FACTS => Outcome::Unsupported(format!(
                "the manifest lists more than {MAX_UNIT_FACTS} units; this agent looks at the first {MAX_UNIT_FACTS}"
            )),
            Plan::Unit => {
                units.push(fact);
                continue;
            }
        };
        outcomes.insert(&fact.key, outcome);
    }

    if !files.is_empty() {
        let paths: Vec<&str> = files
            .iter()
            .map(|f| f.key.strip_prefix("file:").unwrap_or(""))
            .collect();
        for (fact, outcome) in files.iter().zip(files::read(&ctx, &paths)) {
            outcomes.insert(&fact.key, outcome);
        }
    }
    if !units.is_empty() {
        read_units(&ctx, &units, &mut outcomes);
    }

    manifest
        .facts
        .iter()
        .map(|fact| {
            let outcome = outcomes
                .remove(fact.key.as_str())
                .unwrap_or_else(|| Outcome::Unreadable("the fact was not read".to_owned()));
            (fact.key.clone(), finalize(fact, outcome))
        })
        .collect()
}

/// The outcome of a fact the manifest limits to some distributions, unless this host's is one of them.
fn not_for_this_host(ctx: &Ctx, fact: &ManifestFact) -> Option<Outcome> {
    let ids = fact.applies_to.as_ref()?;
    match ctx.distribution() {
        Ok(id) if ids.contains(id) => None,
        Ok(_) => Some(Outcome::Unsupported(
            "not applicable to this host's operating system".to_owned(),
        )),
        Err(reason) => Some(Outcome::Unreadable(format!(
            "this host's operating system is not known: {reason}"
        ))),
    }
}

fn type_mismatch(fact: &ManifestFact, expected: &str) -> String {
    format!(
        "the manifest gives this fact the type {}, but this agent version reads {expected}",
        fact.ty.name()
    )
}

/// The state of each unit fact: names that are not unit names are `unsupported`; the rest are asked
/// of systemd in batches.
fn read_units<'a>(ctx: &Ctx, units: &[&'a ManifestFact], outcomes: &mut HashMap<&'a str, Outcome>) {
    let mut valid: Vec<(&'a ManifestFact, &str)> = Vec::new();
    for fact in units {
        let name = fact.key.strip_prefix("service:").unwrap_or("");
        if systemd::valid_unit(name) {
            valid.push((fact, name));
        } else {
            outcomes.insert(
                &fact.key,
                Outcome::Unsupported(
                    "this is not a systemd unit name this agent will pass to systemctl (it must end in .service, .socket, .timer, ...)".to_owned(),
                ),
            );
        }
    }
    if valid.is_empty() {
        return;
    }
    let names: Vec<&str> = valid.iter().map(|(_, name)| *name).collect();
    match systemd::show(ctx, &names) {
        Ok(states) => {
            for ((fact, name), info) in valid.iter().zip(states) {
                outcomes.insert(&fact.key, systemd::state_outcome(name, info.as_ref()));
            }
        }
        Err(reason) => {
            for (fact, _) in valid {
                outcomes.insert(&fact.key, Outcome::Unreadable(reason.clone()));
            }
        }
    }
}

/// Turns a reader's outcome into the fact for the report, checking a value against the manifest's
/// type and limits.
pub fn finalize(fact: &ManifestFact, outcome: Outcome) -> Fact {
    match outcome {
        Outcome::Unsupported(reason) => Fact::unsupported(&reason),
        Outcome::Unreadable(reason) => Fact::unreadable(&reason),
        Outcome::Ok(value) => match check(fact, &value) {
            Ok(()) => Fact::Ok(value),
            Err(problem) => Fact::unreadable(&format!(
                "the value does not fit what the manifest allows for this fact: {problem}"
            )),
        },
    }
}

/// Whether `value` is acceptable for `fact`: the server's checks (`ConfigManifest::Fact#value_errors`)
/// and the contract's (`config.request`), including no control characters in any string.
pub fn check(fact: &ManifestFact, value: &Value) -> Result<(), String> {
    let limits = &fact.limits;
    // `what` names the string in an error, and is called only for one.
    let text_ok = |s: &str, max: usize, what: &dyn Fn() -> String| -> Result<(), String> {
        if s.chars().count() > max {
            return Err(format!("{} is longer than {max} characters", what()));
        }
        if s.chars().any(char::is_control) {
            return Err(format!("{} contains a control character", what()));
        }
        Ok(())
    };
    match &fact.ty {
        FactType::String => match value {
            Value::String(s) => text_ok(s, limits.max_length, &|| "the value".to_owned()),
            _ => Err("the value is not a string".into()),
        },
        FactType::Integer => match value.as_i64() {
            Some(n) if (limits.minimum..=limits.maximum).contains(&n) => Ok(()),
            Some(n) => Err(format!(
                "{n} is outside {} to {}",
                limits.minimum, limits.maximum
            )),
            None => Err("the value is not a whole number".into()),
        },
        FactType::Boolean => value
            .is_boolean()
            .then_some(())
            .ok_or_else(|| "the value is not true or false".into()),
        FactType::StringList => {
            let Value::Array(items) = value else {
                return Err("the value is not a list".into());
            };
            if items.len() > limits.max_items {
                return Err(format!(
                    "{} entries, and the manifest allows at most {}",
                    items.len(),
                    limits.max_items
                ));
            }
            for (index, item) in items.iter().enumerate() {
                match item {
                    // The label is only formatted for an entry that fails.
                    Value::String(s) => text_ok(s, limits.item_max_length, &|| {
                        format!("entry {}", index + 1)
                    })?,
                    _ => return Err(format!("entry {} is not a string", index + 1)),
                }
            }
            Ok(())
        }
        FactType::FileAttributes => match value {
            Value::Null => Ok(()),
            Value::Object(map) => {
                let mode = map.get("mode").and_then(Value::as_str).unwrap_or("");
                if !(3..=4).contains(&mode.len())
                    || !mode.bytes().all(|b| (b'0'..=b'7').contains(&b))
                {
                    return Err("the mode is not 3 or 4 octal digits".into());
                }
                for name in ["owner", "group"] {
                    let s = map.get(name).and_then(Value::as_str).unwrap_or("");
                    if s.is_empty() {
                        return Err(format!("the {name} is empty"));
                    }
                    text_ok(s, 64, &|| name.to_owned())?;
                }
                Ok(())
            }
            _ => Err("the value is not null or an object".into()),
        },
        FactType::ServiceState => match value {
            Value::Null => Ok(()),
            Value::Object(map) => {
                for name in ["active", "enabled"] {
                    let s = map.get(name).and_then(Value::as_str).unwrap_or("");
                    let word = s.len() <= 32
                        && s.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
                        && s.bytes().all(|b| b.is_ascii_lowercase() || b == b'-');
                    if !word {
                        return Err(format!("{name} is not a lower-case word"));
                    }
                }
                Ok(())
            }
            _ => Err("the value is not null or an object".into()),
        },
        FactType::Unknown(name) => Err(format!("this agent does not know the type {name}")),
    }
}

#[cfg(test)]
mod evidence_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod ubuntu_tests;
