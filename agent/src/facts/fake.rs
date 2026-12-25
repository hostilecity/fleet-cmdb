//! A fake [`Host`] for tests: files, directories, `stat` results, and command output served from
//! memory (the Debian 13 fixtures in `tests/fixtures/facts/debian13/`, or the Ubuntu 26.04 LTS ones in
//! `tests/fixtures/ubuntu/`), with a log of everything
//! the readers asked for. The log is how tests show that a reader only `stat`ed a sensitive file and
//! only ran its own fixed commands.

#![allow(dead_code)] // a builder with every knob, not every knob used yet

use std::collections::{HashMap, HashSet};
use std::io;
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use serde_json::{Map, Value, json};

use super::host::{Command, Host, RunError, Stat, failure_line};

const FIXTURES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/facts/debian13/"
);

pub fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!("{FIXTURES}{name}")).unwrap_or_else(|e| panic!("fixture {name}: {e}"))
}

/// A file of `tests/fixtures/ubuntu/`, captured from Ubuntu 26.04 LTS (UB-SPIKE; its README says how).
pub fn ubuntu_fixture(name: &str) -> Vec<u8> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/ubuntu/");
    std::fs::read(format!("{path}{name}")).unwrap_or_else(|e| panic!("fixture {name}: {e}"))
}

/// The units of a captured `systemctl show` fixture: one block each, under a line `# NAME ...`.
pub fn ubuntu_units(name: &str) -> Vec<(String, Unit)> {
    let text = String::from_utf8(ubuntu_fixture(name)).unwrap();
    let mut units: Vec<(String, Unit)> = Vec::new();
    for line in text.lines() {
        if let Some(heading) = line.strip_prefix("# ") {
            let unit = heading.split(' ').next().unwrap();
            units.push((unit.to_owned(), Unit::default()));
            continue;
        }
        let (field, value) = line.split_once('=').expect("a Name=value line");
        let (_, unit) = units.last_mut().expect("a # line first");
        match field {
            "LoadState" => unit.0 = value.to_owned(),
            "ActiveState" => unit.1 = value.to_owned(),
            "UnitFileState" => unit.2 = value.to_owned(),
            other => panic!("{name}: unexpected field {other}"),
        }
    }
    units
}

/// A file of `tests/fixtures/packages/debian13/` (P2-AGENT-PACKAGES).
pub fn package_fixture(name: &str) -> Vec<u8> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/packages/debian13/"
    );
    std::fs::read(format!("{path}{name}")).unwrap_or_else(|e| panic!("fixture {name}: {e}"))
}

/// What a fake unit looks like to `systemctl show`: load state, active state, unit file state.
type Unit = (String, String, String);

struct Service {
    name: String,
    active: bool,
    /// The property that holds the command (`ExecStart`), and its words as systemd prints them.
    property: String,
    command: String,
}

#[derive(Default)]
pub struct FakeHost {
    files: HashMap<String, Vec<u8>>,
    stats: HashMap<String, Stat>,
    denied: HashSet<String>,
    broken: HashMap<String, io::ErrorKind>,
    dirs: HashMap<String, Vec<String>>,
    links: HashMap<String, String>,
    units: HashMap<String, Unit>,
    /// What `systemctl show` says of the units that start sshd, for `sshd_options`.
    ssh_command: String,
    /// The other services with a command.
    services: Vec<Service>,
    /// How long systemd takes to describe every service.
    services_take: Duration,
    /// Command output by `"<program> <first argument>"`, for example `"sshd -T"`.
    outputs: HashMap<String, Result<Vec<u8>, RunError>>,
    /// Commands that fail, by the same key: the exit status and everything printed to standard error.
    failures: HashMap<String, (i32, Vec<u8>)>,
    log: Mutex<Vec<String>>,
}

impl FakeHost {
    /// A Debian 13 host with `unattended-upgrades` installed and switched on, `sshd` with its stock
    /// configuration, no firewall, the file permissions Debian ships, and the dpkg listing of
    /// `tests/fixtures/packages/debian13/` (30 installed packages).
    pub fn debian13() -> Self {
        let mut host = Self::default();
        host.files
            .insert("/etc/login.defs".into(), fixture("login.defs"));
        host.files.insert("/etc/passwd".into(), fixture("passwd"));
        host.files.insert("/etc/group".into(), fixture("group"));
        host.files.insert(
            "/etc/default/useradd".into(),
            b"# Default values for useradd(8)\nSHELL=/bin/sh\n# INACTIVE=-1\n".to_vec(),
        );
        host.files.insert(
            "/etc/security/pwquality.conf".into(),
            fixture("pwquality.conf"),
        );
        host.files.insert(
            "/etc/pam.d/common-password".into(),
            fixture("common-password"),
        );
        host.dirs
            .insert("/etc/security/pwquality.conf.d".into(), Vec::new());
        host.files.insert(
            "/etc/os-release".into(),
            include_bytes!("../../tests/fixtures/collect/debian13/etc/os-release").to_vec(),
        );
        let host = host.with_part(
            "debian.sources",
            &fixture("apt/sources.list.d/debian.sources"),
        );
        let mut host = host.with_part(
            "vendor.sources",
            &fixture("apt/sources.list.d/vendor.sources"),
        );
        for (path, mode, group) in [
            ("/etc/passwd", 0o644, 0),
            ("/etc/passwd-", 0o644, 0),
            ("/etc/group", 0o644, 0),
            ("/etc/group-", 0o644, 0),
            ("/etc/shadow", 0o640, 42),
            ("/etc/shadow-", 0o640, 42),
            ("/etc/gshadow", 0o640, 42),
            ("/etc/gshadow-", 0o640, 42),
            ("/etc/ssh/sshd_config", 0o644, 0),
            ("/etc/sudoers", 0o440, 0),
            ("/etc/login.defs", 0o644, 0),
            ("/etc/fstab", 0o644, 0),
            ("/etc/crontab", 0o644, 0),
            ("/etc/cron.d", 0o755, 0),
            ("/etc/cron.hourly", 0o755, 0),
            ("/etc/cron.daily", 0o755, 0),
            ("/etc/cron.weekly", 0o755, 0),
            ("/etc/cron.monthly", 0o755, 0),
            ("/etc/issue", 0o644, 0),
            ("/etc/issue.net", 0o644, 0),
            ("/etc/motd", 0o644, 0),
            ("/usr/bin/unattended-upgrade", 0o755, 0),
            ("/var/lib/dpkg/status", 0o644, 0),
        ] {
            host.stats.insert(
                path.into(),
                Stat {
                    mode,
                    uid: 0,
                    gid: group,
                },
            );
        }
        for (name, load, active, file) in [
            ("ssh.service", "loaded", "active", "enabled"),
            ("cron.service", "loaded", "active", "enabled"),
            ("unattended-upgrades.service", "loaded", "active", "enabled"),
            ("rsyslog.service", "not-found", "inactive", ""),
            ("systemd-journald.service", "loaded", "active", "static"),
            ("systemd-timesyncd.service", "loaded", "active", "enabled"),
            ("apparmor.service", "loaded", "active", "enabled"),
            ("apt-daily.timer", "loaded", "active", "enabled"),
            ("apt-daily-upgrade.timer", "loaded", "active", "enabled"),
        ] {
            host.units
                .insert(name.into(), (load.into(), active.into(), file.into()));
        }
        host.outputs
            .insert("sshd -T".into(), Ok(fixture("sshd-T.stock")));
        host.files
            .insert("/etc/default/ssh".into(), fixture("default-ssh"));
        host.ssh_command = String::from_utf8(fixture("ssh-units.command")).unwrap();
        host.outputs.insert(
            "apt-config dump".into(),
            Ok(fixture("apt-config-dump.auto")),
        );
        host.outputs.insert(
            "systemctl list-units".into(),
            Ok(fixture("systemctl-running")),
        );
        host.outputs.insert(
            "systemctl list-unit-files".into(),
            Ok(fixture("systemctl-enabled")),
        );
        host.outputs.insert(
            "dpkg-query --show".into(),
            Ok(package_fixture("dpkg-query-show")),
        );
        host
    }

    /// A stock Ubuntu 26.04 LTS server, every value captured from Ubuntu's own cloud image (UB-SPIKE; not
    /// op-works' hardened image): SSH started by `ssh.socket` with somebody logged in, ufw installed and
    /// off, `unattended-upgrades` on, no pwquality, sudo-rs, and the trimmed dpkg listing of a server
    /// that has a newer kernel installed than it runs.
    pub fn ubuntu2604() -> Self {
        let mut host = Self::default();
        for (path, name) in [
            ("/etc/login.defs", "facts/login.defs"),
            ("/etc/passwd", "facts/passwd"),
            ("/etc/group", "facts/group"),
            ("/etc/default/ssh", "facts/default-ssh"),
            ("/etc/default/useradd", "facts/default-useradd"),
            ("/etc/pam.d/common-password", "facts/common-password"),
            ("/etc/ufw/ufw.conf", "facts/ufw.conf.off"),
            ("/etc/os-release", "collect/etc/os-release"),
            ("/etc/apt/sources.list", "evidence/apt/sources.list"),
            (
                "/var/lib/ubuntu-advantage/status.json",
                "evidence/pro/status.json.detached",
            ),
            (
                "/etc/needrestart/needrestart.conf",
                "evidence/needrestart/needrestart.conf.stock",
            ),
            (
                "/etc/apt/apt.conf.d/99needrestart",
                "evidence/needrestart/99needrestart.stock",
            ),
        ] {
            host.files.insert(path.into(), ubuntu_fixture(name));
        }
        for line in String::from_utf8(ubuntu_fixture("facts/stat"))
            .unwrap()
            .lines()
        {
            // "PATH MODE UID GID", "PATH absent", or a "# ..." note.
            let fields: Vec<&str> = line.split(' ').collect();
            if let [path, mode, uid, gid] = fields[..] {
                let stat = Stat {
                    mode: u32::from_str_radix(mode, 8).unwrap(),
                    uid: uid.parse().unwrap(),
                    gid: gid.parse().unwrap(),
                };
                host.stats.insert(path.into(), stat);
            } else {
                assert!(
                    line.starts_with("# ") || fields[1..] == ["absent"],
                    "{line}"
                );
            }
        }
        host.ssh_command = String::from_utf8(ubuntu_fixture("facts/ssh-units.command")).unwrap();
        host.units.extend(ubuntu_units("facts/systemctl-show"));
        for (key, name) in [
            ("sshd -T", "facts/sshd-T.stock"),
            ("apt-config dump", "facts/apt-config-dump.auto"),
            ("systemctl list-units", "facts/systemctl-running"),
            ("systemctl list-unit-files", "facts/systemctl-enabled"),
            ("dpkg-query --show", "packages/dpkg-query-show.server"),
        ] {
            host.outputs.insert(key.into(), Ok(ubuntu_fixture(name)));
        }
        for (path, mode) in [
            ("/usr/sbin/needrestart", 0o755),
            ("/usr/bin/pro", 0o755),
            ("/var/lib/dpkg/status", 0o644),
        ] {
            host = host.with_stat(path, mode, 0, 0);
        }
        // snapd is installed, with no snap: only its download directory is there.
        host.with_dir("/var/lib/snapd/snaps", &["partial"])
            .with_dir("/etc/needrestart/conf.d", &[])
            .with_part(
                "ubuntu.sources",
                &ubuntu_fixture("evidence/apt/sources.list.d/ubuntu.sources.cloud-image"),
            )
    }

    /// A file of `/etc/apt/sources.list.d/`, listed there too.
    pub fn with_part(mut self, name: &str, contents: &[u8]) -> Self {
        let names = self
            .dirs
            .entry("/etc/apt/sources.list.d".into())
            .or_default();
        names.push(name.to_owned());
        names.sort();
        self.with_file(&format!("/etc/apt/sources.list.d/{name}"), contents)
    }

    /// An index in `/var/lib/apt/lists/`.
    pub fn with_index(self, name: &str, contents: &[u8]) -> Self {
        self.with_file(&format!("/var/lib/apt/lists/{name}"), contents)
    }

    /// The units of a captured fixture (`ubuntu_units`) in place of the ones the host has.
    pub fn with_ubuntu_units(mut self, name: &str) -> Self {
        self.units.extend(ubuntu_units(name));
        self
    }

    pub fn with_file(mut self, path: &str, contents: &[u8]) -> Self {
        self.files.insert(path.into(), contents.to_vec());
        self
    }

    pub fn without_file(mut self, path: &str) -> Self {
        self.files.remove(path);
        self.stats.remove(path);
        self
    }

    pub fn with_stat(mut self, path: &str, mode: u32, uid: u32, gid: u32) -> Self {
        self.stats.insert(path.into(), Stat { mode, uid, gid });
        self
    }

    /// Reading or `stat`ing `path` fails with permission denied.
    pub fn denying(mut self, path: &str) -> Self {
        self.denied.insert(path.into());
        self
    }

    /// Reading `path` fails with `kind`.
    pub fn breaking(mut self, path: &str, kind: io::ErrorKind) -> Self {
        self.broken.insert(path.into(), kind);
        self
    }

    pub fn with_dir(mut self, dir: &str, names: &[&str]) -> Self {
        self.dirs
            .insert(dir.into(), names.iter().map(|n| (*n).to_owned()).collect());
        self
    }

    pub fn with_unit(mut self, name: &str, load: &str, active: &str, file_state: &str) -> Self {
        self.units
            .insert(name.into(), (load.into(), active.into(), file_state.into()));
        self
    }

    pub fn with_output(mut self, key: &str, output: Result<Vec<u8>, RunError>) -> Self {
        self.outputs.insert(key.into(), output);
        self
    }

    /// The command fails with `code` after printing `stderr`, which goes through what the real host makes
    /// of it ([`failure_line`]).
    pub fn failing(mut self, key: &str, code: i32, stderr: &[u8]) -> Self {
        self.failures.insert(key.into(), (code, stderr.to_vec()));
        self
    }

    pub fn without_output(mut self, key: &str) -> Self {
        self.outputs.remove(key);
        self
    }

    /// `path` is a symlink. Reading does not follow it.
    pub fn with_link(mut self, path: &str, target: &str) -> Self {
        self.links.insert(path.into(), target.into());
        self
    }

    /// `systemctl show` says `to` instead of `from` of the units that start sshd.
    pub fn with_ssh_command(mut self, from: &str, to: &str) -> Self {
        assert!(self.ssh_command.contains(from), "{from}");
        self.ssh_command = self.ssh_command.replace(from, to);
        self
    }

    pub fn with_slow_services(mut self, take: Duration) -> Self {
        self.services_take = take;
        self
    }

    /// Another service that runs, with this as its command line.
    pub fn with_service(self, name: &str, command: &str) -> Self {
        self.with_command(name, "ExecStart", command)
    }

    /// Another service that systemd has loaded and that does not run.
    pub fn with_idle_service(self, name: &str, command: &str) -> Self {
        let mut host = self.with_service(name, command);
        host.services.last_mut().unwrap().active = false;
        host
    }

    /// Another service that runs, with this in one of its properties.
    pub fn with_command(mut self, name: &str, property: &str, command: &str) -> Self {
        self.services.push(Service {
            name: name.into(),
            active: true,
            property: property.into(),
            command: command.into(),
        });
        self
    }

    /// Everything the readers asked for, in order: `stat PATH`, `read PATH`, `list DIR`, `run LINE`.
    pub fn log(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }

    fn record(&self, entry: String) {
        self.log.lock().unwrap().push(entry);
    }

    /// `systemctl show --property=Id,Exec... -- *.service`: each service once, and the name before or after the commands,
    /// as this host's systemd prints the units that start sshd. With a pattern, systemd leaves out what does not run
    /// unless `all`.
    fn every_service(&self, all: bool) -> String {
        let id_first = self.ssh_command.starts_with("Id=");
        let mut blocks: Vec<String> = Vec::new();
        for block in self.ssh_command.split("\n\n") {
            let wanted = |line: &&str| line.starts_with("Id=") || line.starts_with("Exec");
            let block: Vec<&str> = block.lines().filter(wanted).collect();
            // The instance asked about before is still loaded, and does not run.
            if all || !block.iter().any(|line| line.contains("@fleet-agent.")) {
                blocks.push(block.join("\n"));
            }
        }
        blocks.dedup();
        let stock = [
            ("cron.service", "/usr/sbin/cron -f $EXTRA_OPTS"),
            (
                "fleet-agent.service",
                "/usr/lib/fleet-agent/current/fleet-agent run",
            ),
        ]
        .map(|(name, command)| (name, "ExecStart", command));
        let services = self
            .services
            .iter()
            .filter(|service| all || service.active)
            .map(|s| (s.name.as_str(), s.property.as_str(), s.command.as_str()));
        for (id, property, command) in stock.into_iter().chain(services) {
            let path = command.split(' ').next().unwrap();
            let command = format!(
                "{property}={{ path={path} ; argv[]={command} ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }}"
            );
            blocks.push(match id_first {
                true => format!("Id={id}\n{command}"),
                false => format!("{command}\nId={id}"),
            });
        }
        if all {
            // A service without a command, and one that is only named by another.
            blocks.insert(0, "Id=systemd-hibernate-clear.service".into());
            blocks.push("Id=display-manager.service\n".into());
        }
        blocks.join("\n\n")
    }

    fn systemctl_show(&self, args: &[String]) -> Vec<u8> {
        if args.iter().any(|a| a.contains("EnvironmentFiles")) {
            return self.ssh_command.clone().into_bytes();
        }
        if args.iter().any(|a| a == "*.service") {
            return self
                .every_service(args.iter().any(|a| a == "--all"))
                .into_bytes();
        }
        let names: &[String] = match args.iter().position(|a| a == "--") {
            Some(at) => &args[at + 1..],
            None => &[],
        };
        let mut out = String::new();
        for name in names {
            let (load, active, file) = self
                .units
                .get(name)
                .cloned()
                .unwrap_or_else(|| ("not-found".into(), "inactive".into(), String::new()));
            out.push_str(&format!(
                "LoadState={load}\nActiveState={active}\nUnitFileState={file}\n\n"
            ));
        }
        out.into_bytes()
    }
}

impl Host for FakeHost {
    fn stat(&self, path: &Path) -> io::Result<Stat> {
        let path = path.to_string_lossy().into_owned();
        self.record(format!("stat {path}"));
        if self.denied.contains(&path) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if let Some(kind) = self.broken.get(&path) {
            return Err((*kind).into());
        }
        self.stats
            .get(&path)
            .copied()
            .or_else(|| {
                self.files.contains_key(&path).then_some(Stat {
                    mode: 0o644,
                    uid: 0,
                    gid: 0,
                })
            })
            .ok_or_else(|| io::ErrorKind::NotFound.into())
    }

    fn read(&self, path: &Path, max_bytes: u64) -> io::Result<Vec<u8>> {
        let path = path.to_string_lossy().into_owned();
        self.record(format!("read {path}"));
        if self.denied.contains(&path) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if let Some(kind) = self.broken.get(&path) {
            return Err((*kind).into());
        }
        let bytes = self
            .files
            .get(&path)
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        if bytes.len() as u64 > max_bytes {
            return Err(io::Error::other(format!("larger than {max_bytes} bytes")));
        }
        Ok(bytes.clone())
    }

    fn list(&self, dir: &Path, max_entries: usize) -> io::Result<Vec<String>> {
        let dir = dir.to_string_lossy().into_owned();
        self.record(format!("list {dir}"));
        if self.denied.contains(&dir) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let names = self
            .dirs
            .get(&dir)
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        if names.len() > max_entries {
            return Err(io::Error::other("too many entries"));
        }
        Ok(names.clone())
    }

    fn link(&self, path: &Path) -> io::Result<std::path::PathBuf> {
        let path = path.to_string_lossy().into_owned();
        if self.denied.contains(&path) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if let Some(target) = self.links.get(&path) {
            return Ok(target.into());
        }
        let below = format!("{path}/");
        let there = |name: &String| *name == path || name.starts_with(&below);
        let kind = if self.files.keys().chain(self.stats.keys()).any(there) {
            io::ErrorKind::InvalidInput
        } else {
            io::ErrorKind::NotFound
        };
        Err(kind.into())
    }

    fn run(&self, command: &Command) -> Result<Vec<u8>, RunError> {
        self.record(format!("run {}", command.line()));
        let program = command.programs.first().copied().unwrap_or("");
        let base = program.rsplit('/').next().unwrap_or(program);
        let mut key = format!("{base} {}", command.args.first().map_or("", String::as_str));
        if command.args.last().is_some_and(|arg| arg == "*.service") {
            if self.services_take > command.timeout {
                return Err(RunError::TimedOut(command.timeout));
            }
            key.push_str(" *.service");
        }
        if let Some((code, stderr)) = self.failures.get(&key) {
            return Err(RunError::Failed {
                status: format!("exit status {code}"),
                stderr: failure_line(command, stderr),
            });
        }
        if let Some(output) = self.outputs.get(&key) {
            return output.clone();
        }
        match (base, command.args.first().map(String::as_str)) {
            ("systemctl", Some("show")) => match self.systemctl_show(&command.args) {
                output if output.len() > command.max_output => {
                    Err(RunError::TooMuchOutput(command.max_output))
                }
                output => Ok(output),
            },
            ("systemctl", Some("show-environment")) => {
                Ok(b"LANG=C.UTF-8\nPATH=/usr/bin\n".to_vec())
            }
            _ => Err(RunError::NotInstalled(command.programs.join(" or "))),
        }
    }
}

/// The server's manifest (`server/config/fact_manifest.yml`) as the JSON `GET /api/v1/manifest/config`
/// publishes it, read without a YAML parser (the agent has none): the file is regular enough to read
/// line by line. A test that reads it fails if the server's manifest drifts from what the agent's
/// readers answer.
pub fn server_manifest() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../server/config/fact_manifest.yml"
    );
    let text = std::fs::read_to_string(path).expect("the server's fact manifest");
    let mut version = 0u64;
    let mut section = "";
    let mut entries: Vec<(String, Map<String, Value>)> = Vec::new();
    for line in text.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("manifest_version:") {
            version = rest.trim().parse().unwrap();
        } else if matches!(line, "facts:" | "files:" | "services:") {
            section = line.trim_end_matches(':');
        } else if let Some(rest) = line.trim().strip_prefix("- ") {
            let (name, value) = rest.split_once(':').unwrap();
            let mut fields = Map::new();
            fields.insert(name.to_owned(), json!(value.trim().trim_matches('"')));
            entries.push((section.to_owned(), fields));
        } else if let Some((name, value)) = line.trim().split_once(':')
            && let Some((_, fields)) = entries.last_mut()
        {
            let value = value.trim();
            let parsed = match name {
                "since" | "max_length" | "max_items" | "item_max_length" | "minimum"
                | "maximum" => {
                    json!(value.parse::<i64>().unwrap())
                }
                "ordered" => json!(value == "true"),
                "applies_to" => json!(inline_list(value)),
                "repositories" => vendor_repositories(),
                _ => json!(value.trim_matches('"')),
            };
            fields.insert(name.to_owned(), parsed);
        }
    }
    let facts: Vec<Value> = entries
        .into_iter()
        .map(|(section, fields)| {
            let get = |name: &str| fields.get(name).cloned();
            let (key, ty) = match section.as_str() {
                "files" => (
                    format!("file:{}", get("path").unwrap().as_str().unwrap()),
                    "file_attributes".to_owned(),
                ),
                "services" => (
                    format!("service:{}", get("unit").unwrap().as_str().unwrap()),
                    "service_state".to_owned(),
                ),
                _ => (
                    get("key").unwrap().as_str().unwrap().to_owned(),
                    get("type").unwrap().as_str().unwrap().to_owned(),
                ),
            };
            let mut fact = Map::new();
            fact.insert("key".into(), json!(key));
            fact.insert("type".into(), json!(ty));
            fact.insert("since".into(), get("since").unwrap());
            fact.insert("description".into(), json!("from the server's manifest"));
            // The server publishes each type's defaults for a limit the YAML does not state.
            let defaults: &[(&str, Value)] = match ty.as_str() {
                "string" => &[("max_length", json!(256))],
                "integer" => &[
                    ("minimum", json!(-9_007_199_254_740_991_i64)),
                    ("maximum", json!(9_007_199_254_740_991_i64)),
                ],
                "string_list" => &[
                    ("max_items", json!(200)),
                    ("item_max_length", json!(256)),
                    ("ordered", json!(false)),
                ],
                _ => &[],
            };
            for (name, default) in defaults {
                fact.insert((*name).into(), get(name).unwrap_or_else(|| default.clone()));
            }
            for name in ["applies_to", "repositories"] {
                if let Some(value) = get(name) {
                    fact.insert(name.into(), value);
                }
            }
            Value::Object(fact)
        })
        .collect();
    let mut facts = facts;
    facts.sort_by(|a, b| a["key"].as_str().cmp(&b["key"].as_str()));
    json!({"schema_version": 1, "manifest_version": version, "facts": facts})
}

/// `[a, b]`.
fn inline_list(text: &str) -> Vec<&str> {
    text.trim_matches(['[', ']']).split(", ").collect()
}

/// The vendor repositories of `server/config/baselines/`, as the server publishes them with
/// `apt.vendor_packages`: one `- { name: ..., host: ... }` a line.
fn vendor_repositories() -> Value {
    let mut all = Map::new();
    for (id, file) in [("debian", "debian-13"), ("ubuntu", "ubuntu-26.04")] {
        let path = format!(
            "{}/../server/config/baselines/{file}.yml",
            env!("CARGO_MANIFEST_DIR")
        );
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
        let (_, list) = text.split_once("  vendor_repositories:\n").expect(&path);
        let list: Vec<Value> = list
            .lines()
            .map_while(|line| line.trim().strip_prefix("- { ")?.strip_suffix(" }"))
            .map(|line| {
                let (words, components) = line.split_once(", components: ").expect(&path);
                let mut repository: Map<String, Value> = words
                    .split(", ")
                    .map(|field| field.split_once(": ").expect(&path))
                    .filter(|(name, _)| *name != "name")
                    .map(|(name, value)| (name.to_owned(), json!(value)))
                    .collect();
                repository.insert("components".into(), json!(inline_list(components)));
                Value::Object(repository)
            })
            .collect();
        all.insert(id.into(), json!(list));
    }
    Value::Object(all)
}

/// [`server_manifest`], parsed as the agent parses a manifest.
pub fn server_manifest_parsed() -> super::manifest::Manifest {
    let manifest = super::manifest::parse(&server_manifest()).expect("a usable manifest");
    assert!(manifest.notes.is_empty(), "{:?}", manifest.notes);
    manifest
}
