//! Options sshd is started with, outside its configuration files (#491).
//!
//! `sshd -T` and `-G` print what the configuration files say. An option on the service's command line, such as
//! `SSHD_OPTS=-o PermitRootLogin=yes` in `/etc/default/ssh` or a drop-in's `ExecStart=`, overrides them and is
//! not in that output. The agent does not apply such options: [`check`] finds that there are some, and the
//! `sshd.*` facts are then `unreadable` with the reason.
//!
//! # What is looked at
//!
//! `systemctl show` of [`UNITS`], for the command line systemd has loaded, drop-ins included. Each unit that
//! exists must start sshd itself with nothing but [`HARMLESS`] options, [`PORT`], [`KEYS_FILE`] and variables. A variable's value is
//! looked up where systemd takes it from, the last one winning: the unit's `EnvironmentFile=`s, then
//! `Environment=` and `PassEnvironment=`, then the manager's own environment.
//!
//! It is a list of what is allowed, so whatever this module does not understand counts as an option that
//! matters: another program, a second command, a quoted value, a line in an environment file that is not a
//! plain `NAME=value`. None of these is ever run or expanded, and **no reason gives a value**, since an
//! environment can hold a secret: a reason names the unit, the variable, the file and the line only.
//!
//! # An sshd that another unit starts (#506)
//!
//! Its options and its configuration file are its own, so the facts are not known then, whether or not it runs now and
//! whatever its options are. [`other_unit`] asks systemd once for every command ([`COMMANDS`]) of every service it has
//! loaded, idle ones too, and looks for the full path of an sshd in it, also behind another program (`sh -c`): sshd
//! refuses to run by any other name. So a service that only names such a path counts too. The instances of the
//! packaged templates, one for each connection that a socket hands over, are not another unit as long as they start
//! what their template does. `sshd -t` only checks the configuration, and is in the packaged units.
//!
//! # What is not seen
//!
//! - An sshd that somebody started by hand, that a service starts through a script of its own, under another file name,
//!   by a variable or a substitution (`${SSHD} -D`, `$(command -v sshd)`), or from a directory of [`NOT_PROGRAMS`]
//!   behind another program. None of these can be judged from the command that systemd prints.
//! - A socket with `Accept=yes` and a template of its own, until its first connection: no instance is loaded before.
//! - An sshd in a user's own systemd, in a scope, or started by cron, another supervisor or a container engine.
//! - Other files under a packaged unit, from a drop-in with `BindPaths=` or `RootDirectory=`: the command is unchanged,
//!   but its `sshd_config` is not the one that is read.
//! - Options that were taken away while sshd kept running with them: like an edited `sshd_config`, the facts
//!   say what sshd starts with next. The running process's own command line would tell, but the agent's unit
//!   may not see it (`ProtectProc=invisible`, no `CAP_SYS_PTRACE`).

use std::collections::HashMap;
use std::io;
use std::iter::Peekable;
use std::time::Duration;

use super::host::Command;
use super::{Ctx, io_reason, sshd, systemd};

/// The units that start sshd on Debian and Ubuntu: the service under both its names, and an instance of the
/// templates that serve one connection each. An instance that does not run is described like one that does,
/// and asking starts nothing.
const UNITS: &[&str] = &[
    "ssh.service",
    "sshd.service",
    "ssh@fleet-agent.service",
    "sshd@fleet-agent.service",
];
/// The instance asked about, which a reason leaves out: `sshd@.service`.
const INSTANCE: &str = "@fleet-agent.";
/// Every command a service can have.
const COMMANDS: &[&str] = &[
    "ExecStart",
    "ExecCondition",
    "ExecStartPre",
    "ExecStartPost",
    "ExecReload",
    "ExecReloadPost",
    "ExecStop",
    "ExecStopPost",
];
/// What is asked of every loaded service, in one query; `--all` because a pattern leaves out the inactive ones. The
/// environment is not asked for: it can hold a secret.
const EVERY_SERVICE: &[&str] = &[
    "show",
    "--no-pager",
    "--all",
    "--property=Id,ExecStart,ExecCondition,ExecStartPre,ExecStartPost,ExecReload,ExecReloadPost,ExecStop,ExecStopPost",
    "--",
    "*.service",
];
/// Asked of 1,200 services, systemd 259 took 3.1 s on the VM test's Ubuntu 26.04 and 257 1.8 s on Debian 13 (2026-12-25);
/// stock hosts have 200 and 120. On a host that needs longer, the facts are unreadable.
const SERVICES_TIMEOUT: Duration = Duration::from_secs(20);
/// Far above a thousand services with long commands: those 1,200 took 0.45 MB.
const MAX_SERVICES: usize = 4 * 1024 * 1024;
/// Where an argument that ends in `/sshd` is not a program but PAM's, fail2ban's or the distribution's file
/// (`/etc/pam.d/sshd`, `/etc/default/sshd`), or sshd's own directory (`/run/sshd`, which units make). One in a `bin` or
/// `sbin` there is a program all the same, and so is whatever a unit starts itself.
const NOT_PROGRAMS: &[&str] = &["/etc", "/run", "/var"];
const PROPERTIES: &str = "--property=Id,LoadState,ExecStart,Environment,EnvironmentFiles,PassEnvironment,ExecCondition,ExecStartPre,ExecStartPost,ExecReload,ExecReloadPost,ExecStop,ExecStopPost";
const MAX_OUTPUT: usize = 256 * 1024;
const MAX_FILE: u64 = 64 * 1024;

/// sshd's options that change no setting the agent reports: stay in the foreground, log to standard error,
/// serve standard input, IPv4 or IPv6 only. With [`PORT`], all that a variable may hold.
const HARMLESS: &[&str] = &["-D", "-e", "-i", "-4", "-6"];
/// The port, with a number after it or joined to it (`-p 2222`, `-p2222`): no fact reports it.
const PORT: &str = "-p";

/// Where the agent's own unit (`contrib/fleet-agent.service`) shows it something else than sshd sees, or
/// nothing: `PrivateTmp=`, `PrivateDevices=` and `PrivateIPC=`, `ProtectProc=` and `ProtectKernelTunables=`,
/// `ProtectControlGroups=`, `ProtectKernelModules=`, and the credentials systemd hides from a unit that has
/// none. An environment file there can look absent or empty, so it is not looked for. Homes are not among
/// them: `ProtectHome=read-only` shows them as they are.
const HIDDEN: &[&str] = &[
    "/tmp",
    "/var/tmp",
    "/dev",
    "/proc",
    "/sys",
    "/lib/modules",
    "/usr/lib/modules",
    "/run/credentials",
];
/// The one setting that `-o` may give: no fact reports it, and the drop-in that systemd 259 has for
/// `sshd@.service` (Ubuntu 26.04) adds a file to it.
const KEYS_FILE: &str = "AuthorizedKeysFile";

/// `Ok` when only the packaged units start sshd, with no option that could change a reported setting; otherwise why its
/// settings are not known.
pub fn check(ctx: &Ctx) -> Result<(), String> {
    let mut args = vec!["show", "--no-pager", PROPERTIES, "--"];
    args.extend(UNITS);
    let output = systemctl(ctx, &args, (systemd::TIMEOUT, MAX_OUTPUT), "systemctl show")?;
    let output = utf8(output, "systemctl show")?;
    let units = parse_show(&output)?;
    // The templates serve single connections and are installed beside the service: only the service says how
    // the sshd that listens is started. A masked one starts nothing.
    let absent = |unit: &Unit| unit.one("LoadState") == Some("not-found");
    if units[..2].iter().all(absent) {
        return Err("no ssh.service on this host, so how sshd is started is not known".into());
    }
    // `sshd.service` is then an alias that cannot be loaded, as on Debian.
    let masked = units[0].one("LoadState") == Some("masked");
    units
        .iter()
        .try_for_each(|unit| check_unit(ctx, unit, masked))?;
    // Another service's command may be no UTF-8, which is no reason to give up.
    let services = systemctl(
        ctx,
        EVERY_SERVICE,
        (SERVICES_TIMEOUT, MAX_SERVICES),
        "systemctl show",
    )?;
    let services = String::from_utf8_lossy(&services);
    let services = parse_units(&services)
        .filter(|services| !services.is_empty() && services.iter().all(is_service))
        .ok_or("how sshd is started is not known: systemctl show did not describe the services")?;
    match other_unit(&services, &units) {
        None => Ok(()),
        Some(id) => Err(format!(
            "another unit starts sshd: {}",
            crate::logging::sanitize(&id, 100)
        )),
    }
}

/// Whether this has a name and commands, and nothing that was not asked for: a line of a command that was taken for one.
fn is_service(unit: &Unit) -> bool {
    unit.one("Id").is_some()
        && unit
            .0
            .keys()
            .all(|name| *name == "Id" || COMMANDS.contains(name))
}

/// The first service, by name, that starts an sshd and is none of `packaged`, which have been checked. A template stands
/// for its instances, whose names can hold a client's address.
fn other_unit(services: &[Unit], packaged: &[Unit]) -> Option<String> {
    services
        .iter()
        .filter(|service| {
            let id = service.one("Id").unwrap_or_default();
            // Its name alone says nothing: each command has to be one that was checked.
            !packaged.iter().any(|unit| {
                let checked = unit.one("Id").unwrap_or_default();
                (checked == id || (checked.contains(INSTANCE) && template(checked) == template(id)))
                    && service
                        .sshds()
                        .all(|command| unit.sshds().any(|known| known == command))
            }) && service.sshds().next().is_some()
        })
        .map(|service| template(service.one("Id").unwrap_or_default()))
        .min()
}

/// `sshd@.service` for `sshd@1-2.service`; any other name as it is.
fn template(id: &str) -> String {
    match (id.split_once('@'), id.rsplit_once('.')) {
        (Some((name, _)), Some((_, suffix))) => format!("{name}@.{suffix}"),
        _ => id.to_owned(),
    }
}

/// Whether a command, as systemd prints it, starts an sshd or may do so.
fn starts_sshd(value: &str) -> bool {
    match arguments(value) {
        Some((path, words)) if path.rsplit('/').next() == Some("sshd") => {
            // Only checks the configuration.
            !words.split_ascii_whitespace().skip(1).eq(["-t"])
        }
        Some((_, words)) => names_sshd(words),
        None => names_sshd(value),
    }
}

/// Whether the full path of an sshd is among the words.
fn names_sshd(words: &str) -> bool {
    words
        .split(|c: char| c.is_whitespace() || "'\"`;&|(){}=,<>".contains(c))
        // socat's EXEC:/usr/sbin/sshd
        .map(|word| match word.split_once(":/") {
            Some((before, _)) if !before.contains('/') => &word[before.len() + 1..],
            _ => word,
        })
        .filter_map(|word| word.strip_suffix("/sshd").filter(|_| word.starts_with('/')))
        .any(|dir| dir.ends_with("bin") || !NOT_PROGRAMS.iter().any(|other| within(dir, other)))
}

fn systemctl(
    ctx: &Ctx,
    args: &[&str],
    (timeout, max_output): (Duration, usize),
    what: &str,
) -> Result<Vec<u8>, String> {
    let mut command = Command::new(systemd::PROGRAMS, args);
    command.timeout = timeout;
    command.max_output = max_output;
    ctx.run(command)
        .map_err(|e| format!("how sshd is started is not known: {}", e.reason(what)))
}

fn utf8(output: Vec<u8>, what: &str) -> Result<String, String> {
    String::from_utf8(output).map_err(|_| {
        format!("how sshd is started is not known: {what} printed something that is not UTF-8")
    })
}

/// One unit of `systemctl show`: each property with every value printed for it.
#[derive(Default)]
struct Unit<'a>(HashMap<&'a str, Vec<&'a str>>);

impl<'a> Unit<'a> {
    fn all(&self, name: &str) -> &[&'a str] {
        self.0.get(name).map_or(&[], Vec::as_slice)
    }

    /// The commands that start sshd, or `None` for one that is not in systemd's form.
    fn sshds(&self) -> impl Iterator<Item = Option<(&'a str, &'a str)>> {
        COMMANDS
            .iter()
            .flat_map(|name| self.all(name))
            .filter(|value| starts_sshd(value))
            .map(|value| arguments(value))
    }

    /// The value of a property printed exactly once.
    fn one(&self, name: &str) -> Option<&'a str> {
        match self.all(name) {
            [value] => Some(value),
            _ => None,
        }
    }
}

fn parse_show(output: &str) -> Result<Vec<Unit<'_>>, String> {
    let units = parse_units(output).unwrap_or_default();
    let complete = units.len() == UNITS.len()
        && units
            .iter()
            .all(|u| u.one("Id").is_some() && u.one("LoadState").is_some());
    complete.then_some(units).ok_or_else(|| {
        "how sshd is started is not known: systemctl show did not describe the SSH units".to_owned()
    })
}

/// The units of `systemctl show`, with an empty line between two. systemd prints the arguments of a command as they are,
/// with their line ends, so a command goes on to the line that ends as every command does: nothing in it is taken for a
/// property or for the end of the unit. `None` when one does not end.
fn parse_units(output: &str) -> Option<Vec<Unit<'_>>> {
    let mut units = Vec::new();
    let mut unit = Unit::default();
    let mut rest = output;
    while !rest.is_empty() {
        let mut end = rest.find('\n').unwrap_or(rest.len());
        if let Some((name, value)) = rest[..end].split_once('=') {
            let start = name.len() + 1;
            if COMMANDS.contains(&name) && value.starts_with("{ path=") {
                while !ends_a_command(&rest[start..end]) {
                    let next = rest.get(end + 1..)?;
                    end += 1 + next.find('\n').unwrap_or(next.len());
                }
            }
            unit.0.entry(name).or_default().push(&rest[start..end]);
        } else if end > 0 {
            unit.0.entry(&rest[..end]).or_default();
        } else if !unit.0.is_empty() {
            units.push(std::mem::take(&mut unit));
        }
        rest = rest.get(end + 1..).unwrap_or_default();
    }
    if !unit.0.is_empty() {
        units.push(unit);
    }
    Some(units)
}

/// Whether the text ends as systemd ends a command: ` ; status=0/0 }`.
fn ends_a_command(text: &str) -> bool {
    text.strip_suffix(" }")
        .and_then(|text| text.rsplit_once(" ; status="))
        .is_some_and(|(_, status)| !status.contains(char::is_whitespace))
}

fn check_unit(ctx: &Ctx, unit: &Unit, masked: bool) -> Result<(), String> {
    let id = unit.one("Id").unwrap_or_default().replace(INSTANCE, "@.");
    match unit.one("LoadState") {
        Some("loaded") => {}
        Some("not-found" | "masked") => return Ok(()),
        _ if masked && id == "sshd.service" => return Ok(()),
        // It starts nothing now, but what broke it may have come after the sshd that runs.
        _ => {
            return Err(format!(
                "systemd cannot load {id}, so how sshd is started is not known"
            ));
        }
    }
    // A second sshd, from another of its commands, has options and a life of its own.
    let command = unit
        .one("ExecStart")
        .filter(|_| unit.sshds().count() == 1)
        .and_then(command_line)
        .ok_or_else(|| format!("{id} does not start sshd with one plain command"))?;
    let mut words = command.peekable();
    while let Some(word) = words.next() {
        if harmless(word, &mut words) {
            continue;
        }
        if word == "-o" && words.next_if_eq(&KEYS_FILE).is_some() {
            // Its value: file names, up to the next option or variable.
            while words
                .next_if(|w| !w.starts_with('-') && variable(w).is_none())
                .is_some()
            {}
            continue;
        }
        match variable(word) {
            Some(name) => check_variable(ctx, unit, &id, name)?,
            None => return Err(outside(&format!("the command line of {id}"))),
        }
    }
    Ok(())
}

fn outside(place: &str) -> String {
    format!(
        "sshd is started with options from {place}, which this agent does not apply; move them to sshd_config"
    )
}

/// Whether `word` is an option that changes no reported setting. Takes the port's number from `rest`.
fn harmless<'a>(word: &str, rest: &mut Peekable<impl Iterator<Item = &'a str>>) -> bool {
    let number = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    HARMLESS.contains(&word)
        || word.strip_prefix(PORT).is_some_and(|joined| {
            number(joined) || (joined.is_empty() && rest.next_if(|next| number(next)).is_some())
        })
}

fn all_harmless(value: &str) -> bool {
    let mut words = value.split_ascii_whitespace().peekable();
    while let Some(word) = words.next() {
        if !harmless(word, &mut words) {
            return false;
        }
    }
    true
}

/// The program and the arguments, both as systemd prints them, without what it adds of the last run.
fn arguments(value: &str) -> Option<(&str, &str)> {
    let (path, rest) = value
        .strip_prefix("{ path=")?
        .strip_suffix(" }")?
        .split_once(" ; argv[]=")?;
    // The last one: an argument that holds the same text stays among the words.
    let (arguments, _) = rest.rsplit_once(" ; ignore_errors=")?;
    Some((path, arguments))
}

/// The words after the program in `{ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D $SSHD_OPTS ;
/// ignore_errors=no ; ... }`, or `None` when it is not one command that runs sshd. systemd prints the
/// arguments unquoted, so a word may be part of one: it is then no word the caller allows.
fn command_line(value: &str) -> Option<impl Iterator<Item = &str>> {
    let (path, arguments) = arguments(value)?;
    let mut words = arguments.split_ascii_whitespace();
    (sshd::PROGRAMS.contains(&path) && words.next() == Some(path)).then_some(words)
}

/// The name in `$NAME` or `${NAME}`.
fn variable(word: &str) -> Option<&str> {
    let name = word.strip_prefix('$')?;
    let name = match name.strip_prefix('{') {
        Some(rest) => rest.strip_suffix('}')?,
        None => name,
    };
    is_name(name).then_some(name)
}

fn is_name(text: &str) -> bool {
    text.len() <= 64
        && text.bytes().next().is_some_and(|b| !b.is_ascii_digit())
        && text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Whether the variable holds nothing but harmless options, from wherever systemd takes it.
fn check_variable(ctx: &Ctx, unit: &Unit, id: &str, name: &str) -> Result<(), String> {
    let mut in_file = None;
    for entry in unit
        .all("EnvironmentFiles")
        .iter()
        .filter(|e| !e.is_empty())
    {
        let file = entry
            .strip_suffix(" (ignore_errors=yes)")
            .map(|path| (path, true))
            .or_else(|| {
                entry
                    .strip_suffix(" (ignore_errors=no)")
                    .map(|path| (path, false))
            });
        let Some((path, optional)) = file.filter(|(path, _)| plain_path(path)) else {
            return Err(format!(
                "an EnvironmentFile of {id} is not one plain path, so sshd's options are not known"
            ));
        };
        let hidden =
            || format!("{path} may be hidden from this agent, so sshd's options are not known");
        if HIDDEN.iter().any(|dir| within(path, dir)) {
            return Err(hidden());
        }
        match ctx.read(path, MAX_FILE) {
            Ok(bytes) => {
                if let Some(harmless) = last_assignment(&bytes, name).map_err(|line| {
                    format!("{path} line {line} is not a plain NAME=value, so sshd's options are not known")
                })? {
                    in_file = Some((path, harmless));
                }
            }
            Err(e) if optional && e.kind() == io::ErrorKind::NotFound => {
                // A link that leads nowhere for the agent may lead to a hidden file.
                if through_link(ctx, path) {
                    return Err(hidden());
                }
            }
            Err(e) => {
                return Err(format!(
                    "sshd's options are not known: {}",
                    io_reason(path, &e)
                ));
            }
        }
    }
    match in_file {
        Some((_, true)) => return Ok(()),
        Some((path, false)) => return Err(outside(&format!("{name} in {path}"))),
        None => {}
    }
    // No file sets it: the unit's environment, then what it passes on, then the manager's own.
    let of_unit = format!("the environment of {id}");
    let unknown = |place: &str| {
        Err(format!(
            "{name} in {place} cannot be read, so sshd's options are not known"
        ))
    };
    match in_environment(unit.all("Environment").iter().copied(), name) {
        Some(Some(true)) => return Ok(()),
        Some(Some(false)) => return Err(outside(&format!("{name} in {of_unit}"))),
        Some(None) => {}
        None => return unknown(&of_unit),
    }
    if unit
        .all("PassEnvironment")
        .iter()
        .any(|names| names.contains(name))
    {
        return unknown(&of_unit);
    }
    let manager = systemctl(
        ctx,
        &["show-environment", "--no-pager"],
        (systemd::TIMEOUT, MAX_OUTPUT),
        "systemctl show-environment",
    )?;
    let manager = utf8(manager, "systemctl show-environment")?;
    let place = "systemd's own environment";
    match in_environment(manager.lines(), name) {
        Some(Some(false)) => Err(outside(&format!("{name} in {place}"))),
        Some(_) => Ok(()),
        None => unknown(place),
    }
}

/// As [`last_assignment`], for the lines systemctl prints of an environment. `None` when a line that has the
/// name in it cannot be read.
fn in_environment<'a>(lines: impl Iterator<Item = &'a str>, name: &str) -> Option<Option<bool>> {
    let mut last = None;
    for line in lines.filter(|line| line.contains(name)) {
        for (key, value) in assignments(line)? {
            if key == name {
                last = Some(all_harmless(value));
            }
        }
    }
    Some(last)
}

/// The `NAME=value`s systemctl prints for an environment: `A=b "C=d e"` for a unit's, `C=$'d e'` for the
/// manager's. `None` when there is an escape, or a quote in any other place.
fn assignments(line: &str) -> Option<Vec<(&str, &str)>> {
    let mut found = Vec::new();
    let mut rest = line.trim_ascii();
    while !rest.is_empty() {
        let ((key, value), after) = if let Some(quoted) = rest.strip_prefix('"') {
            let (word, after) = quoted.split_once('"')?;
            (word.split_once('=')?, after)
        } else if let Some((key, quoted)) = rest.split_once("=$'").filter(|(key, _)| is_name(key)) {
            let (value, after) = quoted.split_once('\'')?;
            ((key, value), after)
        } else {
            let (word, after) = rest.split_at(rest.find(' ').unwrap_or(rest.len()));
            (word.split_once('=')?, after)
        };
        if value.contains(['"', '\'', '\\']) || !(after.is_empty() || after.starts_with(' ')) {
            return None;
        }
        found.push((key, value));
        rest = after.trim_ascii_start();
    }
    Some(found)
}

fn within(path: &str, dir: &str) -> bool {
    path.strip_prefix(dir)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// Whether a part of the path that exists is a link, or cannot be told not to be one.
fn through_link(ctx: &Ctx, path: &str) -> bool {
    let ends = path.match_indices('/').skip(1).map(|(at, _)| at);
    for end in ends.chain([path.len()]) {
        match ctx.link(&path[..end]) {
            // What readlink(2) says of anything that is not a link.
            Err(e) if e.kind() == io::ErrorKind::InvalidInput => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return false,
            _ => return true,
        }
    }
    false
}

/// An absolute path without empty or dotted parts that is not a pattern (systemd expands `*`, `?` and `[`).
fn plain_path(path: &str) -> bool {
    path.strip_prefix('/')
        .is_some_and(|rest| rest.split('/').all(|part| !matches!(part, "" | "." | "..")))
        && !path.contains(|c: char| {
            c.is_whitespace() || c.is_control() || matches!(c, '*' | '?' | '[' | '\\')
        })
}

/// The blanks systemd drops around a name and a value; another kind of space is part of them.
const BLANKS: [char; 2] = [' ', '\t'];

/// Whether the last value the file gives `name` holds only harmless options; `None` when it gives none. Only
/// a file of comments and plain `NAME=value` lines is read: systemd also joins lines at a backslash or an open
/// quote, so the number of the first line that is anything else is the error.
fn last_assignment(bytes: &[u8], name: &str) -> Result<Option<bool>, usize> {
    let mut last = None;
    for (index, line) in bytes.split(|b| *b == b'\n').enumerate() {
        let line = std::str::from_utf8(line).map_err(|_| index + 1)?;
        let line = line.strip_suffix('\r').unwrap_or(line);
        // In a comment too, a backslash at the end takes the next line with it.
        if line.contains(|c: char| c == '\\' || (c.is_control() && c != '\t')) {
            return Err(index + 1);
        }
        let line = line.trim_matches(BLANKS);
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .filter(|(key, _)| is_name(key))
            .ok_or(index + 1)?;
        let value = unquoted(value.trim_matches(BLANKS)).ok_or(index + 1)?;
        if key == name {
            last = Some(all_harmless(value));
        }
    }
    Ok(last)
}

/// The value without the quotes around the whole of it; `None` when it has quotes anywhere else.
fn unquoted(value: &str) -> Option<&str> {
    let inner = ['"', '\'']
        .iter()
        .find_map(|quote| value.strip_prefix(*quote)?.strip_suffix(*quote))
        .unwrap_or(value);
    (!inner.contains(['"', '\''])).then_some(inner)
}

#[cfg(test)]
mod tests {
    use super::super::fake::{FakeHost, server_manifest_parsed};
    use super::super::{BUDGET, Fact, collect};
    use super::*;
    use crate::facts::host::RunError;

    const FILE: &str = "/etc/default/ssh";
    const STOCK: &str = "argv[]=/usr/sbin/sshd -D $SSHD_OPTS ;";
    const SECRET: &str = "hunter2";

    fn result(host: &FakeHost) -> Result<(), String> {
        check(&Ctx::new(host, BUDGET))
    }

    fn both() -> [FakeHost; 2] {
        [FakeHost::debian13(), FakeHost::ubuntu2604()]
    }

    fn options_from(place: &str) -> Result<(), String> {
        Err(format!(
            "sshd is started with options from {place}, which this agent does not apply; move them to sshd_config"
        ))
    }

    /// The stock host with this as `/etc/default/ssh`.
    fn file(contents: &str) -> Result<(), String> {
        let [debian, ubuntu] =
            both().map(|host| result(&host.with_file(FILE, contents.as_bytes())));
        assert_eq!(debian, ubuntu, "{contents:?}");
        debian
    }

    /// The stock host with these words as `ssh.service`'s command line.
    fn command(line: &str) -> Result<(), String> {
        let [debian, ubuntu] =
            both().map(|host| result(&host.with_ssh_command(STOCK, &format!("argv[]={line} ;"))));
        assert_eq!(debian, ubuntu, "{line}");
        debian
    }

    #[test]
    fn a_stock_host_has_no_options() {
        for host in both() {
            assert_eq!(result(&host), Ok(()));
            // Two questions to systemd, and the file that the first names, once for each unit that has it.
            let mut log = host.log();
            assert_eq!(
                log.pop().unwrap(),
                "run /usr/bin/systemctl show --no-pager --all --property=Id,ExecStart,ExecCondition,ExecStartPre,ExecStartPost,ExecReload,ExecReloadPost,ExecStop,ExecStopPost -- *.service"
            );
            assert!(log[0].starts_with("run /usr/bin/systemctl show --no-pager --property=Id,LoadState,ExecStart,Environment,EnvironmentFiles,PassEnvironment,ExecCondition,ExecStartPre,ExecStartPost,ExecReload,ExecReloadPost,ExecStop,ExecStopPost -- ssh.service "));
            assert!(
                log[1..].iter().all(|e| e == "read /etc/default/ssh"),
                "{log:?}"
            );
        }
    }

    #[test]
    fn every_ssh_fact_is_unreadable_with_the_reason_and_no_value() {
        let manifest = server_manifest_parsed();
        for host in both() {
            let host = host.with_file(
                FILE,
                format!("SSHD_OPTS=-o PermitRootLogin=yes -o Banner={SECRET}\n").as_bytes(),
            );
            let facts = collect(&host, &manifest);
            let ssh: Vec<_> = facts
                .iter()
                .filter(|(k, _)| k.starts_with("sshd."))
                .collect();
            assert_eq!(ssh.len(), 20);
            for (key, fact) in ssh {
                assert_eq!(
                    *fact,
                    Fact::Unreadable(options_from("SSHD_OPTS in /etc/default/ssh").unwrap_err()),
                    "{key}"
                );
            }
        }
    }

    #[test]
    fn options_are_found_after_sshd_g_too() {
        // Ubuntu before the first connection: `sshd -T` fails and `sshd -G` answers.
        let host = FakeHost::ubuntu2604()
            .failing(
                "sshd -T",
                255,
                b"Missing privilege separation directory: /run/sshd\r\n",
            )
            .with_output(
                "sshd -G",
                Ok(super::super::fake::ubuntu_fixture("facts/sshd-T.stock")),
            );
        let read =
            |host: &FakeHost| sshd::read(&Ctx::new(host, BUDGET))["sshd.permitrootlogin"].clone();
        assert!(matches!(read(&host), super::super::Outcome::Ok(_)));
        let host = host.with_file(FILE, b"SSHD_OPTS=-oPermitRootLogin=yes\n");
        assert!(matches!(read(&host), super::super::Outcome::Unreadable(_)));
    }

    #[test]
    fn values_in_the_environment_file() {
        for harmless in [
            "",
            "# SSHD_OPTS=-o PermitRootLogin=yes\n",
            "SSHD_OPTS=\n",
            "SSHD_OPTS=\"\"\r\n",
            "  SSHD_OPTS='-4 -e'  \n",
            "SSHD_OPTS=-o PermitRootLogin=yes\nSSHD_OPTS=-6\n",
            "SSHD_OPTS=-p 2222\n",
            "SSHD_OPTS=-4 -p2222 -e\n",
            "OTHER=-o PermitRootLogin=yes\nSSHD_OPTS=-D\n",
        ] {
            assert_eq!(file(harmless), Ok(()), "{harmless:?}");
        }
        for options in [
            "-o PermitRootLogin=yes",
            "-oPermitRootLogin=yes",
            "\"-o PermitRootLogin=yes\"",
            "-f /etc/ssh/other",
            "-g 0",
            "-q",
            "-4 -d",
            "-p",
            "-p ssh",
            "-p 22x",
            "-p -q",
            "-pq",
            "-p 22 23",
            "-4p 22",
            "-P 22",
            "-De",
            "$OTHER",
            "# -4",
            "-4\u{a0}",
            // Allowed on a command line only, where systemd puts it.
            "-o AuthorizedKeysFile /etc/keys",
        ] {
            assert_eq!(
                file(&format!("SSHD_OPTS=-4\nSSHD_OPTS={options}\n")),
                options_from("SSHD_OPTS in /etc/default/ssh"),
                "{options:?}"
            );
        }
    }

    #[test]
    fn a_file_systemd_might_read_differently_is_not_guessed_at() {
        for line in [
            "SSHD_OPTS=-D\\",
            "# a comment that goes on \\",
            "OTHER=\"open",
            "SSHD_OPTS=\"",
            "SSHD_OPTS=-o 'Banner=x'",
            "export SSHD_OPTS=-q",
            "SSHD_OPTS =-q",
            "\u{a0}SSHD_OPTS=",
            "SSHD_OPTS=-4\u{b}-q",
            "OTHER=x\rSSHD_OPTS=-q",
            "SSHD_OPTS",
            "=x",
        ] {
            assert_eq!(
                file(&format!("SSHD_OPTS=\n{line}\nSSHD_OPTS=\n")),
                Err("/etc/default/ssh line 2 is not a plain NAME=value, so sshd's options are not known".into()),
                "{line:?}"
            );
        }
        let host = FakeHost::debian13().with_file(FILE, b"SSHD_OPTS=\nX=\xff\n");
        assert!(result(&host).unwrap_err().contains("line 2 is not a plain"));
    }

    #[test]
    fn an_environment_file_that_cannot_be_read() {
        for host in both() {
            assert_eq!(result(&host.without_file(FILE)), Ok(()), "it is optional");
        }
        let required = FakeHost::debian13()
            .without_file(FILE)
            .with_ssh_command("ignore_errors=yes)", "ignore_errors=no)");
        assert_eq!(
            result(&required).unwrap_err(),
            "sshd's options are not known: /etc/default/ssh does not exist"
        );
        assert_eq!(
            result(&FakeHost::debian13().denying(FILE)).unwrap_err(),
            "sshd's options are not known: permission denied reading /etc/default/ssh"
        );
        for path in [
            "/etc/default/ssh*",
            "/etc/default/ss?",
            "/etc/[a]",
            "etc/x",
            "/a /b",
            "/etc/../tmp/x",
            "/etc//x",
            "/etc/./x",
            "/",
        ] {
            let host = FakeHost::debian13()
                .with_ssh_command("Files=/etc/default/ssh", &format!("Files={path}"));
            assert_eq!(
                result(&host).unwrap_err(),
                "an EnvironmentFile of ssh.service is not one plain path, so sshd's options are not known"
            );
        }
        // An unexpected form of the property.
        let host = FakeHost::debian13().with_ssh_command(" (ignore_errors=yes)", "");
        assert!(result(&host).is_err());
        // A file of secrets is never opened, whatever the unit says.
        let host = FakeHost::debian13()
            .with_file("/etc/shadow", b"SSHD_OPTS=\n")
            .with_ssh_command("Files=/etc/default/ssh", "Files=/etc/shadow");
        assert!(result(&host).unwrap_err().contains("permission denied"));
        assert!(!host.log().contains(&"read /etc/shadow".to_owned()));
    }

    #[test]
    fn the_last_environment_file_wins() {
        let two = "EnvironmentFiles=/etc/default/ssh (ignore_errors=yes)\nEnvironmentFiles=/etc/two (ignore_errors=yes)";
        let host = |first: &str, second: &str| {
            result(
                &FakeHost::ubuntu2604()
                    .with_ssh_command("EnvironmentFiles=/etc/default/ssh (ignore_errors=yes)", two)
                    .with_file(FILE, first.as_bytes())
                    .with_file("/etc/two", second.as_bytes()),
            )
        };
        assert_eq!(host("SSHD_OPTS=-q\n", "SSHD_OPTS=\n"), Ok(()));
        assert_eq!(host("SSHD_OPTS=\n", "A=b\n"), Ok(()));
        assert_eq!(
            host("SSHD_OPTS=\n", "SSHD_OPTS=-q\n"),
            options_from("SSHD_OPTS in /etc/two")
        );
    }

    #[test]
    fn a_file_the_agents_unit_hides_is_never_taken_as_absent() {
        for path in [
            "/tmp/o",
            "/var/tmp/o",
            "/dev/shm/o",
            "/proc/1/environ",
            "/sys/o",
            "/lib/modules/o",
            "/usr/lib/modules/o",
            "/run/credentials/a/o",
        ] {
            for host in both() {
                let host =
                    host.with_ssh_command("Files=/etc/default/ssh", &format!("Files={path}"));
                let hidden = Err(format!(
                    "{path} may be hidden from this agent, so sshd's options are not known"
                ));
                assert_eq!(result(&host), hidden, "absent");
                assert_eq!(
                    result(&host.with_file(path, b"SSHD_OPTS=\n")),
                    hidden,
                    "there"
                );
            }
        }
        // What the agent does see: a home, and a name that only begins alike.
        for path in ["/root/o", "/home/a/o", "/tmpfiles/o", "/run/o"] {
            let host = || {
                FakeHost::debian13()
                    .with_ssh_command("Files=/etc/default/ssh", &format!("Files={path}"))
            };
            assert_eq!(result(&host()), Ok(()));
            assert_eq!(
                result(&host().with_file(path, b"SSHD_OPTS=-q\n")),
                options_from(&format!("SSHD_OPTS in {path}"))
            );
        }
    }

    #[test]
    fn a_link_to_a_hidden_file_is_never_taken_as_absent() {
        let hidden =
            "/etc/default/ssh may be hidden from this agent, so sshd's options are not known";
        for link in ["/etc/default/ssh", "/etc/default", "/etc"] {
            let host = FakeHost::debian13()
                .without_file(FILE)
                .with_link(link, "/tmp/x");
            assert_eq!(result(&host).unwrap_err(), hidden, "{link}");
        }
        // Not known whether it is a link.
        let host = FakeHost::debian13()
            .without_file(FILE)
            .denying("/etc/default");
        assert_eq!(result(&host).unwrap_err(), hidden);
    }

    #[test]
    fn the_hidden_places_are_those_of_the_agents_unit() {
        // A setting that hides or replaces more of the file system has to be added to HIDDEN, then here.
        let unit = include_str!("../../contrib/fleet-agent.service");
        let sandbox: Vec<&str> = unit
            .lines()
            .filter(|line| {
                [
                    "Protect",
                    "Private",
                    "Bind",
                    "Inaccessible",
                    "TemporaryFileSystem",
                    "Root",
                    "Mount",
                    "Extension",
                    "ReadOnly",
                    "ReadWrite",
                    "NoExecPaths",
                    "ExecPaths",
                    "Dynamic",
                    "LoadCredential",
                    "SetCredential",
                    "ImportCredential",
                    "ProcSubset",
                ]
                .iter()
                .any(|p| line.starts_with(p))
            })
            .collect();
        assert_eq!(
            sandbox,
            [
                "ProtectSystem=strict",
                "ProtectHome=read-only",
                "PrivateTmp=yes",
                "PrivateDevices=yes",
                "PrivateIPC=yes",
                "ProtectKernelTunables=yes",
                "ProtectKernelModules=yes",
                "ProtectKernelLogs=yes",
                "ProtectControlGroups=yes",
                "ProtectClock=yes",
                "ProtectProc=invisible",
            ]
        );
    }

    #[test]
    fn a_variable_no_file_sets_is_looked_for_in_the_environment() {
        let set = |property: &str, value: &str| {
            let [debian, ubuntu] = both().map(|host| {
                result(&host.without_file(FILE).with_ssh_command(
                    &format!("\n{property}=\n"),
                    &format!("\n{property}={value}\n"),
                ))
            });
            assert_eq!(debian, ubuntu, "{value}");
            debian
        };
        for harmless in [
            "SSHD_OPTS=",
            "A=b SSHD_OPTS=-4",
            "\"SSHD_OPTS=-4 -p 2222\" \"A=-o Banner=x\"",
            "SSHD_OPTS=-q SSHD_OPTS=-4",
            "MY_SSHD_OPTS=-q",
        ] {
            assert_eq!(set("Environment", harmless), Ok(()), "{harmless}");
        }
        for options in [
            format!("\"SSHD_OPTS=-o Banner={SECRET}\""),
            "A=b SSHD_OPTS=-q".into(),
            "SSHD_OPTS=-4 SSHD_OPTS=-q".into(),
        ] {
            assert_eq!(
                set("Environment", &options),
                options_from("SSHD_OPTS in the environment of ssh.service"),
                "{options}"
            );
        }
        let unknown = |place: &str| {
            Err(format!(
                "SSHD_OPTS in {place} cannot be read, so sshd's options are not known"
            ))
        };
        for odd in [
            "\"SSHD_OPTS=-4",
            "\"SSHD_OPTS=-o \\\"x\\\"\"",
            "SSHD_OPTS=\"\"",
            "\"SSHD_OPTS=\"-q",
            "SSHD_OPTS",
        ] {
            assert_eq!(
                set("Environment", odd),
                unknown("the environment of ssh.service"),
                "{odd}"
            );
        }
        assert_eq!(
            set("PassEnvironment", "SSHD_OPTS"),
            unknown("the environment of ssh.service")
        );
        // The unit's own value wins over one it passes on, and the file over both.
        let host = FakeHost::debian13()
            .without_file(FILE)
            .with_ssh_command("\nEnvironment=\n", "\nEnvironment=SSHD_OPTS=-4\n")
            .with_ssh_command("\nPassEnvironment=\n", "\nPassEnvironment=SSHD_OPTS\n");
        assert_eq!(result(&host), Ok(()));
        for property in ["Environment", "PassEnvironment"] {
            let host = FakeHost::debian13().with_ssh_command(
                &format!("\n{property}=\n"),
                &format!("\n{property}=SSHD_OPTS=-q\n"),
            );
            assert_eq!(result(&host), Ok(()));
        }

        let manager = |output: Result<Vec<u8>, RunError>| {
            result(
                &FakeHost::debian13()
                    .without_file(FILE)
                    .with_output("systemctl show-environment", output),
            )
        };
        for harmless in [
            "SSHD_OPTS_OLD=-q",
            "SSHD_OPTS=",
            "SSHD_OPTS=$'-4 -e'",
            "X=$'a\\nb'",
        ] {
            assert_eq!(
                manager(Ok(format!("PATH=/bin\n{harmless}\n").into())),
                Ok(()),
                "{harmless}"
            );
        }
        for options in [
            format!("SSHD_OPTS=$'-o Banner={SECRET}'"),
            "SSHD_OPTS=-q".into(),
        ] {
            assert_eq!(
                manager(Ok(format!("PATH=/bin\n{options}\n").into())),
                options_from("SSHD_OPTS in systemd's own environment")
            );
        }
        assert_eq!(
            manager(Ok(b"SSHD_OPTS=$'-4\\n'\n".to_vec())),
            unknown("systemd's own environment")
        );
        assert!(
            manager(Err(RunError::OutOfTime))
                .unwrap_err()
                .starts_with("how sshd is started is not known: ")
        );
    }

    #[test]
    fn options_on_the_command_line() {
        for harmless in [
            "/usr/sbin/sshd -D",
            "/usr/sbin/sshd -D -e -4 ${SSHD_OPTS}",
            "/usr/sbin/sshd -p 2222 $SSHD_OPTS -p2223",
            "/usr/sbin/sshd -i $SSHD_OPTS -o AuthorizedKeysFile ${CREDENTIALS_DIRECTORY}/a .ssh/b -e",
        ] {
            assert_eq!(command(harmless), Ok(()), "{harmless}");
        }
        for options in [
            "-o PermitRootLogin=yes",
            "$SSHD_OPTS -oPermitRootLogin=yes",
            "-f /etc/other",
            "-p $SSHD_OPTS",
            "-p",
            "-o",
            "-o AuthorizedKeysFile .ssh/a -o PermitRootLogin=yes",
            "-o AuthorizedKeysFile=.ssh/a",
            "-o authorizedkeysfile .ssh/a",
            "AuthorizedKeysFile",
            "$$SSHD_OPTS",
            "${SSHD_OPTS",
            "$1",
            "x$SSHD_OPTS",
            // An argument with the text that ends the command line in systemd's own output.
            "-D ; ignore_errors=no ; start_time=[n/a] } -o Banner=x",
        ] {
            assert_eq!(
                command(&format!("/usr/sbin/sshd -D {options}")),
                options_from("the command line of ssh.service"),
                "{options}"
            );
        }
        // Another variable, which the stock file does not set but the manager does.
        let host = FakeHost::debian13()
            .with_ssh_command(STOCK, "argv[]=/usr/sbin/sshd -D $MORE ;")
            .with_output("systemctl show-environment", Ok(b"MORE=-q\n".to_vec()));
        assert_eq!(
            result(&host),
            options_from("MORE in systemd's own environment")
        );
        // After the keys file, a variable is still looked up.
        let host = FakeHost::debian13()
            .with_ssh_command(
                STOCK,
                "argv[]=/usr/sbin/sshd -o AuthorizedKeysFile a $MORE ;",
            )
            .with_file(FILE, b"SSHD_OPTS=\nMORE=-q\n");
        assert_eq!(result(&host), options_from("MORE in /etc/default/ssh"));
    }

    #[test]
    fn a_service_that_does_not_simply_start_sshd() {
        let reason = Err("ssh.service does not start sshd with one plain command".to_owned());
        assert_eq!(command("/usr/bin/other -D"), reason);
        assert_eq!(command(""), reason);
        for (from, to) in [
            ("/usr/sbin/sshd", "/opt/sshd"),
            ("path=/usr/sbin/sshd", "path=/opt/sshd"),
            (
                "ExecStart=",
                "ExecStart={ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D ; ignore_errors=no ; status=0/0 }\nExecStart=",
            ),
            ("ExecStart=", "ExecStartOld="),
            (" ; ignore_errors=no", ""),
        ] {
            assert_eq!(
                result(&FakeHost::debian13().with_ssh_command(from, to)),
                reason,
                "{to}"
            );
        }
    }

    #[test]
    fn the_unit_for_one_connection_counts_too() {
        let host = FakeHost::ubuntu2604()
            .with_ssh_command("argv[]=/usr/sbin/sshd -i ", "argv[]=/usr/sbin/sshd -i -q ");
        assert_eq!(
            result(&host),
            options_from("the command line of sshd@.service")
        );
    }

    fn another(id: &str) -> Result<(), String> {
        Err(format!("another unit starts sshd: {id}"))
    }

    #[test]
    fn an_sshd_that_another_unit_starts() {
        for command in [
            // Whatever its options, and also none that matters: its configuration may be another.
            "/usr/sbin/sshd -D",
            "/usr/sbin/sshd -D -o Banner=hunter2 -f /etc/ssh/other",
            "/opt/openssh/sbin/sshd -D",
            "/opt/sshd/sshd -D",
            "/bin/sh -c exec /usr/sbin/sshd -D -o Banner=hunter2",
            "/bin/sh -c mkdir -p /run/sshd; /usr/sbin/sshd -D",
            "/bin/sh -c PORT=2222;/usr/sbin/sshd -D",
            "/usr/bin/env -i /usr/local/sbin/sshd",
            "/usr/sbin/ip netns exec blue /usr/sbin/sshd -D",
            "/bin/sh -c '/usr/sbin/sshd' -D",
            "/bin/sh -c first\n\n/usr/sbin/sshd -D",
            "/bin/sh -c first\n\nExecStart=\n/usr/sbin/sshd -D\n\nlast",
            // Lines that look like another unit's.
            "/bin/sh -c x\nId=ssh.service\n/usr/sbin/sshd -D",
            "/bin/sh -c x\n\nId=ssh.service\nExecStart=\n/usr/sbin/sshd -D",
            // The text that ends a command, in the middle of one.
            "/bin/sh -c x ; status=a b }\n/usr/sbin/sshd -D",
            "/usr/bin/socat TCP-LISTEN:2222,fork EXEC:/usr/sbin/sshd -i",
            "/bin/sh -c /usr/sbin/sshd>/dev/null",
            "/bin/sh -c /usr/sbin/sshd</dev/null",
            "/bin/sh -c $(/usr/sbin/sshd -D)",
            "/bin/sh -c {/usr/sbin/sshd,-D}",
            // What a unit starts itself is a program wherever it is, and one in a bin directory too.
            "/var/opt/openssh/sbin/sshd -D",
            "/etc/ssh/sshd -D",
            "/run/sshd/sshd -D",
            "/bin/sh -c /var/opt/openssh/sbin/sshd",
            // With more than -t it may serve.
            "/usr/sbin/sshd -t -D",
            "/usr/sbin/sshd",
            // Only named, which the agent cannot tell from started.
            "/usr/bin/podman run -v /srv/ssh:/config/sshd image",
        ] {
            for host in both() {
                let host = host.with_service("tunnel.service", command);
                assert_eq!(result(&host), another("tunnel.service"), "{command}");
            }
        }
        for command in [
            "/usr/bin/ssh-keygen -A",
            "/usr/sbin/sshd -t",
            // Not judged: see "What is not seen".
            "/usr/bin/env ${SSHD} -D",
            "/bin/sh -c exec $(command -v sshd) -D",
            "/bin/sh -c /etc/ssh/sshd",
            "/usr/bin/tool /etc/pam.d/sshd /etc/fail2ban/filter.d/sshd /var/lib/sshd",
            "/usr/bin/mkdir -p /run/sshd",
            "/usr/bin/logger -t sshd sshd",
            "/usr/sbin/sshd-keygen",
            "/usr/sbin/mysshd",
            "/usr/lib/openssh/sshd-session",
            "/usr/bin/tool etc/sshd",
        ] {
            for host in both() {
                let host = host.with_service("other.service", command);
                assert_eq!(result(&host), Ok(()), "{command}");
            }
        }
        // The first by name, whatever the order of the answer; an instance's own name is left out.
        for host in both() {
            let host = host
                .with_service("b.service", "/usr/sbin/sshd -D")
                .with_service("a@192.0.2.7.service", "/usr/sbin/sshd -i")
                .with_service("c.service", "/usr/sbin/sshd -D");
            assert_eq!(result(&host), another("a@.service"));
        }
    }

    #[test]
    fn an_sshd_in_any_command_of_any_loaded_service() {
        for host in [FakeHost::debian13, FakeHost::ubuntu2604] {
            for command in COMMANDS {
                let post = host().with_command("tunnel.service", command, "/usr/sbin/sshd -p 2222");
                assert_eq!(result(&post), another("tunnel.service"), "{command}");
            }
            // Waiting for a timer or a socket, or stopped.
            let idle = host().with_idle_service("tunnel.service", "/usr/sbin/sshd -D");
            assert_eq!(result(&idle), another("tunnel.service"));
        }
    }

    #[test]
    fn a_second_sshd_in_a_packaged_unit() {
        for command in &COMMANDS[1..] {
            for host in both() {
                let host = host.with_ssh_command(
                    "Id=ssh.service\n",
                    &format!("Id=ssh.service\n{command}={{ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -p 2222 ; ignore_errors=no ; status=0/0 }}\n"),
                );
                assert_eq!(
                    result(&host).unwrap_err(),
                    "ssh.service does not start sshd with one plain command",
                    "{command}"
                );
            }
        }
    }

    #[test]
    fn a_packaged_name_alone_is_not_enough() {
        for host in [FakeHost::debian13, FakeHost::ubuntu2604] {
            for (id, command) in [
                ("ssh.service", "/usr/sbin/sshd -D -o Banner=x"),
                ("ssh@x.service", "/bin/sh -c x\n/usr/sbin/sshd -D"),
                ("sshd@x.service", "/bin/sh -c x\n/usr/sbin/sshd -D"),
            ] {
                let host = host().with_service(id, command);
                assert_eq!(result(&host), another(&template(id)), "{id}");
            }
        }
    }

    #[test]
    fn as_many_services_as_a_large_host_has_and_not_more() {
        let services = |count: usize, command: &str| {
            let mut host = FakeHost::ubuntu2604();
            for n in 0..count {
                host = host.with_idle_service(&format!("s{n}.service"), command);
            }
            result(&host)
        };
        let long = format!("/usr/bin/podman run {}", "x".repeat(1000));
        assert_eq!(services(3000, &long), Ok(()));
        assert!(
            services(4500, &long)
                .unwrap_err()
                .starts_with("how sshd is started is not known: systemctl show")
        );
    }

    #[test]
    fn services_that_take_long() {
        let after = |seconds| {
            result(&FakeHost::debian13().with_slow_services(Duration::from_secs(seconds)))
        };
        assert_eq!(after(19), Ok(()));
        assert_eq!(
            after(21).unwrap_err(),
            "how sshd is started is not known: systemctl show did not finish within 20 seconds"
        );
    }

    #[test]
    fn another_sshd_makes_every_ssh_fact_unreadable() {
        let manifest = server_manifest_parsed();
        for host in both() {
            let host =
                host.with_service("tunnel.service", "/usr/sbin/sshd -D -o PermitRootLogin=yes");
            let facts = collect(&host, &manifest);
            let ssh = facts.iter().filter(|(key, _)| key.starts_with("sshd."));
            let reasons: Vec<_> = ssh.map(|(_, fact)| fact.clone()).collect();
            assert_eq!(
                reasons,
                vec![Fact::Unreadable("another unit starts sshd: tunnel.service".into()); 20]
            );
        }
    }

    #[test]
    fn an_sshd_for_one_connection_is_its_templates() {
        type Stock = fn() -> FakeHost;
        let hosts: [(Stock, &str); 2] = [
            (FakeHost::debian13, ""),
            (
                FakeHost::ubuntu2604,
                " -o AuthorizedKeysFile ${CREDENTIALS_DIRECTORY}/ssh.ephemeral-authorized_keys-all .ssh/authorized_keys",
            ),
        ];
        for (host, options) in hosts {
            let stock = format!("/usr/sbin/sshd -i $SSHD_OPTS{options}");
            let host = || {
                host()
                    .with_service("sshd@0-192.0.2.1:22-192.0.2.7:50000.service", &stock)
                    .with_service("sshd@1-4711-0.service", &stock)
            };
            assert_eq!(result(&host()), Ok(()));
            // Another template with the same command, and an instance with a command of its own.
            for (id, command) in [
                ("tunnel@1.service", stock.clone()),
                ("sshd@2.service", format!("{stock} -o Banner=x")),
                ("sshd@2.service", "/opt/sshd -i $SSHD_OPTS".to_owned()),
                ("ssh@2.service", stock.clone()),
            ] {
                let host = host().with_service(id, &command);
                assert_eq!(result(&host), another(&template(id)), "{id} {command}");
            }
        }
    }

    #[test]
    fn a_masked_ssh_service_beside_another_sshd() {
        for host in both() {
            let host = host
                .with_ssh_command(
                    "Id=ssh.service\nLoadState=loaded",
                    "Id=ssh.service\nLoadState=masked",
                )
                .with_service("tunnel.service", "/usr/sbin/sshd -D");
            assert_eq!(result(&host), another("tunnel.service"));
        }
    }

    #[test]
    fn services_that_cannot_be_read() {
        let services =
            |output| result(&FakeHost::debian13().with_output("systemctl show *.service", output));
        const COMMAND: &str = "ExecStart={ path=/a ; argv[]=/a ; ignore_errors=no ; status=0/0 }";
        for output in [
            String::new(),
            format!("{COMMAND}\n"),
            format!("Id=a.service\n{COMMAND}\n\n{COMMAND}\n"),
            format!("Id=a.service\nId=b.service\n{COMMAND}\n"),
            // A command that does not end, and what is left of one that seemed to.
            "Id=a.service\nExecStart={ path=/a ; argv[]=/a\n\nId=b.service\n".into(),
            format!("Id=a.service\n{COMMAND}\n/usr/sbin/sshd -D\n"),
            format!("Id=a.service\n{COMMAND}\nPORT=1 /usr/sbin/sshd -D\n"),
        ] {
            assert_eq!(
                services(Ok(output.clone().into())),
                Err("how sshd is started is not known: systemctl show did not describe the services".into()),
                "{output:?}"
            );
        }
        assert!(
            services(Err(RunError::OutOfTime))
                .unwrap_err()
                .starts_with("how sshd is started is not known: ")
        );
        // A command in another form than systemd's, with an sshd in it.
        assert_eq!(
            services(Ok(
                b"ExecStart={ path=/usr/sbin/sshd ; status=0/0 }\nId=a.service\n".to_vec()
            )),
            another("a.service")
        );
        // Bytes that are no text, in a command that has nothing to do with sshd.
        assert_eq!(
            services(Ok(
                b"ExecStart={ path=/a ; argv[]=/a \xff ; ignore_errors=no ; status=0/0 }\nId=a.service\n".to_vec()
            )),
            Ok(())
        );
    }

    fn without_load_state(show: Vec<u8>) -> Vec<u8> {
        let show = String::from_utf8(show).unwrap();
        let lines = show.lines().filter(|line| !line.starts_with("LoadState="));
        lines
            .map(|line| format!("{line}\n"))
            .collect::<String>()
            .into()
    }

    /// A host with these states of `ssh.service`, `sshd.service` and the two templates.
    fn states(states: [&str; 4]) -> Result<(), String> {
        let mut show = String::new();
        for (unit, state) in UNITS.iter().zip(states) {
            show.push_str(&format!("Id={unit}\nLoadState={state}\n"));
            if state == "loaded" {
                show.push_str("ExecStart={ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D ; ignore_errors=no ; status=0/0 }\n");
            }
            show.push('\n');
        }
        let show = show.into_bytes();
        result(
            &FakeHost::debian13()
                .with_output("systemctl show", Ok(show.clone()))
                .with_output("systemctl show *.service", Ok(without_load_state(show))),
        )
    }

    #[test]
    fn units_that_are_not_loaded() {
        const GONE: &str = "not-found";
        assert_eq!(states(["loaded", GONE, GONE, GONE]), Ok(()));
        assert_eq!(states([GONE, "loaded", GONE, "loaded"]), Ok(()));
        // Masked, with the alias that then cannot be loaded, as Debian has it.
        assert_eq!(states(["masked", "error", GONE, "loaded"]), Ok(()));
        // The packaged template does not say how the sshd that listens is started.
        for [one, other] in [[GONE, GONE], [GONE, "loaded"], ["loaded", "loaded"]] {
            assert_eq!(
                states([GONE, GONE, one, other]).unwrap_err(),
                "no ssh.service on this host, so how sshd is started is not known"
            );
        }
        for (broken, unit) in [
            (["bad-setting", GONE, GONE, "loaded"], "ssh.service"),
            ([GONE, "bad-setting", GONE, "loaded"], "sshd.service"),
            (["loaded", "error", GONE, "loaded"], "sshd.service"),
            (["loaded", "loaded", GONE, "error"], "sshd@.service"),
            (["masked", "error", GONE, "error"], "sshd@.service"),
        ] {
            assert_eq!(
                states(broken).unwrap_err(),
                format!("systemd cannot load {unit}, so how sshd is started is not known")
            );
        }
    }

    #[test]
    fn an_answer_that_is_not_about_the_ssh_units_is_an_error() {
        for (from, to) in [
            ("Id=ssh.service\n", "\n\n"),
            ("LoadState=loaded\n", ""),
            ("Id=", "Name="),
        ] {
            assert_eq!(
                result(&FakeHost::debian13().with_ssh_command(from, to)).unwrap_err(),
                "how sshd is started is not known: systemctl show did not describe the SSH units",
                "{from:?}"
            );
        }
        for output in [
            Ok(b"\xff".to_vec()),
            Err(RunError::OutOfTime),
            Ok(Vec::new()),
            // Fewer units than were asked about.
            Ok(b"Id=ssh.service\nLoadState=masked\n".to_vec()),
        ] {
            let host = FakeHost::debian13().with_output("systemctl show", output);
            assert!(
                result(&host)
                    .unwrap_err()
                    .starts_with("how sshd is started is not known: ")
            );
        }
    }
}
