//! The `restart_service` task (P3-A06, FR-3.3, AC-3.9, DEC-15, #36): `systemctl restart` of one
//! service unit this VM's owner allowed, then a check that it is active.
//!
//! **Checks, with nothing run** ([`TaskImpl::prepare`]), in this order, each a `refused` result:
//!
//! 1. `invalid_params`: the parameters are exactly `{"service": <string>}` and the string is a full
//!    service unit name as the catalog's pattern allows (letters, digits, `_ . @ -`, starting with a
//!    letter or digit, ending in `.service`, at most 256 characters), so it can never be an option, a
//!    path, or shell syntax ([`ValidatedArg::service_unit`]). A template instance
//!    (`postgresql@17-main.service`) is a full name and is allowed when listed exactly.
//! 2. `protected_service`: the name is protected (DEC-15, [`protected`]: the agent's own units, SSH,
//!    systemd's units, networking, D-Bus, and their template instances), **or** it names the same
//!    unit as a protected name through symbolic links in the systemd unit directories ([`UNIT_DIRS`]):
//!    the name leads to a protected unit (`messagebus.service` pointing at `dbus.service`), or a
//!    protected name leads to it (`ssh.service` pointing at `remote-shell.service`), in any number of
//!    links across any of the directories ([`aliased_protected`]). There is no override (owner, 2026-11-08);
//!    listing such a name locally does not help. The alias check reads the file system only.
//! 3. `not_allowed_locally` (AC-3.9): the type is enabled and the exact name is in the local
//!    `[tasks] allowed_services` ([`TaskSettings::allows_restart_of`]). The server checks its own
//!    allowlist before it creates the task; the agent checks this one whatever the server says.
//!
//! The poller checks first that the type is in the catalog and enabled here (`not_enabled_locally`).
//!
//! **Run.** `/usr/bin/systemctl restart -- <unit>` under the catalog's `service_manager` privilege: a
//! child of the agent inside its sandbox, talking to systemd over its private socket
//! (`docs/operations/agent-task-privileges.md`). `systemctl restart` waits for the restart job, so
//! once it exits the unit has been started again or has failed to. After [`SETTLE`] (so a unit that
//! exits at once is caught), `systemctl is-active -- <unit>` is asked every [`RECHECK`] until it says
//! `active` or [`ACTIVE_WAIT`] passes (a unit may still be `activating`). If it never does,
//! `systemctl status` of the unit is added to the output for the operator.
//!
//! **Result.** `succeeded` when the restart exited 0 and the unit is active; `failed` with
//! `nonzero_exit` and the exit status of `systemctl restart` when it failed, or of the last
//! `systemctl is-active` (3: not active) when the unit did not come up. `details.unit_active` says
//! whether the unit was active at the end. The output is what systemctl printed.
//!
//! The catalog makes the type **not interruptible**: a cancel never stops it, the deadline (300 s)
//! does, and when the agent stops it gets [`super::executor::spawn::SHUTDOWN_WAIT`] to finish its
//! current program, and waits no longer between programs.

use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{Map, Value};

use super::catalog::Privilege;
use super::executor::spawn::ValidatedArg;
use super::executor::{Exit, Finish, Job, Program, Run, Stop, TaskImpl, parse};
use super::ledger::Outcome;
use super::settings::{TaskSettings, protected};

/// The catalog type id.
pub const TYPE_ID: &str = "restart_service";

/// The service manager. One absolute path, fixed in the agent (`/bin` is `/usr/bin` on merged-`/usr`
/// systems, which Debian 12 and later and most current distributions are).
pub const SYSTEMCTL: &str = "/usr/bin/systemctl";

/// systemd's system unit search path (`systemd.unit(5)`), where an alias is a symbolic link.
pub const UNIT_DIRS: &[&str] = &[
    "/etc/systemd/system.control",
    "/run/systemd/system.control",
    "/run/systemd/transient",
    "/run/systemd/generator.early",
    "/etc/systemd/system",
    "/etc/systemd/system.attached",
    "/run/systemd/system",
    "/run/systemd/system.attached",
    "/run/systemd/generator",
    "/usr/local/lib/systemd/system",
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
    "/run/systemd/generator.late",
];

/// How long after the restart the unit's state is first asked.
pub const SETTLE: Duration = Duration::from_secs(2);

/// How long the unit has, after [`SETTLE`], to become active.
pub const ACTIVE_WAIT: Duration = Duration::from_secs(15);

/// How often `systemctl is-active` is asked while the unit is not active yet.
pub const RECHECK: Duration = Duration::from_secs(1);

/// At most this many links of an alias chain are followed: the kernel's own limit (`path_resolution(7)`),
/// so nothing can open a unit through a longer chain. Real aliases have one or two.
const MAX_LINKS: usize = 40;

/// Where a chain that goes on after [`MAX_LINKS`], or in a circle, is taken to lead. Not a unit name; every
/// name that shares such a chain is refused.
const UNRESOLVED: &str = "(unresolved)";

/// The task type.
pub struct RestartService {
    systemctl: &'static str,
    unit_dirs: Vec<PathBuf>,
    settle: Duration,
    active_wait: Duration,
    recheck: Duration,
}

impl RestartService {
    /// The real service manager and unit directories.
    pub fn production() -> Self {
        Self {
            systemctl: SYSTEMCTL,
            unit_dirs: UNIT_DIRS.iter().map(PathBuf::from).collect(),
            settle: SETTLE,
            active_wait: ACTIVE_WAIT,
            recheck: RECHECK,
        }
    }
}

/// The catalog's parameters.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Params {
    service: String,
}

impl TaskImpl for RestartService {
    fn type_id(&self) -> &'static str {
        TYPE_ID
    }

    fn prepare(
        &self,
        parameters: &Value,
        settings: &TaskSettings,
    ) -> Result<Box<dyn Job>, &'static str> {
        let Params { service } = parse(parameters)?;
        let unit = ValidatedArg::service_unit(&service).ok_or("invalid_params")?;
        if protected(unit.as_str()).is_some()
            || aliased_protected(unit.as_str(), &self.unit_dirs).is_some()
        {
            return Err("protected_service");
        }
        if !settings.allows_restart_of(unit.as_str()) {
            return Err("not_allowed_locally");
        }
        Ok(Box::new(RestartJob {
            unit,
            systemctl: self.systemctl,
            settle: self.settle,
            active_wait: self.active_wait,
            recheck: self.recheck,
        }))
    }
}

/// Why `unit` shares a unit with a protected name, if it does, reading symbolic links in `dirs` only.
///
/// systemd resolves an alias by name, whichever directory each link is in, so this follows links by name
/// too, from every directory and in both directions: a protected name on either end makes the unit
/// protected (`ssh.service -> remote-shell.service` makes `remote-shell.service` the SSH server; review
/// of #169). A template instance also has its template's names. When in doubt it refuses: if two
/// directories disagree about a name, both links count; a chain without an end counts as protected; and
/// if any link cannot be read, every unit does, since that link could be the one that matters.
pub fn aliased_protected(unit: &str, dirs: &[PathBuf]) -> Option<&'static str> {
    let links = match alias_links(dirs) {
        Ok(links) => links,
        Err(e) => {
            tracing::warn!(
                error = %e,
                "restart refused: the systemd unit directories could not be read, so the agent cannot tell whether the unit is a protected one"
            );
            return Some("its aliases could not be read");
        }
    };
    let mut names = BTreeSet::from([unit.to_owned()]);
    let mut queue = vec![unit.to_owned()];
    while let Some(name) = queue.pop() {
        if name == UNRESOLVED {
            return Some("its links do not lead to a unit");
        }
        if let Some(why) = protected(&name) {
            return Some(why);
        }
        let template = name
            .split_once('@')
            .map(|(base, _)| format!("{base}@.service"));
        let linked = links.iter().filter_map(|(from, to)| {
            if *from == name {
                Some(to.clone())
            } else if *to == name {
                Some(from.clone())
            } else {
                None
            }
        });
        for other in template.into_iter().chain(linked) {
            if names.insert(other.clone()) {
                queue.push(other);
            }
        }
    }
    None
}

/// Every step of every service alias in `dirs`: a link's name and the next unit name it leads to. Names on
/// the way that are not service names (`/opt/current`) are passed over, and a masked unit (a link to
/// `/dev/null`) is not an alias. Only a directory that does not exist is skipped.
fn alias_links(dirs: &[PathBuf]) -> io::Result<Vec<(String, String)>> {
    let in_dir =
        |dir: &Path, e: io::Error| io::Error::new(e.kind(), format!("{}: {e}", dir.display()));
    let mut links = Vec::new();
    for dir in dirs {
        let entries = match std::fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(in_dir(dir, e)),
        };
        for entry in entries {
            let entry = entry.map_err(|e| in_dir(dir, e))?;
            let mut from = entry.file_name().to_string_lossy().into_owned();
            if !from.ends_with(".service") {
                continue;
            }
            for to in chain(&entry.path()).map_err(|e| in_dir(dir, e))? {
                if to.ends_with(".service") || to == UNRESOLVED {
                    links.push((from, to.clone()));
                    from = to;
                }
            }
        }
    }
    Ok(links)
}

/// The names the symbolic links from `path` lead to, in order; none if it is not a link. The last is
/// [`UNRESOLVED`] if the chain has no end.
fn chain(path: &Path) -> io::Result<Vec<String>> {
    let mut names = Vec::new();
    let mut path = path.to_owned();
    loop {
        let target = match std::fs::read_link(&path) {
            Ok(target) => target,
            // Not a link (EINVAL), or nothing there: the end of the chain.
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::InvalidInput
                        | io::ErrorKind::NotFound
                        | io::ErrorKind::NotADirectory
                ) =>
            {
                return Ok(names);
            }
            Err(e) => return Err(e),
        };
        if names.len() == MAX_LINKS {
            names.push(UNRESOLVED.to_owned());
            return Ok(names);
        }
        // `/` and `..` have no file name; they are directories, which end the chain at the next step.
        let name = target.file_name().unwrap_or_default();
        names.push(name.to_string_lossy().into_owned());
        path = match path.parent() {
            Some(parent) if target.is_relative() => parent.join(&target),
            _ => target,
        };
    }
}

struct RestartJob {
    unit: ValidatedArg,
    systemctl: &'static str,
    settle: Duration,
    active_wait: Duration,
    recheck: Duration,
}

impl RestartJob {
    fn systemctl(&self, args: &'static [&'static str]) -> Program {
        Program {
            path: self.systemctl,
            args,
            operand: Some(self.unit.clone()),
            privilege: Privilege::ServiceManager,
            unit_setenv: &[],
        }
    }

    /// Waits `wait`, or less if the agent is stopping; `Err` at the deadline.
    fn pause(run: &Run<'_>, wait: Duration) -> Result<(), Stop> {
        let until = Instant::now() + wait;
        while Instant::now() < until && !run.stopping() {
            if let Some(stop) = run.stopped() {
                return Err(stop);
            }
            thread::sleep(Duration::from_millis(50).min(until - Instant::now()));
        }
        Ok(())
    }
}

fn finish(outcome: Outcome, exit: Exit, active: bool) -> Finish {
    let mut details = Map::new();
    details.insert("unit_active".into(), Value::Bool(active));
    Finish {
        outcome,
        reason: (outcome != Outcome::Succeeded).then_some("nonzero_exit"),
        exit_status: exit.code,
        details,
    }
}

impl Job for RestartJob {
    fn run(&self, run: &mut Run<'_>) -> Result<Finish, Stop> {
        let restarted = run.program(&self.systemctl(&["restart"]))?;
        if !restarted.success() {
            run.note(&format!(
                "systemctl restart {} failed; its state now:",
                self.unit.as_str()
            ));
            let state = run.program(&self.systemctl(&["is-active"]))?;
            return Ok(finish(Outcome::Failed, restarted, state.success()));
        }
        Self::pause(run, self.settle)?;
        let until = Instant::now() + self.active_wait;
        let mut state = run.program(&self.systemctl(&["is-active"]))?;
        while !state.success() && Instant::now() < until && !run.stopping() {
            Self::pause(run, self.recheck)?;
            state = run.program(&self.systemctl(&["is-active"]))?;
        }
        if state.success() {
            run.note(&format!(
                "{} was restarted and is active",
                self.unit.as_str()
            ));
            return Ok(finish(Outcome::Succeeded, restarted, true));
        }
        run.note(&format!(
            "{} was restarted but is not active; its status:",
            self.unit.as_str()
        ));
        if !run.stopping() {
            run.program(&self.systemctl(&["status", "--no-pager", "--full", "--lines=20"]))?;
        }
        Ok(finish(Outcome::Failed, state, false))
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};

    use serde_json::json;

    use super::*;
    use crate::tasks::executor::tests::{TestControl, delivered, leak, wait_for_file};
    use crate::tasks::executor::{Execution, Executor, Registry};
    use crate::test_support::TempDir;

    fn settings(text: &str) -> TaskSettings {
        let table: toml::Table = toml::from_str(text).unwrap();
        TaskSettings::from_value(table.get("tasks"))
    }

    fn allowing(services: &[&str]) -> TaskSettings {
        let list: Vec<String> = services.iter().map(|s| format!("\"{s}\"")).collect();
        settings(&format!(
            "[tasks]\nenabled = [\"restart_service\"]\nallowed_services = [{}]\n",
            list.join(", ")
        ))
    }

    /// A stand-in for systemctl (test code may run a shell): logs every call to `calls`, exits
    /// `restart_exit` for restart, and answers is-active from the `active` file, or, after
    /// [`FakeSystemctl::become_active_after`], by how often it was asked. After
    /// [`FakeSystemctl::hold_restart_until_asked`], restart first waits for the `asked` file.
    struct FakeSystemctl {
        dir: TempDir,
    }

    impl FakeSystemctl {
        fn new(restart_exit: i32) -> Self {
            let dir = TempDir::new();
            let log = dir.path("calls");
            let active = dir.path("active");
            let hold = dir.path("hold");
            let activating = dir.path("activating");
            let wait = wait_for_file(&dir.path("asked"));
            let script = dir.path("systemctl");
            std::fs::write(
                &script,
                format!(
                    "#!/bin/sh\necho \"$*\" >> '{log}'\ncase \"$1\" in\n  restart) if [ -f '{hold}' ]; then {wait}; fi; echo restarting; exit {restart_exit} ;;\n  is-active) if [ -s '{activating}' ]; then sed -i 1d '{activating}'; echo activating; exit 3; fi; if [ -f '{active}' ]; then echo active; exit 0; fi; echo activating; exit 3 ;;\n  status) echo '  Active: failed'; exit 3 ;;\nesac\nexit 1\n",
                    log = log.display(),
                    active = active.display(),
                    hold = hold.display(),
                    activating = activating.display(),
                ),
            )
            .unwrap();
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
            Self { dir }
        }

        fn set_active(&self, active: bool) {
            let path = self.dir.path("active");
            if active {
                std::fs::write(path, "").unwrap();
            } else {
                let _ = std::fs::remove_file(path);
            }
        }

        /// Makes is-active answer `activating` the first `asks` times and `active` from then on. The
        /// answer depends only on how often it was asked, never on how fast this machine is.
        fn become_active_after(&self, asks: usize) {
            std::fs::write(self.dir.path("activating"), "activating\n".repeat(asks)).unwrap();
            self.set_active(true);
        }

        /// Makes restart wait until the agent has asked about a cancel at least once, and returns the
        /// file the control must create when it is asked ([`TestControl::mark_asked`]).
        fn hold_restart_until_asked(&self) -> PathBuf {
            std::fs::write(self.dir.path("hold"), "").unwrap();
            self.dir.path("asked")
        }

        fn calls(&self) -> Vec<String> {
            std::fs::read_to_string(self.dir.path("calls"))
                .unwrap_or_default()
                .lines()
                .map(str::to_owned)
                .collect()
        }

        fn task(&self, unit_dirs: Vec<PathBuf>) -> RestartService {
            RestartService {
                systemctl: leak(self.dir.path("systemctl").display().to_string()),
                unit_dirs,
                settle: Duration::ZERO,
                active_wait: Duration::from_millis(300),
                recheck: Duration::from_millis(50),
            }
        }
    }

    fn registry(task: RestartService, settings: TaskSettings) -> Registry {
        Registry::new(
            vec![Box::new(task)],
            settings,
            // Never asked: a service_manager program runs as a child, not in a transient unit.
            Box::new(crate::tasks::executor::unit::Systemd),
            std::sync::Arc::new(crate::tasks::fleet_profile::Fixed(None)),
        )
    }

    fn restart(service: &str) -> crate::tasks::executor::Delivered {
        delivered(TYPE_ID, json!({ "service": service }), 300)
    }

    fn run(registry: &Registry, service: &str) -> Execution {
        let task = restart(service);
        registry.check(&task).expect("passes its checks");
        registry.run(&task, &TestControl::default()).unwrap()
    }

    #[test]
    fn an_allowed_service_is_restarted_and_reported_active() {
        let systemctl = FakeSystemctl::new(0);
        systemctl.set_active(true);
        let registry = registry(systemctl.task(vec![]), allowing(&["nginx.service"]));
        let ran = run(&registry, "nginx.service");
        assert_eq!((ran.outcome, ran.reason), (Outcome::Succeeded, None));
        assert_eq!(ran.exit_status, Some(0));
        assert_eq!(Value::Object(ran.details), json!({"unit_active": true}));
        assert_eq!(
            systemctl.calls(),
            ["restart -- nginx.service", "is-active -- nginx.service"]
        );
        assert!(ran.output.contains("restarting\n"), "{}", ran.output);
        assert!(
            ran.output
                .contains("nginx.service was restarted and is active"),
            "{}",
            ran.output
        );
    }

    #[test]
    fn a_listed_template_instance_is_restarted_by_its_full_name() {
        let systemctl = FakeSystemctl::new(0);
        systemctl.set_active(true);
        let registry = registry(
            systemctl.task(vec![]),
            allowing(&["postgresql@17-main.service"]),
        );
        let ran = run(&registry, "postgresql@17-main.service");
        assert_eq!(ran.outcome, Outcome::Succeeded, "{}", ran.output);
        assert_eq!(
            systemctl.calls()[0],
            "restart -- postgresql@17-main.service"
        );
        // Another instance of the same template is not listed.
        assert_eq!(
            registry.check(&restart("postgresql@16-main.service")),
            Err("not_allowed_locally")
        );
    }

    #[test]
    fn a_failed_restart_is_nonzero_exit_with_the_units_state() {
        let systemctl = FakeSystemctl::new(5);
        let registry = registry(systemctl.task(vec![]), allowing(&["nginx.service"]));
        let ran = run(&registry, "nginx.service");
        assert_eq!(
            (ran.outcome, ran.reason, ran.exit_status),
            (Outcome::Failed, Some("nonzero_exit"), Some(5))
        );
        assert_eq!(ran.details["unit_active"], false);
        assert_eq!(
            systemctl.calls(),
            ["restart -- nginx.service", "is-active -- nginx.service"]
        );
    }

    #[test]
    fn a_unit_that_does_not_come_up_fails_with_its_status() {
        let systemctl = FakeSystemctl::new(0);
        let registry = registry(systemctl.task(vec![]), allowing(&["nginx.service"]));
        let ran = run(&registry, "nginx.service");
        assert_eq!(
            (ran.outcome, ran.reason, ran.exit_status),
            (Outcome::Failed, Some("nonzero_exit"), Some(3))
        );
        assert_eq!(ran.details["unit_active"], false);
        let calls = systemctl.calls();
        assert_eq!(calls.first().unwrap(), "restart -- nginx.service");
        // How often it was asked in `active_wait` depends on the machine's speed: a slow first answer
        // can use up the whole wait. `a_unit_that_becomes_active_while_activating_succeeds` pins that it
        // is asked again.
        let asks = &calls[1..calls.len() - 1];
        assert!(!asks.is_empty());
        assert!(
            asks.iter().all(|c| c == "is-active -- nginx.service"),
            "{calls:?}"
        );
        assert_eq!(
            calls.last().unwrap(),
            "status --no-pager --full --lines=20 -- nginx.service"
        );
        assert!(ran.output.contains("is not active"), "{}", ran.output);
        assert!(ran.output.contains("Active: failed"), "{}", ran.output);
    }

    /// Stops the agent once systemctl has been called more than `most` times, so a test whose agent
    /// never settles fails at once instead of waiting out `active_wait`. It counts calls, not time.
    struct StopAfter<'a> {
        systemctl: &'a FakeSystemctl,
        most: usize,
        shutdown: crate::shutdown::Shutdown,
    }

    impl crate::tasks::executor::Control for StopAfter<'_> {
        fn shutdown(&self) -> &crate::shutdown::Shutdown {
            &self.shutdown
        }

        fn cancel_requested(&self) -> bool {
            if self.systemctl.calls().len() > self.most {
                self.shutdown.request();
            }
            false
        }
    }

    #[test]
    fn a_unit_that_becomes_active_while_activating_succeeds() {
        // The fake counts the asks, so no timer races them (#466). The wait is far longer than three
        // asks take, and an agent that asks on and on is stopped after 10 calls (this needs 4).
        let systemctl = FakeSystemctl::new(0);
        systemctl.become_active_after(2);
        let task = RestartService {
            active_wait: Duration::from_secs(30),
            recheck: Duration::from_millis(1),
            ..systemctl.task(vec![])
        };
        let registry = registry(task, allowing(&["nginx.service"]));
        let control = StopAfter {
            systemctl: &systemctl,
            most: 10,
            shutdown: crate::shutdown::Shutdown::default(),
        };
        let ran = registry.run(&restart("nginx.service"), &control).unwrap();
        assert_eq!(ran.outcome, Outcome::Succeeded, "{}", ran.output);
        assert_eq!(ran.details["unit_active"], true);
        assert_eq!(
            systemctl.calls(),
            [
                "restart -- nginx.service",
                "is-active -- nginx.service",
                "is-active -- nginx.service",
                "is-active -- nginx.service",
            ]
        );
        assert_eq!(
            ran.output.matches("activating\n").count(),
            2,
            "{}",
            ran.output
        );
    }

    #[test]
    fn a_cancel_does_not_stop_a_restart() {
        // Not interruptible (catalog, DEC-14): the cancel is passed on as progress and ignored.
        let systemctl = FakeSystemctl::new(0);
        systemctl.set_active(true);
        let registry = registry(systemctl.task(vec![]), allowing(&["nginx.service"]));
        // The fake restart exits only after the cancel has been asked about while it runs, so the
        // count cannot be zero just because systemctl exited before the agent's first check.
        let control = TestControl {
            mark_asked: Some(systemctl.hold_restart_until_asked()),
            ..TestControl::default()
        };
        control.cancel.set(true);
        let ran = registry.run(&restart("nginx.service"), &control).unwrap();
        assert_eq!(ran.outcome, Outcome::Succeeded, "{}", ran.output);
        assert!(ran.output.contains("restarting\n"), "{}", ran.output);
        // Implied by the handshake (the fake restart exits only after an ask); kept as documentation.
        assert!(control.asked.get() >= 1, "progress was still sent");
    }

    #[test]
    fn a_cancel_between_programs_does_not_stop_a_restart() {
        // DEC-14 while no program runs (review of #238): the settle pause asks about the cancel
        // through `Run::stopped`, which must pass it on as progress and never stop the task.
        let systemctl = FakeSystemctl::new(0);
        systemctl.set_active(true);
        let task = RestartService {
            settle: Duration::from_millis(300),
            ..systemctl.task(vec![])
        };
        let registry = registry(task, allowing(&["nginx.service"]));
        let control = TestControl::default();
        control.cancel.set(true);
        let ran = registry.run(&restart("nginx.service"), &control).unwrap();
        assert_eq!(
            (ran.outcome, ran.reason),
            (Outcome::Succeeded, None),
            "{}",
            ran.output
        );
        assert_eq!(
            systemctl.calls(),
            ["restart -- nginx.service", "is-active -- nginx.service"]
        );
    }

    #[test]
    fn refused_names_run_nothing() {
        // P3-A06 AC, AC-3.9, threat model C4 and C5: the canary is the fake systemctl's call log.
        let systemctl = FakeSystemctl::new(0);
        let units = TempDir::new();
        let dir = units.path("system");
        std::fs::create_dir(&dir).unwrap();
        symlink(
            "/usr/lib/systemd/system/dbus.service",
            dir.join("messagebus.service"),
        )
        .unwrap();
        symlink("ssh.service", dir.join("remote-shell.service")).unwrap();
        symlink("hop.service", dir.join("chain.service")).unwrap();
        symlink("systemd-journald.service", dir.join("hop.service")).unwrap();
        symlink("sshd@.service", dir.join("console@.service")).unwrap();
        symlink("/dev/null", dir.join("masked.service")).unwrap();
        // Reverse aliases (review of #169): a protected name pointing at a listed, regular unit.
        std::fs::write(dir.join("remote-login.service"), "[Service]\n").unwrap();
        symlink("remote-login.service", dir.join("ssh.service")).unwrap();
        symlink("bus-relay.service", dir.join("dbus.service")).unwrap();
        symlink("bus-relay-real.service", dir.join("bus-relay.service")).unwrap();
        symlink("/somewhere/terminal@.service", dir.join("sshd@.service")).unwrap();
        // An unrelated link, and one that is not protected, change nothing.
        symlink("rsyslog.service", dir.join("syslog.service")).unwrap();
        let listed = [
            "nginx.service",
            "messagebus.service",
            "remote-shell.service",
            "chain.service",
            "console@tty1.service",
            "masked.service",
            "remote-login.service",
            "bus-relay-real.service",
            "terminal@tty2.service",
            "rsyslog.service",
        ];
        let registry = registry(systemctl.task(vec![dir]), allowing(&listed));
        let cases: &[(Value, &str)] = &[
            // Option-like or shell-like names, and malformed parameters.
            (json!({"service": "--now.service"}), "invalid_params"),
            (json!({"service": "-x.service"}), "invalid_params"),
            (
                json!({"service": "nginx.service; reboot"}),
                "invalid_params",
            ),
            (json!({"service": "$(reboot).service"}), "invalid_params"),
            (json!({"service": "`id`.service"}), "invalid_params"),
            (json!({"service": "a b.service"}), "invalid_params"),
            (json!({"service": "../nginx.service"}), "invalid_params"),
            (json!({"service": "/etc/nginx.service"}), "invalid_params"),
            (json!({"service": "nginx"}), "invalid_params"),
            (json!({"service": "nginx.socket"}), "invalid_params"),
            // Threat model C5: a glob, and other unit types.
            (json!({"service": "ssh*.service"}), "invalid_params"),
            (json!({"service": "reboot.target"}), "invalid_params"),
            // Ubuntu starts SSH from ssh.socket: refused by the name check, never handled as a socket
            // (UB-TASKS pins the reason, so nobody adds .socket handling).
            (json!({"service": "ssh.socket"}), "invalid_params"),
            (json!({"service": "nginx.service\n"}), "invalid_params"),
            (json!({"service": ""}), "invalid_params"),
            (
                json!({"service": format!("{}.service", "a".repeat(249))}),
                "invalid_params",
            ),
            (json!({"service": ["nginx.service"]}), "invalid_params"),
            (
                json!({"service": "nginx.service", "force": true}),
                "invalid_params",
            ),
            (json!({}), "invalid_params"),
            (json!(null), "invalid_params"),
            // Protected, listed or not, with no override (DEC-15).
            (
                json!({"service": "fleet-agent.service"}),
                "protected_service",
            ),
            (
                json!({"service": "fleet-agent-update.service"}),
                "protected_service",
            ),
            (json!({"service": "ssh.service"}), "protected_service"),
            (json!({"service": "sshd@x.service"}), "protected_service"),
            (
                json!({"service": "systemd-journald.service"}),
                "protected_service",
            ),
            (json!({"service": "dbus.service"}), "protected_service"),
            (
                json!({"service": "networking.service"}),
                "protected_service",
            ),
            // Listed, but an alias of a protected unit.
            (
                json!({"service": "messagebus.service"}),
                "protected_service",
            ),
            (
                json!({"service": "remote-shell.service"}),
                "protected_service",
            ),
            (json!({"service": "chain.service"}), "protected_service"),
            (
                json!({"service": "console@tty1.service"}),
                "protected_service",
            ),
            // Listed, but a protected name is an alias of it.
            (
                json!({"service": "remote-login.service"}),
                "protected_service",
            ),
            (
                json!({"service": "bus-relay-real.service"}),
                "protected_service",
            ),
            (
                json!({"service": "terminal@tty2.service"}),
                "protected_service",
            ),
            // On the server's allowlist, maybe, but not on this VM's (AC-3.9).
            (
                json!({"service": "postgresql.service"}),
                "not_allowed_locally",
            ),
            (json!({"service": "NGINX.service"}), "not_allowed_locally"),
        ];
        for (parameters, want) in cases {
            let task = delivered(TYPE_ID, parameters.clone(), 300);
            assert_eq!(registry.check(&task), Err(*want), "{parameters}");
            // Even run directly, a task that fails its checks runs nothing.
            let ran = registry.run(&task, &TestControl::default()).unwrap();
            assert_eq!(ran.reason, Some("agent_error"), "{parameters}");
        }
        assert!(systemctl.calls().is_empty(), "{:?}", systemctl.calls());
        // A masked unit is not an alias of anything protected; the listed name passes.
        assert!(registry.check(&restart("masked.service")).is_ok());
        assert!(registry.check(&restart("nginx.service")).is_ok());
        assert!(registry.check(&restart("rsyslog.service")).is_ok());
        assert!(systemctl.calls().is_empty());
    }

    #[test]
    fn an_alias_of_an_ssh_unit_is_refused_wherever_its_links_are() {
        // DEC-15, #452: the unit systemd would restart decides, not the name it is asked for by.
        let units = TempDir::new();
        let [etc, run, lib] = ["etc", "run", "lib"].map(|name| {
            let dir = units.path(name);
            std::fs::create_dir(&dir).unwrap();
            dir
        });
        for unit in [
            "ssh.service",
            "sshd@.service",
            "nginx.service",
            "web@.service",
        ] {
            std::fs::write(lib.join(unit), "[Service]\n").unwrap();
        }
        // As Debian 13 and Ubuntu 26.04 ship it.
        symlink("sshd@.service", lib.join("sshd-unix-local@.service")).unwrap();
        symlink(lib.join("ssh.service"), etc.join("login.service")).unwrap();
        symlink(lib.join("sshd@.service"), etc.join("console@.service")).unwrap();
        // Each link is in another directory than the next, so its own target path does not exist.
        symlink("middle.service", etc.join("far.service")).unwrap();
        symlink("login.service", run.join("middle.service")).unwrap();
        // An instance linked to an instance of an aliased template.
        symlink("console@b.service", run.join("hatch@a.service")).unwrap();
        // A regular alias, and masked units (one with a protected name), share nothing with SSH.
        symlink(lib.join("nginx.service"), etc.join("proxy.service")).unwrap();
        symlink("/dev/null", etc.join("quiet.service")).unwrap();
        symlink("/dev/null", run.join("sshd.service")).unwrap();
        let dirs = [etc, run, lib];
        for unit in [
            "login.service",
            "console@tty1.service",
            "far.service",
            "middle.service",
            "hatch@a.service",
        ] {
            assert!(protected(unit).is_none(), "{unit}: refused by its name");
            assert!(aliased_protected(unit, &dirs).is_some(), "{unit}");
        }
        for unit in [
            "nginx.service",
            "proxy.service",
            "quiet.service",
            "web@1.service",
            "hatch@z.service",
        ] {
            assert_eq!(aliased_protected(unit, &dirs), None, "{unit}");
        }
    }

    /// A unit directory with `ssh.service` and `nginx.service`, and one outside systemd's search path.
    fn unit_dir_and_outside() -> (TempDir, PathBuf, PathBuf) {
        let root = TempDir::new();
        let [units, outside] = ["units", "outside"].map(|name| {
            let dir = root.path(name);
            std::fs::create_dir(&dir).unwrap();
            dir
        });
        for unit in ["ssh.service", "nginx.service"] {
            std::fs::write(units.join(unit), "[Service]\n").unwrap();
        }
        (root, units, outside)
    }

    #[test]
    fn an_alias_through_a_name_that_is_not_a_unit_is_refused() {
        // Review of #481: the step through `current` must not lose the rest of the chain.
        let (_root, units, outside) = unit_dir_and_outside();
        symlink(units.join("ssh.service"), outside.join("current")).unwrap();
        symlink(outside.join("current"), units.join("outer.service")).unwrap();
        symlink("ssh.service", units.join("current")).unwrap();
        symlink("current", units.join("inner.service")).unwrap();
        // The same, to a unit that is not protected.
        symlink(units.join("nginx.service"), outside.join("latest")).unwrap();
        symlink(outside.join("latest"), units.join("web.service")).unwrap();
        let dirs = [units];
        for unit in ["outer.service", "inner.service"] {
            assert_eq!(
                aliased_protected(unit, &dirs),
                Some("it is the SSH server"),
                "{unit}"
            );
        }
        assert_eq!(aliased_protected("web.service", &dirs), None);
    }

    #[test]
    fn a_missing_unit_directory_is_skipped_and_an_unreadable_one_refuses() {
        let (_root, units, outside) = unit_dir_and_outside();
        symlink("ssh.service", units.join("login.service")).unwrap();
        let missing = outside.join("missing");
        // The directories after the missing one are still read.
        let dirs = [missing, units.clone()];
        assert_eq!(aliased_protected("nginx.service", &dirs), None);
        assert!(aliased_protected("login.service", &dirs).is_some());
        // Tests may run as root, whom no file mode stops, so the error here is "not a directory".
        let file = outside.join("file");
        std::fs::write(&file, "").unwrap();
        for dirs in [[file.clone(), units.clone()], [units, file]] {
            assert!(aliased_protected("nginx.service", &dirs).is_some());
            let systemctl = FakeSystemctl::new(0);
            let registry = registry(systemctl.task(dirs.to_vec()), allowing(&["nginx.service"]));
            assert_eq!(
                registry.check(&restart("nginx.service")),
                Err("protected_service")
            );
        }
    }

    #[test]
    fn a_chain_is_followed_to_its_end_and_refused_if_it_has_none() {
        let (_root, units, outside) = unit_dir_and_outside();
        // `links` links in all, from `name` to `end`, all but the first outside the unit directory.
        let long = |name: &str, links: usize, end: &str| {
            let hop = |i: usize| outside.join(format!("{name}-{i}"));
            symlink(units.join(end), hop(1)).unwrap();
            for i in 2..links {
                symlink(hop(i - 1), hop(i)).unwrap();
            }
            symlink(hop(links - 1), units.join(name)).unwrap();
        };
        long("deep.service", 12, "ssh.service");
        long("most.service", MAX_LINKS, "nginx.service");
        long("over.service", MAX_LINKS + 1, "nginx.service");
        symlink("round.service", units.join("about.service")).unwrap();
        symlink("about.service", units.join("round.service")).unwrap();
        // The kernel agrees on what has an end.
        assert!(std::fs::metadata(units.join("most.service")).is_ok());
        assert!(std::fs::metadata(units.join("over.service")).is_err());
        let dirs = [units];
        for unit in [
            "deep.service",
            "over.service",
            "about.service",
            "round.service",
        ] {
            assert!(aliased_protected(unit, &dirs).is_some(), "{unit}");
        }
        // Someone else's endless chain does not stop the other restarts.
        for unit in ["most.service", "nginx.service", "cron.service"] {
            assert_eq!(aliased_protected(unit, &dirs), None, "{unit}");
        }
    }

    #[test]
    fn the_agents_own_unit_is_refused_by_default_and_when_enabled() {
        let task = || RestartService::production();
        let by_default = registry(task(), TaskSettings::default());
        for unit in ["fleet-agent.service", "nginx.service"] {
            // The poller refuses it `not_enabled_locally` first; the type's own check refuses too.
            assert!(by_default.check(&restart(unit)).is_err(), "{unit}");
        }
        assert_eq!(
            by_default.check(&restart("fleet-agent.service")),
            Err("protected_service")
        );
        let enabled = registry(task(), allowing(&["nginx.service"]));
        assert_eq!(
            enabled.check(&restart("fleet-agent.service")),
            Err("protected_service")
        );
        assert_eq!(
            enabled.check(&restart("cron.service")),
            Err("not_allowed_locally")
        );
    }

    /// The unit `scripts/task-privilege-smoke.sh` starts for this test: harmless (`sleep`), and not
    /// protected, unlike the framework's `fleet-agent-privsmoke-dummy.service`.
    const SMOKE_UNIT: &str = "cmdb-privsmoke-restart.service";

    fn invocation_of(unit: &str) -> String {
        let out = std::process::Command::new("/usr/bin/systemctl")
            .args(["show", "--property=InvocationID", "--value", unit])
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    #[test]
    #[ignore = "needs root and systemd; run by scripts/task-privilege-smoke.sh"]
    fn privilege_smoke_restart_service_restarts_an_allowed_unit_from_inside_the_sandbox() {
        // P3-A06 AC: the real type, the real /usr/bin/systemctl, the real unit directories, under
        // every [Service] option of the agent's unit.
        let before = invocation_of(SMOKE_UNIT);
        assert_eq!(before.len(), 32, "{SMOKE_UNIT} is not running");
        let registry = registry(RestartService::production(), allowing(&[SMOKE_UNIT]));
        let ran = run(&registry, SMOKE_UNIT);
        assert_eq!(
            (ran.outcome, ran.reason),
            (Outcome::Succeeded, None),
            "{}",
            ran.output
        );
        assert_eq!(ran.details["unit_active"], true);
        assert!(ran.output.contains("active"), "{}", ran.output);
        assert_ne!(
            invocation_of(SMOKE_UNIT),
            before,
            "the unit was not restarted"
        );
        // The agent's own unit (here, the smoke test's own service) is refused with nothing run.
        let own = "fleet-agent-privsmoke.service";
        let own_before = invocation_of(own);
        assert_eq!(registry.check(&restart(own)), Err("protected_service"));
        assert_eq!(invocation_of(own), own_before);
    }

    #[test]
    #[ignore = "needs root and systemd; run by scripts/task-privilege-smoke.sh"]
    fn privilege_smoke_restart_service_reports_a_unit_that_does_not_exist() {
        let missing = "cmdb-privsmoke-missing.service";
        let registry = registry(RestartService::production(), allowing(&[missing]));
        let ran = run(&registry, missing);
        assert_eq!(
            (ran.outcome, ran.reason),
            (Outcome::Failed, Some("nonzero_exit")),
            "{}",
            ran.output
        );
        assert_eq!(ran.details["unit_active"], false);
    }

    #[test]
    fn the_production_type_uses_the_fixed_systemctl_and_systemds_search_path() {
        let task = RestartService::production();
        assert_eq!(task.systemctl, "/usr/bin/systemctl");
        assert!(
            task.unit_dirs
                .contains(&PathBuf::from("/etc/systemd/system"))
        );
        assert!(
            task.unit_dirs
                .contains(&PathBuf::from("/usr/lib/systemd/system"))
        );
        assert!(task.unit_dirs.iter().all(|d| d.is_absolute()));
    }
    /// The catalog's pattern for `service`, written out by hand so the fuzz below does not trust the
    /// code it checks: `^[A-Za-z0-9][A-Za-z0-9_.@-]{0,247}\.service$`.
    fn fits_the_catalog(name: &str) -> bool {
        let Some(stem) = name.strip_suffix(".service") else {
            return false;
        };
        let mut chars = stem.chars();
        chars.next().is_some_and(|c| c.is_ascii_alphanumeric())
            && stem.len() <= 248
            && chars.all(|c| c.is_ascii_alphanumeric() || "_.@-".contains(c))
    }

    #[test]
    fn fuzzed_service_names_are_refused_by_the_pattern_and_never_reach_systemctl() {
        // P3-X02: a fuzz-style test of the agent's validator. Random names built from shell and
        // option characters, whitespace and control characters, path separators, Unicode look-alikes,
        // bidirectional and zero-width characters, and the characters the pattern does allow. A name
        // outside the catalog's pattern is `invalid_params`; one inside it but not on this VM's list is
        // never accepted. Nothing is ever run (the fake systemctl's call log is the canary).
        use crate::retry::{Rng, SplitMix64};
        let systemctl = FakeSystemctl::new(0);
        let registry = registry(systemctl.task(vec![]), allowing(&["nginx.service"]));
        let pieces: &[&str] = &[
            "a",
            "Z",
            "0",
            "9",
            "_",
            ".",
            "@",
            "-",
            "--",
            "nginx",
            "ssh",
            "fleet-agent",
            ";",
            "|",
            "&",
            "$",
            "`",
            "(",
            ")",
            "$(",
            "<",
            ">",
            "*",
            "?",
            "[",
            "]",
            "{",
            "}",
            "!",
            "~",
            "#",
            "'",
            "\"",
            "\\",
            "/",
            "../",
            "%2e",
            "%2F",
            " ",
            "\t",
            "\n",
            "\r",
            "\0",
            "\u{1b}[31m",
            "\u{7f}",
            "\u{85}",
            "\u{a0}",
            "\u{200b}",
            "\u{200d}",
            "\u{202e}",
            "\u{2066}",
            "\u{feff}",
            "\u{17f}",
            "\u{212a}",
            "\u{0441}",
            "\u{ff4e}",
            "\u{1d5c7}",
            ".service",
            ".socket",
            ".target",
            ".service.d",
            "@.service",
        ];
        let mut rng = SplitMix64::new(0x38);
        let mut outside = 0;
        for _ in 0..5_000 {
            let mut name = String::new();
            for _ in 0..=rng.next_u64() % 12 {
                name.push_str(pieces[(rng.next_u64() % pieces.len() as u64) as usize]);
            }
            if rng.next_u64().is_multiple_of(2) {
                name.push_str(".service");
            }
            let checked = registry.check(&restart(&name));
            if fits_the_catalog(&name) {
                assert_ne!(checked, Err("invalid_params"), "{name:?}");
                if name != "nginx.service" {
                    assert!(checked.is_err(), "{name:?} is not on this VM's list");
                }
            } else {
                outside += 1;
                assert_eq!(checked, Err("invalid_params"), "{name:?}");
                let ran = registry
                    .run(&restart(&name), &TestControl::default())
                    .unwrap();
                assert_eq!(ran.reason, Some("agent_error"), "{name:?}");
            }
        }
        assert!(
            outside > 1_000,
            "the fuzz mostly built valid names ({outside} outside)"
        );
        assert!(systemctl.calls().is_empty(), "{:?}", systemctl.calls());
    }
}
