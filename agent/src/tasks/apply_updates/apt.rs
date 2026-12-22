//! Debian's and Ubuntu's package manager, apt and dpkg, for `apply_package_updates` (DEC-16, DEC-01 as
//! amended by DEC-36). Both systems run the same vectors (ADR 0036 decided here 8).
//!
//! Every program here is a fixed vector written in this file: no task parameter, no package name, and
//! no option reaches it. The options are DEC-16's policy, one by one:
//!
//! | Option | Why |
//! |---|---|
//! | `-q` | No progress bars in the captured output |
//! | `--error-on=any` (update) | A source that cannot be fetched fails the task, instead of an upgrade from stale lists that reports success |
//! | `-y` | Non-interactive (with `DEBIAN_FRONTEND=noninteractive` in the fixed environment) |
//! | `-o DPkg::Lock::Timeout=300` | Waits up to 5 minutes for the dpkg lock, then fails with a lock message (D3) |
//! | `-o Dpkg::Options::=--force-confdef`, `--force-confold` | Keeps local configuration files |
//! | `--no-remove` | apt-get aborts rather than remove a package (`upgrade` never removes; this makes it certain) |
//! | `-o APT::Get::Upgrade-Allow-New=false` | Installs no new package (`apt-get upgrade`'s default, stated) |
//! | no `--allow-change-held-packages`, `--allow-downgrades`, `--with-new-pkgs` | Holds are respected; nothing is downgraded |
//! | `upgrade`, never `dist-upgrade` or `full-upgrade` | DEC-16 |
//! | `-o APT::Get::Never-Include-Phased-Updates=true` (upgrade and simulation) | Phased updates are never installed early (below) |
//!
//! The upgrade's unit also gets `NEEDRESTART_SUSPEND=1` (UB-TASKS, ADR 0036 decision 5): needrestart's
//! apt hook then does not run at all ("the apt-get(8) hook will not run needrestart"). On Ubuntu the hook
//! runs needrestart in Ubuntu's own mode (`-m u`), which restarts services and which `NEEDRESTART_MODE=l`
//! is not shown to stop (LP #2068543); on Debian it changes nothing. Only the upgrade gets it: the agent's
//! own `needrestart -b -r l` (step 4) is a direct call, not the hook, and still lists the services.
//!
//! **Phased updates** (Ubuntu): apt keeps back an update that is still being phased in, and lists it under
//! its own header, never as an `Inst` line ([`PHASING`]). The task never sets
//! `APT::Get::Always-Include-Phased-Updates` (ADR 0036 decided here 8); it reads that list from the
//! upgrade's output and from the simulation's, and reports the packages as held back, and as phased.
//! In a root shell apt phases per machine. In the task's transient unit it does not: the Ubuntu VM leg
//! (UB-TASKS) found that any property giving the unit its own mount namespace (`PrivateTmp=`,
//! `InaccessiblePaths=`, `ProtectKernelLogs=`) makes apt include every phased update, as it does in a chroot,
//! so the task would have installed them early. So the upgrade and the simulation set
//! `APT::Get::Never-Include-Phased-Updates=true`: a phased update is held back on every VM until it is no
//! longer phased (Ubuntu then publishes it at 100%). A security fix does not wait, by apt's own rule rather than
//! Ubuntu's policy: `pkgDepCache::PhasingApplied` exempts a version found in an archive whose name ends in
//! `-security` (the candidate, or a version between it and the installed one) before it reads `Never-Include`, so
//! `resolute-security` and ESM's `*-infra-security`/`*-apps-security` are never held (the Ubuntu VM leg pins this
//! with a 0% update from a local `fvt-security` suite, UB-TASKS). That holds only while the VM's sources carry the
//! security pocket under its real suite name; a mirror that renames it loses the exemption. A CVE fix that 26.04
//! gets only as an update in `-updates` is phased like any update, and waits on every VM until Ubuntu finishes
//! phasing it (#453 makes the host page say so beside "fix available").
//!
//! Per-machine phasing in the unit may be possible with the fixed option `-o Dir::Bin::ischroot=/bin/false`, since
//! apt asks that program whether it runs in a chroot; that is not proven on apt 3.2 and not used.
//!
//! Held back packages are found afterwards with a simulation that changes nothing (`--simulate`), with
//! holds ignored and new packages allowed, so it lists every package `upgrade` left behind and why
//! would not matter: its `Inst name [installed] (candidate ...)` lines, a format apt has printed
//! unchanged for many releases and that scripts rely on. `needrestart`, when the VM has it, lists the
//! services still running old code and whether the running kernel is older than the installed one
//! (batch mode, list only: `-r l`; `NEEDRESTART_MODE=l` in the fixed environment keeps its apt hook to
//! listing too, threat model D7).
//!
//! Another package manager (issue #163) is another [`super::Manager`]; nothing outside this file knows
//! apt's paths, options, or messages.

use super::{Manager, RestartCheck, System};
use crate::tasks::catalog::Privilege;
use crate::tasks::executor::Program;

const APT_GET: &str = "/usr/bin/apt-get";
/// What the upgrade's unit gets beside the fixed environment: needrestart's apt hook does not run.
pub const UPGRADE_SETENV: &[&str] = &["--setenv=NEEDRESTART_SUSPEND=1"];

/// needrestart's apt hook, suspended for the upgrade, is deferred and not cancelled: `apt-pinvoke` returns before it
/// removes `/run/needrestart/unpacked`, so the next apt run without the variable runs it (review of #436). The
/// agent leaves that file alone. On a VM in list mode (baseline B6) that run only lists.
pub const DEFERRED_HOOK: &str = "needrestart's apt hook was suspended for this upgrade, not cancelled: the next apt run on this VM without NEEDRESTART_SUSPEND runs it, and unless needrestart is in list mode ($nrconf{restart} = 'l') it may restart the services listed below";

/// The optional restart checker (Debian package `needrestart`).
pub const NEEDRESTART: &str = "/usr/sbin/needrestart";
/// dpkg's database, which must exist for apt to be this host's manager.
const DPKG_STATUS: &str = "/var/lib/dpkg/status";

/// The locks apt and dpkg take, as `fcntl` record locks: the frontend lock (apt, unattended-upgrades),
/// dpkg's own, the package lists' (`apt-get update`, apt-daily), and the download cache's.
pub const LOCKS: &[&str] = &[
    "/var/lib/dpkg/lock-frontend",
    "/var/lib/dpkg/lock",
    "/var/lib/apt/lists/lock",
    "/var/cache/apt/archives/lock",
];

/// Debian's and Ubuntu's flag file, written by packages (a kernel's hooks, for example) whose upgrade
/// needs a reboot to take effect.
pub const REBOOT_FLAG: &str = "/run/reboot-required";

const UPDATE_ARGS: &[&str] = &[
    "-q",
    "--error-on=any",
    "-o",
    "DPkg::Lock::Timeout=300",
    "update",
];

const UPGRADE_ARGS: &[&str] = &[
    "-q",
    "-y",
    "-o",
    "DPkg::Lock::Timeout=300",
    "-o",
    "APT::Get::Never-Include-Phased-Updates=true",
    "-o",
    "Dpkg::Options::=--force-confdef",
    "-o",
    "Dpkg::Options::=--force-confold",
    "-o",
    "APT::Get::Upgrade-Allow-New=false",
    "--no-remove",
    "upgrade",
];

const PENDING_ARGS: &[&str] = &[
    "-q",
    "--simulate",
    "-o",
    "APT::Get::Never-Include-Phased-Updates=true",
    "-o",
    "APT::Ignore-Hold=true",
    "-o",
    "APT::Get::Upgrade-Allow-New=true",
    "upgrade",
];

const NEEDRESTART_ARGS: &[&str] = &["-b", "-r", "l"];

/// apt on Debian.
pub struct Apt;

impl Manager for Apt {
    fn present(&self, system: &dyn System) -> bool {
        system.exists(APT_GET) && system.exists(DPKG_STATUS)
    }

    fn locks(&self) -> &'static [&'static str] {
        LOCKS
    }

    fn refresh(&self) -> Program {
        package_manager(APT_GET, UPDATE_ARGS)
    }

    fn upgrade(&self) -> Program {
        Program {
            unit_setenv: UPGRADE_SETENV,
            ..package_manager(APT_GET, UPGRADE_ARGS)
        }
    }

    fn pending(&self) -> Program {
        package_manager(APT_GET, PENDING_ARGS)
    }

    fn read_pending(&self, output: &str) -> Vec<String> {
        read_pending(output)
    }

    fn read_phased(&self, output: &str) -> Vec<String> {
        read_phased(output)
    }

    fn restart_check(&self, system: &dyn System) -> Option<Program> {
        // It reads every process's memory maps, so it needs what the agent's sandbox does not give.
        system
            .exists(NEEDRESTART)
            .then(|| package_manager(NEEDRESTART, NEEDRESTART_ARGS))
    }

    fn read_restart_check(&self, output: &str) -> RestartCheck {
        read_needrestart(output)
    }

    fn lock_failure(&self, output: &str) -> bool {
        lock_failure(output)
    }

    fn needs_repair(&self, output: &str) -> bool {
        output.contains("dpkg was interrupted")
    }

    fn repair(&self) -> &'static str {
        "dpkg --configure -a"
    }

    fn reboot_flag(&self) -> &'static str {
        REBOOT_FLAG
    }

    fn is_kernel(&self, package: &str) -> bool {
        package.starts_with("linux-image-")
    }

    fn is_c_library(&self, package: &str) -> bool {
        // Another architecture's too (libc6:i386): the programs of that architecture have it loaded.
        package.split_once(':').map_or(package, |(name, _)| name) == crate::libc_watch::PACKAGE
    }

    fn brings_a_kernel(&self, package: &str) -> bool {
        let name = package.split_once(':').map_or(package, |(name, _)| name);
        // Images (Debian's linux-image-amd64, Ubuntu's linux-image-virtual) and Ubuntu's kernel metapackages.
        name.starts_with("linux-image-")
            || [
                "linux-generic",
                "linux-virtual",
                "linux-cloud-tools-virtual",
            ]
            .iter()
            .any(|meta| name == *meta || name.starts_with(&format!("{meta}-hwe-")))
    }

    fn after_upgrade_note(&self, system: &dyn System) -> Option<&'static str> {
        system.exists(NEEDRESTART).then_some(DEFERRED_HOOK)
    }
}

fn package_manager(path: &'static str, args: &'static [&'static str]) -> Program {
    Program {
        path,
        args,
        operand: None,
        privilege: Privilege::PackageManager,
        unit_setenv: &[],
    }
}

/// The headers of apt's list of packages an upgrade leaves as they are, in apt 2 and in apt 3. With
/// new packages allowed in the simulation, what is listed is an upgrade that would need a removal.
const KEPT_BACK: &[&str] = &[
    "The following packages have been kept back:",
    "Not upgrading:",
];

/// The headers of apt's list of updates it keeps back while they are being phased in: `apt-get`'s, which Ubuntu
/// 26.04's apt 3.2 still prints (captured on the Ubuntu VM leg, UB-TASKS), and the `apt` command's newer one.
const PHASING: &[&str] = &[
    "The following upgrades have been deferred due to phasing:",
    "Not upgrading yet due to phasing:",
];

/// The names under each header of `headers`, indented, as apt lists packages (several to a line), until the
/// first line that is not indented.
fn listed_under<'a>(output: &'a str, headers: &[&str]) -> Vec<&'a str> {
    let mut names = Vec::new();
    let mut inside = false;
    for line in output.lines() {
        if headers.contains(&line.trim_end()) {
            inside = true;
        } else if inside && line.starts_with(' ') {
            names.extend(line.split_whitespace());
        } else {
            inside = false;
        }
    }
    names
}

/// Sorted, each once, only names a package name can be.
fn package_names(names: Vec<&str>) -> Vec<String> {
    let mut names: Vec<String> = names
        .into_iter()
        .filter(|name| is_package_name(name))
        .map(str::to_owned)
        .collect();
    names.sort_unstable();
    names.dedup();
    names
}

/// The updates apt kept back because they are being phased in ([`PHASING`]): sorted, each once.
pub fn read_phased(output: &str) -> Vec<String> {
    package_names(listed_under(output, PHASING))
}

/// The packages a simulated upgrade would still upgrade, `Inst name [installed] (candidate ...)`
/// (a line without `[installed]` is a new package, not an upgrade), and those it keeps back (an
/// upgrade that would need a removal: the indented names under [`KEPT_BACK`]), and those being phased in
/// ([`PHASING`]). Sorted, each once, only names a package name can be.
pub fn read_pending(output: &str) -> Vec<String> {
    let mut names: Vec<&str> = output
        .lines()
        .filter_map(|line| line.strip_prefix("Inst "))
        .filter_map(|rest| {
            let (name, rest) = rest.split_once(' ')?;
            rest.starts_with('[').then_some(name)
        })
        .collect();
    names.extend(listed_under(output, KEPT_BACK));
    names.extend(listed_under(output, PHASING));
    package_names(names)
}

/// needrestart's batch output: `NEEDRESTART-SVC: <unit>` per service, `NEEDRESTART-KSTA: <n>` for
/// the kernel (0 unknown, 1 current, 2 an ABI-compatible upgrade pending, 3 a newer version pending).
pub fn read_needrestart(output: &str) -> RestartCheck {
    let mut check = RestartCheck::default();
    for line in output.lines() {
        if let Some(unit) = line.strip_prefix("NEEDRESTART-SVC:") {
            let unit = unit.trim();
            if crate::tasks::executor::spawn::ValidatedArg::service_unit(unit).is_some() {
                check.services.push(unit.to_owned());
            }
        } else if let Some(status) = line.strip_prefix("NEEDRESTART-KSTA:") {
            check.kernel_pending = match status.trim() {
                "1" => Some(false),
                "2" | "3" => Some(true),
                _ => None,
            };
        }
    }
    check.services.sort_unstable();
    check.services.dedup();
    check
}

/// Whether apt or dpkg failed because another program held a lock: an error line (`E: `) saying so.
/// apt's `Waiting for cache lock: Could not get lock ...` lines while it waits are not errors: a run
/// that then got the lock and failed in dpkg is not a lock failure.
pub fn lock_failure(output: &str) -> bool {
    output
        .lines()
        .filter_map(|line| line.strip_prefix("E: "))
        .any(|error| {
            [
                "Could not get lock",
                "Unable to acquire the dpkg frontend lock",
                "Unable to lock directory",
                "Unable to lock the administration directory",
            ]
            .iter()
            .any(|message| error.starts_with(message))
        })
}

/// A Debian package name (policy 5.6.1), optionally with `:architecture`, at most 128 characters.
pub fn is_package_name(name: &str) -> bool {
    let (package, arch) = match name.split_once(':') {
        Some((package, arch)) => (package, Some(arch)),
        None => (name, None),
    };
    let mut chars = package.chars();
    name.len() <= 128
        && package.len() >= 2
        && chars
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "+.-".contains(c))
        && arch.is_none_or(|a| {
            !a.is_empty()
                && a.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_program_is_fixed_and_follows_the_policy() {
        let apt = Apt;
        for program in [apt.refresh(), apt.upgrade(), apt.pending()] {
            assert_eq!(program.path, "/usr/bin/apt-get");
            assert!(program.operand.is_none());
            assert_eq!(program.privilege, Privilege::PackageManager);
            for word in [
                "dist-upgrade",
                "full-upgrade",
                "--allow-change-held-packages",
                "--allow-downgrades",
                "--allow-remove-essential",
                "--purge",
                "autoremove",
                "install",
                "remove",
            ] {
                assert!(
                    !program.args.contains(&word),
                    "{word} in {:?}",
                    program.args
                );
            }
        }
        let upgrade = apt.upgrade();
        assert_eq!(upgrade.args.last(), Some(&"upgrade"));
        for needed in [
            "-y",
            "--no-remove",
            "Dpkg::Options::=--force-confdef",
            "Dpkg::Options::=--force-confold",
            "DPkg::Lock::Timeout=300",
            "APT::Get::Upgrade-Allow-New=false",
            "APT::Get::Never-Include-Phased-Updates=true",
        ] {
            assert!(upgrade.args.contains(&needed), "{needed}");
        }
        // Phased updates: never included, in the upgrade or in the simulation that lists what it held back.
        assert!(
            apt.pending()
                .args
                .contains(&"APT::Get::Never-Include-Phased-Updates=true")
        );
        for program in [apt.refresh(), apt.upgrade(), apt.pending()] {
            assert!(
                !program.args.iter().any(|a| a.contains("Always-Include")),
                "{:?}",
                program.args
            );
        }
        assert_eq!(apt.refresh().args.last(), Some(&"update"));
        assert!(apt.refresh().args.contains(&"--error-on=any"));
        // The held-back check changes nothing.
        assert!(apt.pending().args.contains(&"--simulate"));
        assert!(!apt.pending().args.contains(&"-y"));
    }

    #[test]
    fn held_back_packages_are_read_from_a_simulation() {
        let output = "\
Reading package lists...
Building dependency tree...
The following NEW packages will be installed:
  linux-image-6.12.0-10-amd64
The following packages will be upgraded:
  acme-daemon linux-image-amd64
Inst linux-image-6.12.0-10-amd64 (6.12.38-1 Debian-Security:13/stable-security [amd64])
Inst linux-image-amd64 [6.12.37-1] (6.12.38-1 Debian-Security:13/stable-security [amd64])
Inst acme-daemon [1.0-1] (1.1-1 example.lan [amd64])
Inst libfoo1:i386 [2.0] (2.1 example.lan [i386])
Inst acme-daemon [1.0-1] (1.1-1 example.lan [amd64])
Inst Bad_Name [1] (2 x [amd64])
Conf linux-image-amd64 (6.12.38-1 Debian-Security:13/stable-security [amd64])
";
        assert_eq!(
            read_pending(output),
            ["acme-daemon", "libfoo1:i386", "linux-image-amd64"]
        );
        // Upgrades that would need a removal are kept back even with new packages allowed: apt 2's
        // and apt 3's lists of them.
        let apt2 = "Calculating upgrade...\nThe following packages have been kept back:\n  acme-conflicts libbar2\n  zed-tool\nThe following packages will be upgraded:\n  curl\nInst curl [8.14.1-2] (8.14.1-3 example.lan [amd64])\n";
        assert_eq!(
            read_pending(apt2),
            ["acme-conflicts", "curl", "libbar2", "zed-tool"]
        );
        let apt3 = "Calculating upgrade...\nNot upgrading:\n  acme-conflicts  libbar2\n\nSummary:\n  Upgrading: 0, Installing: 0, Removing: 0, Not Upgrading: 2\n";
        assert_eq!(read_pending(apt3), ["acme-conflicts", "libbar2"]);
        assert!(
            read_pending("0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n")
                .is_empty()
        );
    }

    #[test]
    fn needrestart_batch_output_is_read() {
        let check = read_needrestart(
            "NEEDRESTART-VER: 3.8\nNEEDRESTART-KCUR: 6.12.37-amd64\nNEEDRESTART-KEXP: 6.12.38-amd64\nNEEDRESTART-KSTA: 3\nNEEDRESTART-SVC: nginx.service\nNEEDRESTART-SVC: cron.service\nNEEDRESTART-SVC: nginx.service\nNEEDRESTART-SVC: $(evil).service\nNEEDRESTART-CONT: x\n",
        );
        assert_eq!(check.services, ["cron.service", "nginx.service"]);
        assert_eq!(check.kernel_pending, Some(true));
        assert_eq!(
            read_needrestart("NEEDRESTART-KSTA: 1\n").kernel_pending,
            Some(false)
        );
        assert_eq!(
            read_needrestart("NEEDRESTART-KSTA: 0\n").kernel_pending,
            None
        );
        assert_eq!(read_needrestart("").kernel_pending, None);
    }

    #[test]
    fn lock_messages_of_apt_and_dpkg_are_recognised() {
        for message in [
            "E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 1234 (unattended-upgr)",
            "E: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), is another process using it?",
            "E: Unable to lock directory /var/lib/apt/lists/",
            "E: Unable to lock the administration directory (/var/lib/dpkg/), is another process using it?",
        ] {
            assert!(lock_failure(message), "{message}");
        }
        assert!(!lock_failure(
            "E: Failed to fetch http://deb.example.lan/debian/dists/trixie/InRelease"
        ));
        // apt waited for the lock, got it, and then dpkg failed: not a lock failure.
        assert!(!lock_failure(
            "Waiting for cache lock: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 4242 (apt-get)...\ndpkg: error processing package acme (--configure):\nE: Sub-process /usr/bin/dpkg returned an error code (1)\n"
        ));
        assert!(Apt.needs_repair(
            "E: dpkg was interrupted, you must manually run 'dpkg --configure -a' to correct the problem."
        ));
    }

    #[test]
    fn package_names_follow_debian_policy() {
        for good in [
            "libc6",
            "g++",
            "linux-image-6.12.0-9-amd64",
            "libfoo1:i386",
            "0ad",
        ] {
            assert!(is_package_name(good), "{good}");
        }
        for bad in [
            "",
            "a",
            "Libc6",
            "-x",
            "a b",
            "a;b",
            "x:",
            "x:I386",
            &"a".repeat(129),
        ] {
            assert!(!is_package_name(bad), "{bad:?}");
        }
    }
}
