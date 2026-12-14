//! The fleet profile check of the tasks that change a VM (UB-TASKS, ADR 0036 decision 16, owner 2026-12-07).
//!
//! A host upgraded in place to a release outside the fleet profile (Ubuntu 26.10, Debian 14, ...) keeps
//! reporting, but its agent refuses every task whose catalog privilege is more than `read_only`
//! (`apply_package_updates`, `restart_service`) with `not_in_fleet_profile`, before anything is run:
//! [`super::executor::Registry`] asks [`FleetProfile::outside`] before the task's own checks.
//! `refresh_reports` (`read_only`) is never refused for this.
//!
//! The table is the installer's preflight's ([`crate::install::is_supported`]): `ID` and `VERSION_ID` of
//! `os-release`, compared exactly, never as numbers, and the `uname` machine `x86_64`. An `os-release`
//! that cannot be read or parsed, or a machine that cannot be read, is outside too: what is not known is
//! never taken for the profile.

use std::path::Path;

use crate::fsx::{self, Symlinks};

/// Where `os-release` is read, in `os-release(5)`'s order: the first readable one counts.
pub const OS_RELEASE: &[&str] = &["/etc/os-release", "/usr/lib/os-release"];

/// The largest `os-release` read; real ones are well under 1 KiB.
const OS_RELEASE_MAX_BYTES: u64 = 64 * 1024;

/// The profile's architecture, as `uname` names it.
pub const MACHINE: &str = "x86_64";

/// Whether this VM is in the fleet profile, behind a trait so the tests can give any `os-release`.
pub trait FleetProfile: Send + Sync {
    /// `None` when the VM is in the fleet profile; otherwise what was found, as a sentence for the task's
    /// output.
    fn outside(&self) -> Option<String>;
}

/// The VM the agent runs on.
pub struct Host;

impl FleetProfile for Host {
    fn outside(&self) -> Option<String> {
        let mut unread = Vec::new();
        let text = OS_RELEASE.iter().find_map(|path| {
            fsx::read_regular(Path::new(path), OS_RELEASE_MAX_BYTES, Symlinks::Follow)
                .map_err(|e| unread.push(format!("{path}: {e}")))
                .ok()
        });
        use crate::collect::System;
        let machine = crate::collect::HostSystem
            .machine()
            .map_err(|e| e.to_string());
        judge(text.as_deref().ok_or(unread.join("; ")), machine)
    }
}

/// The check itself: `os_release` is the file's bytes, or why none could be read; `machine` the `uname`
/// machine, or why it could not be read.
pub fn judge(os_release: Result<&[u8], String>, machine: Result<String, String>) -> Option<String> {
    let clean = |text: &str, max| crate::logging::sanitize(text, max);
    let found = match os_release.and_then(crate::collect::parse_os_release) {
        Err(why) => format!(
            "the operating system is not known: os-release cannot be read ({})",
            clean(&why, 200)
        ),
        Ok(release) => {
            let id = release.id.unwrap_or_default();
            let version = release.version_id.unwrap_or_default();
            let machine = match &machine {
                Ok(machine) => clean(machine, 40),
                Err(why) => format!("not known ({})", clean(why, 100)),
            };
            if crate::install::is_supported(&id, &version) && machine == MACHINE {
                return None;
            }
            let pretty = release.pretty_name.map_or_else(
                || "an operating system without PRETTY_NAME".to_owned(),
                |name| clean(&name, 100),
            );
            format!(
                "this VM runs {pretty} (os-release ID {}, VERSION_ID {}), architecture {machine}",
                shown(&clean(&id, 40)),
                shown(&clean(&version, 40)),
            )
        }
    };
    Some(format!(
        "{found}, outside the fleet profile ({} on {MACHINE}), so the agent refuses the tasks that change the VM (ADR 0036 decision 16) and ran nothing. Its reports go on; findings carry the \"not in the fleet profile\" caveat.",
        crate::install::SUPPORTED_NAMES
    ))
}

fn shown(value: &str) -> String {
    if value.is_empty() {
        "missing".to_owned()
    } else {
        format!("\"{value}\"")
    }
}

/// A fixed answer, for the tests of everything that is not this check.
#[cfg(test)]
pub struct Fixed(pub Option<&'static str>);

#[cfg(test)]
impl FleetProfile for Fixed {
    fn outside(&self) -> Option<String> {
        self.0.map(str::to_owned)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const UBUNTU_2604: &[u8] = include_bytes!("../../tests/fixtures/ubuntu/collect/etc/os-release");
    const DEBIAN_13: &[u8] = include_bytes!("../../tests/fixtures/collect/debian13/etc/os-release");

    fn x86() -> Result<String, String> {
        Ok("x86_64".into())
    }

    #[test]
    fn debian_13_and_ubuntu_2604_on_x86_64_are_in_the_profile() {
        assert_eq!(judge(Ok(UBUNTU_2604), x86()), None);
        assert_eq!(judge(Ok(DEBIAN_13), x86()), None);
    }

    #[test]
    fn other_releases_unknown_systems_and_other_machines_are_outside() {
        let ubuntu = |version: &str, pretty: &str| {
            format!(
                "PRETTY_NAME=\"{pretty}\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"{version}\"\nID=ubuntu\nID_LIKE=debian\n"
            )
        };
        for (text, says) in [
            (
                ubuntu("26.10", "Ubuntu 26.10"),
                "this VM runs Ubuntu 26.10 (os-release ID \"ubuntu\", VERSION_ID \"26.10\"), architecture x86_64",
            ),
            (
                ubuntu("24.04", "Ubuntu 24.04.5 LTS"),
                "this VM runs Ubuntu 24.04.5 LTS (os-release ID \"ubuntu\", VERSION_ID \"24.04\")",
            ),
            // An interim point release is never read as 26.04.
            (
                ubuntu("26.04.1", "Ubuntu 26.04.1 LTS"),
                "VERSION_ID \"26.04.1\"",
            ),
            (
                "PRETTY_NAME=\"Debian GNU/Linux 14 (forky)\"\nVERSION_ID=\"14\"\nID=debian\n"
                    .to_owned(),
                "this VM runs Debian GNU/Linux 14 (forky) (os-release ID \"debian\", VERSION_ID \"14\")",
            ),
            (
                "ID=debian\n".to_owned(),
                "an operating system without PRETTY_NAME (os-release ID \"debian\", VERSION_ID missing)",
            ),
            (
                "PRETTY_NAME=\"x\"\n".to_owned(),
                "ID missing, VERSION_ID missing",
            ),
        ] {
            let found = judge(Ok(text.as_bytes()), x86())
                .unwrap_or_else(|| panic!("{text} was in the profile"));
            assert!(found.contains(says), "{found}");
            assert!(
                found.contains(
                    "outside the fleet profile (Debian 13 or Ubuntu 26.04 LTS on x86_64)"
                ),
                "{found}"
            );
            assert!(found.contains("ran nothing"), "{found}");
        }
        let arm = judge(Ok(UBUNTU_2604), Ok("aarch64".into())).unwrap();
        assert!(arm.contains("architecture aarch64"), "{arm}");
        let unknown = judge(Ok(DEBIAN_13), Err("uname failed".into())).unwrap();
        assert!(
            unknown.contains("architecture not known (uname failed)"),
            "{unknown}"
        );
    }

    #[test]
    fn an_unreadable_or_corrupt_os_release_is_outside() {
        let none = judge(Err("/etc/os-release: No such file".into()), x86()).unwrap();
        assert!(none.starts_with("the operating system is not known: os-release cannot be read (/etc/os-release: No such file)"), "{none}");
        let corrupt = judge(Ok(b"\xff\xfe\x00"), x86()).unwrap();
        assert!(
            corrupt.starts_with("the operating system is not known"),
            "{corrupt}"
        );
    }

    #[test]
    fn what_the_vm_says_is_cleaned_before_it_is_shown() {
        let found = judge(
            Ok(b"PRETTY_NAME=\"Ubuntu\x1b[31m 26.10\"\nID=ubuntu\nVERSION_ID=26.10\n"),
            x86(),
        )
        .unwrap();
        assert!(!found.contains('\x1b'), "{found}");
    }

    #[test]
    fn this_host_is_read() {
        // Whatever the machine running the tests is, the real reader gives an answer, never a panic, and an
        // answer outside the profile always says why.
        if let Some(found) = Host.outside() {
            assert!(found.contains("outside the fleet profile"), "{found}");
        }
    }
}
