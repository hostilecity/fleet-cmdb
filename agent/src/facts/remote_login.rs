//! Telnet and rsh servers (#496): `services.telnet_rsh_servers`, the packages of [`PACKAGES`] that are on the
//! host and the sockets of [`SOCKETS`] that are active or enabled.
//!
//! - **Packages**, from dpkg's own listing. An inetd starts these servers, so no systemd unit shows them: no
//!   Debian 13 or Ubuntu 26.04 package has a `telnet.socket` or an `rsh.socket`. A package counts whenever its
//!   files may be on the disk, whatever state its installation is in; `config-files` (removed) and
//!   `not-installed` do not.
//! - **Sockets**, from `systemctl show`: a unit that somebody made for a server from elsewhere.
//!
//! The listing is the one the whole report shares ([`Ctx::listing`]). Both halves must be read. A listing that is
//! empty, or that has packages it does not name (one could be a server), or a systemd that does not answer,
//! makes the fact `unreadable`, whatever the other half found.
//!
//! **The names are part of what the key means.** An empty list says "none of these", so a rule must not look
//! for another name in it, and a name is never added under this key once an agent has been released with it:
//! an older agent's report would pass a rule it knows nothing about. Add a new key instead
//! (`docs/operations/config-facts.md`).

use std::collections::{BTreeSet, HashMap};

use serde_json::json;

use super::manifest::FactType;
use super::{Ctx, Outcome, systemd};
use crate::packages::Listing;

/// The packages that hold a telnet, rsh, rlogin or rexec server. Where each name comes from is in
/// `docs/operations/cis-rules.md` ("Telnet and rsh servers").
pub const PACKAGES: &[&str] = &[
    "inetutils-telnetd",
    "rsh-redone-server",
    "rsh-server",
    "telnetd",
    "telnetd-ssl",
];
pub const SOCKETS: &[&str] = &["rsh.socket", "telnet.socket"];

const KEY: &str = "services.telnet_rsh_servers";
pub const KEYS: &[(&str, FactType)] = &[(KEY, FactType::StringList)];

pub fn read(ctx: &Ctx) -> HashMap<&'static str, Outcome> {
    let servers = installed(ctx).and_then(|mut found| {
        found.append(&mut listening(ctx)?);
        Ok(found)
    });
    let outcome = match servers {
        Ok(found) => Outcome::Ok(json!(found)),
        Err(reason) => Outcome::Unreadable(reason),
    };
    HashMap::from([(KEY, outcome)])
}

/// The [`PACKAGES`] dpkg has.
pub(crate) fn installed(ctx: &Ctx) -> Result<BTreeSet<&'static str>, String> {
    listed(ctx.listing().as_ref().map_err(Clone::clone)?)
}

/// The [`SOCKETS`] that are active, or enabled for good or until the next boot.
fn listening(ctx: &Ctx) -> Result<BTreeSet<&'static str>, String> {
    let mut found = BTreeSet::new();
    for (name, unit) in SOCKETS.iter().zip(systemd::show(ctx, SOCKETS)?) {
        let Some(unit) = unit else { continue };
        if unit.is_active() || matches!(unit.enabled.as_str(), "enabled" | "enabled-runtime") {
            found.insert(*name);
        } else if unit.enabled.is_empty() {
            return Err(format!("systemd reports no unit file state for {name}"));
        }
    }
    Ok(found)
}

/// The [`PACKAGES`] in a listing, those it skipped (an interrupted installation) included.
fn listed(listing: &Listing) -> Result<BTreeSet<&'static str>, String> {
    let unnamed = listing.unnamed + listing.skipped_not_named;
    if unnamed > 0 {
        let (packages, one) = if unnamed == 1 {
            ("package", "it")
        } else {
            ("packages", "one")
        };
        return Err(format!(
            "dpkg-query lists {unnamed} {packages} this agent did not name; {one} could be a telnet or rsh server"
        ));
    }
    let installed = listing.packages.iter().map(|package| &package.name);
    let skipped = listing.skipped.iter().map(|package| &package.name);
    let mut names = installed.chain(skipped).peekable();
    if names.peek().is_none() {
        return Err("dpkg-query lists no packages".into());
    }
    Ok(names
        .filter_map(|name| PACKAGES.iter().find(|package| *package == name).copied())
        .collect())
}

#[cfg(test)]
mod tests {
    use super::super::fake::{FakeHost, server_manifest_parsed};
    use super::super::{Fact, State, collect};
    use super::*;
    use crate::facts::host::RunError;

    fn fact(host: &FakeHost) -> Fact {
        collect(host, &server_manifest_parsed())[KEY].clone()
    }

    const WHAT: &str = "dpkg-query --show";

    /// dpkg's answer for these `status<TAB>name` lines.
    fn answer(lines: &str) -> Vec<u8> {
        lines
            .lines()
            .map(|line| format!("{line}\tamd64\t1.0\tsource\n"))
            .collect::<String>()
            .into()
    }

    fn found(lines: &str) -> Vec<&'static str> {
        let listing = crate::packages::parse(&answer(lines));
        listed(&listing).unwrap().into_iter().collect()
    }

    #[test]
    fn a_stock_host_has_none() {
        for host in [FakeHost::debian13(), FakeHost::ubuntu2604()] {
            assert_eq!(fact(&host), Fact::Ok(json!([])));
        }
    }

    #[test]
    fn each_server_package_is_found_and_no_client_or_inetd_is() {
        for server in PACKAGES {
            let listing = format!("installed\tbash\ninstalled\t{server}\n");
            let host = FakeHost::debian13().with_output(WHAT, Ok(answer(&listing)));
            assert_eq!(fact(&host), Fact::Ok(json!([server])));
        }
        assert_eq!(
            found(
                "installed\tinetutils-inetd\ninstalled\topenbsd-inetd\ninstalled\ttelnet\ninstalled\tinetutils-telnet\n\
                 installed\trsh-client\ninstalled\trsh-redone-client\ninstalled\ttelnetd-ssl-doc\n"
            ),
            Vec::<&str>::new()
        );
    }

    #[test]
    fn several_are_sorted_and_a_second_architecture_is_not_repeated() {
        assert_eq!(
            found(
                "installed\ttelnetd\ninstalled\tinetutils-telnetd\ninstalled\tinetutils-telnetd\n"
            ),
            ["inetutils-telnetd", "telnetd"]
        );
    }

    #[test]
    fn a_package_counts_until_it_is_removed() {
        for status in [
            "installed",
            "triggers-awaited",
            "triggers-pending",
            "unpacked",
            "half-configured",
            "half-installed",
            "a-later-dpkgs-status",
        ] {
            assert_eq!(
                found(&format!("{status}\trsh-server\n")),
                ["rsh-server"],
                "{status}"
            );
        }
        for status in ["config-files", "not-installed"] {
            assert!(
                found(&format!("installed\tbash\n{status}\trsh-server\n")).is_empty(),
                "{status}"
            );
        }
    }

    #[test]
    fn a_listing_that_cannot_be_trusted_is_unreadable_never_empty() {
        let unreadable = |output: Vec<u8>| {
            let fact = fact(&FakeHost::debian13().with_output(WHAT, Ok(output)));
            assert_eq!(fact.state(), State::Unreadable);
            fact.reason().unwrap().to_owned()
        };
        for nothing in ["", "config-files\tbash"] {
            assert_eq!(unreadable(answer(nothing)), "dpkg-query lists no packages");
        }
        for line in [
            &b"installed"[..],
            b"installed\t\tamd64\t1\tx",
            b"installed\tTelnetd\tamd64\t1\tx",
            b"unpacked\t-\tamd64\t1\tx",
            b"a-later-dpkgs-status\t-\tamd64\t1\tx",
            b"installed\ttelnet\xff\tamd64\t1\tx",
        ] {
            assert_eq!(
                unreadable([answer("installed\tbash"), line.to_vec()].concat()),
                "dpkg-query lists 1 package this agent did not name; it could be a telnet or rsh server",
                "{line:?}"
            );
        }
        // More interrupted installations than the listing names.
        let many: String = (0..70).map(|n| format!("unpacked\tp{n}\n")).collect();
        assert_eq!(
            unreadable(answer(&many)),
            "dpkg-query lists 6 packages this agent did not name; one could be a telnet or rsh server"
        );
        let denied = Err(RunError::PermissionDenied("/usr/bin/dpkg-query".into()));
        for host in [
            FakeHost::debian13().without_output(WHAT),
            FakeHost::debian13().with_output(WHAT, denied),
        ] {
            assert_eq!(fact(&host).state(), State::Unreadable);
        }
    }

    #[test]
    fn a_socket_counts_when_it_is_active_or_enabled() {
        for socket in SOCKETS {
            for (active, enabled) in [
                ("active", "enabled"),
                ("active", "disabled"),
                ("active", ""),
                ("inactive", "enabled"),
                ("inactive", "enabled-runtime"),
                ("failed", "enabled"),
            ] {
                let host = FakeHost::debian13().with_unit(socket, "loaded", active, enabled);
                assert_eq!(fact(&host), Fact::Ok(json!([socket])), "{active} {enabled}");
            }
            for (load, active, enabled) in [
                ("loaded", "inactive", "disabled"),
                ("loaded", "inactive", "static"),
                ("masked", "inactive", "masked"),
                ("not-found", "inactive", ""),
            ] {
                let host = FakeHost::debian13().with_unit(socket, load, active, enabled);
                assert_eq!(fact(&host), Fact::Ok(json!([])), "{load} {enabled}");
            }
        }
    }

    #[test]
    fn packages_and_sockets_are_one_list() {
        let host = FakeHost::debian13()
            .with_output(WHAT, Ok(answer("installed\ttelnetd-ssl")))
            .with_unit("telnet.socket", "loaded", "active", "enabled");
        assert_eq!(
            fact(&host),
            Fact::Ok(json!(["telnet.socket", "telnetd-ssl"]))
        );
    }

    #[test]
    fn a_systemd_that_does_not_say_is_unreadable_whatever_dpkg_lists() {
        for listing in ["installed\tbash\n", "installed\ttelnetd\n"] {
            let host = || FakeHost::debian13().with_output(WHAT, Ok(answer(listing)));
            let silent = host().with_output("systemctl show", Err(RunError::OutOfTime));
            assert_eq!(fact(&silent).state(), State::Unreadable);
            let odd = host().with_unit("rsh.socket", "loaded", "inactive", "");
            assert_eq!(
                fact(&odd).reason(),
                Some("systemd reports no unit file state for rsh.socket")
            );
        }
    }
}
