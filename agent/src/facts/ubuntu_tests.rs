//! The config fact readers over what Ubuntu 26.04 LTS really has (UB-FACTS): fixtures captured by UB-SPIKE
//! from Ubuntu's own server cloud image (`tests/fixtures/ubuntu/README.md`), not op-works' hardened image.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use super::fake::{FakeHost, server_manifest_parsed, ubuntu_fixture};
use super::*;

fn facts_of(host: &FakeHost) -> BTreeMap<String, Fact> {
    collect(host, &server_manifest_parsed())
}

fn ok(facts: &BTreeMap<String, Fact>, key: &str) -> Value {
    let fact = &facts[key];
    assert_eq!(fact.state(), State::Ok, "{key}: {fact:?}");
    fact.value().clone()
}

fn unreadable(facts: &BTreeMap<String, Fact>, key: &str) -> String {
    let fact = &facts[key];
    assert_eq!(fact.state(), State::Unreadable, "{key}: {fact:?}");
    fact.reason().unwrap().to_owned()
}

/// The host between a boot and the first SSH login: `ssh.socket` listens, `ssh.service` has not run.
fn idle_socket_host() -> FakeHost {
    FakeHost::ubuntu2604()
        .with_ubuntu_units("facts/ssh-units.socket-idle")
        .failing("sshd -T", 255, &ubuntu_fixture("facts/sshd-T.idle-stderr"))
        // UB-SPIKE: `sshd -G` printed the same bytes as `sshd -T` in every state.
        .with_output("sshd -G", Ok(ubuntu_fixture("facts/sshd-T.stock")))
}

fn sshd_facts(facts: &BTreeMap<String, Fact>) -> BTreeMap<&str, &Fact> {
    facts
        .iter()
        .filter(|(key, _)| key.starts_with("sshd."))
        .map(|(key, fact)| (key.as_str(), fact))
        .collect()
}

fn sshd_runs(host: &FakeHost) -> Vec<String> {
    host.log()
        .into_iter()
        .filter(|e| e.starts_with("run /usr/sbin/sshd"))
        .collect()
}

#[test]
fn sshd_on_a_stock_server() {
    let host = FakeHost::ubuntu2604();
    let facts = facts_of(&host);
    for (key, value) in [
        ("sshd.permitrootlogin", json!("prohibit-password")),
        // Set by the cloud image's own sshd_config.d files; sshd's default is yes.
        ("sshd.passwordauthentication", json!(false)),
        ("sshd.permitemptypasswords", json!(false)),
        ("sshd.pubkeyauthentication", json!(true)),
        ("sshd.hostbasedauthentication", json!(false)),
        ("sshd.ignorerhosts", json!(true)),
        ("sshd.permituserenvironment", json!(false)),
        ("sshd.x11forwarding", json!(true)),
        ("sshd.usepam", json!(true)),
        ("sshd.allowtcpforwarding", json!("yes")),
        ("sshd.loglevel", json!("INFO")),
        ("sshd.maxauthtries", json!(6)),
        ("sshd.maxsessions", json!(10)),
        ("sshd.logingracetime", json!(120)),
        ("sshd.clientaliveinterval", json!(0)),
        ("sshd.clientalivecountmax", json!(3)),
        ("sshd.banner", json!("none")),
    ] {
        assert_eq!(ok(&facts, key), value, "{key}");
    }
    assert_eq!(ok(&facts, "sshd.ciphers").as_array().unwrap().len(), 6);
    assert_eq!(ok(&facts, "sshd.macs").as_array().unwrap().len(), 10);
    assert_eq!(
        ok(&facts, "sshd.kexalgorithms")[0],
        json!("mlkem768x25519-sha256")
    );
    assert_eq!(sshd_runs(&host), ["run /usr/sbin/sshd -T"]);
}

#[test]
fn sshd_is_read_before_anyone_has_connected_to_the_socket() {
    let host = idle_socket_host();
    let facts = facts_of(&host);
    assert_eq!(
        sshd_facts(&facts),
        sshd_facts(&facts_of(&FakeHost::ubuntu2604())),
        "the same settings as while ssh.service runs"
    );
    assert_eq!(
        sshd_runs(&host),
        ["run /usr/sbin/sshd -T", "run /usr/sbin/sshd -G"]
    );
    assert_eq!(
        ok(&facts, "service:ssh.service"),
        json!({"active": "inactive", "enabled": "disabled"})
    );
}

#[test]
fn warnings_before_the_missing_run_directory_do_not_hide_it() {
    // The review of #483 ran both with 26.04's sshd: `-T` succeeds once /run/sshd exists.
    for warning in [
        "/etc/ssh/sshd_config.d/20.conf line 1: Deprecated option UsePrivilegeSeparation\r\n",
        "Unable to load host key: /etc/ssh/ssh_host_missing_key\r\n",
    ] {
        let stderr = format!("{warning}Missing privilege separation directory: /run/sshd\r\n");
        let host = idle_socket_host().failing("sshd -T", 255, stderr.as_bytes());
        let facts = facts_of(&host);
        assert_eq!(ok(&facts, "sshd.maxauthtries"), json!(6), "{warning}");
        assert_eq!(
            sshd_runs(&host),
            ["run /usr/sbin/sshd -T", "run /usr/sbin/sshd -G"]
        );
    }
}

#[test]
fn sshd_g_is_run_for_the_missing_run_directory_only() {
    // Any other failure means an sshd that would not start, so its settings are not reported as effective. The
    // first two are the nearest to the message that counts, and after the first `sshd -G` would succeed.
    for stderr in [
        "/run/sshd must be owned by root and not group or world-writable.",
        "Privilege separation user sshd does not exist",
        "Missing privilege separation directory: /run/sshd-other",
        "Missing privilege separation directory: /run/sshd\nsshd: no hostkeys available -- exiting.",
        "sshd: no hostkeys available -- exiting.",
        "/etc/ssh/sshd_config: line 3: Bad configuration option: Nope",
        "",
    ] {
        let host = idle_socket_host().failing("sshd -T", 255, stderr.as_bytes());
        let facts = facts_of(&host);
        let last = stderr.lines().next_back().unwrap_or_default();
        let reason = unreadable(&facts, "sshd.usepam");
        assert!(reason.starts_with("sshd -T failed (exit status 255)"));
        assert!(reason.ends_with(last), "{reason}");
        assert_eq!(sshd_runs(&host), ["run /usr/sbin/sshd -T"], "{stderr}");
    }
}

#[test]
fn a_debian_host_with_ssh_stopped_reports_what_sshd_would_start_with() {
    // Not only ssh.socket: on Debian 13 too /run/sshd goes when ssh.service stops (review of #483). The settings are
    // reported, and the service's own state says that no sshd is running with them.
    let running = facts_of(&FakeHost::debian13());
    let stopped = FakeHost::debian13()
        .with_unit("ssh.service", "loaded", "inactive", "enabled")
        .failing(
            "sshd -T",
            255,
            b"Missing privilege separation directory: /run/sshd\r\n",
        )
        .with_output("sshd -G", Ok(super::fake::fixture("sshd-T.stock")));
    let facts = facts_of(&stopped);
    assert_eq!(sshd_facts(&facts), sshd_facts(&running));
    assert_eq!(
        ok(&facts, "service:ssh.service"),
        json!({"active": "inactive", "enabled": "enabled"})
    );
}

#[test]
fn both_reasons_are_given_when_sshd_g_fails_too() {
    // For example an OpenSSH older than 9.3, which has no -G.
    let host = idle_socket_host().failing("sshd -G", 1, b"sshd: illegal option -- G\n");
    let facts = facts_of(&host);
    assert_eq!(
        unreadable(&facts, "sshd.usepam"),
        "sshd -T failed (exit status 255): Missing privilege separation directory: /run/sshd; \
         sshd -G failed (exit status 1): sshd: illegal option -- G"
    );
    // Output that is not a configuration is named by the command that printed it.
    let host = idle_socket_host().with_output("sshd -G", Ok(b"usepam yes\n".to_vec()));
    let facts = facts_of(&host);
    assert_eq!(ok(&facts, "sshd.usepam"), json!(true));
    assert_eq!(
        unreadable(&facts, "sshd.banner"),
        "sshd -G did not print `banner`"
    );
}

#[test]
fn ssh_units_by_socket_and_by_service() {
    use super::fake::ubuntu_units;
    let state = |fixture: &str, unit: &str| {
        let host = FakeHost::ubuntu2604().with_ubuntu_units(fixture);
        let manifest = manifest::parse(&json!({"manifest_version": 1, "facts": [
            {"key": format!("service:{unit}"), "type": "service_state"}
        ]}))
        .unwrap();
        ok(&collect(&host, &manifest), &format!("service:{unit}"))
    };
    let is = |active: &str, enabled: &str| json!({"active": active, "enabled": enabled});
    for (fixture, service, socket) in [
        (
            "facts/ssh-units.socket",
            is("active", "disabled"),
            is("active", "enabled"),
        ),
        (
            "facts/ssh-units.socket-idle",
            is("inactive", "disabled"),
            is("active", "enabled"),
        ),
        (
            "facts/ssh-units.service",
            is("active", "enabled"),
            is("inactive", "disabled"),
        ),
    ] {
        assert_eq!(state(fixture, "ssh.service"), service, "{fixture}");
        assert_eq!(state(fixture, "ssh.socket"), socket, "{fixture}");
        assert_eq!(ubuntu_units(fixture).len(), 3);
    }
}

#[test]
fn login_and_password_policy() {
    let facts = facts_of(&FakeHost::ubuntu2604());
    assert_eq!(ok(&facts, "login_defs.pass_max_days"), json!(99999));
    assert_eq!(ok(&facts, "login_defs.pass_min_days"), json!(0));
    assert_eq!(ok(&facts, "login_defs.pass_warn_age"), json!(7));
    assert_eq!(ok(&facts, "login_defs.encrypt_method"), json!("YESCRYPT"));
    assert_eq!(ok(&facts, "useradd.inactive"), json!(-1));
    // 26.04's login.defs has no UMASK line, and libpam-pwquality is not installed: the host states nothing.
    assert_eq!(
        unreadable(&facts, "login_defs.umask"),
        "UMASK is not set in /etc/login.defs"
    );
    for key in [
        "minlen",
        "minclass",
        "maxrepeat",
        "retry",
        "dcredit",
        "ucredit",
        "lcredit",
        "ocredit",
    ] {
        assert!(
            unreadable(&facts, &format!("pwquality.{key}"))
                .starts_with("pwquality is not set up on this host"),
            "{key}"
        );
    }
}

#[test]
fn users_and_groups() {
    let facts = facts_of(&FakeHost::ubuntu2604());
    assert_eq!(ok(&facts, "users.uid0"), json!(["root"]));
    // user1 is the capture's own login. dhcpcd's /bin/false and sync's /bin/sync are not logins.
    assert_eq!(ok(&facts, "users.login"), json!(["root", "user1"]));
    let accounts = ok(&facts, "users.accounts");
    assert_eq!(accounts.as_array().unwrap().len(), 32);
    assert!(
        accounts
            .as_array()
            .unwrap()
            .contains(&json!("sshd:986:/run/sshd:/usr/sbin/nologin"))
    );
}

#[test]
fn automatic_updates_on_and_off() {
    let facts = facts_of(&FakeHost::ubuntu2604());
    assert_eq!(ok(&facts, "auto_updates.installed"), json!(true));
    assert_eq!(ok(&facts, "auto_updates.enabled"), json!(true));
    let off = FakeHost::ubuntu2604().with_output(
        "apt-config dump",
        Ok(ubuntu_fixture("facts/apt-config-dump.off")),
    );
    let facts = facts_of(&off);
    assert_eq!(ok(&facts, "auto_updates.installed"), json!(true));
    assert_eq!(ok(&facts, "auto_updates.enabled"), json!(false));
}

#[test]
fn ufw_off_and_on() {
    // ufw.service is active and enabled either way: only ufw.conf tells.
    let host = FakeHost::ubuntu2604();
    let facts = facts_of(&host);
    assert_eq!(
        ok(&facts, "service:ufw.service"),
        json!({"active": "active", "enabled": "enabled"})
    );
    assert_eq!(ok(&facts, "firewall.backend"), json!("ufw"));
    assert_eq!(ok(&facts, "firewall.enabled"), json!(false));
    let on = host.with_file("/etc/ufw/ufw.conf", &ubuntu_fixture("facts/ufw.conf.on"));
    let facts = facts_of(&on);
    assert_eq!(ok(&facts, "firewall.backend"), json!("ufw"));
    assert_eq!(ok(&facts, "firewall.enabled"), json!(true));
    // What the kernel then holds, which the agent may not ask for (no CAP_NET_ADMIN): ufw's own rules.
    let ruleset = String::from_utf8(ubuntu_fixture("facts/nft-list-ruleset.ufw-on")).unwrap();
    assert!(ruleset.contains("type filter hook input priority filter; policy drop;"));
    assert!(ruleset.contains("jump ufw-before-input"));
}

#[test]
fn services_running_and_enabled() {
    let facts = facts_of(&FakeHost::ubuntu2604());
    let running = ok(&facts, "services.running");
    let running = running.as_array().unwrap();
    assert_eq!(running.len(), 21);
    for unit in [
        "ssh.service",
        "chrony.service",
        "getty@tty1.service",
        "user@1000.service",
    ] {
        assert!(running.contains(&json!(unit)), "{unit}");
    }
    let enabled = ok(&facts, "services.enabled");
    let enabled = enabled.as_array().unwrap();
    assert_eq!(enabled.len(), 47);
    assert!(enabled.contains(&json!("unattended-upgrades.service")));
    // Socket-activated: SSH works, and its service is not enabled.
    assert!(!enabled.contains(&json!("ssh.service")));
}

#[test]
fn file_permissions() {
    let facts = facts_of(&FakeHost::ubuntu2604());
    let is = |mode: &str, group: &str| json!({"mode": mode, "owner": "root", "group": group});
    // sudo-rs reads /etc/sudoers, and ships it as classic sudo does.
    assert_eq!(ok(&facts, "file:/etc/sudoers"), is("0440", "root"));
    assert_eq!(ok(&facts, "file:/etc/shadow"), is("0640", "shadow"));
    assert_eq!(ok(&facts, "file:/etc/ssh/sshd_config"), is("0644", "root"));
    assert_eq!(ok(&facts, "file:/boot/grub/grub.cfg"), is("0600", "root"));
    assert_eq!(ok(&facts, "file:/etc/cron.d"), is("0755", "root"));
    assert_eq!(ok(&facts, "file:/etc/motd"), Value::Null);
}

#[test]
fn only_what_a_stock_server_does_not_state_is_unreadable() {
    // UB-FACTS: a fact that cannot be read on 26.04 is listed with its reason, never hidden.
    let facts = facts_of(&FakeHost::ubuntu2604());
    assert_eq!(facts.len(), server_manifest_parsed().facts.len());
    let not_ok: Vec<&str> = facts
        .iter()
        .filter(|(_, f)| f.state() != State::Ok)
        .map(|(k, _)| k.as_str())
        .collect();
    assert_eq!(
        not_ok,
        [
            "login_defs.umask",
            "pwquality.dcredit",
            "pwquality.lcredit",
            "pwquality.maxrepeat",
            "pwquality.minclass",
            "pwquality.minlen",
            "pwquality.ocredit",
            "pwquality.retry",
            "pwquality.ucredit",
        ]
    );
}

#[test]
fn the_servers_cis_spec_reads_the_facts_this_agent_reports() {
    // spec/rules/ubuntu_2604_stock_host_spec.rb evaluates the Ubuntu rules over this file, so the two halves
    // cannot drift: a reader that changes what a stock 26.04 server reports has to change it here first.
    let facts = facts_of(&FakeHost::ubuntu2604());
    let actual = serde_json::to_string_pretty(&facts).unwrap() + "\n";
    let root = env!("CARGO_MANIFEST_DIR");
    let committed =
        format!("{root}/../server/spec/fixtures/cis_rules/ubuntu-26.04-stock-facts.json");
    if std::fs::read_to_string(&committed).unwrap_or_default() != actual {
        let written = format!("{root}/target/ubuntu-26.04-stock-facts.json");
        std::fs::write(&written, actual).unwrap();
        panic!("the facts changed: check them, then copy {written} to {committed}");
    }
}
