//! The op-works baseline's evidence (UB-AGENT-EVIDENCE) over what UB-SPIKE captured on Ubuntu 26.04 LTS
//! (`tests/fixtures/ubuntu/`) and Debian 13 fixtures. The attached Pro states are built from the captured
//! detached file: no attached one has been captured yet (#379).

use std::collections::BTreeMap;

use serde_json::{Value, json};

use super::fake::{FakeHost, fixture, server_manifest, server_manifest_parsed, ubuntu_fixture};
use super::*;

const DOCKER_DEBIAN: &str =
    "download.docker.com_linux_debian_dists_trixie_stable_binary-amd64_Packages";
const DOCKER: &str = "download.docker.com_linux_ubuntu_dists_resolute_stable_binary-amd64_Packages";
const PGDG: &str =
    "apt.postgresql.org_pub_repos_apt_dists_resolute-pgdg_main_binary-amd64_Packages";

fn facts_of(host: &FakeHost) -> BTreeMap<String, Fact> {
    collect(host, &server_manifest_parsed())
}

fn ok(host: &FakeHost, key: &str) -> Value {
    let fact = &facts_of(host)[key];
    assert_eq!(fact.state(), State::Ok, "{key}: {fact:?}");
    fact.value().clone()
}

fn unreadable(host: &FakeHost, key: &str) -> String {
    let fact = &facts_of(host)[key];
    assert_eq!(fact.state(), State::Unreadable, "{key}: {fact:?}");
    fact.reason().unwrap().to_owned()
}

fn part(name: &str) -> Vec<u8> {
    ubuntu_fixture(&format!("evidence/apt/sources.list.d/{name}"))
}

fn index(name: &str) -> Vec<u8> {
    ubuntu_fixture(&format!("evidence/apt/lists/{name}"))
}

/// A Ubuntu host with one more sources file.
fn with_source(name: &str, text: &str) -> FakeHost {
    FakeHost::ubuntu2604().with_part(name, text.as_bytes())
}

fn sources_of(host: &FakeHost) -> Vec<String> {
    let all = ok(host, "apt.sources");
    let stock = ok(&FakeHost::ubuntu2604(), "apt.sources");
    let stock = stock.as_array().unwrap();
    all.as_array()
        .unwrap()
        .iter()
        .filter(|line| !stock.contains(line))
        .map(|line| line.as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn a_stock_ubuntu_server_gives_every_fact() {
    let host = FakeHost::ubuntu2604();
    for (key, value) in [
        (
            "apt.sources",
            json!([
                "archive.ubuntu.com resolute main universe restricted multiverse",
                "archive.ubuntu.com resolute-updates main universe restricted multiverse",
                "archive.ubuntu.com resolute-backports main universe restricted multiverse",
                "security.ubuntu.com resolute-security main universe restricted multiverse",
            ]),
        ),
        ("apt.vendor_packages", json!([])),
        ("pro.attached", json!(false)),
        ("pro.services", json!([])),
        ("pro.contract_expires", json!("not_present")),
        ("livepatch.state", json!("absent")),
        ("snaps.count", json!(0)),
        ("needrestart.mode", json!("ubuntu_auto")),
        ("kernel.metapackage", json!(["linux-virtual"])),
    ] {
        assert_eq!(ok(&host, key), value, "{key}");
    }
}

#[test]
fn a_debian_host_reads_its_package_sources_and_nothing_of_ubuntus() {
    let host = FakeHost::debian13();
    let facts = facts_of(&host);
    assert_eq!(
        ok(&host, "apt.sources"),
        json!([
            "deb.example.lan trixie main contrib non-free-firmware",
            "deb.example.lan trixie-updates main contrib non-free-firmware",
            "security.example.lan trixie-security main contrib non-free-firmware",
        ]),
        "the entry that is switched off is not there"
    );
    assert_eq!(ok(&host, "apt.vendor_packages"), json!([]));
    for key in [
        "pro.attached",
        "pro.services",
        "pro.contract_expires",
        "livepatch.state",
        "snaps.count",
        "needrestart.mode",
        "kernel.metapackage",
    ] {
        assert_eq!(
            facts[key],
            Fact::Unsupported("not applicable to this host's operating system".into()),
            "{key}"
        );
    }
    let touched = |what: &str| host.log().iter().any(|e| e.contains(what));
    for what in ["ubuntu-advantage", "needrestart", "snapd", "livepatch"] {
        assert!(!touched(what), "{what}");
    }
}

#[test]
fn a_host_whose_distribution_is_not_known_guesses_nothing() {
    let host = FakeHost::ubuntu2604().without_file("/etc/os-release");
    assert_eq!(
        unreadable(&host, "snaps.count"),
        "this host's operating system is not known: /usr/lib/os-release does not exist"
    );
    let host = FakeHost::ubuntu2604().with_file("/etc/os-release", b"NAME=x\n");
    assert!(unreadable(&host, "apt.sources").ends_with("/etc/os-release gives no ID"));
}

#[test]
fn a_manifest_without_the_new_fields_asks_every_host() {
    // The fields are optional: a fact with no `applies_to` is read wherever the agent runs.
    let manifest = manifest::parse(&json!({"manifest_version": 1, "facts": [
        {"key": "snaps.count", "type": "integer"},
        {"key": "apt.vendor_packages", "type": "string_list"}
    ]}))
    .unwrap();
    let facts = collect(&FakeHost::debian13(), &manifest);
    assert_eq!(facts["snaps.count"], Fact::Ok(json!(0)));
    assert_eq!(
        facts["apt.vendor_packages"],
        Fact::Unreadable("the manifest names no repositories for this fact".into())
    );
}

// --- apt.sources ---------------------------------------------------------------------------------

#[test]
fn one_line_and_deb822_sources_are_read() {
    let host = FakeHost::ubuntu2604()
        .with_part("docker.list", &part("docker.list"))
        .with_part("pgdg.sources", &part("pgdg.sources"));
    assert_eq!(
        sources_of(&host),
        [
            "download.docker.com resolute stable",
            "apt.postgresql.org resolute-pgdg main"
        ]
    );
}

#[test]
fn every_form_apt_accepts() {
    for (name, text, expected) in [
        ("a.list", "deb-src http://a.example.lan/x s main\n", vec![]),
        ("a.list", "# deb http://a.example.lan/x s main\n\n", vec![]),
        (
            "a.list",
            "deb [ arch=amd64  signed-by=/k ]\thttp://A.example.lan:3142/x  s  main  extra # why\n",
            vec!["a.example.lan:3142 s main extra"],
        ),
        (
            "a.list",
            "deb cdrom:[Debian GNU/Linux 13 _Trixie_]/ trixie main\n",
            vec!["cdrom: trixie main"],
        ),
        ("a.list", "deb file:/srv/repo ./\n", vec!["file: ./"]),
        (
            "a.list",
            "deb mirror+file:/etc/apt/mirrors.txt s main\ndeb mirror+http://m.example.lan/list s main\n",
            vec!["mirror+file: s main", "mirror+http:m.example.lan s main"],
        ),
        (
            "a.sources",
            "types: deb\nURIs: http://a.example.lan http://b.example.lan/y\nSuites: s\n t/\n# note\n\tu\nComponents: main\n",
            // `t/` is an exact path, which takes no components: apt refuses the stanza.
            vec!["error"],
        ),
        (
            "a.sources",
            "types: deb\nURIs: http://a.example.lan http://b.example.lan/y\nSuites: s\n# note\n\tu\nComponents: main\n",
            vec![
                "a.example.lan s main",
                "a.example.lan u main",
                "b.example.lan s main",
                "b.example.lan u main",
            ],
        ),
        (
            "a.sources",
            "Types: deb-src\nURIs: http://a.example.lan\nSuites: s\nComponents: main\n\n\nEnabled: FALSE\nTypes: deb\n",
            vec![],
        ),
        // Names apt ignores.
        ("a.list.save", "deb http://a.example.lan s main\n", vec![]),
        (".a.list", "deb http://a.example.lan s main\n", vec![]),
        ("a~b.list", "deb http://a.example.lan s main\n", vec![]),
    ] {
        let host = with_source(name, text);
        if expected == ["error"] {
            unreadable(&host, "apt.sources");
        } else {
            assert_eq!(sources_of(&host), expected, "{name}: {text}");
        }
    }
}

#[test]
fn a_password_in_a_source_is_never_reported() {
    for (name, text) in [
        ("a.list", "deb https://user:s3cret@a.example.lan/x s main\n"),
        (
            "a.list",
            "deb https://user:s3@cret@a.example.lan/x s main\n",
        ),
        (
            "a.list",
            "deb tor+https://user:s3cret@a.example.lan/x s main\n",
        ),
        // Lines that cannot be parsed: the reason names the line, never what it says.
        ("a.list", "deb https://user:s3cret@a.example.lan/x\n"),
        (
            "a.sources",
            "Types: deb\nURIs: https://user:s3cret@a.example.lan\n",
        ),
        ("a.sources", "https//user/s3cret\n"),
    ] {
        let host = with_source(name, text);
        let json = serde_json::to_string(&facts_of(&host)).unwrap();
        assert!(!json.contains("cret") && !json.contains("user:"), "{text}");
    }
}

#[test]
fn a_file_that_cannot_be_read_or_parsed_makes_the_sources_unknown() {
    let path = "/etc/apt/sources.list.d/a.list";
    for (text, line) in [
        ("deb http://a.example.lan\n", 1),
        ("\ndebs http://a.example.lan s main\n", 2),
        ("deb http://a.example.lan s\n", 1),
        ("deb [arch=amd64 http://a.example.lan s main\n", 1),
        ("deb a.example.lan s main\n", 1),
        ("deb https:///x s main\n", 1),
    ] {
        let host = with_source("a.list", text);
        assert_eq!(
            unreadable(&host, "apt.sources"),
            format!("{path} line {line} could not be parsed"),
            "{text}"
        );
        // A repository might be in the part that was not understood.
        assert!(unreadable(&host, "apt.vendor_packages").contains("could not be parsed"));
    }
    for text in [
        "Suites: s\n",
        " leading\n",
        "Types: rpm\nURIs: http://a\nSuites: s\nComponents: m\n",
    ] {
        let host = with_source("a.sources", text);
        assert!(unreadable(&host, "apt.sources").ends_with("line 1 could not be parsed"));
    }
    let host = with_source("a.list", "").denying(path);
    assert!(unreadable(&host, "apt.sources").starts_with("permission denied"));
    let host = FakeHost::ubuntu2604().with_part("a.list", b"\xff");
    assert!(unreadable(&host, "apt.sources").ends_with("is not UTF-8"));
    let host = FakeHost::ubuntu2604().denying("/etc/apt/sources.list.d");
    assert!(unreadable(&host, "apt.sources").starts_with("permission denied"));
    let bare = FakeHost::default().with_file("/etc/os-release", b"ID=debian\n");
    assert!(unreadable(&bare, "apt.sources").starts_with("neither /etc/apt/sources.list nor"));
}

#[test]
fn more_sources_than_the_manifest_allows_are_unreadable_not_cut() {
    let text: String = (0..61)
        .map(|n| format!("deb http://h{n}.example.lan s main\n"))
        .collect();
    let reason = unreadable(&with_source("a.list", &text), "apt.sources");
    assert!(
        reason.contains("65 entries, and the manifest allows at most 64"),
        "{reason}"
    );
}

// --- apt.vendor_packages -------------------------------------------------------------------------

fn docker_host() -> FakeHost {
    FakeHost::ubuntu2604()
        .with_part("docker.list", &part("docker.list"))
        .with_index(DOCKER, &index(DOCKER))
}

#[test]
fn a_package_from_an_allow_listed_repository_is_named() {
    // The listing has docker-compose-plugin at one of the two versions the index offers.
    assert_eq!(
        ok(&docker_host(), "apt.vendor_packages"),
        json!(["docker-compose-plugin amd64 5.8.1-1~ubuntu.26.04~resolute download.docker.com"])
    );
    let older = String::from_utf8(index(DOCKER))
        .unwrap()
        .replace("5.8.1-1~", "5.8.2-1~");
    let host = docker_host().with_index(DOCKER, older.as_bytes());
    assert_eq!(
        ok(&host, "apt.vendor_packages"),
        json!([]),
        "only the exact version counts"
    );
}

#[test]
fn both_vendors_and_an_architecture_independent_package() {
    let listing = [
        "installed\tpostgresql-18\tamd64\t18.7-1.pgdg26.04+2\tpostgresql-18",
        "installed\tbarman\tall\t3.21.0-1.pgdg26.04+1\tbarman",
        "installed\tapgdiff\tall\t2.7.0-1\tapgdiff",
        "installed\tcontainerd.io\tamd64\t2.2.2-1~ubuntu.26.04~resolute\tcontainerd.io",
    ]
    .join("\n");
    let host = docker_host()
        .with_part("pgdg.sources", &part("pgdg.sources"))
        .with_index(PGDG, &index(PGDG))
        .with_output("dpkg-query --show", Ok(listing.into_bytes()));
    assert_eq!(
        ok(&host, "apt.vendor_packages"),
        json!([
            "barman all 3.21.0-1.pgdg26.04+1 apt.postgresql.org",
            "containerd.io amd64 2.2.2-1~ubuntu.26.04~resolute download.docker.com",
            "postgresql-18 amd64 18.7-1.pgdg26.04+2 apt.postgresql.org",
        ])
    );
}

#[test]
fn debians_vendor_repository_on_debian() {
    let docker = fixture(&format!("apt/lists/{DOCKER_DEBIAN}"));
    let listing = "installed\tdocker-ce\tamd64\t5:29.1.3-1~debian.13~trixie\tdocker-ce\n";
    let host = FakeHost::debian13()
        .with_part(
            "docker.sources",
            &fixture("apt/sources.list.d/docker.sources"),
        )
        .with_index(DOCKER_DEBIAN, &docker)
        .with_output("dpkg-query --show", Ok(listing.into()));
    assert_eq!(
        ok(&host, "apt.vendor_packages"),
        json!(["docker-ce amd64 5:29.1.3-1~debian.13~trixie download.docker.com"])
    );
}

#[test]
fn only_the_allow_listed_repositories_indexes_are_opened() {
    let other = "vendor.example.lan_apt_dists_stable_main_binary-amd64_Packages";
    let host = docker_host()
        .with_part(
            "v.list",
            b"deb https://vendor.example.lan/apt stable main\n",
        )
        .with_index(
            other,
            b"Package: curl\nArchitecture: amd64\nVersion: 8.18.0-1ubuntu2.9\n",
        );
    assert_eq!(
        ok(&host, "apt.vendor_packages").as_array().unwrap().len(),
        1
    );
    let log = host.log();
    let read: Vec<&String> = log
        .iter()
        .filter(|e| e.starts_with("read /var/lib/apt/lists/"))
        .collect();
    assert!(
        read.iter()
            .all(|e| e.contains("/download.docker.com_") || e.contains("/apt.postgresql.org_")),
        "{read:?}"
    );
    assert!(!log.iter().any(|e| e == "list /var/lib/apt/lists"));
}

#[test]
fn an_index_that_is_missing_compressed_or_too_large_is_not_an_empty_one() {
    let host = FakeHost::ubuntu2604().with_part("docker.list", &part("docker.list"));
    assert_eq!(
        unreadable(&host, "apt.vendor_packages"),
        "the package index of download.docker.com resolute has not been fetched (apt-get update)"
    );
    // apt keeps no file for an empty index: the release file says that it was fetched.
    let fetched = host.with_index(
        "download.docker.com_linux_ubuntu_dists_resolute_InRelease",
        b"x",
    );
    assert_eq!(ok(&fetched, "apt.vendor_packages"), json!([]));
    let compressed = fetched.with_index(&format!("{DOCKER}.lz4"), b"x");
    assert!(
        unreadable(&compressed, "apt.vendor_packages")
            .ends_with("is compressed, which this agent does not read")
    );
    let path = format!("/var/lib/apt/lists/{DOCKER}");
    let denied = docker_host().denying(&path);
    assert!(unreadable(&denied, "apt.vendor_packages").starts_with("permission denied"));
}

#[test]
fn a_listing_that_cannot_be_had_leaves_the_vendor_packages_unknown() {
    let host = docker_host().with_output(
        "dpkg-query --show",
        Err(RunError::TimedOut(Duration::from_secs(20))),
    );
    assert!(unreadable(&host, "apt.vendor_packages").contains("did not finish"));
    assert!(unreadable(&host, "kernel.metapackage").contains("did not finish"));
}

#[test]
fn a_repository_the_manifest_words_badly_is_refused_whole() {
    let good =
        json!({"host": "v.example.lan", "path": "a/b", "suite": "s", "components": ["main"]});
    let bad = |field: &str, value: Value| {
        let mut repository = good.clone();
        repository[field] = value;
        repository
    };
    for repository in [
        bad("host", json!("../../../etc")),
        bad("host", json!("")),
        bad("host", json!("a/b")),
        bad("path", json!("a/../../etc")),
        bad("path", json!("a_b")),
        bad("path", json!("a\u{0}b")),
        bad("path", json!(7)),
        bad("suite", json!("s/t")),
        bad("suite", json!("*")),
        bad("components", json!([])),
        bad("components", json!([".."])),
        bad("components", json!("main")),
        json!("v.example.lan"),
    ] {
        let manifest = manifest::parse(&json!({"manifest_version": 1, "facts": [
            {"key": "apt.vendor_packages", "type": "string_list",
             "repositories": {"ubuntu": [good, repository]}}
        ]}))
        .unwrap();
        let host = FakeHost::ubuntu2604();
        let facts = collect(&host, &manifest);
        assert_eq!(
            facts["apt.vendor_packages"],
            Fact::Unreadable(
                "the manifest's list of repositories is not one this agent can use".into()
            ),
            "{repository}"
        );
        assert!(!host.log().iter().any(|e| e.contains("/var/lib/apt")));
    }
}

// --- Ubuntu Pro ----------------------------------------------------------------------------------

/// The captured detached status file as an attached one: each service enabled or not, the contract's expiry,
/// and values like the ones that must never be reported.
fn pro_host(enabled: &[&str], expires: Value) -> FakeHost {
    let mut status: Value =
        serde_json::from_slice(&ubuntu_fixture("evidence/pro/status.json.detached")).unwrap();
    status["attached"] = json!(true);
    status["expires"] = expires;
    status["machine_id"] = json!("SECRET-machine");
    status["account"]["name"] = json!("SECRET-account");
    status["contract"]["id"] = json!("SECRET-contract");
    status["machineToken"] = json!("SECRET-token");
    for service in status["services"].as_array_mut().unwrap() {
        let on = enabled.contains(&service["name"].as_str().unwrap());
        service["status"] = json!(if on { "enabled" } else { "disabled" });
        service["resourceToken"] = json!("SECRET-token");
    }
    FakeHost::ubuntu2604()
        .with_file(pro::STATUS, status.to_string().as_bytes())
        .with_file(
            "/var/lib/ubuntu-advantage/private/machine-token.json",
            b"SECRET-token",
        )
}

#[test]
fn an_attached_host_reports_its_services_and_expiry_and_nothing_else() {
    let expires = json!("2027-01-31T00:00:00+00:00");
    for services in [
        &["esm-apps", "esm-infra"][..],
        &["esm-infra"],
        &["esm-apps"],
        &["esm-apps", "esm-infra", "livepatch"],
        &[],
    ] {
        let host = pro_host(services, expires.clone());
        assert_eq!(ok(&host, "pro.attached"), json!(true));
        assert_eq!(ok(&host, "pro.services"), json!(services));
        assert_eq!(ok(&host, "pro.contract_expires"), json!("2027-01-31"));
        let facts = facts_of(&host);
        assert_eq!(facts.keys().filter(|k| k.starts_with("pro.")).count(), 3);
        assert!(!serde_json::to_string(&facts).unwrap().contains("SECRET"));
        assert!(
            !host.log().iter().any(|e| e.contains("private")),
            "the private directory is not even looked at"
        );
    }
}

#[test]
fn the_contracts_expiry_date() {
    assert_eq!(
        ok(&pro_host(&[], Value::Null), "pro.contract_expires"),
        json!("not_present")
    );
    for malformed in [json!("soon SECRET"), json!(""), json!(20270131), json!({})] {
        let host = pro_host(&["esm-infra"], malformed);
        assert_eq!(
            unreadable(&host, "pro.contract_expires"),
            "the contract's expiry date in the Pro client's status file could not be parsed"
        );
        assert_eq!(ok(&host, "pro.services"), json!(["esm-infra"]));
    }
}

#[test]
fn a_pro_status_that_cannot_be_read_is_not_detached() {
    let all = ["pro.attached", "pro.services", "pro.contract_expires"];
    for text in [
        "",
        "{",
        "[]",
        "{\"attached\": \"SECRET\"}",
        "{\"services\": []}",
    ] {
        let host = FakeHost::ubuntu2604().with_file(pro::STATUS, text.as_bytes());
        for key in all {
            assert_eq!(
                unreadable(&host, key),
                "the Pro client's status file could not be parsed"
            );
        }
    }
    let host = FakeHost::ubuntu2604().denying(pro::STATUS);
    assert!(unreadable(&host, "pro.attached").starts_with("permission denied"));
    // Attached, and the file does not say which services.
    for services in [
        "null",
        "[{\"name\": \"esm-infra\"}]",
        "[{\"name\": \"SECRET\", \"status\": \"enabled\"}]",
    ] {
        let text = format!("{{\"attached\": true, \"services\": {services}}}");
        let host = FakeHost::ubuntu2604().with_file(pro::STATUS, text.as_bytes());
        assert_eq!(ok(&host, "pro.attached"), json!(true));
        assert!(!unreadable(&host, "pro.services").contains("SECRET"));
    }
    // No file: detached only where the client is not installed either.
    let host = FakeHost::ubuntu2604().without_file(pro::STATUS);
    assert!(unreadable(&host, "pro.attached").contains("does not exist"));
    let host = host.without_file("/usr/bin/pro");
    assert_eq!(ok(&host, "pro.attached"), json!(false));
    assert_eq!(ok(&host, "pro.contract_expires"), json!("not_present"));
}

// --- needrestart, snaps, Livepatch, the kernel ---------------------------------------------------

#[test]
fn needrestarts_effective_mode_in_every_configuration_the_spike_measured() {
    let nr = |name: &str| ubuntu_fixture(&format!("evidence/needrestart/{name}"));
    let main = "/etc/needrestart/needrestart.conf";
    let hook = "/etc/apt/apt.conf.d/99needrestart";
    let drop_in = |host: FakeHost, name: &str, text: &[u8]| {
        host.with_dir("/etc/needrestart/conf.d", &["README", name])
            .with_file(&format!("/etc/needrestart/conf.d/{name}"), text)
    };
    let stock = FakeHost::ubuntu2604;
    let list = nr("conf.d/50-restart.conf.l");
    assert_eq!(ok(&stock(), "needrestart.mode"), json!("ubuntu_auto"));
    let a = || stock().with_file(main, &nr("needrestart.conf.a"));
    assert_eq!(ok(&a(), "needrestart.mode"), json!("a"));
    for host in [stock(), a()] {
        let host = drop_in(host, "50-restart.conf", &list);
        assert_eq!(ok(&host, "needrestart.mode"), json!("l"));
    }
    let no_mode = stock().with_file(hook, &nr("99needrestart.without-m-u"));
    assert_eq!(ok(&no_mode, "needrestart.mode"), json!("i"));
    assert_eq!(
        ok(&stock().without_file(hook), "needrestart.mode"),
        json!("i")
    );
    let absent = stock().without_file("/usr/sbin/needrestart");
    assert_eq!(ok(&absent, "needrestart.mode"), json!("absent"));

    // A later drop-in that says nothing about the mode leaves it as it was.
    let later = drop_in(stock(), "50-restart.conf", &list)
        .with_dir(
            "/etc/needrestart/conf.d",
            &["50-restart.conf", "90-ui.conf"],
        )
        .with_file(
            "/etc/needrestart/conf.d/90-ui.conf",
            b"$nrconf{ui_mode} = 'e';\n",
        );
    assert_eq!(ok(&later, "needrestart.mode"), json!("l"));

    // The main file is what reads conf.d: without its lines a drop-in changes nothing.
    let alone = drop_in(stock(), "50-restart.conf", &list).with_file(main, b"# empty\n");
    assert_eq!(ok(&alone, "needrestart.mode"), json!("ubuntu_auto"));
    let unclear = drop_in(stock(), "50-restart.conf", b"\n$nrconf{restart} = $x;\n");
    assert_eq!(
        unreadable(&unclear, "needrestart.mode"),
        "/etc/needrestart/conf.d/50-restart.conf line 2 uses the restart mode in a way this agent cannot read"
    );
    for path in [main, hook, "/etc/needrestart/conf.d"] {
        let reason = unreadable(&stock().denying(path), "needrestart.mode");
        assert!(reason.starts_with("permission denied"), "{path}: {reason}");
    }
}

#[test]
fn snaps_are_counted_by_name_not_by_revision() {
    let dir = "/var/lib/snapd/snaps";
    let files = [
        "core_17292.snap",
        "core_17300.snap",
        "hello-world_29.snap",
        "partial",
        "snapd_28332.snap",
    ];
    let host = FakeHost::ubuntu2604().with_dir(dir, &files);
    // The three of the captured `snap list`.
    assert_eq!(ok(&host, "snaps.count"), json!(3));
    let bare = FakeHost::default().with_file("/etc/os-release", b"ID=ubuntu\n");
    assert_eq!(ok(&bare, "snaps.count"), json!(0), "no snapd at all");
    let host = host.denying(dir);
    assert!(unreadable(&host, "snaps.count").starts_with("permission denied"));
    assert!(!host.log().iter().any(|e| e.contains("state.json")));
}

#[test]
fn livepatchs_state() {
    let unit = "snap.canonical-livepatch.canonical-livepatchd.service";
    let patches = "/sys/kernel/livepatch";
    let host = |active: &str| FakeHost::ubuntu2604().with_unit(unit, "loaded", active, "enabled");
    let patched = |host: FakeHost, on: &[u8]| {
        host.with_dir(patches, &["livepatch_a"])
            .with_file(&format!("{patches}/livepatch_a/enabled"), on)
    };
    for (host, state) in [
        (FakeHost::ubuntu2604(), "absent"),
        (host("inactive"), "disabled"),
        (host("failed"), "disabled"),
        (host("active"), "enabled"),
        (host("activating"), "enabled"),
        (patched(host("active"), b"1\n"), "applied"),
        (patched(host("active"), b"0\n"), "enabled"),
        // The kernel decides: a patch in effect counts whatever became of the client.
        (patched(FakeHost::ubuntu2604(), b"1\n"), "applied"),
    ] {
        assert_eq!(ok(&host, "livepatch.state"), json!(state));
    }
    let host = FakeHost::ubuntu2604().denying(patches);
    assert!(unreadable(&host, "livepatch.state").starts_with("permission denied"));
    let host = FakeHost::ubuntu2604().with_dir(patches, &["livepatch_a"]);
    assert!(unreadable(&host, "livepatch.state").contains("does not exist"));
}

#[test]
fn kernel_metapackages() {
    let host = |lines: &[(&str, &str)]| {
        let listing: String = lines
            .iter()
            .map(|(name, source)| format!("installed\t{name}\tamd64\t7.0.0-48.48\t{source}\n"))
            .collect();
        FakeHost::ubuntu2604().with_output("dpkg-query --show", Ok(listing.into_bytes()))
    };
    let meta = "linux-meta";
    for (lines, names) in [
        (
            vec![
                ("linux-generic", meta),
                ("linux-image-generic", meta),
                ("linux-headers-generic", meta),
                ("linux-tools-generic", meta),
            ],
            json!(["linux-generic"]),
        ),
        (
            vec![
                ("linux-generic-hwe-26.04", "linux-meta-hwe-7.2"),
                ("linux-image-generic-hwe-26.04", "linux-meta-hwe-7.2"),
            ],
            json!(["linux-generic-hwe-26.04"]),
        ),
        // The HWE track with only its image package installed is still the HWE track.
        (
            vec![
                ("linux-generic", meta),
                ("linux-image-generic-hwe-26.04", meta),
            ],
            json!(["linux-generic", "linux-image-generic-hwe-26.04"]),
        ),
        (
            vec![
                ("linux-image-7.0.0-48-generic", "linux-signed"),
                ("linux-base", "linux-base"),
            ],
            json!([]),
        ),
    ] {
        assert_eq!(ok(&host(&lines), "kernel.metapackage"), names);
    }
}

#[test]
fn the_dpkg_listing_and_the_sources_are_read_once_for_every_fact() {
    let host = docker_host();
    collect(&host, &server_manifest_parsed());
    let count = |what: &str| host.log().iter().filter(|e| e.starts_with(what)).count();
    assert_eq!(count("run /usr/bin/dpkg-query"), 1);
    assert_eq!(count("read /etc/apt/sources.list.d/docker.list"), 1);
    assert_eq!(count("read /etc/os-release"), 1);
}

#[test]
fn the_real_host_streams_an_index_and_refuses_a_secret_behind_a_link() {
    use crate::test_support::TempDir;
    use std::path::Path;
    fn package(line: &[u8]) -> bool {
        line.starts_with(b"Package:")
    }
    let dir = TempDir::new();
    let long = "x".repeat(crate::fsx::MAX_LINE + 1);
    let text = format!("Package: a\nDescription: b\nPackage: {long}\nPackage: c\nPackage: last");
    let file = dir.write("Packages", &text);
    let read = |path: &Path, max: u64| host::RealHost::new().filter_lines(path, max, package);
    assert_eq!(
        read(&file, 1 << 20).unwrap(),
        b"Package: a\nPackage: c\nPackage: last\n"
    );
    assert_eq!(read(&file, text.len() as u64).unwrap().len(), 36);
    let error = read(&file, text.len() as u64 - 1).unwrap_err();
    assert!(error.to_string().starts_with("larger than"), "{error}");
    assert!(read(dir.root(), 1 << 20).is_err(), "not a regular file");
    let secret = dir.write("shadow", "Package: root\n");
    let link = dir.path("link");
    std::os::unix::fs::symlink(&secret, &link).unwrap();
    assert_eq!(
        read(&link, 1 << 20).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
}

#[test]
fn the_published_repositories_are_the_two_the_owner_allows() {
    let manifest = server_manifest();
    let fact = manifest["facts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["key"] == "apt.vendor_packages")
        .unwrap();
    for id in ["debian", "ubuntu"] {
        let hosts: Vec<&str> = fact["repositories"][id]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["host"].as_str().unwrap())
            .collect();
        assert_eq!(hosts, ["download.docker.com", "apt.postgresql.org"]);
    }
}
