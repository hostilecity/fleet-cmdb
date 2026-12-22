"""Tests for the analyser inside collect.sh: sanitising, the leak check and safe writes.

Run with: python3 -I script/ub-spike/test_collect.py
The analyser is the Python heredoc in collect.sh; this extracts it, stubs what it discovers on a
machine (so no real identifier is needed), and runs it on files written to a temporary directory.
"""
import importlib.util
import os
import re
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))


def load_analyser():
    with open(os.path.join(HERE, "collect.sh")) as f:
        script = f.read()
    body = re.search(r"<<'PYEOF'\n(.*?)\nPYEOF\n", script, re.S).group(1)
    path = os.path.join(tempfile.mkdtemp(), "ubspike.py")
    with open(path, "w") as f:
        f.write(body)
    spec = importlib.util.spec_from_file_location("ubspike", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


u = load_analyser()

# What discover() would find on a VM with a local mirror, an IP-literal source, an IPv6 apt proxy,
# a user and a machine-id. All of them are documentation or made-up values.
NAMES = {"mirror.corp-example.internal", "vmsecret", "[fd00:abcd:12::9]"}
DOMAINS = {"corp-example.internal", "internal"}
IPS = {"10.1.2.3", "2001:470:1f0b::5", "fe80::1c2b:3cff:fe4d:5e6f"}
MACS = {"52:54:00:12:34:56", "1e:2b:3c:4d:5e:6f"}  # the second gives fe80::1c2b:3cff:fe4d:5e6f (EUI-64)
USERS = {"jrealname": "user1"}
MACHINE_IDS = {"3f1c2e5d7a9b4c6d8e0f1a2b3c4d5e6f"}
SECRETS = ["mirror.corp-example.internal", "vmsecret", "10.1.2.3", "fd00:abcd:12::9", "2001:470:1f0b",
           "1c2b:3cff:fe4d:5e6f", "52:54:00:12:34:56", "jrealname", "3f1c2e5d7a9b", "corp-example.internal"]


class Base(unittest.TestCase):
    def setUp(self):
        u.discover = lambda: (set(NAMES), set(DOMAINS), set(IPS), set(MACS), dict(USERS), set(), set(MACHINE_IDS))
        u.os.uname = lambda: type("Uname", (), {"nodename": "vmsecret"})()
        self.root = tempfile.mkdtemp()
        os.makedirs(os.path.join(self.root, "meta"))

    def put(self, rel, text):
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)

    def get(self, rel):
        with open(os.path.join(self.root, rel)) as f:
            return f.read()

    def run_all(self):
        u.sanitise(self.root, ["feeds"])
        u.check(self.root)


class Sanitise(Base):
    def test_apt_list_file_names_ending_in_underscore(self):
        self.put("host/apt-lists.txt",
                 "-rw-r--r-- 1 root root 9 mirror.corp-example.internal_ubuntu_dists_resolute_InRelease\n"
                 "-rw-r--r-- 1 root root 9 10.1.2.3_ubuntu_dists_resolute_main_binary-amd64_Packages\n")
        self.run_all()
        out = self.get("host/apt-lists.txt")
        self.assertIn("host-1.example.lan_ubuntu_dists_resolute_InRelease", out)
        self.assertRegex(out, r"192\.0\.2\.\d+_ubuntu_dists_resolute_main")
        for s in SECRETS:
            self.assertNotIn(s, out)

    def test_tsv_list_column_replaced_version_column_kept(self):
        self.put("host/kernel-archive.tsv",
                 "package\tversion\tsource\tsource_version\tsection\tlist\n"
                 "linux-image-7.0.0-22-generic\t10.1.2.3-1\tlinux-signed\t7.0.0-22.22\tkernel\t"
                 "10.1.2.3_ubuntu_dists_resolute_main_binary-amd64_Packages\n")
        self.put("host/dpkg-query.tsv", "installed\tlibfoo\tamd64\t10.1.2.3-1\tfoo\n")
        self.run_all()
        row = self.get("host/kernel-archive.tsv").splitlines()[1].split("\t")
        self.assertEqual(row[1], "10.1.2.3-1")
        self.assertTrue(row[5].startswith("192.0.2."))
        self.assertIn("\t10.1.2.3-1\t", self.get("host/dpkg-query.tsv"))
        self.assertIn("version column", self.get("meta/leak-check.txt"))

    def test_ipv6_compressed_bracketed_and_respelled(self):
        self.put("config/apt-config-dump.txt",
                 'Acquire::http::Proxy "http://[fd00:abcd:12::9]:3142";\n'
                 'Acquire::https::Proxy "http://[fd00:dead::7]:3142/";\n'
                 'X "2001:470:1f0b:0:0:0:0:5";\n')
        self.put("host/notes.txt", "seen at 2001:470:1f0b:0::5 and fe80::1c2b:3cff:fe4d:5e6f%eth0\n")
        self.run_all()
        dump = self.get("config/apt-config-dump.txt")
        self.assertNotIn("fd00:", dump)
        self.assertNotIn("2001:470", dump)
        notes = self.get("host/notes.txt")
        self.assertNotIn("2001:470", notes)
        # Link-local stays link-local; only the MAC-derived interface identifier is replaced.
        self.assertIn("fe80::", notes)
        self.assertNotIn("1c2b:3cff:fe4d:5e6f", notes)

    def test_network_prefixes_kept_lan_subnet_replaced(self):
        # `ip -6 route` always has fe80::/64, so fe80:: itself is discovered on every host.
        IPS.add("fe80::")
        try:
            self.put("config/files/etc/ufw/before6.rules",
                     "-A in -s fe80::/10 -d fe80::/10 -p udp --sport 547 --dport 546 -j ACCEPT\n"
                     "-A x -s 192.168.0.0/16\n-A y -s 10.9.8.0/24\n-A z -d ff02::fb -s ::1\n")
            self.put("host/nft.txt", "ip6 saddr fe80::/10 ip6 daddr ff02::1:2 udp dport 547 accept\n")
            self.run_all()
        finally:
            IPS.discard("fe80::")
        rules = self.get("config/files/etc/ufw/before6.rules")
        self.assertIn("-s fe80::/10 -d fe80::/10", rules)
        self.assertIn("ff02::fb -s ::1", rules)
        self.assertIn("fe80::/10", self.get("host/nft.txt"))
        self.assertIn("192.168.0.0/16", rules)
        self.assertNotIn("10.9.8.0", rules)

    def test_hostname_user_machine_id_mac(self):
        self.put("host/os-release",
                 "x vmsecret-backup jrealname kvmsecret2 3f1c2e5d7a9b4c6d8e0f1a2b3c4d5e6f 52:54:00:12:34:56\n")
        self.put("config/files/etc/passwd", "jrealname:x:1000:1000:Jane Realname,,,:/home/jrealname:/bin/bash\n")
        self.run_all()
        out = self.get("host/os-release")
        self.assertIn("vm-01-backup", out)
        self.assertIn("kvmsecret2", out)  # another word, not the hostname
        self.assertIn("user1", out)
        self.assertNotIn("3f1c2e5d", out)
        self.assertNotIn("52:54:00:12:34:56", out)
        self.assertEqual(self.get("config/files/etc/passwd"), "user1:x:1000:1000::/home/user1:/bin/bash\n")

    def test_single_label_domain_only_as_a_whole_label(self):
        self.put("config/sshd-T.txt", "subsystem sftp internal-sftp\nx db.internal internal\n")
        self.run_all()
        out = self.get("config/sshd-T.txt")
        self.assertIn("subsystem sftp internal-sftp", out)
        self.assertIn("x db.example.lan example.lan", out)

    def test_the_root_search_domain_is_not_a_domain(self):
        # `search .` in resolv.conf, which systemd-resolved writes on a host with no search domain.
        DOMAINS.add(".")
        try:
            self.put("config/notes.txt", "one . two ... x.internal\n")
            self.run_all()  # the leak check passes too
        finally:
            DOMAINS.discard(".")
        self.assertEqual(self.get("config/notes.txt"), "one . two ... x.example.lan\n")

    def test_ipv6_mirror_with_port_in_apt_list_names(self):
        self.put("host/apt-lists.txt", "-rw-r--r-- 1 root root 9 fd00:abcd:12::9:3142_ubuntu_dists_resolute_InRelease\n")
        self.run_all()
        out = self.get("host/apt-lists.txt")
        self.assertRegex(out, r"2001:db8::[0-9a-f]+:3142_ubuntu_dists_resolute_InRelease")
        self.assertNotIn("fd00", out)

    def test_password_with_slash_and_at(self):
        self.put("config/apt-config-dump.txt",
                 'Acquire::http::Proxy "http://bob:pa/ss@w@mirror.corp-example.internal:3128";\n')
        self.run_all()
        self.assertEqual(self.get("config/apt-config-dump.txt"),
                         'Acquire::http::Proxy "http://<redacted>@host-1.example.lan:3128";\n')

    def test_discovery_reads_the_host_after_the_last_at(self):
        names, ips = u.hosts_in('Acquire::http::Proxy "http://bob:pa/ss@w@proxy.corp-example.internal:3128";')
        self.assertEqual(names, {"proxy.corp-example.internal"})
        names, ips = u.hosts_in("deb http://[fd00:abcd:12::9]:3142/ubuntu resolute main")
        self.assertEqual(ips, {"fd00:abcd:12::9"})

    def test_apt_placeholders_are_not_credentials(self):
        line = 'Acquire::Changelogs::URI::Origin::Ubuntu "https://changelogs.ubuntu.com/changelogs/pool/@CHANGEPATH@/changelog";\n'
        self.put("config/apt-config-dump.txt", line + 'X "http://bob:p@CHANGEPATH@mirror.corp-example.internal/";\n')
        self.run_all()
        self.assertEqual(self.get("config/apt-config-dump.txt"), line + 'X "http://<redacted>@host-1.example.lan/";\n')
        names, _ips = u.hosts_in(line)
        self.assertEqual(names, {"changelogs.ubuntu.com"})

    def test_every_placeholder_apt_ships_is_kept(self):
        # As Ubuntu 26.04's `apt-config dump` prints them.
        text = ('A "https://metadata.ftp-master.debian.org/changelogs/@CHANGEPATH@_changelog";\n'
                'B "https://changelogs.ubuntu.com/changelogs/pool/@CHANGEPATH@/changelog";\n'
                'C "https://snapshot.debian.org/archive/debian/@SNAPSHOTID@/";\n'
                'D "https://snapshot.ubuntu.com/@SNAPSHOTID@/";\n')
        self.put("config/apt-config-dump.txt", text)
        self.run_all()
        self.assertEqual(self.get("config/apt-config-dump.txt"), text)

    def test_a_password_around_a_placeholder_is_removed(self):
        # Malformed URLs too: a "/" in the password makes what is before it look like a host.
        host = "mirror.corp-example.internal"
        for secret in ("tok/en@CHANGEPATH", "tok/@CHANGEPATH@en", "tok/@CHANGEPATH@/en", "tok/en@SNAPSHOTID@/x",
                       "tok/@CHANGEPATH@_changelog/en", "bob:p@CHANGEPATH", "bob:p/@CHANGEPATH@/w",
                       "tok/@CHANGEPATH"):
            with self.subTest(secret):
                self.put("config/apt-config-dump.txt", f'X "http://{secret}@{host}/";\n')
                self.run_all()
                self.assertEqual(self.get("config/apt-config-dump.txt"), 'X "http://<redacted>@host-1.example.lan/";\n')
        # Not a segment of its own, so not apt's, with no host after it either.
        self.put("config/apt-config-dump.txt", 'X "http://tok/en@CHANGEPATH@/";\n')
        self.run_all()
        self.assertEqual(self.get("config/apt-config-dump.txt"), 'X "http://<redacted>@/";\n')

    def test_url_credentials(self):
        self.put("config/apt-config-dump.txt", 'Acquire::http::Proxy "http://bob:hunter2@mirror.corp-example.internal:3128";\n')
        self.run_all()
        self.assertEqual(self.get("config/apt-config-dump.txt"),
                         'Acquire::http::Proxy "http://<redacted>@host-1.example.lan:3128";\n')


class LeakCheck(Base):
    def test_a_value_written_after_sanitising_fails_the_check(self):
        u.sanitise(self.root, ["feeds"])
        self.put("summary.md", "late: mirror.corp-example.internal_ubuntu and 10.1.2.3_ubuntu\n")
        with self.assertRaises(SystemExit) as e:
            u.check(self.root)
        self.assertEqual(e.exception.code, 3)
        self.assertIn("summary.md", self.get("meta/leak-check.txt"))

    def test_another_spelling_of_an_ipv6_address_fails_the_check(self):
        u.sanitise(self.root, ["feeds"])
        self.put("summary.md", "2001:0470:1f0b:0000:0000:0000:0000:0005\n")
        with self.assertRaises(SystemExit):
            u.check(self.root)

    def test_canonical_data_is_listed_not_fatal(self):
        self.put("feeds/osv/x.json", '{"fixed": "1:10.1.2.3-1"}\n')
        self.run_all()
        self.assertIn("feeds/osv/x.json", self.get("meta/leak-check.txt"))

    def test_longer_tokens_are_not_matches(self):
        self.put("host/a.txt", "kvmsecret2 10.1.2.30 110.1.2.3\n")
        self.run_all()  # no SystemExit


class SafeWrites(unittest.TestCase):
    def test_traversal_refused(self):
        root = tempfile.mkdtemp()
        os.makedirs(os.path.join(root, "records"))
        for bad in ("../x", "/etc/cron.d/x", "..", "", "a/b"):
            with self.assertRaises(ValueError):
                u.write_inside(root, "records", bad, b"{}")
        u.write_inside(root, "records", "USN-8477-1.json", b"{}")
        self.assertTrue(os.path.exists(os.path.join(root, "records", "USN-8477-1.json")))

    def test_ids(self):
        self.assertTrue(u.SAFE_ID.match("USN-8477-1"))
        self.assertTrue(u.SAFE_ID.match("UBUNTU-CVE-2026-26199"))
        self.assertTrue(u.SAFE_ID.match("LSN-0120-1"))
        for bad in ("../../etc/x", "/abs", "USN-1/../x", ""):
            self.assertFalse(u.SAFE_ID.match(bad))
        self.assertEqual(u.safe_name("../../etc/passwd", "f"), "_.._etc_passwd")
        self.assertEqual(u.safe_name("", "record"), "record")


if __name__ == "__main__":
    sys.exit(unittest.main())
