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
DOMAINS = {"corp-example.internal"}
IPS = {"10.1.2.3", "2001:470:1f0b::5", "fe80::1c2b:3cff:fe4d:5e6f"}
MACS = {"52:54:00:12:34:56"}
USERS = {"jrealname": "user1"}
MACHINE_IDS = {"3f1c2e5d7a9b4c6d8e0f1a2b3c4d5e6f"}
SECRETS = ["mirror.corp-example.internal", "vmsecret", "10.1.2.3", "fd00:abcd:12::9", "2001:470:1f0b",
           "fe80::1c2b", "52:54:00:12:34:56", "jrealname", "3f1c2e5d7a9b", "corp-example.internal"]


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
        self.assertNotIn("fe80::1c2b", notes)

    def test_network_prefixes_kept_lan_subnet_replaced(self):
        self.put("config/files/etc/ufw/before6.rules",
                 "-A in -s fe80::/10 -j ACCEPT\n-A x -s 192.168.0.0/16\n-A y -s 10.9.8.0/24\n")
        self.run_all()
        rules = self.get("config/files/etc/ufw/before6.rules")
        self.assertIn("fe80::/10", rules)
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
