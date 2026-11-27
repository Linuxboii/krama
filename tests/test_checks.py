import contextlib
import io
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

from krama import checks
from krama.checks import FAIL, PASS, SKIP, WARN, parse_sshd_config, run_checks
from krama.cli import main
from krama.fs import FS

from .fixture import HARDENED, HARDENED_MODES, WEAK, WEAK_MODES, ModeFS, build


def by_id(results):
    return {r.check: r for r in results}


class WeakSystem(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        build(cls.tmp.name, WEAK)
        cls.fs = ModeFS(cls.tmp.name, WEAK_MODES)
        cls.results = by_id(run_checks(cls.fs, checks.ALL_CHECKS, ["/etc", "/usr/bin"]))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_ssh(self):
        r = self.results
        self.assertEqual(r["ssh.root_login"].status, FAIL)  # first value wins over Include
        self.assertEqual(r["ssh.password_auth"].status, FAIL)
        self.assertEqual(r["ssh.protocol"].status, FAIL)
        self.assertEqual(r["ssh.empty_passwords"].status, FAIL)
        self.assertEqual(r["ssh.x11"].status, WARN)
        self.assertEqual(r["ssh.max_auth_tries"].status, WARN)  # from the Include
        self.assertIn("10-tries.conf", r["ssh.max_auth_tries"].detail)
        self.assertEqual(r["ssh.match"].status, WARN)

    def test_accounts(self):
        self.assertEqual(self.results["accounts.uid0"].status, FAIL)
        self.assertIn("toor", self.results["accounts.uid0"].detail)
        self.assertIn("guest", self.results["accounts.passwd_empty"].detail)
        shadow = self.results["accounts.empty_passwords"]
        self.assertEqual(shadow.status, FAIL)
        self.assertIn("toor", shadow.detail)
        self.assertNotIn("locked", shadow.detail)

    def test_permissions(self):
        ww = self.results["perm.world_writable"]
        self.assertEqual(ww.status, FAIL)
        self.assertIn("/etc/cron.d/job", ww.detail)
        self.assertIn("/usr/bin/backdoor", ww.detail)
        suid = self.results["perm.suid"]
        self.assertEqual(suid.status, WARN)
        self.assertIn("/usr/bin/backdoor", suid.detail)
        self.assertNotIn("/usr/bin/sudo (suid)", suid.detail)

    def test_firewall_updates(self):
        self.assertEqual(self.results["net.firewall"].status, WARN)
        self.assertIn("ufw", self.results["net.firewall"].detail)
        self.assertEqual(self.results["updates.auto"].status, WARN)

    def test_sysctl(self):
        r = self.results
        self.assertEqual(r["sysctl.net.ipv4.ip_forward"].status, WARN)
        self.assertEqual(r["sysctl.net.ipv4.tcp_syncookies"].status, FAIL)
        self.assertEqual(r["sysctl.net.ipv4.conf.all.accept_redirects"].status, FAIL)
        self.assertIn("not configured", r["sysctl.kernel.randomize_va_space"].detail)


class HardenedSystem(unittest.TestCase):
    def test_all_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            build(tmp, HARDENED)
            results = run_checks(ModeFS(tmp, HARDENED_MODES), checks.ALL_CHECKS, ["/etc", "/usr/bin"])
        bad = [r for r in results if r.status != PASS]
        self.assertEqual(bad, [])

    def test_live_proc_overrides_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            build(tmp, HARDENED)
            build(tmp, {"proc/sys/kernel/randomize_va_space": "0\n"})
            r = by_id(checks.check_sysctl(FS(tmp)))
        self.assertEqual(r["sysctl.kernel.randomize_va_space"].status, FAIL)
        self.assertIn("live", r["sysctl.kernel.randomize_va_space"].detail)


class EdgeCases(unittest.TestCase):
    def test_empty_root_skips(self):
        with tempfile.TemporaryDirectory() as tmp:
            results = by_id(run_checks(FS(tmp), ["ssh", "passwd", "shadow", "updates"], ["/etc"]))
        for key in ("ssh", "accounts.uid0", "accounts.empty_passwords", "updates.auto"):
            self.assertEqual(results[key].status, SKIP)

    def test_sshd_defaults(self):
        with tempfile.TemporaryDirectory() as tmp:
            build(tmp, {"etc/ssh/sshd_config": "Port 22\n"})
            r = by_id(checks.check_ssh(FS(tmp)))
        self.assertEqual(r["ssh.root_login"].status, WARN)
        self.assertEqual(r["ssh.password_auth"].status, WARN)
        self.assertEqual(r["ssh.protocol"].status, PASS)

    def test_parse_equals_syntax(self):
        with tempfile.TemporaryDirectory() as tmp:
            build(tmp, {"etc/ssh/sshd_config": "PermitRootLogin=no\n"})
            cfg = parse_sshd_config(FS(tmp))
        self.assertEqual(cfg["permitrootlogin"][0], "no")

    @unittest.skipUnless(os.name == "posix", "real permission bits need POSIX")
    def test_real_world_writable(self):
        with tempfile.TemporaryDirectory() as tmp:
            build(tmp, {"etc/open": "x", "etc/fine": "y"})
            os.chmod(Path(tmp, "etc/open"), 0o666)
            os.chmod(Path(tmp, "etc/fine"), 0o644)
            r = checks.check_world_writable(FS(tmp), ["/etc"])[0]
        self.assertEqual(r.status, FAIL)
        self.assertIn("/etc/open", r.detail)
        self.assertNotIn("/etc/fine", r.detail)


class CLI(unittest.TestCase):
    def run_cli(self, argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main(argv)
        return code, out.getvalue()

    def test_json_and_exit_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            build(tmp, WEAK)
            code, out = self.run_cli(["--root", tmp, "--json", "--checks", "ssh,passwd"])
            self.assertEqual(code, 3)
            data = json.loads(out)
            self.assertTrue(any(r["check"] == "accounts.uid0" for r in data["results"]))
        with tempfile.TemporaryDirectory() as tmp:
            build(tmp, HARDENED)
            code, out = self.run_cli(["--root", tmp, "--checks", "ssh,passwd,sysctl", "--no-color"])
            self.assertEqual(code, 0)
            self.assertIn("0 warn, 0 fail", out)

    def test_bad_check_name(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as cm:
            main(["--checks", "nope"])
        self.assertEqual(cm.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
