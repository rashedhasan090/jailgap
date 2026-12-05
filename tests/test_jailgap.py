import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from jailgap import analyze, effective, enabled_jails, load_config, parse_time  # noqa: E402
from jailgap.cli import main  # noqa: E402
from jailgap.core import load_order, parse_ini  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
EXAMPLE = os.path.join(HERE, "..", "examples", "etc-fail2ban")
ROOTFS = os.path.join(HERE, "..", "examples", "rootfs")

BASE_CONF = """[DEFAULT]
enabled = false
bantime = 10m
findtime = 10m
maxretry = 5
backend = auto
banaction = iptables-multiport
action = %(banaction)s[port="%(port)s"]
port = 0:65535

[sshd]
port = ssh
logpath = /var/log/auth.log
"""


class Tree:
    def __init__(self, files, filters=("sshd",), actions=("iptables-multiport",)):
        self.dir = tempfile.mkdtemp(prefix="jailgap-")
        for d in ("filter.d", "action.d", "jail.d"):
            os.makedirs(os.path.join(self.dir, d))
        for f in filters:
            open(os.path.join(self.dir, "filter.d", f + ".conf"), "w").close()
        for a in actions:
            open(os.path.join(self.dir, "action.d", a + ".conf"), "w").close()
        for name, text in files.items():
            p = os.path.join(self.dir, name)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w") as fh:
                fh.write(text)

    def findings(self, **kw):
        return analyze(load_config(self.dir), **kw)

    def rules(self, **kw):
        return [f["rule"] for f in self.findings(**kw)]

    def cleanup(self):
        shutil.rmtree(self.dir)


class TreeCase(unittest.TestCase):
    def tree(self, files, **kw):
        t = Tree(files, **kw)
        self.addCleanup(t.cleanup)
        return t


class TestParseTime(unittest.TestCase):
    def test_plain_and_units(self):
        self.assertEqual(parse_time("600"), 600)
        self.assertEqual(parse_time("-1"), -1)
        self.assertEqual(parse_time("10m"), 600)
        self.assertEqual(parse_time("1h 30m"), 5400)
        self.assertEqual(parse_time("1d"), 86400)
        self.assertEqual(parse_time("2w"), 1209600)
        self.assertEqual(parse_time("5 minutes"), 300)

    def test_bad(self):
        self.assertIsNone(parse_time("10 minutse"))
        self.assertIsNone(parse_time("forever"))
        self.assertIsNone(parse_time(""))


class TestIni(unittest.TestCase):
    def test_continuation_and_duplicates(self):
        entries, dups = parse_ini("x", "[a]\nk = 1\n  2\n; c\nk = 3\n")
        self.assertEqual(entries[0][2], "1\n2")
        self.assertEqual(dups, [("a", "k", 5, 2)])


class TestLoadOrder(TreeCase):
    def test_order_matches_fail2ban(self):
        t = self.tree({"jail.conf": BASE_CONF, "jail.local": "", "jail.d/b.conf": "",
                       "jail.d/a.conf": "", "jail.d/z.local": "", "jail.d/a.local": ""})
        got = [os.path.relpath(p, t.dir) for p in load_order(t.dir)]
        self.assertEqual(got, ["jail.conf", "jail.d/a.conf", "jail.d/b.conf", "jail.local",
                               "jail.d/a.local", "jail.d/z.local"])

    def test_jail_d_local_beats_jail_local(self):
        t = self.tree({"jail.conf": BASE_CONF, "jail.local": "[sshd]\nenabled = true\n",
                       "jail.d/zz.local": "[sshd]\nenabled = false\n"})
        cfg = load_config(t.dir)
        self.assertEqual(enabled_jails(cfg), [])
        f = [x for x in analyze(cfg) if x["rule"] == "disabled-by-later-file"]
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0]["file"], os.path.join("jail.d", "zz.local"))

    def test_includes_before(self):
        t = self.tree({"paths.conf": "[DEFAULT]\nsshd_log = /var/log/secure\n",
                       "jail.conf": "[INCLUDES]\nbefore = paths.conf\n" +
                       BASE_CONF.replace("/var/log/auth.log", "%(sshd_log)s"),
                       "jail.local": "[sshd]\nenabled = true\n"})
        cfg = load_config(t.dir)
        self.assertEqual(effective(cfg, "sshd")["logpath"]["value"], "/var/log/secure")

    def test_missing_include(self):
        t = self.tree({"jail.conf": "[INCLUDES]\nbefore = nope.conf\n" + BASE_CONF})
        self.assertIn("include-missing", t.rules())


class TestRules(TreeCase):
    def test_clean_config_has_no_findings(self):
        t = self.tree({"jail.conf": BASE_CONF, "jail.local": "[sshd]\nenabled = true\n",
                       })
        self.assertEqual(t.findings(), [])

    def test_typo_option(self):
        t = self.tree({"jail.conf": BASE_CONF,
                       "jail.local": "[sshd]\nenabled = true\nmaxretries = 3\nbantim = 1d\n"})
        f = [x for x in t.findings() if x["rule"] == "typo-option"]
        self.assertEqual({x["message"].split("'")[1] for x in f}, {"maxretries", "bantim"})

    def test_typo_jail_and_missing_filter(self):
        t = self.tree({"jail.conf": BASE_CONF, "jail.local": "[sshd-]\nenabled = true\n"})
        r = t.rules()
        self.assertIn("typo-jail", r)
        self.assertIn("filter-missing", r)

    def test_explicit_filter_with_params(self):
        t = self.tree({"jail.conf": BASE_CONF,
                       "jail.local": "[sshd]\nenabled = true\nfilter = sshd[mode=aggressive]\n"})
        self.assertNotIn("filter-missing", t.rules())

    def test_action_missing(self):
        t = self.tree({"jail.conf": BASE_CONF,
                       "jail.local": "[sshd]\nenabled = true\naction = %(banaction)s\n"
                                     "  sendmail-whois[name=ssh,\n   dest=root]\n"})
        f = [x for x in t.findings() if x["rule"] == "action-missing"]
        self.assertEqual(len(f), 1)
        self.assertIn("sendmail-whois", f[0]["message"])

    def test_bad_bool(self):
        t = self.tree({"jail.conf": BASE_CONF, "jail.local": "[sshd]\nenabled = ture\n"})
        self.assertIn("bad-bool", t.rules())

    def test_bad_time_and_zero_findtime(self):
        t = self.tree({"jail.conf": BASE_CONF,
                       "jail.local": "[sshd]\nenabled = true\nbantime = 1 dya\nfindtime = 0\n"})
        r = t.rules()
        self.assertIn("bad-time", r)
        self.assertIn("zero-findtime", r)

    def test_bad_maxretry(self):
        t = self.tree({"jail.conf": BASE_CONF, "jail.local": "[sshd]\nenabled = true\nmaxretry = 0\n"})
        self.assertIn("bad-maxretry", t.rules())

    def test_override_weakens(self):
        t = self.tree({"jail.conf": BASE_CONF,
                       "jail.local": "[sshd]\nenabled = true\nbantime = 1d\nmaxretry = 3\n",
                       "jail.d/x.local": "[sshd]\nbantime = 1h\nmaxretry = 10\n"})
        f = [x for x in t.findings() if x["rule"] == "override-weakens"]
        self.assertEqual(len(f), 2)

    def test_override_stronger_is_info(self):
        t = self.tree({"jail.conf": BASE_CONF,
                       "jail.local": "[sshd]\nenabled = true\nbantime = 1h\n",
                       "jail.d/x.local": "[sshd]\nbantime = -1\n"})
        f = [x for x in t.findings() if x["rule"].startswith("override")]
        self.assertEqual([x["severity"] for x in f], ["info"])

    def test_default_enabled(self):
        t = self.tree({"jail.conf": BASE_CONF + "\n[apache-auth]\nlogpath = /x\n",
                       "jail.local": "[DEFAULT]\nenabled = true\n"}, filters=("sshd", "apache-auth"))
        self.assertIn("default-enabled", t.rules())

    def test_systemd_ignores_logpath(self):
        t = self.tree({"jail.conf": BASE_CONF,
                       "jail.local": "[sshd]\nenabled = true\nbackend = systemd\nlogpath = /x\n"})
        self.assertIn("logpath-ignored", t.rules())

    def test_logpath_missing_only_with_root(self):
        t = self.tree({"jail.conf": BASE_CONF, "jail.local": "[sshd]\nenabled = true\n"})
        self.assertNotIn("logpath-missing", t.rules())
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root)
        self.assertIn("logpath-missing", t.rules(root=root))
        os.makedirs(os.path.join(root, "var", "log"))
        open(os.path.join(root, "var", "log", "auth.log"), "w").close()
        self.assertNotIn("logpath-missing", t.rules(root=root))

    def test_ignoreip_risks(self):
        t = self.tree({"jail.conf": BASE_CONF,
                       "jail.local": "[DEFAULT]\nignoreip = 127.0.0.1/8 ::1 192.168.1.0/24 "
                                     "0.0.0.0/0 10.0.0.0/8 8.8.0.0/16 office.example.com 999.1.1.1\n"
                                     "[sshd]\nenabled = true\n"})
        f = t.findings()
        msgs = {x["message"].split(" ")[0]: x["severity"] for x in f
                if x["rule"] in ("broad-ignoreip", "dns-ignoreip")}
        self.assertEqual(msgs["0.0.0.0/0"], "error")
        self.assertEqual(msgs["10.0.0.0/8"], "warn")
        self.assertEqual(msgs["8.8.0.0/16"], "warn")
        self.assertEqual(msgs["'office.example.com'"], "info")
        self.assertEqual(msgs["'999.1.1.1'"], "error")
        self.assertNotIn("192.168.1.0/24", msgs)

    def test_inherited_findings_are_merged(self):
        t = self.tree({"jail.conf": BASE_CONF + "\n[web]\nlogpath = /y\n",
                       "jail.local": "[DEFAULT]\nignoreip = 0.0.0.0/0\n[sshd]\nenabled = true\n"
                                     "[web]\nenabled = true\n"}, filters=("sshd", "web"))
        f = [x for x in t.findings() if x["rule"] == "broad-ignoreip"]
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0]["jails"], ["sshd", "web"])

    def test_duplicate_key(self):
        t = self.tree({"jail.conf": BASE_CONF,
                       "jail.local": "[sshd]\nenabled = true\nbantime = 1d\nbantime = 1h\n"})
        self.assertIn("duplicate-key", t.rules())

    def test_increment_capped(self):
        t = self.tree({"jail.conf": BASE_CONF,
                       "jail.local": "[sshd]\nenabled = true\nbantime = 1d\n"
                                     "bantime.increment = true\nbantime.maxtime = 1h\n"})
        self.assertIn("increment-capped", t.rules())

    def test_jail_filter(self):
        t = self.tree({"jail.conf": BASE_CONF, "jail.local": "[sshd]\nenabled = ture\n"})
        self.assertEqual(t.rules(jails=["other"]), [])


class TestExampleAndCli(unittest.TestCase):
    def run_cli(self, *args):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(list(args))
        return code, buf.getvalue()

    def test_example_rules(self):
        cfg = load_config(EXAMPLE)
        rules = {f["rule"] for f in analyze(cfg, root=ROOTFS)}
        for r in ("action-missing", "broad-ignoreip", "filter-missing", "bad-bool", "bad-time",
                  "logpath-missing", "logpath-ignored", "typo-jail", "typo-option",
                  "disabled-by-later-file", "override-weakens", "dns-ignoreip"):
            self.assertIn(r, rules)
        self.assertNotIn("sshd", enabled_jails(cfg))

    def test_cli_json(self):
        code, out = self.run_cli(EXAMPLE, "--format", "json", "--explain", "sshd")
        self.assertEqual(code, 1)
        data = json.loads(out)
        self.assertEqual(data["load_order"][-1], os.path.join("jail.d", "zz-override.local"))
        self.assertEqual(data["effective"]["sshd"]["enabled"]["value"], "false")

    def test_cli_md_and_fail_on(self):
        code, out = self.run_cli(EXAMPLE, "--format", "md", "--fail-on", "never")
        self.assertEqual(code, 0)
        self.assertIn("| severity | rule |", out)

    def test_cli_text_clean_exit_zero(self):
        t = Tree({"jail.conf": BASE_CONF, "jail.local": "[sshd]\nenabled = true\n"})
        try:
            code, out = self.run_cli(t.dir, "--fail-on", "info")
        finally:
            t.cleanup()
        self.assertEqual(code, 0)
        self.assertIn("no findings", out)

    def test_cli_bad_dir(self):
        self.assertEqual(main(["/nonexistent/jailgap"]), 2)


if __name__ == "__main__":
    unittest.main()
