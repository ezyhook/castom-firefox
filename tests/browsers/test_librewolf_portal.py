"""Regression checks for the production LibreWolf portal boundary."""
import importlib.util
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("lw_portal", ROOT / "payload/app/core/librewolf-portal.py")
portal = importlib.util.module_from_spec(spec)
spec.loader.exec_module(portal)
CONTEXT = dict(store="/private/flatpak", app="a"*64, runtime="b"*64,
               version="26.08", netns="net:[12]")
PREFIX = ["run", "--sandbox", "--share=network", "--runtime=org.freedesktop.Platform",
          "--runtime-version=26.08", "--commit="+"a"*64, "--runtime-commit="+"b"*64,
          "--cwd=/"]
DECODE = ["--command=prlimit", portal.APP, "--as=17012097024",
          "/usr/libexec/glycin-loaders/2+/glycin-svg", "--dbus-fd", "69"]


class LibreWolfPortal(unittest.TestCase):
    def test_exact_observed_argv_and_forced_offline_child(self):
        for network in ("--unshare=network", "--share=network"):
            argv = PREFIX + DECODE
            argv[2] = network
            decoded = portal.parse_spawn(argv, CONTEXT)
            command = portal.decoder_command(CONTEXT, decoded)
            self.assertIn("--unshare=network", command)
            self.assertIn("--user", command)
            self.assertIn("--sandbox", command)
            self.assertIn("--no-session-bus", command)
            self.assertIn("--nofilesystem=host:reset", command)
            self.assertNotIn("--share=network", command)
            self.assertEqual(command[-4:], DECODE[-4:])

    def test_arbitrary_commands_and_extra_flags_denied(self):
        valid = PREFIX + DECODE
        for rejected in (
            valid[:1] + valid[2:], valid[:3] + ["--env-fd=7"] + valid[3:],
            valid[:8] + ["--app-fd=9"] + valid[8:],
            valid[:8] + ["--filesystem=host"] + valid[8:],
            valid[:5] + ["--commit="+"c"*64] + valid[6:],
            PREFIX + ["--command=sh", portal.APP, "-c", "id"],
            valid[:11] + ["/usr/bin/bash"] + valid[12:],
            valid[:10] + ["--as=0"] + valid[11:],
            valid[:-1] + ["1"], valid + ["--extra"],
        ):
            with self.subTest(rejected=rejected):
                with self.assertRaises(ValueError):
                    portal.parse_spawn(rejected, CONTEXT)

    def test_denial_probe_is_not_an_allowed_command(self):
        self.assertIsNone(portal.parse_spawn(PREFIX + ["--command=/bin/sh", portal.APP, "-c", "exit 61"], CONTEXT))
        self.assertEqual(portal.DENIED, 126)

    def test_only_required_portal_methods_allowed(self):
        config = ET.fromstring(portal.bus_config(Path("/tmp/bus")))
        policy = config.find("policy")
        self.assertIsNotNone(policy.find("deny[@send_type='method_call']"))
        calls = {x.get("send_member") for x in policy.findall("allow")
                 if x.get("send_destination") == portal.PORTAL}
        self.assertEqual(calls, {"Spawn", "SpawnSignal", "Get", "GetAll", "Introspect"})
        for node in ("include", "servicedir", "standard_session_servicedirs"):
            self.assertIsNone(config.find(node))
        for rule in policy.findall("allow[@send_requested_reply='true']"):
            self.assertIn(rule.get("send_type"), ("method_return", "error"))

    def test_probe_and_launcher_shell_parse(self):
        subprocess.run(["/bin/sh", "-n", "-c", portal.PROBE], check=True)
        subprocess.run(["bash", "-n", str(ROOT / "payload/app/core/launch-netns.sh")], check=True)
        self.assertIn("org.freedesktop.DBus.Error.AccessDenied", portal.PROBE)
        script = (ROOT / "payload/app/core/launch-netns.sh").read_text()
        self.assertIn("BUS_ARGS=(--no-session-bus)", script)
        self.assertIn("librewolf-portal.py", script)

    def test_portal_context_requires_generation_directory(self):
        with self.assertRaises(ValueError):
            portal.runtime_directory("/run/user/1000/bus")



if __name__ == "__main__":
    unittest.main()
