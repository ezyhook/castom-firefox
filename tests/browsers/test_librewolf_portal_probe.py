"""Non-desktop regression checks for the disposable portal probe."""
import subprocess
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from experiments.release import check_librewolf_portal as probe


class PortalProbe(unittest.TestCase):
    def test_bus_has_only_local_socket_and_explicit_owned_name(self):
        root = ET.fromstring(probe.bus_config(Path("/tmp/a&b/bus")))
        self.assertEqual(root.findtext("listen"), "unix:path=/tmp/a&b/bus")
        self.assertEqual(root.findtext("auth"), "EXTERNAL")
        self.assertEqual([x.get("own") for x in root.findall(".//allow")
                          if "own" in x.attrib], [probe.PORTAL])
        for node in ("include", "includedir", "servicedir",
                     "standard_session_servicedirs", "servicehelper"):
            self.assertIsNone(root.find(".//" + node))

    def test_inner_shell_and_permissions(self):
        subprocess.run(["/bin/sh", "-n", "-c", probe.INNER], check=True)
        self.assertIn("GetId", probe.INNER)
        self.assertIn("flatpak-spawn --sandbox --no-network", probe.INNER)
        self.assertIn('! -e "$6/librewolf"', probe.INNER)
        self.assertNotIn("GLYCIN_DISABLE_SANDBOX", probe.INNER)

    def test_result_requires_child_proof_survival_and_glycin_sandbox(self):
        evidence = "PASS: portal spawned a separate offline sandbox from the private store"
        start = "Starting: flatpak run --sandbox --unshare=network --command=prlimit glycin-svg"
        probe.verify_result(evidence, 124, start)
        for output, code, log in (
            ("", 124, start), (evidence, 139, start),
            (evidence + "\nGtk:ERROR:", 124, start),
            (evidence, 124, start.replace("--sandbox ", "")),
            (evidence, 124, start.replace("--unshare=network ", "")),
            (evidence, 124, "Starting: unrelated command"),
        ):
            with self.subTest(output=output, code=code, log=log):
                with self.assertRaises(RuntimeError):
                    probe.verify_result(output, code, log)


if __name__ == "__main__":
    unittest.main()
