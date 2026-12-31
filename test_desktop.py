"""Compile the actual guest UI state machines with host-only I/O substitutes."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


class GuestUI(unittest.TestCase):
    @unittest.skipUnless(shutil.which("rustc"), "host rustc unavailable")
    def test_guest(self):
        with tempfile.TemporaryDirectory() as folder:
            exe = Path(folder) / "desktop_tests.exe"
            subprocess.run(["rustc", "--edition=2021", "--test", "desktop_tests.rs",
                            "-o", str(exe)], check=True)
            subprocess.run([str(exe), "--test-threads=1"], check=True)
