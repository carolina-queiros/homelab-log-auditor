import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class TestCommandLine(unittest.TestCase):
    """The other tests import the engine modules directly and never start
    auditor.py, so a broken CLI (like a duplicated argparse option) went
    unnoticed. This runs the real entrypoint."""

    def test_help_runs(self):
        result = subprocess.run(
            [sys.executable, "auditor.py", "--help"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--enforce", result.stdout)


if __name__ == "__main__":
    unittest.main()
