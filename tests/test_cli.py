"""Public commands should work from a clean checkout without site packages."""

import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parent.parent


def run_cli(*args, root=ROOT):
    return subprocess.run([sys.executable, "-B", "-S", "-m", "boundsoc", *args],
                          cwd=root, capture_output=True, text=True, timeout=120)


class CLITests(unittest.TestCase):
    def test_text_matches_example(self):
        result = run_cli()
        self.assertEqual(result.returncode, 0, result.stderr)
        example = (ROOT / "examples/replay.txt").read_text(encoding="utf-8")
        self.assertEqual(result.stdout.strip(), example.split("PASS:")[0].strip())

    def test_json_is_deterministic(self):
        result = run_cli("--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, run_cli("--json").stdout)
        data = json.loads(result.stdout)
        self.assertEqual(len(data["single_losses"]), 15)
        self.assertEqual(data["scenarios"]["constrained"]["tasks"]["D6"]["gap_minutes"], 85)

    def test_fixture_drift_returns_nonzero_and_diff(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for folder in ["boundsoc", "data"]:
                shutil.copytree(ROOT / folder, root / folder, ignore=shutil.ignore_patterns("__pycache__"))
            path = root / "data/scenarios.json"
            fixtures = json.loads(path.read_text(encoding="utf-8"))
            fixtures["full"]["records"][-1]["observed_at"] = "09:13"
            path.write_text(json.dumps(fixtures), encoding="utf-8")
            result = run_cli("--verify", root=root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("D6_gap", result.stderr)
