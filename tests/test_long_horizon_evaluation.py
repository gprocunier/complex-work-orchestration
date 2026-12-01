"""Run the long-horizon offline suites in the repository test gate."""

import os
import subprocess
import sys
import unittest
from pathlib import Path

EVALUATION = (
    Path(__file__).resolve().parents[1]
    / "evaluation"
    / "long-horizon-service-consumption"
)


class LongHorizonEvaluationTests(unittest.TestCase):
    def run_suite(self, directory: Path, start: str) -> None:
        completed = subprocess.run(
            [sys.executable, "-B", "-m", "unittest", "discover", "-s", start],
            cwd=directory,
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
            env=os.environ | {"PYTHONDONTWRITEBYTECODE": "1"},
        )
        output = completed.stdout + completed.stderr
        self.assertEqual(completed.returncode, 0, output)
        self.assertRegex(output, r"Ran [1-9][0-9]* tests? in")

    def test_controller(self) -> None:
        self.run_suite(EVALUATION, "tests")

    def test_public_starter(self) -> None:
        self.run_suite(EVALUATION / "public" / "starter", "tests")
