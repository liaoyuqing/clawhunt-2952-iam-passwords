"""Prove that the AC tests fail when the ticket requirements are violated.

For every defect the runner starts one pytest process with the defect injected by
``scripts/reverse_plugin.py``. The run is a success only when the baseline test
passes and the mutated run fails.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

CASES = [
    (
        "no_prehash",
        "tests/iam/test_passwords.py::test_two_passwords_with_identical_first_72_bytes_verify_independently",
        "AC3: two passwords sharing the first 72 bytes would verify as equal",
    ),
    (
        "no_rehash_upgrade",
        "tests/iam/test_login_rehash.py::test_next_successful_login_upgrades_the_hash_from_cost_10_to_12",
        "AC2: cost 10 hash stays at cost 10 after a successful login",
    ),
    (
        "first_code_only",
        "tests/iam/test_passwords.py::test_two_rules_are_reported_together",
        "AC1: only the first violated rule reaches the frontend",
    ),
    (
        "write_before_old_password_check",
        "tests/iam/test_change_password.py::test_wrong_current_password_returns_400_and_writes_nothing",
        "AC4: a wrong current password still appends a history row",
    ),
]


def run(node: str, defect: str | None) -> int:
    """Run one pytest node and return its exit code."""

    environment = os.environ.copy()
    environment["APP_BCRYPT_COST"] = "4"
    environment["PYTHONPATH"] = str(ROOT)
    environment.pop("TEST_DATABASE_URL", None)
    if defect:
        environment["REVERSE_CONTROL"] = defect
    else:
        environment.pop("REVERSE_CONTROL", None)
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-q",
            "-p",
            "no:randomly",
            "-p",
            "scripts.reverse_plugin",
            node,
        ],
        cwd=ROOT,
        env=environment,
        capture_output=True,
        text=True,
    )
    return completed.returncode


def main() -> int:
    """Run every reverse control and report the table."""

    failures = 0
    print("defect | baseline_exit | mutated_exit | verdict | expected failure")
    for defect, node, expectation in CASES:
        baseline = run(node, None)
        mutated = run(node, defect)
        caught = baseline == 0 and mutated != 0
        if not caught:
            failures += 1
        verdict = "caught" if caught else "MISSED"
        print(f"{defect} | {baseline} | {mutated} | {verdict} | {expectation}")
    print(f"cases={len(CASES)} failures={failures}")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())

