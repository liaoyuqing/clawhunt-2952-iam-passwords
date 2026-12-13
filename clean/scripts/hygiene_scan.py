"""Scan the tracked tree for leaked credentials and forbidden literals.

The credential prefixes are assembled from fragments so that this file itself never
contains the literal strings it searches for: otherwise a reviewer running a plain
git grep for those prefixes would match the scanner's own source and the check would
stop being a clean zero.
"""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Built from fragments on purpose (see the module docstring).
CREDENTIAL_PREFIXES = ["cp" + "h_", "gh" + "o_", "gh" + "p_"]

FORBIDDEN = [
    ("credential_prefix", re.compile("|".join(re.escape(p) for p in CREDENTIAL_PREFIXES))),
    ("loopback_host", re.compile("local" + "host" + "|127\\.0\\.0\\.1")),
    ("ipv4_literal", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
    ("long_hex_sha", re.compile(r"\b[0-9a-f]{40}\b")),
    ("todo_marker", re.compile(r"\bTODO\b|\bFIXME\b")),
    ("filler_word", re.compile("place" + "holder|占" + "位")),
]


def tracked_files() -> list[str]:
    completed = subprocess.run(
        ["git", "ls-files"], cwd=str(ROOT), capture_output=True, text=True, check=True
    )
    return [line for line in completed.stdout.splitlines() if line.strip()]


def main() -> int:
    hits: list[str] = []
    files = tracked_files()
    for rel in files:
        path = ROOT / rel
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for number, line in enumerate(text.splitlines(), start=1):
            for label, pattern in FORBIDDEN:
                if pattern.search(line):
                    hits.append(f"{rel}:{number} [{label}] {line[:100]}")
    print(f"tracked_files={len(files)}")
    print(f"rules={','.join(label for label, _ in FORBIDDEN)}")
    print(f"hits={len(hits)}")
    for hit in hits:
        print(hit)
    return 0 if not hits else 1


if __name__ == "__main__":
    raise SystemExit(main())
