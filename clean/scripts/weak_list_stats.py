"""Report the shape of the packaged weak-password list (used for the delivery evidence log)."""
from __future__ import annotations

import pathlib

DATA = pathlib.Path(__file__).resolve().parents[1] / "app" / "iam" / "data" / "weak_passwords.txt"


def main() -> int:
    raw = DATA.read_bytes()
    lines = DATA.read_text(encoding="utf-8").splitlines()
    entries = [line.strip() for line in lines if line.strip()]
    distinct = set(entries)
    print("file=app/iam/data/weak_passwords.txt")
    print(f"file_bytes={len(raw)}")
    print(f"lines={len(lines)}")
    print(f"nonempty_lines={len(entries)}")
    print(f"distinct_entries={len(distinct)}")
    print(f"duplicate_entries={len(entries) - len(distinct)}")
    print(f"shortest={min(len(e) for e in entries)}")
    print(f"longest={max(len(e) for e in entries)}")
    print(f"ascii_only={all(e.isascii() for e in entries)}")
    print(f"blank_lines={sum(1 for line in lines if not line.strip())}")
    print(f"untrimmed_lines={sum(1 for line in lines if line != line.strip())}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
