"""Loader for the bundled weak password list.

The list ships with the package (``app/iam/data/weak_passwords.txt``) and is read
once per process. Every entry is compared case insensitively after stripping the
surrounding whitespace, so the file can be maintained by hand without caring
about case.
"""

from __future__ import annotations

from functools import lru_cache
from importlib.resources import files

WEAK_LIST_PACKAGE = "app.iam.data"
WEAK_LIST_FILENAME = "weak_passwords.txt"


def _read_weak_file() -> str:
    """Read the raw weak password asset from the installed package."""

    resource = files(WEAK_LIST_PACKAGE).joinpath(WEAK_LIST_FILENAME)
    return resource.read_text(encoding="utf-8")


@lru_cache(maxsize=1)
def load_weak_passwords() -> frozenset[str]:
    """Return the weak password list as a normalised immutable set."""

    entries = (line.strip().lower() for line in _read_weak_file().splitlines())
    return frozenset(entry for entry in entries if entry)

