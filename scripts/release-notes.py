#!/usr/bin/env python3
"""
release-notes.py — what the release workflow tells GitHub about a version.

    python scripts/release-notes.py v0.7.3                    its section of CHANGELOG.md
    git tag -l 'v*' | python scripts/release-notes.py v0.7.3 --is-latest    true or false

The docs site shows GitHub's latest release, so a fix to an older version must not take
that place.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPO_URL = "https://github.com/AGI-Gateway/XCP/blob"
STABLE = re.compile(r"v(\d+)\.(\d+)\.(\d+)")


def notes(tag: str, changelog: str) -> str:
    section = re.search(rf"^## \[{re.escape(tag[1:])}\][^\n]*\n(.*?)(?=^## \[|\Z)",
                        changelog, re.M | re.S)
    if not section or not section.group(1).strip():
        return f"See [CHANGELOG.md]({REPO_URL}/{tag}/CHANGELOG.md)."
    # A release page keeps line breaks that a Markdown file joins, and has no folder for a
    # relative link to start from.
    text = re.sub(r"(?<=\S)\n[ \t]*(?=[^\s#-])", " ", section.group(1).strip())
    return re.sub(r"\]\((?!https?://|#|mailto:)", f"]({REPO_URL}/{tag}/", text)


def is_latest(tag: str, tags: list[str]) -> bool:
    """Whether `tag` is the highest version. A pre-release, such as v1.0.0-rc1, never is."""
    def version(t: str) -> tuple[int, ...] | None:
        m = STABLE.fullmatch(t)
        return tuple(map(int, m.groups())) if m else None
    mine = version(tag)
    return mine is not None and all(mine >= v for v in map(version, tags) if v)


if __name__ == "__main__":
    if len(sys.argv) < 2 or not re.match(r"v\d+\.\d+\.\d+", sys.argv[1]):
        sys.exit("usage: release-notes.py vX.Y.Z [--is-latest]")
    if "--is-latest" in sys.argv[2:]:
        print(str(is_latest(sys.argv[1], sys.stdin.read().split())).lower())
    else:
        print(notes(sys.argv[1], (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")))
