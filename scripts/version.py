#!/usr/bin/env python3
"""Version helper for the release workflows. Standard library only.

version.py next                    print the next dev version, or nothing if
                                   there are no new commits since the last one
version.py latest-dev              print the version of the newest dev tag
version.py set X.Y.Z[-dev]         write the version into the source tree
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VERSION = re.compile(r"(\d+)\.(\d+)\.(\d+)")
BOT_COMMIT = re.compile(r"chore: (bump version to|promote dev to production) ")
BREAKING = re.compile(r"[a-z]+(\([^)]+\))?!:")

Version = tuple[int, int, int]


def git(*args: str) -> str:
    return subprocess.run(  # noqa: S603
        ["git", *args],  # noqa: S607
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    ).stdout


def parse(value: str) -> Version:
    match = VERSION.fullmatch(value)
    if match is None:
        raise SystemExit(f"invalid version: {value!r} (expected X.Y.Z)")
    major, minor, patch = map(int, match.groups())
    return major, minor, patch


def tagged() -> list[tuple[Version, bool, str]]:
    """Every release tag as (version, is_production, tag), oldest version first."""
    found = []
    for tag in git("tag", "-l", "v*").split():
        match = re.fullmatch(r"v(\d+\.\d+\.\d+)(-dev)?", tag)
        if match:
            found.append((parse(match[1]), match[2] is None, tag))
    return sorted(found)


def bump(base: Version, messages: list[str]) -> Version:
    """Conventional commits pick the increment; anything else is a patch."""
    major, minor, patch = base
    if any(BREAKING.match(m) or "BREAKING CHANGE" in m for m in messages):
        return major + 1, 0, 0
    if any(re.match(r"feat(\([^)]+\))?:", m) for m in messages):
        return major, minor + 1, 0
    return major, minor, patch + 1


def next_dev() -> str:
    tags = tagged()
    if tags:
        base, _, tag = tags[-1]
        span = f"{tag}..HEAD"
    else:
        source = (ROOT / "pyproject.toml").read_text()
        match = re.search(r'^version = "(\d+\.\d+\.\d+)', source, re.M)
        if match is None:
            raise SystemExit("pyproject.toml has no version")
        base, span = parse(match[1]), "HEAD"
    log = git("log", "--format=%B%x00", span).split("\0")
    messages = [m.strip() for m in log if m.strip() and not BOT_COMMIT.match(m.strip())]
    return ".".join(map(str, bump(base, messages))) if messages else ""


def write(version: str) -> None:
    parse(version.removesuffix("-dev"))
    targets = [
        ("pyproject.toml", r'^version = "[^"]*"', f'version = "{version}"'),
        ("src/netwatch/__init__.py", r'^__version__ = "[^"]*"', f'__version__ = "{version}"'),
    ]
    # Home Assistant pulls the image tagged with the add-on version, so only
    # production versions belong there.
    if not version.endswith("-dev"):
        targets.append(("addon/config.yaml", r'^version: "[^"]*"', f'version: "{version}"'))
    for name, pattern, replacement in targets:
        path = ROOT / name
        text, count = re.subn(pattern, replacement, path.read_text(), flags=re.M)
        if count != 1:
            raise SystemExit(f"{name}: expected one version line, found {count}")
        path.write_text(text)


def main(args: list[str]) -> None:
    match args:
        case ["next"]:
            print(next_dev())
        case ["latest-dev"]:
            dev = [version for version, production, _ in tagged() if not production]
            if not dev:
                raise SystemExit("no dev release found; push to main first")
            print(".".join(map(str, dev[-1])))
        case ["set", version]:
            write(version)
        case _:
            raise SystemExit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
