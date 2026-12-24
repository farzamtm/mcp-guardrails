#!/usr/bin/env python3
"""Print the version the commits since the last release tag call for.

The git tag is the only record of a version: release.yml builds with whatever
the tag says, so there is no file to edit and no commit a bot would have to push
to a protected main.

Prints nothing when there is nothing new to release.
"""

from __future__ import annotations

import argparse
import re
import subprocess

# Only plain releases count as a base; a hand-made "v1.0.0-rc.1" must not
# become the version the next patch is counted from.
TAG = re.compile(r"v(\d+)\.(\d+)\.(\d+)")
SUBJECT = re.compile(r"(?P<type>[a-z]+)(\([^)]*\))?(?P<breaking>!)?:")
# Footer form only, so prose that merely mentions a breaking change in the
# middle of a sentence does not raise the version.
BREAKING_FOOTER = re.compile(r"^BREAKING[ -]CHANGE:", re.MULTILINE)

LEVELS = ("patch", "minor", "major")


def level_of(message: str) -> str:
    """The bump one commit message asks for. Every commit is at least a patch."""
    subject = SUBJECT.match(message)
    if BREAKING_FOOTER.search(message) or (subject and subject["breaking"]):
        return "major"
    if subject and subject["type"] == "feat":
        return "minor"
    return "patch"


def latest(tags: list[str]) -> tuple[int, int, int] | None:
    """The highest release version among the tags, compared as numbers."""
    versions = [
        (int(m[1]), int(m[2]), int(m[3])) for t in tags if (m := TAG.fullmatch(t))
    ]
    return max(versions, default=None)


def bump(version: tuple[int, int, int], level: str) -> tuple[int, int, int]:
    major, minor, patch = version
    if level == "major":
        return (major + 1, 0, 0)
    if level == "minor":
        return (major, minor + 1, 0)
    return (major, minor, patch + 1)


def already_at(version: tuple[int, int, int], level: str) -> bool:
    """Whether the number already looks like the result of raising this part."""
    return not any(version[{"major": 1, "minor": 2, "patch": 3}[level] :])


def next_version(
    current: tuple[int, int, int] | None, messages: list[str], forced: str = "auto"
) -> str | None:
    """The next version, or None when there is nothing to release.

    With no new commits only a forced bump does anything: it gives the released
    commit a higher number, which is how 1.0.0 is declared. It does so once, so
    that re-running the same request cannot go on to 2.0.0.
    """
    if not messages and (
        current is None or forced == "auto" or already_at(current, forced)
    ):
        return None
    if current is None:
        return "0.1.0"
    if forced == "auto":
        level = max((level_of(m) for m in messages), key=LEVELS.index)
        # Before 1.0 the interface is still moving, and semver leaves breaking
        # changes to the minor number. Going to 1.0.0 is a decision a person
        # takes (run the workflow with "major"), not a side effect of a merge.
        if level == "major" and current[0] == 0:
            level = "minor"
    else:
        level = forced
    return ".".join(map(str, bump(current, level)))


def git(*args: str) -> str:
    return subprocess.run(
        ["git", *args], check=True, capture_output=True, text=True
    ).stdout


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("commit", nargs="?", default="HEAD")
    parser.add_argument("--bump", choices=("auto", *LEVELS), default="auto")
    args = parser.parse_args()

    current = latest(git("tag", "--list", "v*").split())
    span = args.commit
    if current is not None:
        tag = "v{}.{}.{}".format(*current)
        span = f"{tag}..{args.commit}"

    log = git("log", "--format=%B%x00", span)
    messages = [m.strip() for m in log.split("\0") if m.strip()]

    # With nothing new, only the released commit itself may be renumbered. An
    # older one (a late run, a forced bump) must not outrank what followed it.
    if current is not None and not messages:
        commits = git("rev-parse", f"{tag}^{{commit}}", f"{args.commit}^{{commit}}")
        if len(set(commits.split())) != 1:
            return

    version = next_version(current, messages, args.bump)
    if version:
        print(version)


if __name__ == "__main__":
    main()
