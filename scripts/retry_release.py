#!/usr/bin/env python3
"""Re-run the newest release build if GitHub had no machine to run a job on.

GitHub cancels a job after about 15 minutes when no hosted runner is free, which
for macOS happens often enough that v0.2.0, v0.3.0 and v0.3.2 were tagged and
never released. Nothing was wrong with those builds; they never started.

Anything else that stops a release is left for a person: a retry that turned a
failing test green would hide exactly what the test is for.
"""

from __future__ import annotations

import argparse
import json
import subprocess
from datetime import UTC, datetime, timedelta

NO_RUNNER = "not acquired by Runner"
# Counts the first run. With the schedule in retry-release.yml, every three
# hours, this is about 15 hours of trying.
MAX_ATTEMPTS = 6
# A release that failed days ago is a decision, not an outage.
MAX_AGE = timedelta(days=2)


def never_got_a_runner(job: dict) -> bool:
    """True only for a job GitHub gave up on before it started.

    "cancelled" alone is not enough: a person cancelling looks the same, and
    their decision must stand.
    """
    return (
        job["conclusion"] == "cancelled"
        and not job["steps"]
        and not job["runner_name"]
        and any(NO_RUNNER in message for message in job["messages"])
    )


def blocked_by(run: dict, jobs: list[dict], now: datetime) -> str | None:
    """Why the run must not be retried, or None when it should be."""
    if run["status"] != "completed":
        return "it has not finished"
    if run["conclusion"] != "failure":
        return f"it ended as {run['conclusion']}"
    if run["run_attempt"] >= MAX_ATTEMPTS:
        return f"it was tried {run['run_attempt']} times; re-run it by hand"
    if now - datetime.fromisoformat(run["created_at"]) > MAX_AGE:
        return "it is too old"
    unfinished = [j for j in jobs if j["conclusion"] not in ("success", "skipped")]
    if not unfinished:
        return "no job is missing a machine"
    for job in unfinished:
        if not never_got_a_runner(job):
            return f"job '{job['name']}' ended as {job['conclusion']}"
    return None


def newest(runs: list[dict]) -> dict | None:
    """The latest release; an older version is superseded and stays as it is."""
    return max(runs, key=lambda run: run["created_at"], default=None)


def api(path: str, *args: str) -> dict | list:
    """Calls the GitHub API through gh, which reads GH_TOKEN and GH_REPO."""
    output = subprocess.run(
        ["gh", "api", f"repos/{{owner}}/{{repo}}/{path}", *args],
        check=True,
        stdout=subprocess.PIPE,
        text=True,
    ).stdout
    return json.loads(output) if output.strip() else {}


def jobs_of(run: dict) -> list[dict]:
    jobs = api(f"actions/runs/{run['id']}/jobs?per_page=100")["jobs"]
    return [
        {
            **job,
            "messages": [
                note["message"] for note in api(f"check-runs/{job['id']}/annotations")
            ]
            if job["conclusion"] == "cancelled"
            else [],
        }
        for job in jobs
    ]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true", help="decide, do not re-run")
    args = parser.parse_args()

    run = newest(api("actions/workflows/release.yml/runs?per_page=20")["workflow_runs"])
    if run is None:
        print("No release build yet.")
        return

    name = f"Release {run['head_branch']} (attempt {run['run_attempt']})"
    reason = blocked_by(run, jobs_of(run), datetime.now(UTC))
    if reason is not None:
        print(f"{name} is not retried: {reason}.")
        return
    if args.dry_run:
        print(f"{name} would be retried: no machine was free.")
        return
    api(f"actions/runs/{run['id']}/rerun-failed-jobs", "--method", "POST")
    print(f"{name} is retried: no machine was free.")


if __name__ == "__main__":
    main()
