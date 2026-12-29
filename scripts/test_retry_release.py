"""Tests for retry_release.py: a retry must never paper over a real failure."""

import unittest
from datetime import UTC, datetime, timedelta

from retry_release import MAX_ATTEMPTS, NO_RUNNER, blocked_by, newest

NOW = datetime(2026, 12, 29, 13, 0, tzinfo=UTC)


def run(**changes):
    return {
        "id": 1,
        "status": "completed",
        "conclusion": "failure",
        "run_attempt": 1,
        "created_at": (NOW - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        **changes,
    }


def job(conclusion, *, steps=(), runner=None, messages=()):
    return {
        "name": conclusion,
        "conclusion": conclusion,
        "steps": list(steps),
        "runner_name": runner,
        "messages": list(messages),
    }


BUILT = job("success", steps=["Publish"], runner="GitHub Actions 1")
WAITING = job("cancelled", messages=["Due to capacity constraints", NO_RUNNER])
SKIPPED = job("skipped")


class RetryReleaseTests(unittest.TestCase):
    def test_a_job_that_never_got_a_runner_is_retried(self):
        self.assertIsNone(blocked_by(run(), [BUILT, WAITING, SKIPPED], NOW))

    def test_a_real_failure_is_not_retried_even_beside_a_missing_runner(self):
        broken = job("failure", steps=["Smoke test"], runner="GitHub Actions 2")
        self.assertIsNotNone(blocked_by(run(), [BUILT, WAITING, broken], NOW))

    def test_a_timeout_is_not_retried(self):
        slow = job("timed_out", steps=["Publish"], runner="GitHub Actions 2")
        self.assertIsNotNone(blocked_by(run(), [WAITING, slow], NOW))

    def test_a_job_somebody_cancelled_is_not_retried(self):
        for stopped in (
            job("cancelled"),
            job("cancelled", messages=["The run was canceled by @someone."]),
            job("cancelled", steps=["Publish"], messages=[NO_RUNNER]),
            job("cancelled", runner="GitHub Actions 2", messages=[NO_RUNNER]),
        ):
            with self.subTest(stopped):
                self.assertIsNotNone(blocked_by(run(), [BUILT, stopped], NOW))

    def test_only_a_finished_and_failed_run_is_retried(self):
        for changes in (
            {"status": "queued", "conclusion": None},
            {"status": "in_progress", "conclusion": None},
            {"conclusion": "success"},
            {"conclusion": "cancelled"},
        ):
            with self.subTest(changes):
                self.assertIsNotNone(blocked_by(run(**changes), [WAITING], NOW))

    def test_a_failed_run_without_a_missing_runner_is_not_retried(self):
        self.assertIsNotNone(blocked_by(run(), [], NOW))
        self.assertIsNotNone(blocked_by(run(), [BUILT, SKIPPED], NOW))

    def test_retries_stop_after_the_last_attempt(self):
        last = run(run_attempt=MAX_ATTEMPTS - 1)
        self.assertIsNone(blocked_by(last, [WAITING], NOW))
        spent = run(run_attempt=MAX_ATTEMPTS)
        self.assertIsNotNone(blocked_by(spent, [WAITING], NOW))

    def test_an_old_run_is_left_alone(self):
        old = run(created_at="2026-12-26T12:00:00Z")
        self.assertIsNotNone(blocked_by(old, [WAITING], NOW))

    def test_only_the_newest_release_counts(self):
        older = run(id=1, created_at="2026-12-28T12:00:00Z")
        newer = run(id=2, created_at="2026-12-29T12:00:00Z", conclusion="success")
        self.assertEqual(newest([older, newer])["id"], 2)
        self.assertIsNone(newest([]))


if __name__ == "__main__":
    unittest.main()
