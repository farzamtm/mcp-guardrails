"""Tests for next_version.py: a wrong number here ends up on a published tag."""

import unittest

from next_version import latest, level_of, next_version


class NextVersionTests(unittest.TestCase):
    def test_levels(self):
        self.assertEqual(level_of("fix: a"), "patch")
        self.assertEqual(level_of("docs: a"), "patch")
        self.assertEqual(level_of("Merge pull request #1 from x/y"), "patch")
        self.assertEqual(level_of("feat: a"), "minor")
        self.assertEqual(level_of("feat(cli): a"), "minor")
        self.assertEqual(level_of("feat!: a"), "major")
        self.assertEqual(level_of("FEAT: a"), "minor")
        self.assertEqual(level_of("Fix!: a"), "major")
        self.assertEqual(level_of("fix: a\n\nBREAKING CHANGE: b"), "major")
        self.assertEqual(level_of("fix: a\n\nnot a BREAKING CHANGE: b"), "patch")

    def test_tags_compare_as_numbers_and_skip_prereleases(self):
        self.assertEqual(
            latest(["v0.9.0", "v0.10.0", "v1.0.0-rc.1", "vnext"]), (0, 10, 0)
        )
        self.assertIsNone(latest([]))

    def test_the_largest_change_wins(self):
        self.assertEqual(next_version((1, 2, 3), ["fix: a", "feat: b"]), "1.3.0")
        self.assertEqual(next_version((1, 2, 3), ["fix!: a", "feat: b"]), "2.0.0")
        self.assertEqual(next_version((1, 2, 3), ["chore: a"]), "1.2.4")

    def test_breaking_before_1_0_is_a_minor_unless_forced(self):
        self.assertEqual(next_version((0, 1, 0), ["feat!: a"]), "0.2.0")
        self.assertEqual(next_version((0, 1, 0), ["feat!: a"], "major"), "1.0.0")

    def test_nothing_new_releases_nothing(self):
        self.assertIsNone(next_version((0, 1, 0), []))
        self.assertIsNone(next_version(None, [], "major"))

    def test_a_forced_bump_renumbers_a_released_commit(self):
        self.assertEqual(next_version((0, 2, 0), [], "major"), "1.0.0")
        self.assertEqual(next_version((0, 2, 0), [], "minor"), "0.3.0")
        self.assertEqual(next_version((0, 2, 0), [], "patch"), "0.2.1")

    def test_first_release(self):
        self.assertEqual(next_version(None, ["feat: a"]), "0.1.0")
        self.assertEqual(next_version(None, ["fix: a"], "major"), "1.0.0")


if __name__ == "__main__":
    unittest.main()
