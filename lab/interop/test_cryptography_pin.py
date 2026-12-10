# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""lab/interop's two hash-pinned sets carry the cryptography that test-oid4vp-py39 tests.

.github/dependabot.yml ignores cryptography in the lab/interop entry (Dependabot recompiles those
sets on another Python and drops what only 3.9 needs), so they move only when recompiled by hand
under Python 3.9. packages/polaris-oid4vp/py39/requirements.txt is not ignored: a bump there,
a security fix among them, comes from Dependabot. This test holds lab/interop/requirements.txt
and lab/interop/mdoc/requirements.txt to py39's cryptography pin, so a bump of py39 alone is red
until both sets are recompiled to match.

Runs under Python 3.9 in ci.yml's test-oid4vp-py39 job: standard library only.
"""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
REFERENCE = "packages/polaris-oid4vp/py39/requirements.txt"
FOLLOWERS = ("lab/interop/requirements.txt", "lab/interop/mdoc/requirements.txt")
PIN = re.compile(r"^cryptography==([^\s\\;]+)", re.M)


def pins(text):
    """Every version cryptography is pinned at in a requirements text."""
    return PIN.findall(text)


def mismatches(reference_text, followers):
    """What keeps the followers from carrying the reference's one cryptography pin: a list of
    lines, empty when every follower pins exactly the reference's version once."""
    ref = pins(reference_text)
    if len(ref) != 1:
        return ["%s pins cryptography %d times, not once" % (REFERENCE, len(ref))]
    out = []
    for name, text in followers:
        got = pins(text)
        if len(got) != 1:
            out.append("%s pins cryptography %d times, not once" % (name, len(got)))
        elif got[0] != ref[0]:
            out.append("%s pins cryptography %s; %s pins %s: recompile it by hand under Python 3.9"
                       % (name, got[0], REFERENCE, ref[0]))
    return out


def line(version):
    return "cryptography==%s \\\n    --hash=sha256:%s\n" % (version, "0" * 64)


class TheTreeHoldsOnePin(unittest.TestCase):
    def test_lab_interop_pins_the_cryptography_py39_pins(self):
        followers = [(f, (ROOT / f).read_text()) for f in FOLLOWERS]
        self.assertEqual(mismatches((ROOT / REFERENCE).read_text(), followers), [])

    def test_each_file_names_cryptography(self):
        for f in (REFERENCE,) + FOLLOWERS:
            with self.subTest(file=f):
                self.assertEqual(len(pins((ROOT / f).read_text())), 1, f)


class TheRuleRefuses(unittest.TestCase):
    """The rule on planted texts: a match passes, and each way of drifting is named."""

    def test_equal_pins_pass(self):
        self.assertEqual(mismatches(line("51.0.1"), [("a", line("51.0.1")), ("b", line("51.0.1"))]), [])

    def test_py39_moved_alone_is_red(self):
        got = mismatches(line("51.0.2"), [("a", line("51.0.1")), ("b", line("51.0.1"))])
        self.assertEqual(len(got), 2, got)
        self.assertIn("a pins cryptography 51.0.1", got[0])

    def test_one_follower_behind_is_red(self):
        got = mismatches(line("51.0.2"), [("a", line("51.0.2")), ("b", line("51.0.1"))])
        self.assertEqual(len(got), 1, got)
        self.assertTrue(got[0].startswith("b pins"), got)

    def test_a_missing_pin_is_red(self):
        got = mismatches(line("51.0.1"), [("a", "cffi==2.0.0\n"), ("b", line("51.0.1"))])
        self.assertEqual(got, ["a pins cryptography 0 times, not once"])

    def test_a_reference_without_the_pin_is_red(self):
        self.assertEqual(len(mismatches("cffi==2.0.0\n", [("a", line("51.0.1"))])), 1)

    def test_a_second_pin_is_red(self):
        got = mismatches(line("51.0.1"), [("a", line("51.0.1") + line("50.0.2"))])
        self.assertEqual(got, ["a pins cryptography 2 times, not once"])

    def test_a_reference_with_two_pins_is_red(self):
        got = mismatches(line("51.0.1") + line("51.0.2"), [("a", line("51.0.1"))])
        self.assertEqual(got, ["%s pins cryptography 2 times, not once" % REFERENCE])

    def test_a_longer_name_is_not_cryptography(self):
        self.assertEqual(pins("cryptography-vectors==51.0.1\n" + line("51.0.1")), ["51.0.1"])

    def test_a_pin_named_in_a_comment_is_not_a_pin(self):
        self.assertEqual(pins("    # was cryptography==50.0.2 before\n" + line("51.0.1")), ["51.0.1"])

    def test_both_sets_the_ignore_covers_are_followers(self):
        # dependabot.yml's lab/interop entry covers /lab/interop and /lab/interop/mdoc.
        self.assertEqual(FOLLOWERS, ("lab/interop/requirements.txt", "lab/interop/mdoc/requirements.txt"))


if __name__ == "__main__":
    unittest.main()
