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
DEPENDABOT = ".github/dependabot.yml"
REFERENCE = "packages/polaris-oid4vp/py39/requirements.txt"
FOLLOWERS = ("lab/interop/requirements.txt", "lab/interop/mdoc/requirements.txt")
PIN = re.compile(r"^cryptography==([^\s\\;]+)", re.M)
ENTRY = re.compile(r"^  - package-ecosystem:\s*(\S+)\s*$", re.M)


def pins(text):
    """Every version cryptography is pinned at in a requirements text."""
    return PIN.findall(text)


def _directories(block):
    """The directories one dependabot entry covers: its `directory:` or its `directories:` list."""
    one = re.findall(r"^    directory:[ \t]*([^\s#]+)", block, re.M)
    # The list runs over item lines, comment lines and blank lines; a commented-out item is not one.
    many = re.search(r"^    directories:[ \t]*\n((?:      - .*\n|[ \t]*#.*\n|[ \t]*\n)+)", block, re.M)
    listed = re.findall(r"^      - ([^\s#]+)", many.group(1), re.M) if many else []
    return one + listed


def _ignores_every_version(block, name):
    """True when the entry's ignore list names the package with no versions or update-types,
    so every update of it is ignored."""
    ignore = re.search(r"^    ignore:\s*\n((?:      .*\n|\s*\n)+)", block, re.M)
    if not ignore:
        return False
    items = re.split(r"^      - ", ignore.group(1), flags=re.M)
    for item in items:
        first = re.match(r'dependency-name:\s*"?([^"\s]+)"?', item)
        if first and first.group(1) == name:
            return not re.search(r"^\s*(versions|update-types):", item, re.M)
    return False


def ignoring_directories(dependabot_text, name="cryptography"):
    """Every pip directory whose dependabot entry ignores every version of `name`."""
    starts = [(m.start(), m.group(1)) for m in ENTRY.finditer(dependabot_text)]
    out = []
    for i, (start, ecosystem) in enumerate(starts):
        end = starts[i + 1][0] if i + 1 < len(starts) else len(dependabot_text)
        block = dependabot_text[start:end]
        if ecosystem == "pip" and _ignores_every_version(block, name):
            out.extend(_directories(block))
    return out


def follower_directories(followers=FOLLOWERS):
    return sorted("/" + str(pathlib.PurePosixPath(f).parent) for f in followers)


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


class TheFollowersAreWhatTheIgnoreCovers(unittest.TestCase):
    """The followers are read against .github/dependabot.yml: exactly the directories whose entry
    ignores cryptography, and never the reference's own directory. A directory the entry gains
    is then a follower, whose requirements.txt the pin tests read (a missing file is an error)."""

    ENTRY_TEXT = (
        "version: 2\nupdates:\n"
        "  - package-ecosystem: pip\n    directory: /packages/polaris-oid4vp/py39\n"
        "    schedule:\n      interval: monthly\n\n"
        "  - package-ecosystem: pip\n    directories:\n      - /lab/interop\n      - /lab/interop/mdoc\n"
        "    ignore:\n      - dependency-name: \"cffi\"\n        versions: [\">=2.1\"]\n"
        "      # a comment\n      - dependency-name: \"cryptography\"\n\n"
        "  - package-ecosystem: github-actions\n    directory: /\n"
    )

    def test_the_tree_ignores_cryptography_exactly_where_the_followers_are(self):
        found = ignoring_directories((ROOT / DEPENDABOT).read_text())
        self.assertTrue(found, "no dependabot entry ignores cryptography: the search found nothing")
        self.assertEqual(sorted(found), follower_directories())

    def test_a_comment_inside_the_list_ends_nothing(self):
        text = self.ENTRY_TEXT.replace("      - /lab/interop\n",
                                       "      - /lab/interop\n      # the mdoc set shares the pin\n\n")
        self.assertEqual(ignoring_directories(text), ["/lab/interop", "/lab/interop/mdoc"])

    def test_a_commented_out_directory_is_not_one(self):
        text = self.ENTRY_TEXT.replace("      - /lab/interop/mdoc\n",
                                       "      - /lab/interop/mdoc\n      # - /lab/interop/old\n")
        self.assertEqual(ignoring_directories(text), ["/lab/interop", "/lab/interop/mdoc"])

    def test_a_second_ignoring_entry_is_read_too(self):
        text = self.ENTRY_TEXT + ("  - package-ecosystem: pip\n    directory: /lab/other\n"
                                  "    ignore:\n      - dependency-name: cryptography\n")
        self.assertEqual(ignoring_directories(text), ["/lab/interop", "/lab/interop/mdoc", "/lab/other"])

    def test_an_entry_with_no_directories_finds_none(self):
        text = self.ENTRY_TEXT.replace("    directories:\n      - /lab/interop\n      - /lab/interop/mdoc\n", "")
        self.assertEqual(ignoring_directories(text), [])

    def test_the_reference_is_not_ignored(self):
        found = ignoring_directories((ROOT / DEPENDABOT).read_text())
        self.assertNotIn("/" + str(pathlib.PurePosixPath(REFERENCE).parent), found)

    def test_the_planted_entry_is_read(self):
        self.assertEqual(ignoring_directories(self.ENTRY_TEXT), ["/lab/interop", "/lab/interop/mdoc"])

    def test_a_third_directory_in_the_entry_is_not_a_follower(self):
        text = self.ENTRY_TEXT.replace("      - /lab/interop/mdoc\n",
                                       "      - /lab/interop/mdoc\n      - /lab/interop/eudi\n")
        self.assertNotEqual(sorted(ignoring_directories(text)), follower_directories())

    def test_a_follower_dropped_is_seen(self):
        self.assertNotEqual(["/lab/interop", "/lab/interop/mdoc"],
                            follower_directories(("lab/interop/requirements.txt",)))

    def test_an_ignore_with_versions_is_not_an_ignore_of_every_version(self):
        text = self.ENTRY_TEXT.replace('- dependency-name: "cryptography"\n',
                                       '- dependency-name: "cryptography"\n        versions: [">=52"]\n')
        self.assertEqual(ignoring_directories(text), [])

    def test_no_ignore_reads_as_none(self):
        self.assertEqual(ignoring_directories(self.ENTRY_TEXT.replace('"cryptography"', '"cbor2"')), [])

    def test_the_reference_ignoring_it_is_seen(self):
        text = self.ENTRY_TEXT.replace(
            "    directory: /packages/polaris-oid4vp/py39\n",
            "    directory: /packages/polaris-oid4vp/py39\n    ignore:\n      - dependency-name: cryptography\n")
        self.assertIn("/packages/polaris-oid4vp/py39", ignoring_directories(text))


if __name__ == "__main__":
    unittest.main()
