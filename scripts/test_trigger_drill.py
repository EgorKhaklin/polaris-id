# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""The trigger refusal drill credits a catch reported inside a subTest, and no mutation drill
starts on a suite that is red already.

The drill confirms a catch by running the failed tests again, alone. From 2026-10-05 to 2026-10-08
it read the failed tests' names only from lines ending in ")", and unittest ends a subTest
failure with "[the subtest's message]". When an unrelated flaky test failed in the same run, only
that test ran again, it passed, and a refusal its own test had caught was reported UNTESTED,
failing CI on a different refusal each time. These tests run real unittest on a throwaway suite
shaped like that run. No database.

A suite that is red before the first mutation "catches" every one. On 2026-12-24 the constraint
suite was red on a fresh load; the refusal mode said so and stopped, and the trigger mode beside it
had no such question. The second class holds the question in the three drills that had none.

    python3 -m unittest test_trigger_drill      (from scripts/)
"""
import contextlib
import importlib.util
import io
import os
import pathlib
import shutil
import sys
import tempfile
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
_spec = importlib.util.spec_from_file_location("trigger_drill", HERE / "polaris-trigger-mutation-drill.py")
drill = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(drill)

# A refusal deleted, so its subTest goes red on every run; a test that goes red on its first run
# only, as the C1 privilege-boundary tests did beside it; and one that passes.
SUITE = '''
import os, unittest
MARK = os.path.join(os.path.dirname(os.path.abspath(__file__)), "flaked")

class Refusals(unittest.TestCase):
    def test_a_revocation_cannot_be_backdated(self):
        for message in ("cannot be un-set", "cannot be moved earlier"):
            with self.subTest(message):
                self.assertNotEqual(message, os.environ.get("DELETED_REFUSAL"))

class Boundary(unittest.TestCase):
    def test_counts(self):
        if os.environ.get("FLAKY") and not os.path.exists(MARK):
            open(MARK, "w").close()
            self.fail("red once")

    def test_passes(self):
        pass
'''


def _env(**extra):
    """The child's environment, without coverage's subprocess hook: the throwaway suite lives in a
    temporary directory, and data recorded for it outlives the directory, which makes CI's
    `coverage json` fail with "No source for code" (and polaris-coverage.sh fail closed)."""
    env = {k: v for k, v in os.environ.items() if k != "COVERAGE_PROCESS_START"}
    env.update(extra)
    return env


class TheDrillReadsSubtestFailures(unittest.TestCase):

    def setUp(self):
        self.root = pathlib.Path(tempfile.mkdtemp(prefix="polaris-trigger-drill-"))
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        (self.root / "polaris_web").mkdir()
        (self.root / "polaris_web" / "fake_suite.py").write_text(SUITE)
        real_root = drill.ROOT
        drill.ROOT = self.root               # the drill runs suites from ROOT/polaris_web
        self.addCleanup(setattr, drill, "ROOT", real_root)

    def catches(self, **env):
        with contextlib.redirect_stdout(io.StringIO()):     # its "(flaky: ...)" note
            return drill._suite_catches("fake_suite", _env(**env))

    def test_a_subtest_failure_is_named(self):
        r = drill.polaris_bounded_run.run(
            [sys.executable, "-m", "unittest", "fake_suite"], cwd=str(self.root / "polaris_web"),
            env=_env(DELETED_REFUSAL="cannot be moved earlier", FLAKY="1"),
            capture_output=True, text=True)
        expected = ["fake_suite.Boundary.test_counts",
                    "fake_suite.Refusals.test_a_revocation_cannot_be_backdated"]
        if sys.version_info < (3, 11):       # unittest named the class alone before 3.11
            expected = [e.rsplit(".", 1)[0] for e in expected]
        self.assertEqual(drill._failed_tests(r.stderr), expected, r.stderr)

    def test_a_catch_beside_a_flaky_failure_is_credited(self):
        # What CI met: the subTest catch and the flaky test fail together, the flaky one alone
        # passes. Only the catch running again, and failing again, settles it.
        self.assertTrue(self.catches(DELETED_REFUSAL="cannot be moved earlier", FLAKY="1"))

    def test_a_catch_alone_is_credited(self):
        self.assertTrue(self.catches(DELETED_REFUSAL="cannot be moved earlier"))

    def test_a_flaky_failure_alone_is_not_credited(self):
        self.assertFalse(self.catches(FLAKY="1"))

    def test_a_green_suite_catches_nothing(self):
        self.assertFalse(self.catches())


def _load(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), HERE / ("polaris-%s.py" % name))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ADrillAsksForAGreenSuiteFirst(unittest.TestCase):
    """Each drill runs to its first mutation on a suite that is red, and on one that is green."""

    class Reached(Exception):
        """The drill went on to mutate."""

    def reached(self, *args, **kwargs):
        raise self.Reached

    def run_drill(self, module, *argv):
        """(exit code or 'mutates', what it said on stderr)."""
        said = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(said):
            try:
                return module.main(*argv), said.getvalue()
            except self.Reached:
                return "mutates", said.getvalue()

    def trigger_drill(self, red, *argv, fast=("green_suite", "fake_suite"), app="green_suite"):
        """RED is about fake_suite alone; green_suite passes always."""
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            (root / "polaris_web").mkdir()
            (root / "polaris_web" / "fake_suite.py").write_text(SUITE)
            (root / "polaris_web" / "green_suite.py").write_text(
                "import unittest\n\nclass Green(unittest.TestCase):\n    def test_passes(self):\n        pass\n")
            sql = root / "06_triggers.sql"
            sql.write_text("-- the triggers\n")
            env = _env(POLARIS_DB_NAME="polaris_test")
            if red:
                env["DELETED_REFUSAL"] = "cannot be un-set"
            conn = mock.MagicMock()
            body = "CREATE FUNCTION f() BEGIN RAISE EXCEPTION 'no'; END"
            with mock.patch.multiple(
                    drill, ROOT=root, TRIGGERS_SQL=sql, FAST_SUITES=fast, APP_SUITE=app,
                    _interpreter_can_run_the_suite=lambda *a: "", _env=lambda: env,
                    _connect=lambda env: conn, _count=lambda conn: 1,
                    _triggers=lambda conn: [("t", "trg", "CREATE TRIGGER trg")],
                    _trigger_functions=lambda conn: {"f": body}, _suite_catches=self.reached):
                result = self.run_drill(drill, ["drill", *argv])
            self.assertEqual(sql.read_text(), "-- the triggers\n")
            return result

    def test_the_trigger_drill_in_both_modes(self):
        for argv in ((), ("--refusals",)):
            with self.subTest(argv):
                code, said = self.trigger_drill(True, *argv)
                self.assertEqual(code, 1)
                self.assertIn("fake_suite is red before anything is mutated", said)
                self.assertIn("test_a_revocation_cannot_be_backdated", said)
                self.assertEqual(self.trigger_drill(False, *argv)[0], "mutates")

    def test_the_trigger_drill_asks_the_application_suite_when_it_uses_it(self):
        suites = {"fast": ("green_suite",), "app": "fake_suite"}
        code, said = self.trigger_drill(True, "--exhaustive", **suites)
        self.assertEqual(code, 1)
        self.assertIn("fake_suite is red before anything is mutated", said)
        self.assertEqual(self.trigger_drill(False, "--exhaustive", **suites)[0], "mutates")
        self.assertEqual(self.trigger_drill(True, **suites)[0], "mutates")      # this mode does not use it

    def test_the_constraint_drill_names_what_is_red(self):
        module = _load("constraint-mutation-drill")
        with tempfile.TemporaryDirectory() as d:
            (pathlib.Path(d) / "polaris_web").mkdir()
            (pathlib.Path(d) / "polaris_web" / "test_check_constraints.py").write_text(SUITE)
            for red in (True, False):
                env = _env(DELETED_REFUSAL="cannot be un-set") if red else _env()
                said = io.StringIO()
                with self.subTest(red=red), mock.patch.object(module, "ROOT", pathlib.Path(d)), \
                        contextlib.redirect_stderr(said):
                    self.assertEqual(module._run_tests(["Refusals", "Boundary.test_passes"], env, show=True), not red)
                    self.assertEqual("test_a_revocation_cannot_be_backdated" in said.getvalue(), red)

    def test_the_constraint_drill(self):
        module, ran = _load("constraint-mutation-drill"), []
        env = dict.fromkeys(("POLARIS_DB_HOST", "POLARIS_DB_PORT", "POLARIS_DB_USER"), "x")
        env["POLARIS_DB_NAME"] = "polaris_test"
        for red in (True, False):
            with self.subTest(red=red), mock.patch.multiple(
                    module, _interpreter_can_run_the_suite=lambda *a: "", _env=lambda: env,
                    psycopg2=mock.MagicMock(),
                    _named_constraints=lambda: {"chk": ["A.test_a"], "uq": ["B.test_b"]},
                    _run_tests=lambda tests, env, show=False, red=red: ran.append(tests) or not red,
                    _catalog=self.reached):
                code, said = self.run_drill(module)
                self.assertEqual(code, 1 if red else "mutates")
                self.assertEqual("red before anything is dropped" in said, red)
        self.assertEqual(len(ran), 2)
        for tests in ran:
            self.assertLessEqual({"A.test_a", "B.test_b", module.CONTROL_UNRELATED_TEST,
                                  "TestC1PrivilegeBoundary"}, set(tests))

    def test_the_zero_knowledge_drill(self):
        module = _load("zk-mutation-drill")
        for red in (0, 1, None):
            with self.subTest(red=red):
                asked = []

                def suite(n, red=red, asked=asked):
                    def witness():
                        asked.append(n)
                        return n == red
                    return witness
                suites = [suite(0), suite(1)]
                mutations = [(*m[:3], suites[i % 2], m[4]) for i, m in enumerate(module.MUTATIONS)]
                with mock.patch.object(module, "MUTATIONS", mutations), \
                        mock.patch.object(module.shutil, "which", lambda name: name), \
                        mock.patch.object(module.shutil, "copyfile", self.reached):
                    code, said = self.run_drill(module)
                self.assertEqual(code, "mutates" if red is None else 1)
                self.assertEqual("is red before anything is mutated" in said, red is not None)
                self.assertEqual(asked, [0] if red == 0 else [0, 1])


if __name__ == "__main__":
    unittest.main()
