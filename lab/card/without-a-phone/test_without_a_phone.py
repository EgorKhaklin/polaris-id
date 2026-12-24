# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""lab/card/without-a-phone/test_without_a_phone.py: the walk, and the walk with each refusal taken out.

Most tests run the walk with the reader in this process, which needs no way to cut a network. One runs walk.py
as a person does. Where a computer has no way to cut the network that one is skipped, and with
POLARIS_REQUIRE_NO_NETWORK=1, which CI sets, it fails.

    python3 -m unittest lab/card/without-a-phone/test_without_a_phone.py
"""
import contextlib
import datetime
import io
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa  # noqa: F401
    import reader
    import walk
    _HAVE_MLDSA = True
except ImportError:
    _HAVE_MLDSA = False

# (what is taken out of reader.py, what stands there instead, the rows whose answer is then not the expected one)
REFUSALS = (
    ('if not possession["possession_proven"]:', "if False:", ["a copy of the card, made without its key"]),
    ('if fields["issuing_authority"] != self.office["agency_id"]:', "if False:",
     ["a card of an office this reader does not know"]),
    ('if not written["authentic"]:', "if False:", ["a homemade card that names the office"]),
    ('if cp.credential_ref(number) != fields["credential_ref"]:', "if False:",
     ["the same card, with the number of an ID that still stands"]),
    ("if verifier.is_revoked(self.ended, number):", "if False:",
     ["a card whose ID was ended before the reader's last update", "the card whose ID was ended in between"]),
    ('if not listed["fresh"]:', "if False:",
     ["the first card, on a reader not updated for two days (its clock is set ahead)"]),
    # An update that keeps the first list for good.
    ("    kept.write_text(json.dumps(new), encoding=\"utf-8\")\n",
     "    kept.exists() or kept.write_text(json.dumps(new), encoding=\"utf-8\")\n",
     ["the card whose ID was ended in between"]),
)


def now(days=0):
    return datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=days)


def without(old, new):
    """reader.py as a module, with one piece of its text replaced."""
    text = (HERE / "reader.py").read_text(encoding="utf-8")
    if text.count(old) != 1:
        raise ValueError("reader.py holds %d times: %s" % (text.count(old), old))
    changed = types.ModuleType("reader_changed")
    changed.__file__ = str(HERE / "reader.py")
    exec(compile(text.replace(old, new), changed.__file__, "exec"), changed.__dict__)
    return changed


# In CI a missing library is a failure and not a skip.
@unittest.skipUnless(_HAVE_MLDSA or os.environ.get("CI"),
                     "needs a cryptography with ML-DSA (polaris_web/requirements.txt)")
class WithoutAPhone(unittest.TestCase):

    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="card-walk-test-")
        self.addCleanup(folder.cleanup)
        self.folder = pathlib.Path(folder.name)

    def walk_here(self, module):
        """(exit code, the printed text, the rows marked NOT EXPECTED), with `module` as the reader, in this process."""
        class Here:
            no_answer = "it was not asked"

            def __init__(self, folder):
                self.reader = module.Reader(folder)

            def put(self, card, pin, number, days_ahead=0):
                card.reset()
                return self.reader.check(card, pin, number, now(days_ahead))

            def close(self):
                pass

        out = io.StringIO()
        with mock.patch.object(walk, "Counter", Here), mock.patch.object(walk, "update", module.update), \
                mock.patch.object(walk, "cut", lambda: []), contextlib.redirect_stdout(out):
            code = walk.main()
        lines = out.getvalue().splitlines()
        rows = [n for n, line in enumerate(lines) if line.startswith(("   ACCEPTED  ", "   REFUSED   "))]
        marked = [lines[n][13:] for n, end in zip(rows, rows[1:] + [len(lines)])
                  if any(line.strip().startswith("NOT EXPECTED") for line in lines[n:end])]
        return code, out.getvalue(), marked

    def reader_of(self, office, **listed):
        (self.folder / "office.json").write_text(json.dumps(dict(office.keys(), address="http://127.0.0.1:9")))
        (self.folder / "ended.json").write_text(json.dumps(office.list_of_ended(**listed)))
        return reader.Reader(self.folder)

    def test_every_answer_is_the_expected_one(self):
        code, text, marked = self.walk_here(reader)
        self.assertEqual((code, marked), (0, []), text)
        self.assertEqual((text.count("   ACCEPTED  "), text.count("   REFUSED   ")), (2, 8), text)
        self.assertIn("10 of 10 answers are the expected ones.", text)

    def test_each_refusal_taken_out_turns_its_row_red(self):
        for old, new, rows in REFUSALS:
            with self.subTest(old.strip()):
                code, text, marked = self.walk_here(without(old, new))
                self.assertEqual((code, marked), (3, rows), text)

    def test_a_card_that_opens_with_any_pin_turns_its_row_red(self):
        def opens(card, typed):
            card._unlocked_slot = "normal"
            return walk.em.sw_bytes(walk.em.SW_OK)
        with mock.patch.object(walk.em.SoftwareToken, "_verify_pin", opens):
            code, text, marked = self.walk_here(reader)
        self.assertEqual((code, marked), (3, ["the same card, with a wrong PIN"]), text)

    def test_both_signatures_on_the_card_have_to_be_the_office_s(self):
        office, other = walk.Office(1, "One"), walk.Office(1, "Other")
        counter = self.reader_of(office)
        for own in ("p256", "ml_dsa"):
            with self.subTest("only %s is the office's" % own):
                half = walk.Office(1, "Half")
                half.p256, half.ml_dsa = other.p256, other.ml_dsa
                setattr(half, own, getattr(office, own))
                card, number = half.issue(walk.PIN)
                self.assertEqual(counter.check(card, walk.PIN, number, now())[0], reader.FORGED)

    def test_a_card_past_its_last_day_and_a_card_with_no_id_are_refused(self):
        office = walk.Office(1, "One")
        with mock.patch.object(walk, "YEAR", 0):
            card, number = office.issue(walk.PIN)
        counter = self.reader_of(office)
        self.assertEqual(counter.check(card, walk.PIN, number, now())[0], reader.EXPIRED)
        self.assertEqual(counter.check(walk.blank_card(walk.PIN), walk.PIN, number, now())[0], reader.UNREADABLE)

    def test_a_reader_without_a_good_list_accepts_nothing(self):
        office = walk.Office(1, "One")
        card, number = office.issue(walk.PIN)
        self.assertEqual(self.reader_of(office).check(card, walk.PIN, number, now())[0], reader.ACCEPTED)
        self.assertEqual(self.reader_of(office, days=3).check(card, walk.PIN, number, now())[0], reader.TOO_OLD)
        for name, edit in (("an ID added", {"revoked_leaves": ["00" * 32]}), ("a later end", {"expires_at": "2099-01-01"}),
                           ("another office's list", walk.Office(1, "Other").list_of_ended())):
            with self.subTest(name):
                counter = self.reader_of(office)
                counter.ended.update(edit)
                self.assertEqual(counter.check(card, walk.PIN, number, now())[0], reader.LIST_NOT_GENUINE)

    def test_an_update_keeps_only_a_list_that_moves_forward(self):
        office = walk.Office(1, "One")
        office.ended = ["TKN-TEST-1", "TKN-TEST-2"]
        self.reader_of(office)
        kept = (self.folder / "ended.json").read_text()
        shorter = walk.Office(1, "One")
        shorter.ml_dsa, shorter.ml_dsa_hex, shorter.ended = office.ml_dsa, office.ml_dsa_hex, ["TKN-TEST-1"]
        for name, offered, why in (("an ID gone", shorter.list_of_ended(), "ROLLBACK"),
                                   ("good for three days", office.list_of_ended(days=3), "exceeds"),
                                   ("over already", office.list_of_ended(days=-1), "stale"),
                                   ("another office's", walk.Office(1, "Other").list_of_ended(), "not signed by the office")):
            with self.subTest(name), mock.patch.object(reader, "fetch", lambda address: offered):
                with self.assertRaisesRegex(SystemExit, "the list was not kept: .*" + why):
                    reader.update("http://127.0.0.1:9", self.folder)
                self.assertEqual((self.folder / "ended.json").read_text(), kept)
        office.ended.append("TKN-TEST-3")
        longer = office.list_of_ended()
        with mock.patch.object(reader, "fetch", lambda address: longer):
            reader.update("http://127.0.0.1:9", self.folder)
        self.assertEqual(json.loads((self.folder / "ended.json").read_text()), longer)

    def test_a_reader_that_still_has_a_connection_stops(self):
        office = walk.Office(1, "One")
        server = walk.publish(office)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        address = "http://127.0.0.1:%d" % server.server_port
        reader.update(address, self.folder)
        ran = subprocess.run([sys.executable, "-B", str(HERE / "reader.py"), "counter", str(self.folder)],
                             stdin=subprocess.DEVNULL, capture_output=True, text=True)
        self.assertEqual((ran.returncode, ran.stdout), (1, ""), ran.stderr)
        self.assertIn("the office answered it", ran.stderr)
        self.assertIsNone(reader.no_answer_from(address + "/nothing-here"))     # a 404 is an answer too
        with mock.patch.object(reader, "no_answer_from", lambda address: "refused"), \
                mock.patch.object(reader, "route_out", lambda: True), self.assertRaisesRegex(SystemExit, "a route out"):
            reader.counter(self.folder)

    def test_the_walk_as_a_person_runs_it(self):
        if walk.cut() is None and not os.environ.get("POLARIS_REQUIRE_NO_NETWORK"):
            self.skipTest("this computer has no way to start a program without a network")
        ran = subprocess.run([sys.executable, "-B", str(HERE / "walk.py")], capture_output=True, text=True)
        self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
        self.assertRegex(ran.stdout, r"It asked the office for a newer list: .+\.\n   The office was there")
        self.assertIn("10 of 10 answers are the expected ones.", ran.stdout)


if __name__ == "__main__":
    unittest.main()
