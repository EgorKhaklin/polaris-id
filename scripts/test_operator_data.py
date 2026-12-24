# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""What the application says is data to the scripts an operator runs with more rights than it has.

An answer of the application's container, and any column the application writes, never becomes SQL,
never decides whether a safety step runs, and is never printed as it came. Each case runs the real
script whole against a scratch database: the rows are written with the application role's own rights,
the script runs as the schema's owner, and the case asserts what the database holds afterwards.

  AnAccountIsWhatWasAskedFor            polaris-create-operator.sh, polaris-recover-admin.sh
  AWithdrawalComesBackWhateverTheDates  polaris-reconcile-restore.py
  APurgeDeletesWhatTheArchiveHolds      polaris-archive.sh, polaris-purge.sh
  ThePilotReportSaysWhatItRead          polaris-pilot.sh
  TheDeployShowsTheKeyItNames           polaris-deploy.sh
  AValueIsShownNotActedOn               polaris_shown.py, polaris-env.sh, polaris_cli

Needs PostgreSQL (POLARIS_DB_HOST, POLARIS_DB_USER, POLARIS_DB_PASSWORD, POLARIS_DB_PORT) and a role
that may create databases, as test_restore_schema_check.py does, whose harness this uses.

    python3 -m unittest test_operator_data      (from scripts/)
"""
import datetime
import glob
import importlib.util
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tarfile
import time
import unittest

from test_restore_schema_check import ROOT, SCRIPTS, _RestoreHarness, _run

ESC, RLO = "\x1b", "\u202e"
HASH = "scrypt:32768:8:1$" + "aB3dE5gH7jK9mN1p" + "$" + "0123456789abcdef" * 8

# The settings 09_grants.sql binds to a database, which a copy made from a template does not carry.
SETTINGS = ("ALTER DATABASE {0} SET timezone = 'UTC'; ALTER DATABASE {0} SET polaris.default_max_revoke_percent = '5.00'; "
            "ALTER DATABASE {0} SET polaris.default_window_days = '30'; ALTER DATABASE {0} SET polaris.min_epoch_anonymity_set = '1'")

# A stand-in docker: `compose ... exec -T postgres psql -U postgres -d polaris ...` is the host's psql on
# the case's database; `compose ... exec -T app ...` answers what $STUB_APP holds, whatever it was asked.
DOCKER = r"""#!/bin/bash
args=("$@")
for ((i = 0; i < ${#args[@]}; i++)); do
    [[ "${args[$i]}" == exec ]] || continue
    j=$((i + 1)); [[ "${args[$j]}" == -T ]] && j=$((j + 1))
    if [[ "${args[$j]}" == app ]]; then cat > /dev/null; cat "$STUB_APP"; exit 0; fi
    if [[ "${args[$j]}" == postgres && "${args[$((j + 1))]}" == psql ]]; then
        out=()
        for ((k = j + 2; k < ${#args[@]}; k++)); do
            case "${args[$k]}" in -U|-d) k=$((k + 1)) ;; *) out+=("${args[$k]}") ;; esac
        done
        if [[ -n "${STUB_UID:-}" && "${out[*]}" == *"SELECT user_id FROM AppUser"* ]]; then printf '%s\n' "$STUB_UID"; exit 0; fi
        exec psql -d "$STUB_DB" "${out[@]}"
    fi
done
exit 1
"""


class _Operator(_RestoreHarness):
    """One database made as production makes one, copied for each case."""

    base = None

    @classmethod
    def setUpClass(cls):
        cls._connect("rod")
        cls.bin = os.path.join(cls.tmp, "bin")
        os.makedirs(cls.bin)
        # python3 is this suite's interpreter, run by its own path: a link to it would lose its packages.
        for name, text in (("docker", DOCKER), ("python3", '#!/bin/sh\nexec "%s" "$@"\n' % sys.executable)):
            pathlib.Path(cls.bin, name).write_text(text)
            os.chmod(os.path.join(cls.bin, name), 0o755)
        cls.env = dict(cls.env, PATH=cls.bin + os.pathsep + cls.env["PATH"], POLARIS_ENV_FILE="")
        if _Operator.base is None:
            _Operator.base = "polaris_rod_base_%d" % os.getpid()
            _run(["dropdb", "--if-exists", cls.base], cls.env)
            assert _run(["createdb", cls.base], cls.env).returncode == 0
            load = _run(["psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-d", cls.base, "-f", "00_load_all.sql"],
                        cls.env, cwd=ROOT / "polaris_sql")
            assert load.returncode == 0, load.stderr[-1500:]
            up = _run(["bash", str(SCRIPTS / "polaris-migrate.sh"), "--up"], dict(cls.env, POLARIS_DB_NAME=cls.base))
            assert up.returncode == 0, (up.stdout + up.stderr)[-1500:]

    @classmethod
    def copy(cls, suffix, of=None):
        db = "%s_%s" % (cls.prefix, suffix)
        _run(["dropdb", "--if-exists", "--force", db], cls.env)
        r = _run(["createdb", "-T", of or cls.base, db], cls.env)
        assert r.returncode == 0, r.stderr
        cls.dbs.append(db)
        cls._psql(db, SETTINGS.format('"%s"' % db))
        return db

    @classmethod
    def app(cls, db, sql):
        """SQL run with the application role's rights and no others."""
        return cls._psql(db, "SET SESSION AUTHORIZATION polaris_app; " + sql).replace("SET", "", 1).strip()

    def script(self, name, *args, db, **env):
        return _run(["bash", str(SCRIPTS / name), *args],
                    dict(self.env, POLARIS_DB_NAME=db, STUB_DB=db, **env), cwd=self.tmp)

    def file(self, name, text):
        path = os.path.join(self.tmp, name)
        with open(path, "w", encoding="utf-8", newline="") as f:
            f.write(text)
        return path


def tearDownModule():
    if _Operator.base:
        r = subprocess.run(["dropdb", "--if-exists", "--force", _Operator.base], env=_Operator_env(), capture_output=True, text=True)
        assert r.returncode == 0, r.stderr


def _Operator_env():
    from test_restore_schema_check import _env
    return _env()


class AnAccountIsWhatWasAskedFor(_Operator):

    REASON = "the first administrator of this case's database"

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.db = cls.copy("accounts")

    def create(self, username, answer, role="admin", reason=None, by="the case"):
        """polaris-create-operator.sh against the stack, whose app container answers ANSWER."""
        return self.script("polaris-create-operator.sh", "--username", username, "--role", role,
                           "--reason", reason or self.REASON, "--by", by,
                           "--password-file", self.file("password", "a-password-for-the-case\n"),
                           "--target=docker-stack", db=self.db, STUB_APP=self.file("answer", answer))

    def account(self, username):
        return self._psql(self.db, "SELECT role, is_active, password_hash, webauthn_required_after IS NOT NULL "
                                   "FROM AppUser WHERE username = '%s'" % username)

    def test_a_hash_makes_the_account_that_was_asked_for(self):
        for role, deadline in (("admin", "t"), ("operator", "f"), ("auditor", "f")):
            with self.subTest(role):
                r = self.create("made-" + role, HASH + "\n", role=role)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertIn("account 'made-%s' created with role '%s'" % (role, role), r.stdout)
                self.assertEqual(self.account("made-" + role), "%s|t|%s|%s" % (role, HASH, deadline))
                self.assertEqual(self._psql(self.db, "SELECT count(*) FROM AuthAuditLog WHERE event_type = "
                                                     "'ACCOUNT_CREATED' AND username = 'made-%s'" % role), "1")

    def test_an_answer_that_is_not_one_hash_creates_nothing(self):
        marker = "public.made_by_an_answer"
        for case, answer in (
                ("sql", "x$polaris$, 'auditor', TRUE, NULL); CREATE TABLE %s AS SELECT current_user::text AS who; --\n" % marker),
                ("sql after a hash", HASH + "$polaris$, 'auditor', TRUE, NULL); CREATE TABLE %s (x int); --\n" % marker),
                ("a second line", HASH + "\n'); CREATE TABLE %s (x int); --\n" % marker),
                ("a first line", "a banner\n" + HASH + "\n"),
                ("no hash", "scrypt:32768:8:1$salt$abcdef\n"),
                ("another method", HASH.replace("scrypt:32768:8:1", "plain") + "\n"),
                ("a hash that costs nothing to guess", HASH.replace("scrypt:32768:8:1", "scrypt:2:1:1") + "\n"),
                ("half the cost", HASH.replace("scrypt:32768:8:1", "scrypt:16384:8:1") + "\n"),
                ("upper case", HASH.upper() + "\n"),
                ("nothing", "")):
            with self.subTest(case):
                r = self.create("refused", answer)
                self.assertEqual(r.returncode, 5, r.stdout + r.stderr)
                self.assertNotIn("created with role", r.stdout)
                self.assertEqual(self.account("refused"), "")
                self.assertEqual(self._psql(self.db, "SELECT to_regclass('%s') IS NULL" % marker), "t", "the answer ran as SQL")
        self.assertNotIn("CREATE TABLE", r.stdout + r.stderr)

    def test_the_reason_and_the_name_are_recorded_as_they_were_given(self):
        reason = "it's $polaris$ quoted: '); DROP TABLE AppUserEvent; -- and a \\ at the end"
        r = self.create("quoted", HASH + "\n", reason=reason, by="o'brien $polaris$")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self._psql(self.db, "SELECT DISTINCT actor || '|' || justification FROM AppUserEvent WHERE username = 'quoted'"),
                         "o'brien $polaris$|" + reason)

    def test_an_account_that_is_not_the_one_asked_for_is_never_called_created(self):
        """The database's word, not the statement's: here a trigger gives the account another role."""
        db = self.copy("otherrole")
        self._psql(db, "CREATE FUNCTION other_role() RETURNS trigger LANGUAGE plpgsql AS "
                       "$$ BEGIN NEW.role := 'auditor'; RETURN NEW; END $$; "
                       "CREATE TRIGGER aa_other_role BEFORE INSERT ON AppUser FOR EACH ROW EXECUTE FUNCTION other_role()")
        r = self.script("polaris-create-operator.sh", "--username", "other", "--role", "operator", "--reason", self.REASON,
                        "--password-file", self.file("password", "a-password-for-the-case\n"), "--target=docker-stack",
                        db=db, STUB_APP=self.file("answer", HASH + "\n"))
        self.assertEqual(r.returncode, 5, r.stdout + r.stderr)
        self.assertIn("not the one asked for", r.stderr)
        self.assertNotIn("created with role", r.stdout)

    def test_the_hash_werkzeug_writes_is_the_shape_the_scripts_take(self):
        from werkzeug.security import check_password_hash
        r = self.script("polaris-create-operator.sh", "--username", "real", "--role", "auditor", "--reason", self.REASON,
                        "--password-file", self.file("password", "a-password-for-the-case\n"), db=self.db)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertTrue(check_password_hash(self.account("real").split("|")[2], "a-password-for-the-case"))
        shapes = {re.search(r"^SCRYPT_HASH_RE='(.*)'$", (SCRIPTS / s).read_text(), re.M).group(1)
                  for s in ("polaris-create-operator.sh", "polaris-rp-register.sh")}
        self.assertEqual(len(shapes), 1, "the two scripts take different shapes: %s" % shapes)

    def recover(self, *args, **env):
        return self.script("polaris-recover-admin.sh", "--target", "made-second", "--authorizing-user-id", "1",
                           "--target=docker-stack", *args, db=self.db, **env)

    def test_a_recovery_window_opens_for_the_account_named_and_no_other(self):
        self.assertEqual(self.create("made-second", HASH + "\n").returncode, 0)
        before = self._psql(self.db, "SELECT user_id, webauthn_required_after FROM AppUser WHERE username <> 'made-second' ORDER BY 1")
        r = self.recover(STUB_UID="1 OR TRUE")
        self.assertEqual(r.returncode, 5, r.stdout + r.stderr)
        self.assertIn("no window was opened", r.stderr)
        r = self.recover("--window-minutes", "7")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self._psql(self.db, "SELECT webauthn_required_after BETWEEN now() + interval '5 minutes' AND now() + interval '7 minutes' "
                                             "FROM AppUser WHERE username = 'made-second'"), "t")
        self.assertEqual(self._psql(self.db, "SELECT detail FROM AuthAuditLog WHERE event_type = 'EMERGENCY_PASSWORD_LOGIN_AUTHORIZED'"),
                         "window=7m authorized_by=user_id_1")
        self.assertEqual(self._psql(self.db, "SELECT user_id, webauthn_required_after FROM AppUser WHERE username <> 'made-second' ORDER BY 1"),
                         before, "the window opened for another account")


class AWithdrawalComesBackWhateverTheDates(_Operator):
    """The restored database is one as it stood at T; the archive's end is a copy of it in which
    credential 10 was revoked after T. What the application had written before T is in both."""

    REVOKE = "CALL uc8_revoke_token(10, 2, 'COMPROMISED', 'https://crl.example/1', 1)"
    FUTURE = "INSERT INTO AuthAuditLog (event_timestamp, event_type, username) VALUES ('2099-01-01', 'LOGOUT', 'alice')"
    NONCE = "INSERT INTO ExchangeNonce (requester_key_hash, nonce, consumed_at) VALUES (repeat('a', 64), '%s', '%s')"
    LOCKED = "UPDATE AppUser SET locked_until = '20000-01-01' WHERE username = 'auditor'"

    def two(self, case, planted=(), after=(REVOKE,)):
        """(restored, archive's end, T): PLANTED by the application before T, AFTER by the owner after it."""
        restored = self.copy("r_" + case)
        for sql in planted:
            self.app(restored, sql)
        t = self._psql(restored, "SELECT to_char(clock_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS.US') || '+00'")
        time.sleep(0.05)
        end = self.copy("e_" + case, of=restored)
        for sql in after:
            self._psql(end, sql)
        time.sleep(0.05)
        return restored, end, t

    @staticmethod
    def typed(t, hours, offset):
        """The instant T, written as a clock HOURS ahead of UTC shows it, with OFFSET after it."""
        at = datetime.datetime.strptime(t[:-len("+00")], "%Y-%m-%d %H:%M:%S.%f") + datetime.timedelta(hours=hours)
        return at.strftime("%Y-%m-%d %H:%M:%S.%f") + offset

    def reconcile(self, restored, end, t, *args):
        dsn = "host=%s user=%s dbname=" % (self.env["PGHOST"], self.env["PGUSER"])
        return _run([sys.executable, str(SCRIPTS / "polaris-reconcile-restore.py"), "--restored", dsn + restored,
                     "--archive-end", dsn + end, "--target-time", t, "--operator", "the case", *args], self.env)

    def status(self, db):
        return self._psql(db, "SELECT status FROM IdentityToken WHERE token_id = 10")

    def assertWithdrawn(self, r, restored, says=()):
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.status(restored), "REVOKED", "the withdrawal did not come back")
        self.assertIn("outcome: reconciled", r.stdout)
        for text in says:
            self.assertIn(text, r.stdout)

    def test_a_withdrawal_comes_back(self):
        restored, end, t = self.two("control")
        self.assertEqual((self.status(restored), self.status(end)), ("ACTIVE", "REVOKED"))
        r = self.reconcile(restored, end, t)
        self.assertWithdrawn(r, restored)
        self.assertNotIn("later than the database's clock", r.stdout)

    def test_a_date_the_application_wrote_neither_stops_nor_steers_it(self):
        later = "rows dated later than the database's clock, counted and used for nothing: "
        for case, planted, says in (
                ("future", [self.FUTURE], [later + "authauditlog 1"]),
                ("bigyear", [self.NONCE % ("n1", "20000-01-01")], [later + "exchangenonce 1"]),
                ("lockyear", [self.LOCKED], []),
                ("every", [self.FUTURE, self.FUTURE, self.LOCKED, self.NONCE % ("n1", "20000-01-01"),
                           self.NONCE % ("n2", "infinity"), self.NONCE % ("n3", "0044-03-15 BC"), self.NONCE % ("n4", "-infinity")],
                 [later + "authauditlog 2, exchangenonce 2"])):
            with self.subTest(case):
                restored, end, t = self.two(case, planted)
                self.assertWithdrawn(self.reconcile(restored, end, t), restored, says)
                report = self._psql(restored, "SELECT report->'dated_ahead_of_clock' FROM RestoreRecord")
                self.assertEqual(report == "{}", not says, report)

    def test_a_nonce_consumed_after_the_target_stays_consumed_whatever_its_date(self):
        spent = [self.NONCE % ("n%d" % i, at) for i, at in enumerate(("20000-01-01", "infinity", "2099-01-01"))]
        restored, end, t = self.two("spent", after=[self.REVOKE] + spent)
        self.assertWithdrawn(self.reconcile(restored, end, t), restored)
        self.assertEqual(self._psql(restored, "SELECT count(*) FROM ExchangeNonce"), "3")
        self.assertEqual(self._psql(restored, "SELECT archive_end > target_time AND archive_end < clock_timestamp() FROM RestoreRecord"), "t",
                         "a date the application wrote was recorded as the archive's end")

    def test_a_row_dated_between_the_target_and_now_was_already_there(self):
        """The date passes between the row's writing and the reconciliation: nothing used the database."""
        soon = "INSERT INTO AuthAuditLog (event_timestamp, event_type, username) VALUES ((clock_timestamp() AT TIME ZONE 'UTC') + interval '%s', 'LOGOUT', 'alice')"
        restored, end, t = self.two("soon", [soon % "1.5 seconds"])
        time.sleep(2)
        self.assertWithdrawn(self.reconcile(restored, end, t), restored,
                             ["rows dated after the target that were already there at the target: authauditlog 1"])

    def test_a_session_row_removed_after_the_target_does_not_stop_it(self):
        """The application may remove a session row, so one the archive's end lacks proves nothing."""
        session = ("INSERT INTO OperatorSession (session_id, user_id, role, created_at) VALUES (repeat('c', 64), 1, 'admin', "
                   "clock_timestamp() + interval '1 second')")
        restored, end, t = self.two("session", [session], after=[self.REVOKE, "SET SESSION AUTHORIZATION polaris_app; DELETE FROM OperatorSession"])
        time.sleep(1.2)
        self.assertWithdrawn(self.reconcile(restored, end, t), restored, ["may remove: operatorsession 1. AuthAuditLog"])

    def test_a_database_that_was_used_since_the_restore_is_refused(self):
        restored, end, t = self.two("used")
        self.app(restored, "INSERT INTO AuthAuditLog (event_type, username) VALUES ('LOGIN_SUCCESS', 'alice')")
        r = self.reconcile(restored, end, t)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("something used it before this reconciliation", r.stderr)
        self.assertIn("authauditlog", r.stderr)

    def test_a_row_written_since_the_restore_and_dated_ahead_is_not_passed_as_fine(self):
        """It stops nothing, so the withdrawal is back; and the run does not say all is well."""
        restored, end, t = self.two("ahead")
        self.app(restored, self.FUTURE)
        r = self.reconcile(restored, end, t)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertEqual(self.status(restored), "REVOKED")
        self.assertIn("WRITTEN SINCE THE RESTORE", r.stdout)
        self.assertIn("outcome: incomplete", r.stdout)

    def test_a_copy_that_is_not_the_archives_end_is_refused_whatever_its_dates(self):
        """A second restore to T holds every row the application had dated ahead, and lost everything
        after T as the first did: its dates must not pass it off as the archive's end."""
        ahead = [self.NONCE % ("n1", "2099-01-01"),
                 self.NONCE.replace("'%s')", "clock_timestamp() + interval '0.3 seconds')") % "n2"]
        restored, wrong, t = self.two("wrongcopy", ahead, after=())
        time.sleep(0.5)
        r = self.reconcile(restored, wrong, t)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("it is not the restore of the archive's end", r.stderr)
        self.assertIn("exchangenonce 1", r.stderr)
        self.assertEqual(self._psql(restored, "SELECT count(*) FROM RestoreRecord"), "0")

    def test_a_second_run_finds_nothing_left_even_when_the_first_put_back_the_last_row(self):
        restored, end, t = self.two("twice", after=[self.NONCE % ("n1", "now")])
        for run, typed in (("first", t), ("second", self.typed(t, 2, "+02"))):
            with self.subTest(run):
                r = self.reconcile(restored, end, typed)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertEqual("re-applied (1):" in r.stdout, run == "first", r.stdout)

    def test_one_instant_gives_one_plan_and_one_record_however_it_is_typed(self):
        restored, end, t = self.two("forms")
        got = {}
        for i, (hours, offset) in enumerate(((0, "+00"), (0, "Z"), (0, ""), (2, "+02"), (-5.5, "-05:30"), (5.75, "+0545"))):
            typed, again = self.typed(t, hours, offset), self.copy("r_form%d" % i, of=restored)
            plan = self.reconcile(restored, end, typed, "--dry-run")
            self.reconcile(again, end, typed)
            got[offset] = (plan.returncode, plan.stdout, plan.stderr, self.status(again), self._psql(
                again, "SELECT target_time = '%s', archive_end, outcome, report FROM RestoreRecord" % t))
        code, plan, _, status, record = got["+00"]
        self.assertEqual((code, status, record[:2]), (0, "REVOKED", "t|"), got["+00"])
        self.assertIn("credential 10", plan)
        for offset in got:
            with self.subTest(offset or "no offset"):
                self.assertEqual(got[offset], got["+00"])

    def test_a_withdrawal_made_within_the_offset_of_the_target_comes_back(self):
        """T is typed two hours ahead of UTC, and the credential was revoked in the two hours after T.
        The sign-in after it is what the archive's end has besides."""
        session = "INSERT INTO OperatorSession (session_id, user_id, role) VALUES (repeat('d', 64), 1, 'admin')"
        restored, end, t = self.two("offset", after=[self.REVOKE, session])
        self.assertWithdrawn(self.reconcile(restored, end, self.typed(t, 2, "+02")), restored)

    def test_a_target_in_any_other_form_is_refused(self):
        """What PostgreSQL would read otherwise than it looks, or by the day it is asked, with the rest."""
        restored, end, _ = self.two("unread")
        at = "2026-12-20 10:00"
        for typed in (at + " UTC+2", at + " GMT+2", at + "UTC+2", at + " +2", at + "+2", at + " +02", at + " CET", at + " UTC", at + " IST",
                      "05.12.2026", "05.12.2026 10:00", "12/05/2026 10:00", "2026-12-20", "2026-12-20 10", "20261220 10:00", "2026-12-20  10:00",
                      "2026-12-20t10:00z", "yesterday", "now", "infinity", "epoch", "", " ", at + " today", at + "+00 or so", at + "+00\n", at + "\n+00",
                      "\n" + at, " " + at, at + ":00.", at + ":00,5+00", "2026-12-20 1\u0660:00", ESC + "[2K", b"2026-12-20 10:00\xff"):
            self.assertRefused(restored, end, typed)
        self.assertEqual((self.status(restored), self._psql(restored, "SELECT count(*) FROM RestoreRecord")), ("ACTIVE", "0"))

    def test_the_form_may_leave_out_the_seconds_and_put_a_t_between(self):
        """Read, so what is refused is a target after everything the archive's end holds."""
        restored, end, _ = self.two("short")
        for typed in ("9000-01-01 00:00", "9000-01-01T00:00", "9000-01-01T00:00:00Z", "9000-01-01 00:00:00.5+02:00", "9000-01-01 00:00-0530"):
            with self.subTest(typed):
                r = self.reconcile(restored, end, typed)
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                self.assertIn("the target is not before it", r.stderr)
                self.assertNotIn("--target-time", r.stderr)

    def test_a_target_in_the_form_that_is_no_date_is_refused(self):
        restored, end, _ = self.two("nodate")
        for typed in ("2026-13-45 03:14:00+00", "2026-02-30 03:14", "2026-05-14 25:00Z", "2026-05-14 03:14+99", "0000-01-01 00:00+00",
                      "0001-01-01 00:00+02", "9999-12-31 23:59-02"):
            self.assertRefused(restored, end, typed)

    def test_names_from_the_database_are_printed_shown(self):
        restored, end, t = self.two(
            "names", ["UPDATE Agency SET name = 'Registry%s[2K%s' WHERE agency_id = 1" % (ESC, RLO)],
            after=["SELECT set_config('polaris.actor', 'the case', false), set_config('polaris.justification', "
                   "'a level lowered for the case at hand', false); UPDATE Agency SET authorization_level = 1 WHERE agency_id = 1"])
        for args in (("--dry-run",), ()):
            with self.subTest(args):
                r = self.reconcile(restored, end, t, *args)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertIn("agency 1 (Registry\\x1b[2K\\u202e): authorization level lowered to 1", r.stdout)
                self.assertNotIn(ESC, r.stdout + r.stderr)
                self.assertNotIn(RLO, r.stdout + r.stderr)

    def assertRefused(self, restored, end, typed):
        with self.subTest(typed):
            r = self.reconcile(restored, end, typed)
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
            self.assertTrue(r.stderr.startswith("refused: --target-time "), r.stderr)
            self.assertIn(", as in 2026-05-14 03:14:00+00 or ", r.stderr)
            self.assertEqual((r.stderr.count("\n"), r.stdout), (1, ""))
            self.assertNotIn(ESC, r.stderr)


class APurgeDeletesWhatTheArchiveHolds(_Operator):

    CUTOFF = 3000       # days; the rows below are older, the schema's own sample is not

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.seq = 0

    def setUp(self):
        type(self).seq += 1
        self.db = self.copy("purge%d" % self.seq)
        self.dest = os.path.join(self.tmp, "archives%d" % self.seq)
        os.makedirs(self.dest)

    def write(self, detail, username="alice", days=4000):
        """One sign-in record, dated DAYS back, as the application may write it; its id."""
        return self.app(self.db, "INSERT INTO AuthAuditLog (event_timestamp, event_type, username, detail) VALUES "
                                 "(now() - interval '%d days', 'LOGIN_FAILED', '%s', E'%s') RETURNING audit_id"
                                 % (days, username, detail)).split("\n")[0]

    def old(self):
        return self._psql(self.db, "SELECT count(*) FROM AuthAuditLog WHERE event_timestamp < now() - interval '%d days'" % self.CUTOFF)

    def archive(self, *args):
        r = self.script("polaris-archive.sh", "--cutoff-days=%d" % self.CUTOFF, "--dest=" + self.dest, *args, db=self.db)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return r

    def purge(self, *args):
        [tarball] = glob.glob(os.path.join(self.dest, "polaris-archive-*.tar.gz"))
        return self.script("polaris-purge.sh", "--archive=" + tarball, "--actor-user-id=1", *args, db=self.db)

    def checkpoints(self):
        return self._psql(self.db, "SELECT count(*) || ' ' || coalesce(sum(rows_purged_authaudit), 0) FROM LifecycleArchiveCheckpoint "
                                   "WHERE archive_uri LIKE '%/polaris-archive-%' AND archive_uri LIKE 'file://%/archives%'")

    def test_what_the_archive_holds_is_deleted_line_breaks_or_not(self):
        for detail in ("one line", "two\\nlines", "\\r\\n\\n, \"quoted\"\\n\\\\.\\n"):
            self.write(detail)
        self.assertIn("      3 rows\n", self.archive().stdout)
        with tarfile.open(glob.glob(os.path.join(self.dest, "*.tar.gz"))[0]) as tar:
            manifest = tar.extractfile([m for m in tar.getnames() if m.endswith("/MANIFEST.json")][0]).read().decode()
        self.assertIn('"auth_audit.csv": 3', manifest)
        r = self.purge("--dry-run")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("Coverage pre-check: archive covers every row", r.stdout)
        self.assertEqual((self.old(), self.checkpoints()), ("3", "0 0"), "a dry run deleted something")
        r = self.purge()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual((self.old(), self.checkpoints()), ("0", "1 3"))

    def test_the_docker_stack_is_purged_by_the_same_rule(self):
        stack = "--target=docker-stack"
        self.write("two\\nlines")
        self.archive(stack)
        late = self.write("written after the archive was taken", "mallory")
        r = self.purge(stack)
        self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
        self.assertIn("1 not in the archive (id %s)" % late, r.stderr)
        self.assertEqual((self.old(), self.checkpoints()), ("2", "0 0"))
        shutil.rmtree(self.dest)
        os.makedirs(self.dest)
        self.archive(stack)
        r = self.purge(stack)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual((self.old(), self.checkpoints()), ("0", "1 2"))

    def test_rows_that_arrived_after_the_archive_stop_the_purge_by_id(self):
        """Three line breaks in an archived row are not three archived rows."""
        self.write("a\\nb\\nc\\nd")
        self.archive()
        late = [self.write("written after the archive was taken", "mallory") for _ in range(3)]
        for args in (("--dry-run",), ()):
            with self.subTest(args):
                r = self.purge(*args)
                self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
                self.assertIn("coverage mismatch on AuthAuditLog", r.stderr)
                self.assertIn("would delete 4, archive holds 1; 3 not in the archive (id %s)" % ", ".join(late), r.stderr)
                self.assertEqual((self.old(), self.checkpoints()), ("4", "0 0"), "a row the archive does not hold was deleted")

    def test_as_many_rows_that_are_not_the_same_rows_stop_the_purge(self):
        """The archive was edited to hold another row in place of one the database holds."""
        self.write("the row")
        self.archive()
        self.write("a second row", days=2000)
        [tarball] = glob.glob(os.path.join(self.dest, "polaris-archive-*.tar.gz"))
        work = os.path.join(self.dest, "edit")
        with tarfile.open(tarball) as tar:
            # Not the ._ companions a macOS tar adds.
            tar.extractall(work, [m for m in tar.getmembers() if not os.path.basename(m.name).startswith("._")], filter="data")
        [stage] = glob.glob(os.path.join(work, "polaris-archive-*"))
        csv_path, manifest = pathlib.Path(stage, "auth_audit.csv"), pathlib.Path(stage, "MANIFEST.json")
        before = csv_path.read_bytes()
        head, row = before.split(b"\n", 1)
        csv_path.write_bytes(head + b"\n" + b"9" + row)
        import hashlib
        manifest.write_text(manifest.read_text().replace(hashlib.sha256(before).hexdigest(),
                                                         hashlib.sha256(csv_path.read_bytes()).hexdigest()))
        os.remove(tarball)
        with tarfile.open(tarball, "w:gz") as tar:
            tar.add(stage, arcname=os.path.basename(stage))
        r = self.purge()
        self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
        self.assertIn("would delete 1, archive holds 1; 1 not in the archive", r.stderr)
        self.assertIn("1 of the archive's no longer in the table", r.stderr)
        self.assertEqual((self.old(), self.checkpoints()), ("1", "0 0"))

    def test_a_row_that_arrives_between_the_comparison_and_the_deletion_undoes_it(self):
        """The deletion is counted, not assumed: here a row arrives while the procedure is at work on
        the first of its tables, dated before the cutoff in the last of them."""
        self.write("the row")
        self.archive()
        self._psql(self.db, "CREATE FUNCTION arrives() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN "
                            "INSERT INTO AuthAuditLog (event_timestamp, event_type, username) "
                            "VALUES (now() - interval '4000 days', 'LOGOUT', 'mallory'); RETURN NULL; END $$; "
                            "CREATE TRIGGER zz_arrives AFTER DELETE ON TokenLifecycleEvent FOR EACH STATEMENT EXECUTE FUNCTION arrives()")
        r = self.purge()
        self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
        self.assertIn("the deletion met 2 rows and the archive holds 1, so nothing was deleted", r.stderr)
        self.assertEqual((self.old(), self.checkpoints()), ("1", "0 0"))


class ThePilotReportSaysWhatItRead(_Operator):
    """The report is whole or it is refused: a role that does not own the tables is shown fewer."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.db = cls.copy("pilot")

    def pilot(self, *args, options=""):
        return _run(["bash", str(SCRIPTS / "polaris-pilot.sh"), *args],
                    dict(self.env, POLARIS_DB_NAME=self.db, POLARIS_TEST_PYTHON=sys.executable, PGOPTIONS=options), cwd=ROOT)

    APP = "-c role=polaris_app"

    def test_the_owners_report_names_every_table_that_refers_to_a_participant(self):
        import json
        self._psql(self.db, "CREATE TABLE public.added_later (id int, who int REFERENCES Individual(individual_id))")
        r = self.pilot("report")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        named = {t["table"] for t in json.loads(r.stdout)["residue_after_winddown"]}
        referring = set(self._psql(self.db, "SELECT DISTINCT conrelid::regclass::text FROM pg_constraint WHERE contype = 'f' "
                                            "AND confrelid IN ('individual'::regclass, 'identitytoken'::regclass) "
                                            "AND conrelid NOT IN (SELECT inhrelid FROM pg_inherits)").split("\n"))
        self.assertIn("added_later", named)
        self.assertEqual(referring - named, set())
        self.assertGreater(len(referring), 20)

    def test_a_role_that_does_not_own_the_tables_gets_no_report(self):
        r = self.pilot("report", options=self.APP)
        self.assertEqual((r.returncode, r.stdout), (1, ""), r.stderr)
        self.assertIn("refused: the pilot report and the wind-down are run as the owner of the schema: polaris_app does not own",
                      r.stderr)

    def test_and_winds_nothing_down(self):
        live = "SELECT count(*) FROM IdentityToken WHERE status IN ('ACTIVE', 'RESERVE')"
        before = self._psql(self.db, live)
        self.assertNotEqual(before, "0")
        for args in ((), ("--dry-run",)):
            with self.subTest(args):
                r = self.pilot("winddown", "--cosigner", "2", "--agency", "1", *args, options=self.APP)
                self.assertEqual((r.returncode, r.stdout), (1, ""), r.stderr)
                self.assertIn("refused: the pilot report and the wind-down are run as the owner", r.stderr)
        self.assertEqual(self._psql(self.db, live), before)


class TheDeployShowsTheKeyItNames(_Operator):
    """A credential's signing key is written by the application: the deploy's closing lines, taken from the
    script and run against the case's database, print the characters of one and obey none."""

    def closing_lines(self, db):
        lines = (SCRIPTS / "polaris-deploy.sh").read_text(encoding="utf-8").split("\n")
        compose = [ln for ln in lines if ln.startswith("compose() {")]
        first = [n for n, ln in enumerate(lines) if ln.startswith("KEYQ=$(")]
        self.assertEqual((len(compose), len(first)), (1, 1))
        text = "\n".join(["set -euo pipefail", 'SCRIPT_DIR="%s"' % SCRIPTS, 'POLARIS_ROOT="%s"' % ROOT, "COMPOSE_EXTRA=()",
                          'source "${SCRIPT_DIR}/polaris-env.sh"', compose[0], *lines[first[0]:]])
        return _run(["bash", self.file("closing-lines.sh", text)], dict(self.env, STUB_DB=db), cwd=self.tmp)

    def test_a_key_nobody_registered_is_named_and_shown(self):
        db = self.copy("deploy")
        self._psql(db, "INSERT INTO AuthorityKeyEvent (agency_id, public_key_hex, event) VALUES (2, repeat('a1', 1952), 'registered')")
        for n, (key, named) in enumerate((("B2" * 1952, "2:" + "b2" * 8),
                                          (ESC + "[8mhid" + RLO + "den-and-more", "2:\\x1b[8mhid\\u202eden-and"))):
            self.app(db, "SELECT uc1_issue_and_activate('Case %d', '1990-06-15', 'US-PA', 2, 1, 'IRIS', 2, 'MULTI_MODAL', "
                         "'TKN-DEPLOY-%d', 'SN-DEPLOY-%d', 'TitanQ-3', ARRAY[1], 'x', '%s')" % (n, n, n, key))
            r = self.closing_lines(db)
            self.assertEqual((r.returncode, r.stderr), (0, ""), r.stdout)
            self.assertIn("agency 2 holds credentials under a key it had not registered", r.stdout)
            self.assertIn(named, r.stdout)
            self.assertEqual([c for c in r.stdout if c != "\n" and not c.isprintable()], [], repr(r.stdout))


class AValueIsShownNotActedOn(unittest.TestCase):

    @staticmethod
    def module(path):
        spec = importlib.util.spec_from_file_location(pathlib.Path(path).stem + "_shown", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def test_the_scripts_and_the_cli_show_every_character_the_same_way(self):
        scripts = self.module(SCRIPTS / "polaris_shown.py").shown
        cli = self.module(ROOT / "polaris_cli" / "polaris.py").shown
        import unicodedata
        hidden = 0
        for n in range(0x110000):
            c = chr(n)
            self.assertEqual(scripts(c), cli(c), hex(n))
            acts = unicodedata.category(c) in ("Cc", "Cs") or unicodedata.bidirectional(c) in (
                "LRE", "RLE", "LRO", "RLO", "PDF", "LRI", "RLI", "FSI", "PDI") or n in (0x061C, 0x200E, 0x200F)
            self.assertEqual(scripts(c) != c, acts, hex(n))
            hidden += acts
        self.assertEqual(hidden, 65 + 2048 + 12)
        self.assertEqual(scripts("a\nb\tc\r\x00\x85\u202e"), "a\\nb\\tc\\r\\x00\\x85\\u202e")
        self.assertEqual(scripts(scripts(ESC)), scripts(ESC))

    def bash(self, value):
        return subprocess.run(["bash", "-c", 'source "$1"; polaris_shown "$2"', "bash", str(SCRIPTS / "polaris-env.sh"), value],
                              env=dict(os.environ, POLARIS_ENV_FILE=""), capture_output=True)

    def test_bash_shows_what_python_does(self):
        shown = self.module(SCRIPTS / "polaris_shown.py").shown
        for value in ("plain", "", "Zürich, 東京", "a" + ESC + "[2Kb", "two\nlines\n", "x" + RLO + "y\x9b", "%s \\n $(id) `id`"):
            with self.subTest(value):
                r = self.bash(value)
                self.assertEqual(r.stdout.decode().rstrip("\n"), shown(value))
        self.assertEqual(self.bash(b"bad \xff\x1b".decode("utf-8", "surrogateescape")).stdout.rstrip(b"\n"), b"bad \\xff\\x1b")


if __name__ == "__main__":
    unittest.main()
