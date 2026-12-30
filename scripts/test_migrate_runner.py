# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""The migration runner refuses a database whose registry it cannot read, and raises a production
database's anonymity floor from the notional sample's one. It settles what may stand in the schema first.

Until 2026-10-07 polaris-migrate.sh answered "not applied" when its query of schema_version failed,
so an unreachable database, a wrong password or an unreadable registry put every migration on disk
in the pending list and --up set out to apply them all (the Helm upgrade drill met it as
"Pending: 110" against 93 recorded). These tests point the runner at a port nothing listens on and
require it to stop with EXIT_DB, planning nothing.

A production database initialised before 2026-10-08 kept the sample's polaris.min_epoch_anonymity_set
of 1 through every upgrade, so uc11_close_epoch could close epochs smaller than 20; --sync-objects raises
exactly that 1 under POLARIS_ENV=production. Those tests run the runner with a stand-in psql.

Before anything else, the runner takes the three steps 09_grants.sql keeps between their marks: neither PUBLIC
nor polaris_app creates in the schema public, the transactions open then have ended, and nothing stands there
that is another role's. The run stops at one that does not pass; test_sync_objects_parity.py holds that against PostgreSQL, and
the order, and the search path public of every file, are held here.

A file runs once: what the runner reports, its exit code and its message, is that run's. That test needs
PostgreSQL (POLARIS_DB_HOST, POLARIS_DB_USER, POLARIS_DB_PASSWORD, POLARIS_DB_PORT) and a role that may
create a database; the others need none.

    python3 -m unittest test_migrate_runner      (from scripts/)
"""
import os
import pathlib
import re
import shutil
import socket
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
RUNNER = ROOT / "scripts" / "polaris-migrate.sh"
EXIT_FILENAME, EXIT_DB = 4, 5


def closed_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]          # released on close: nothing listens there now


class RunnerRefusesAnUnreadableRegistry(unittest.TestCase):

    def run_runner(self, *args):
        env = dict(os.environ, POLARIS_DB_HOST="127.0.0.1", PGPORT=str(closed_port()),
                   POLARIS_DB_USER="postgres", PGCONNECT_TIMEOUT="3", PGPASSWORD="unused")
        return subprocess.run(["bash", str(RUNNER), *args], env=env, capture_output=True, text=True,
                              timeout=60)

    def test_up_stops_without_planning(self):
        r = self.run_runner("--up")
        self.assertEqual(r.returncode, EXIT_DB, r.stdout + r.stderr)
        self.assertNotIn("Pending:", r.stdout, "an unreadable registry must not read as nothing applied")
        self.assertIn("could not be read (below); no migration and no object file was run", r.stderr)
        self.assertIn("connection to server", r.stderr, "psql's own words are not shown")

    def test_dry_run_stops_without_planning(self):
        r = self.run_runner("--dry-run", "--up")
        self.assertEqual(r.returncode, EXIT_DB, r.stdout + r.stderr)
        self.assertNotIn("Pending:", r.stdout)

    def test_down_stops_without_planning(self):
        r = self.run_runner("--down", "1")
        self.assertEqual(r.returncode, EXIT_DB, r.stdout + r.stderr)

    def test_a_name_is_a_migrations_before_it_stands_in_a_query(self):
        """Both functions that write a name into a query, with a stand-in that shows what the registry was asked."""
        folder = tempfile.mkdtemp(prefix="polaris-name-")
        self.addCleanup(shutil.rmtree, folder, True)
        text, asked = RUNNER.read_text(), pathlib.Path(folder, "asked")
        parts = [re.search(r"^NAME_PATTERN=.*$", text, re.M).group(0), "EXIT_FILENAME=%d EXIT_DB=%d" % (EXIT_FILENAME, EXIT_DB),
                 'read_registry() { echo asked >> "$ASKED"; echo applied; }']
        parts += [re.search(r"^%s\(\) \{.*?^\}$" % f, text, re.M | re.S).group(0) for f in ("refuse_the_name", "is_currently_applied", "last_apply_sha")]
        for function, undone in (("is_currently_applied", "applied"), ("last_apply_sha", "reverted")):
            for name, shown in ((AFileRunsOnce.NAME, None), ("2026-01-01-001-it's", "2026-01-01-001-it?s"), ("", ""),
                                (AFileRunsOnce.NAME + "\n' OR true --", AFileRunsOnce.NAME + "???OR?true?--"), ("\x1b[2J", "??2J")):
                with self.subTest(function, name=name):
                    asked.unlink(missing_ok=True)
                    r = subprocess.run(["bash", "-c", "set -euo pipefail\n%s\n%s \"$1\"" % ("\n".join(parts), function), "bash", name],
                                       env=dict(os.environ, ASKED=str(asked)), capture_output=True, text=True, timeout=60)
                    self.assertEqual(asked.exists(), shown is None, r.stderr)
                    if shown is None:
                        self.assertEqual((r.returncode, r.stderr), (0, ""))
                    else:
                        self.assertEqual((r.returncode, r.stderr), (EXIT_FILENAME, "  ✗ '%s' is not the name of a migration, so "
                                         "schema_version is not asked for it; nothing more was %s.\n" % (shown, undone)))


# A stand-in psql: an object file (-f) applies; the floor is read from $STUB/floor; the raise sets a
# floor that reads 1 to 20, as its SQL does, unless STUB_STUCK is set; STUB_READ=fail fails the reads.
# The steps before the first statement pass, or say STUB_LEFT and fail; no migration is recorded as applied, and
# STUB_REGISTRY=fail fails the read of the registry. The log names the steps, and the path each file runs under.
FLOOR_PSQL = r"""#!/bin/sh
sql=""; file=""; first=""
while [ $# -gt 0 ]; do
    case "$1" in
        -c) sql="$2"; first="${first:-$2}"; shift ;;
        -f) file="$2"; shift ;;
    esac
    shift
done
if [ -n "$file" ]; then
    if [ "$(sed -n 's/ = .*//;1p' "$file")" = "SET polaris.open_transactions_timeout" ]; then
        echo "steps" $(sed -n 's/^-- \([A-Z]*\): begin$/\1/p' "$file") "in $(sed -n "1s/.* = //p" "$file")" >> "$STUB/psql.log"
        if [ -n "${STUB_LEFT:-}" ]; then echo "$STUB_LEFT" >&2; exit 3; fi
        exit 0
    fi
    echo "file $(basename "$file") | $first" >> "$STUB/psql.log"
    if [ "$(basename "$file")" = 06_triggers.sql ] && [ -n "${STUB_WARNS:-}" ]; then echo "$STUB_WARNS" >&2; fi
    exit 0
fi
if [ "${STUB_REGISTRY:-}" = fail ]; then
    case "$sql" in *schema_version*) echo 'ERROR:  permission denied for table schema_version' >&2; exit 3 ;; esac
fi
echo "sql $(printf '%s' "$sql" | tr '\n' ' ')" >> "$STUB/psql.log"
case "$sql" in
    *"ALTER DATABASE"*)
        if [ -z "${STUB_STUCK:-}" ] && [ "$(cat "$STUB/floor")" = 1 ]; then echo 20 > "$STUB/floor"; fi
        exit 0 ;;
    *min_epoch_anonymity_set*)
        if [ "${STUB_READ:-}" = fail ]; then echo 'psql: error: connection to server failed' >&2; exit 2; fi
        cat "$STUB/floor"; exit 0 ;;
esac
exit 0
"""


class AProductionDatabaseLosesTheSamplesFloor(unittest.TestCase):
    """--sync-objects, run by every upgrade path, raises exactly the notional sample's floor of one to
    twenty on a production database and reads it back; a floor the authority set stays, and a
    database that is not production is never touched (measured on 2026-10-10: an upgraded rc.70
    production database read 1, a fresh install 20)."""

    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="polaris-floor-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        (self.tmp / "psql").write_text(FLOOR_PSQL)
        (self.tmp / "psql").chmod(0o755)

    def sync(self, floor, *args, **env):
        (self.tmp / "floor").write_text(floor + "\n")
        full = {"PATH": "%s:/usr/bin:/bin" % self.tmp, "HOME": str(self.tmp), "STUB": str(self.tmp),
                "POLARIS_ENV_FILE": ""}
        full.update(env)
        # The limit ends a hang. --up walks every migration with a process or more for each: 47 seconds on a
        # busy machine, and longer with each one that is added.
        r = subprocess.run(["bash", str(RUNNER), *(args or ("--sync-objects",))], env=full,
                           capture_output=True, text=True, timeout=600)
        log = (self.tmp / "psql.log").read_text() if (self.tmp / "psql.log").exists() else ""
        return r, (self.tmp / "floor").read_text().strip(), log

    def test_production_raises_the_samples_floor_of_one_to_twenty(self):
        r, floor, log = self.sync("1", POLARIS_ENV="production")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(floor, "20")
        self.assertIn("the notional sample's 1 raised to 20", r.stdout)
        self.assertLess(log.index("file 09_grants.sql"), log.index("ALTER DATABASE"),
                        "the floor must be raised after 09_grants.sql has run")

    def test_production_keeps_a_floor_the_authority_set(self):
        r, floor, log = self.sync("12", POLARIS_ENV="production")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(floor, "12")
        self.assertIn("anonymity floor 12, below the default of 20: kept, as the authority set it", r.stderr)
        self.assertNotIn("ALTER DATABASE", log)

    def test_production_leaves_twenty_or_more_alone(self):
        for value in ("20", "50"):
            with self.subTest(value=value):
                (self.tmp / "psql.log").unlink(missing_ok=True)
                r, floor, log = self.sync(value, POLARIS_ENV="production")
                self.assertEqual((r.returncode, floor), (0, value), r.stdout + r.stderr)
                self.assertNotIn("ALTER DATABASE", log)
                self.assertNotIn("below the default", r.stderr)

    def test_a_database_that_is_not_production_is_never_touched(self):
        for env in ({}, {"POLARIS_ENV": "development"}, {"POLARIS_ENV": ""}, {"POLARIS_ENV": "Production"}):
            with self.subTest(env=env):
                (self.tmp / "psql.log").unlink(missing_ok=True)
                r, floor, log = self.sync("1", **env)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertEqual(floor, "1")
                self.assertNotIn("min_epoch_anonymity_set", log, "a sample database's floor was read or set")
                self.assertIn("file 09_grants.sql", log, "the objects were not synced at all")

    def test_a_floor_that_still_reads_below_twenty_is_refused(self):
        r, floor, _ = self.sync("1", POLARIS_ENV="production", STUB_STUCK="1")
        self.assertEqual(r.returncode, EXIT_DB, r.stdout + r.stderr)
        self.assertIn("the anonymity floor reads '1' after it was raised to 20", r.stderr)
        self.assertNotIn("raised to", r.stdout)

    def test_a_floor_that_cannot_be_read_is_refused(self):
        r, _, _ = self.sync("1", POLARIS_ENV="production", STUB_READ="fail")
        self.assertEqual(r.returncode, EXIT_DB, r.stdout + r.stderr)
        self.assertIn("cannot read this production database's anonymity floor", r.stderr)

    def test_a_dry_run_reads_and_changes_nothing(self):
        r, floor, log = self.sync("1", "--dry-run", "--sync-objects", POLARIS_ENV="production")
        self.assertEqual((r.returncode, floor), (0, "1"), r.stdout + r.stderr)
        self.assertIn("would raise a production anonymity floor of 1 to 20", r.stdout)
        self.assertEqual(log, "")

    def test_the_steps_come_first_and_stop_the_run(self):
        """Nothing runs as the owner before the three steps, and nothing after one that does not pass. A dry run
        takes the look alone. Every file after them runs with the search path public."""
        for args, runs in ((("--up", "1"), "file tmp."), (("--sync-objects",), "file 03_view.sql")):
            with self.subTest(args=args):
                (self.tmp / "psql.log").unlink(missing_ok=True)
                r, _, log = self.sync("20", *args)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                did = log.splitlines()
                self.assertEqual(did[0], "steps CLOSE WAIT LOOK in '60s';", log)
                files = [ln for ln in did[1:] if ln.startswith("file ")]
                self.assertTrue(files[0].startswith(runs), log)
                self.assertEqual({ln.split(" | ")[1] for ln in files}, {"SET search_path TO public"}, log)
        (self.tmp / "psql.log").unlink()
        r, _, log = self.sync("20", "--dry-run", "--up", "1")
        self.assertEqual((r.returncode, log.splitlines()[0]), (0, "steps LOOK in '60s';"), r.stdout + r.stderr)
        (self.tmp / "psql.log").unlink()
        _, _, log = self.sync("20", "--sync-objects", POLARIS_MIGRATE_OPEN_TRANSACTIONS_TIMEOUT="5min")
        self.assertEqual(log.splitlines()[0], "steps CLOSE WAIT LOOK in '5min';")
        (self.tmp / "psql.log").unlink()
        r, _, log = self.sync("20", "--sync-objects", POLARIS_MIGRATE_OPEN_TRANSACTIONS_TIMEOUT="1s'; SELECT 1 --")
        self.assertEqual((r.returncode, log), (2, ""), r.stdout + r.stderr)
        said = "ERROR:  every object in the schema public belongs to the owner of its tables, a; these do not: b"
        for args in (("--up",), ("--up", "1"), ("--down", "1"), ("--sync-objects",)):
            with self.subTest(args=args, found=True):
                (self.tmp / "psql.log").unlink(missing_ok=True)
                r, _, log = self.sync("20", *args, STUB_LEFT=said)
                self.assertEqual(r.returncode, EXIT_DB, r.stdout + r.stderr)
                self.assertIn(said, r.stderr)
                self.assertEqual(log.splitlines(), ["steps CLOSE WAIT LOOK in '60s';"], "something ran after a step that stopped")

    def test_a_registry_that_cannot_be_read_plans_nothing(self):
        for args in (("--up",), ("--dry-run", "--up"), ("--down", "1")):
            with self.subTest(args=args):
                r, _, log = self.sync("20", *args, STUB_REGISTRY="fail")
                self.assertEqual(r.returncode, EXIT_DB, r.stdout + r.stderr)
                self.assertNotIn("Pending:", r.stdout)
                self.assertIn("cannot read schema_version", r.stderr)
                self.assertNotIn("file ", log)

    def test_a_warning_of_an_object_file_reaches_the_operator(self):
        said = "psql:06_triggers.sql:9: WARNING:  AgencyEvent held no first line for agency 7; each has one now"
        r, _, _ = self.sync("20", "--sync-objects", STUB_WARNS=said)
        self.assertEqual((r.returncode, r.stderr.count(said)), (0, 1), r.stdout + r.stderr)
        self.assertNotIn("WARNING", self.sync("20", "--sync-objects")[0].stderr)

    def test_a_grants_file_without_a_step_stops_the_run(self):
        tree = self.tmp / "tree"
        (tree / "scripts").mkdir(parents=True)
        shutil.copytree(ROOT / "polaris_sql", tree / "polaris_sql")
        for f in ("polaris-migrate.sh", "polaris-env.sh"):
            shutil.copy2(ROOT / "scripts" / f, tree / "scripts" / f)
        grants = tree / "polaris_sql" / "09_grants.sql"
        env = {"PATH": "%s:/usr/bin:/bin" % self.tmp, "HOME": str(self.tmp), "STUB": str(self.tmp), "POLARIS_ENV_FILE": ""}
        whole = grants.read_text()
        for mark in ("-- CLOSE: begin\n", "-- WAIT: begin\n", "-- WAIT: end\n", "-- LOOK: end\n"):
            with self.subTest(mark=mark):
                self.assertEqual(whole.count(mark), 1)
                grants.write_text(whole.replace(mark, ""))
                r = subprocess.run(["bash", str(tree / "scripts" / "polaris-migrate.sh"), "--sync-objects"], env=env,
                                   capture_output=True, text=True, timeout=60)
                self.assertEqual(r.returncode, EXIT_DB, r.stdout + r.stderr)
                self.assertIn("does not hold the three steps", r.stderr)
                self.assertFalse((self.tmp / "psql.log").exists(), "something ran without the steps")

    def test_the_registry_is_read_with_nothing_of_the_schema_on_the_path(self):
        r, _, log = self.sync("20", "--up")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        text = RUNNER.read_text()
        self.assertIn('-c "SET search_path = pg_catalog" -c "$1"', text)
        self.assertNotRegex(text, r"(?m)^[^#\n]*(?:FROM|JOIN)\s+schema_version\b")
        self.assertIn("FROM public.schema_version", log)

    def test_the_raise_is_the_statement_production_init_runs(self):
        stmt = "EXECUTE format('ALTER DATABASE %I SET polaris.min_epoch_anonymity_set = 20', current_database());"
        init = (ROOT / "polaris_web" / "docker-init.sh").read_text()
        self.assertIn(stmt, init, "docker-init.sh's production statement changed; keep the two the same")
        self.assertEqual(RUNNER.read_text().count(stmt), 1)


class AFileRunsOnce(unittest.TestCase):
    """--up and --down of a file that fails at its first attempt and would pass at a second one: the attempts
    are counted by a sequence, which a rollback leaves as it is. The runner reports the failure, the database
    is as it was, and nothing is recorded."""

    NAME = "2026-01-01-001-one-table"
    COUNTED = "SELECT 1 / (nextval('attempts') - 1);\n"

    def setUp(self):
        self.env = dict(os.environ, POLARIS_ENV_FILE="", PGHOST=os.environ.get("POLARIS_DB_HOST", "localhost"),
                        PGUSER=os.environ.get("POLARIS_DB_USER", "postgres"))
        for ours, theirs in (("POLARIS_DB_PASSWORD", "PGPASSWORD"), ("POLARIS_DB_PORT", "PGPORT")):
            if os.environ.get(ours):
                self.env[theirs] = os.environ[ours]
        self.db = "polaris_migraterunner_%d" % os.getpid()
        self.env.update(POLARIS_DB_HOST=self.env["PGHOST"], POLARIS_DB_USER=self.env["PGUSER"], POLARIS_DB_NAME=self.db)
        if self.psql("postgres", "-c", "SELECT 1").returncode != 0:
            if os.environ.get("CI"):
                raise RuntimeError("CI runs this suite against PostgreSQL, and none is reachable")
            self.skipTest("no PostgreSQL reachable as POLARIS_DB_USER at POLARIS_DB_HOST")
        self.addCleanup(self.command, "dropdb", "--if-exists", "--force", self.db)
        for cmd in (("dropdb", "--if-exists", "--force", self.db), ("createdb", "-T", "template0", self.db)):
            r = self.command(*cmd)
            self.assertEqual(r.returncode, 0, r.stderr)
        self.tree = pathlib.Path(tempfile.mkdtemp(prefix="polaris-once-"))
        self.addCleanup(shutil.rmtree, self.tree, True)
        (self.tree / "scripts").mkdir()
        self.migrations = self.tree / "polaris_sql" / "migrations"
        self.migrations.mkdir(parents=True)
        for f in ("scripts/polaris-migrate.sh", "scripts/polaris-env.sh", "polaris_sql/09_grants.sql"):
            shutil.copy2(ROOT / f, self.tree / f)
        r = self.psql(self.db, "-f", str(ROOT / "polaris_sql" / "00_migrations_table.sql"), "-c", "CREATE SEQUENCE attempts")
        self.assertEqual(r.returncode, 0, r.stderr)

    def command(self, *cmd):
        return subprocess.run(cmd, env=self.env, capture_output=True, text=True, timeout=120)

    def psql(self, db, *args):
        return self.command("psql", "-X", "-q", "-At", "-v", "ON_ERROR_STOP=1", "-d", db, *args)

    def write(self, up="", down=""):
        (self.migrations / (self.NAME + ".up.sql")).write_text(up + "CREATE TABLE made (x int);\n")
        (self.migrations / (self.NAME + ".down.sql")).write_text(down + "DROP TABLE made;\n")

    def migrate(self, *args):
        return self.command("bash", str(self.tree / "scripts" / "polaris-migrate.sh"), *args)

    def state(self):
        """Whether the migration's table stands, what the registry records, and how often the file was attempted."""
        r = self.psql(self.db, "-c", "SELECT to_regclass('made') IS NOT NULL, (SELECT string_agg(event_type, ' ' ORDER BY event_id) "
                                     "FROM schema_version), (SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM attempts)")
        self.assertEqual(r.returncode, 0, r.stderr)
        made, events, attempts = r.stdout.strip().split("|")
        return made == "t", events, int(attempts)

    def fails_once(self, args, before, after):
        self.assertEqual(self.state(), (*before, 0), "fixture")
        r = self.migrate(*args)
        self.assertEqual(self.state(), (*before, 1), "after a run reported with exit %d: %s" % (r.returncode, r.stderr))
        self.assertEqual(r.returncode, EXIT_DB, r.stdout + r.stderr)
        self.assertIn("failed: " + self.NAME, r.stderr)
        self.assertIn("division by zero", r.stderr, "the error of the run that happened is not shown")
        r = self.migrate(*args)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.state(), (*after, 2), "the next run, asked for, passes and is recorded")

    def test_up(self):
        self.write(up=self.COUNTED)
        self.fails_once(("--up",), (False, ""), (True, "applied"))

    def test_a_warning_of_a_migration_reaches_the_operator(self):
        """What a migration found and left as it is, it says in a warning; the runner prints that line once."""
        self.write(up="DO $$ BEGIN RAISE NOTICE 'read this'; RAISE WARNING 'agency 7 is left as it is'; END $$;\n")
        r = self.migrate("--up")
        self.assertEqual((r.returncode, self.state()[:2]), (0, (True, "applied")), r.stdout + r.stderr)
        self.assertEqual(re.findall(r"WARNING:  (.*)", r.stderr), ["agency 7 is left as it is"])
        self.assertNotIn("read this", r.stdout + r.stderr)

    def test_down(self):
        self.write(down=self.COUNTED)
        r = self.migrate("--up")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.fails_once(("--down", "1"), (True, "applied"), (False, "applied reverted"))

    def test_a_revert_that_cannot_ask_for_its_migration_says_so(self):
        """A recorded name that is no migration's, whose file is there, and a registry that does not answer: one sentence each,
        and nothing is reverted."""
        self.write()
        r = self.migrate("--up")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        stand_in = self.tree / "bin"
        stand_in.mkdir()
        (stand_in / "psql").write_text("#!/bin/bash\ncase \"$*\" in *'SELECT file_sha256 FROM'*) echo 'ERROR:  a stand-in' >&2; exit 3 ;; esac\n"
                                       "exec '%s' \"$@\"\n" % shutil.which("psql"))
        (stand_in / "psql").chmod(0o755)
        path, self.env["PATH"] = self.env["PATH"], "%s:%s" % (stand_in, self.env["PATH"])
        r = self.migrate("--down", "1")
        self.env["PATH"] = path
        self.assertEqual((r.returncode, r.stderr), (EXIT_DB, "  ✗ cannot read schema_version for %s; nothing more was reverted.\n" % self.NAME))
        self.assertEqual(self.state()[:2], (True, "applied"))

        other = "2026-01-01-002-it's"
        (self.migrations / (other + ".down.sql")).write_text("DROP TABLE made;\n")
        r = self.psql(self.db, "-c", "ALTER TABLE schema_version DROP CONSTRAINT schema_version_name_format; INSERT INTO schema_version "
                                     "(name, event_type, file_sha256) VALUES ('2026-01-01-002-it''s', 'applied', repeat('0', 64))")
        self.assertEqual(r.returncode, 0, r.stderr)
        r = self.migrate("--down", "1")
        self.assertEqual((r.returncode, r.stderr), (EXIT_FILENAME, "  ✗ '2026-01-01-002-it?s' is not the name of a migration, so "
                                                                   "schema_version is not asked for it; nothing more was reverted.\n"))
        self.assertEqual(self.state()[:2], (True, "applied applied"))


if __name__ == "__main__":
    unittest.main()
