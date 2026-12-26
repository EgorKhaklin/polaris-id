# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""The restore check compares the schema's own append-only tables, over the window it was asked for.

scripts/polaris-restore-check.sh runs in the postgres image, as the database's superuser: it restores the
newest backup and proves the copy against the live database. lab/strategy/006/restore.sh runs it whole on a
Compose stack. Here the text of its window (fix_window) and of its last step (compare_rows, same_rows) is
taken from the script and run against two scratch databases, the second a copy of the first:

- what another role made is not read, a session's temporary table or a table in the schema public, so
  nothing of that role's runs, and the number of tables compared stays the same;
- a name may hold any character PostgreSQL allows in one;
- what a database answers is matched against digits before the shell counts with it;
- the window is the one asked for: a transaction that stays open fails the run, a window with no row in it
  is widened, and a comparison that read no row fails.

Needs PostgreSQL (POLARIS_DB_HOST, POLARIS_DB_USER, POLARIS_DB_PASSWORD, POLARIS_DB_PORT) as a superuser.

    python3 -m unittest test_restore_check      (from scripts/)
"""
import os
import pathlib
import re
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "polaris-restore-check.sh"
TEXT = SCRIPT.read_text()

# A word the shell runs a command for when it is counted with: arithmetic evaluates a subscript.
WORD = "BASH_VERSINFO[$(id>\"$MARK\")0]"

HARNESS = """set -euo pipefail
{options}
live() {{ local sql="$1"; shift; psql -X -qtA -v ON_ERROR_STOP=1 -d "$LIVE" "$@" <<< "$sql"; }}
copy() {{ local sql="$1"; shift; psql -X -qtA -v ON_ERROR_STOP=1 -d "$COPY" "$@" <<< "$sql"; }}
say() {{ printf 'restore-check: %s\\n' "$*"; }}
fail() {{ printf 'restore-check: FAILED: %s\\n' "$*"; exit 1; }}
FULL=0; WINDOW_DAYS=8; MARGIN_MIN=0; ARCHIVE_TIMEOUT=1
LO=2000-01-01T00:00:00.000000Z; HI=2100-01-01T00:00:00.000000Z
{text}
{steps}
"""


def _function(name):
    m = re.search(r"^%s\(\) \{.*?^\}$" % name, TEXT, re.S | re.M)
    assert m, "scripts/polaris-restore-check.sh has no function " + name
    return m.group(0)


def _between(first, last):
    at = TEXT.index("\n" + first) + 1
    return TEXT[at:TEXT.index(last, at) + len(last)]


def _env():
    env = {k: v for k, v in os.environ.items() if k not in ("PGOPTIONS", "PGDATABASE")}
    env["PGHOST"] = env.get("POLARIS_DB_HOST") or "localhost"
    env["PGUSER"] = env.get("POLARIS_DB_USER") or "postgres"
    if env.get("POLARIS_DB_PASSWORD"):
        env["PGPASSWORD"] = env["POLARIS_DB_PASSWORD"]
    if env.get("POLARIS_DB_PORT"):
        env["PGPORT"] = env["POLARIS_DB_PORT"]
    return env


class TheCopyIsComparedWithTheSchemasOwnTables(unittest.TestCase):
    STEPS = "\n".join([_between('APPEND_ONLY="', '\n              ORDER BY 1"\n'), _between('ROWS_OF="', "'hi'::timestamptz\"\n"), _function("compare_rows"),
                       _function("same_rows"), _function("fix_window")])
    SAME = re.compile(r"(\d+) append-only tables hold the same (\d+) rows in the copy and the live database, (\S+) to (\S+)")

    @classmethod
    def setUpClass(cls):
        cls.env = _env()
        cls.live, cls.copy = ("polaris_restorecheck_%d_%s" % (os.getpid(), n) for n in ("live", "copy"))
        cls.addClassCleanup(cls._drop)
        cls._drop()
        cls._run("createdb", "-T", "template0", cls.live)
        cls._run("psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-d", cls.live, "-f", "00_load_all.sql", cwd=ROOT / "polaris_sql")
        # Outside the schema public: how often code of another role's ran as anyone else.
        cls.sql(cls.live, "CREATE SCHEMA marks", "CREATE SEQUENCE marks.ran",
                "INSERT INTO AuthAuditLog (event_type, username, detail) VALUES ('LOGIN_FAILED', 'alice', 'a row')")
        cls.oid = cls.sql(cls.live, "SELECT 'marks.ran'::regclass::oid")
        cls._run("createdb", "-T", cls.live, cls.copy)

    @classmethod
    def _drop(cls):
        for db in (cls.live, cls.copy):
            subprocess.run(["dropdb", "--if-exists", "--force", db], env=cls.env, capture_output=True, timeout=120)

    @classmethod
    def _run(cls, *cmd, cwd=None):
        r = subprocess.run(cmd, env=cls.env, cwd=cwd, capture_output=True, text=True, timeout=600)
        assert r.returncode == 0, r.stderr[-1500:]
        return r.stdout

    @classmethod
    def sql(cls, db, *statements):
        return cls._run("psql", "-X", "-qAt", "-v", "ON_ERROR_STOP=1", "-d", db, *[a for s in statements for a in ("-c", s)]).strip()

    def step(self, steps="same_rows", text=None, mark="", **shell):
        """The script's own text, with its own PGOPTIONS, then STEPS. Returns the exit code and what it said."""
        options = re.search(r'^export PGOPTIONS=.*$', TEXT, re.M).group(0)
        script = HARNESS.format(options=options, text=self.STEPS if text is None else text, steps="\n".join(
            ["%s=%s" % kv for kv in shell.items()] + [steps]))
        r = subprocess.run(["bash", "-c", script], env=dict(self.env, LIVE=self.live, COPY=self.copy, MARK=mark),
                           capture_output=True, text=True, timeout=300)
        return r.returncode, r.stdout + r.stderr

    def tables(self, **shell):
        code, said = self.step(**shell)
        self.assertEqual(code, 0, said)
        return int(self.SAME.search(said).group(1)), said

    def held(self, *statements, db=None):
        """A session of polaris_app that has run STATEMENTS and stays open until the test ends."""
        p = subprocess.Popen(["psql", "-X", "-qAt", "-d", db or self.live], env=self.env, stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

        def close():
            if p.poll() is None:
                p.communicate(timeout=60)
        self.addCleanup(close)
        p.stdin.write(";\n".join(("SET SESSION AUTHORIZATION polaris_app",) + statements) + ";\n\\echo ready\n")
        p.stdin.flush()
        said = []
        while (line := p.stdout.readline()) and line != "ready\n":
            said.append(line)
        self.assertEqual([s for s in said if "ERROR" in s], [], "fixture: the session's statements")
        return p, close

    def ran(self):
        return int(self.sql(self.live, "SELECT coalesce(pg_sequence_last_value(%s), 0)" % self.oid))

    def note(self):
        return "IF current_user <> 'polaris_app' THEN PERFORM pg_catalog.nextval(%s::pg_catalog.oid::pg_catalog.regclass); END IF;" % self.oid

    def a_table_with_a_cast(self, area):
        """In AREA, a table with a plain name, the append-only trigger's name, a server-assigned time, and a
        cast of its own row type to text, whose function notes who calls it. Read when a query is planned."""
        return ("CREATE FUNCTION %s.reject_x_modification() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END'" % area,
                "CREATE TABLE %s.plain_name (x int, at timestamptz DEFAULT now())" % area,
                "CREATE TRIGGER t BEFORE UPDATE ON %s.plain_name FOR EACH ROW EXECUTE FUNCTION %s.reject_x_modification()" % (area, area),
                "CREATE FUNCTION %s.noted() RETURNS text LANGUAGE plpgsql IMMUTABLE AS $f$BEGIN %s RETURN 'x'; END$f$" % (area, self.note()),
                "DO $do$ BEGIN EXECUTE format('CREATE FUNCTION %s.as_text(%s.plain_name) RETURNS text LANGUAGE sql IMMUTABLE AS "
                "$f$SELECT %%s.noted()$f$', (SELECT relnamespace::regnamespace FROM pg_class WHERE oid = '%s.plain_name'::regclass)); "
                "END $do$" % (area, area, area),
                "CREATE CAST (%s.plain_name AS text) WITH FUNCTION %s.as_text(%s.plain_name)" % (area, area, area))

    def reads(self, schema):
        """The control: an ordinary read of the table by the superuser runs the cast."""
        before = self.ran()
        self.sql(self.live, "SELECT count(md5(t::text)) FROM %s.plain_name t" % schema)
        self.assertGreater(self.ran(), before, "fixture: the table's own cast is not reached")
        return self.ran()

    def test_a_sessions_temporary_table_is_not_read(self):
        without, _ = self.tables()
        self.assertGreater(without, 20, "fixture: the schema's append-only tables")
        _, close = self.held(*self.a_table_with_a_cast("pg_temp"))
        area = self.sql(self.live, "SELECT relnamespace::regnamespace FROM pg_class WHERE relname = 'plain_name' AND relpersistence = 't'")
        before = self.reads(area)
        self.assertEqual(self.tables()[0], without)
        self.assertEqual(self.ran(), before, "code of the session's ran")
        close()

    def test_a_table_another_role_made_in_the_schema_is_not_read(self):
        without, _ = self.tables()
        self.sql(self.live, "GRANT CREATE ON SCHEMA public TO polaris_app")
        try:
            self.held(*self.a_table_with_a_cast("public"),
                      "CREATE FUNCTION public.joined(bigint, text) RETURNS text LANGUAGE plpgsql AS "
                      "$f$BEGIN %s RETURN pg_catalog.textanycat($2, $1); END$f$" % self.note(),
                      "CREATE OPERATOR public.|| (LEFTARG = bigint, RIGHTARG = text, FUNCTION = public.joined)")[1]()
            before = self.reads("public")
            self.sql(self.live, "SELECT count(*) || ' ' FROM pg_class")
            self.assertEqual(self.ran(), before + 1, "fixture: an ordinary query of the superuser's does not reach the operator")
            self.assertEqual(self.tables()[0], without)
            code, said = self.step("fix_window")
            self.assertEqual(code, 0, said)
            self.assertEqual(self.ran(), before + 1, "code of the other role's ran")
        finally:
            self.sql(
                self.live, "DROP CAST IF EXISTS (public.plain_name AS text)", "DROP OPERATOR IF EXISTS public.|| (bigint, text)",
                "DROP TABLE IF EXISTS public.plain_name CASCADE",
                "DROP FUNCTION IF EXISTS public.joined(bigint, text), public.noted(), public.reject_x_modification()",
                "REVOKE CREATE ON SCHEMA public FROM polaris_app")

    def test_a_table_of_the_owners_in_another_schema_is_not_the_schemas(self):
        without, _ = self.tables()
        make = ["CREATE TABLE marks.kept (at timestamptz DEFAULT now())",
                "CREATE TRIGGER t BEFORE UPDATE ON marks.kept FOR EACH ROW EXECUTE FUNCTION public.reject_audit_modification()"]
        self.sql(self.live, *make)
        self.addCleanup(self.sql, self.live, "DROP TABLE marks.kept")
        self.assertEqual(self.tables()[0], without)

    def test_a_name_may_hold_any_character(self):
        without, _ = self.tables()
        name = 'a|b c\n$(id>"$MARK")\x1b[1m;--\'q :\'hi\' :"rel"/\n\n'
        quoted = '"%s"' % name.replace('"', '""')
        for db in (self.live, self.copy):
            self.sql(db, "CREATE TABLE public.%s (%s timestamptz DEFAULT now(), x int)" % (quoted, quoted),
                     "CREATE TRIGGER t BEFORE UPDATE ON public.%s FOR EACH ROW EXECUTE FUNCTION public.reject_audit_modification()" % quoted)
            self.addCleanup(self.sql, db, "DROP TABLE public.%s" % quoted)
        with tempfile.TemporaryDirectory() as tmp:
            mark = pathlib.Path(tmp) / "mark"
            self.assertEqual(self.tables(mark=str(mark))[0], without + 1)
            self.sql(self.live, "INSERT INTO public.%s DEFAULT VALUES" % quoted)
            code, said = self.step(mark=str(mark))
            self.assertEqual(code, 1, said)
            self.assertIn("(live 1 rows, copy 0)", said)
            self.assertNotIn("\x1b", said)
            self.assertFalse(mark.exists())

    def test_what_a_database_answers_is_digits_before_it_is_counted_with(self):
        """The shell half alone: `live` answers what this test gives it, and no database is asked."""
        need = _between('need="$(live', "need_kb=$(( need / 1024 ))\n")
        answers = {"the list": ("same_rows", "%s 1", "1 1", "7 7", "two numbers a line"),
                   "the list's second number": ("same_rows", "1 %s", "1 1", "7 7", "two numbers a line"),
                   "a count": ("same_rows", "1 1", "%s 7", "7 7", "a count and a hash"),
                   "the copy's count": ("same_rows", "1 1", "7 7", "%s 7", "a count and a hash"),
                   "the size": (need, "1 1", "%s", "7 7", "did not give its size"),
                   "the window": ("fix_window", "1 1", "%s %s", "7 7", "gave no window")}
        with tempfile.TemporaryDirectory() as tmp:
            mark = pathlib.Path(tmp) / "mark"
            subprocess.run(["bash", "-c", 'set -euo pipefail; a=$1; echo $((0 + ${a%% *}))', "x", WORD + " 7"], env=dict(self.env, MARK=str(mark)),
                           capture_output=True, timeout=60)
            self.assertTrue(mark.exists(), "fixture: this shell runs nothing for the word")
            mark.unlink()
            for what, (steps, listed, live, copy, says) in answers.items():
                with self.subTest(what):
                    listed, live, copy = (a.replace("%s", WORD) for a in (listed, live, copy))
                    stub = ("live() { case \"$1\" in \"$APPEND_ONLY\") printf '%s\\n' \"$LISTED\" ;; "
                            "*relname*|*attname*) echo name/ ;; *) printf '%s\\n' \"$SAYS\" ;; esac; }\n"
                            "copy() { printf '%s\\n' \"$COPYSAYS\"; }\n")
                    code, said = self.step(stub + "LISTED='%s'; SAYS='%s'; COPYSAYS='%s'\n%s" % (listed, live, copy, steps), mark=str(mark))
                    self.assertFalse(mark.exists(), "a command in the answer ran")
                    self.assertEqual(code, 1, said)
                    self.assertIn(says, said)

    def test_a_transaction_that_stays_open_fails_the_run(self):
        """A row of the live database the copy lacks. While a transaction of the application's as old as the
        window's end is open the run says which one and stops; when it has ended, the run names the table."""
        self.sql(self.live, "INSERT INTO AuthAuditLog (event_type, username, detail) VALUES ('LOGIN_FAILED', 'bob', 'not in the copy')")
        self.addCleanup(self.sql, self.live, "ALTER TABLE AuthAuditLog DISABLE TRIGGER USER",
                        "DELETE FROM AuthAuditLog WHERE username = 'bob'", "ALTER TABLE AuthAuditLog ENABLE TRIGGER USER")
        both = "fix_window\nsame_rows"
        for days in ("8", "1"):
            p, close = self.held("BEGIN", "SELECT 1")
            pid = self.sql(self.live, "SELECT pid FROM pg_stat_activity WHERE state = 'idle in transaction' AND datname = current_database()")
            code, said = self.step(both, WINDOW_DAYS=days)
            self.assertEqual(code, 1, said)
            self.assertIn("cannot be compared: a transaction (process %s, open since " % pid, said)
            self.assertNotIn("hold the same", said)
            p.stdin.write("COMMIT;\n")
            close()
        code, said = self.step(both)
        self.assertEqual(code, 1, said)
        self.assertRegex(said, r"the copy differs .* public\.authauditlog \(live 2 rows, copy 1\)")

    def test_a_transaction_that_ends_in_time_only_delays_the_run(self):
        p, close = self.held("BEGIN", "SELECT 1")
        run = "( sleep 3; echo go > \"$MARK\" ) & fix_window; [[ -s \"$MARK\" ]] || fail 'did not wait'; same_rows"
        with tempfile.TemporaryDirectory() as tmp:
            mark = pathlib.Path(tmp) / "mark"
            waiter = subprocess.Popen(["bash", "-c", 'until [ -s "$1" ]; do sleep 0.2; done', "x", str(mark)])
            self.addCleanup(waiter.kill)
            step = subprocess.Popen(["bash", "-c", HARNESS.format(
                options=re.search(r'^export PGOPTIONS=.*$', TEXT, re.M).group(0), text=self.STEPS, steps="ARCHIVE_TIMEOUT=60\n" + run)],
                env=dict(self.env, LIVE=self.live, COPY=self.copy, MARK=str(mark)), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            waiter.wait(timeout=60)
            p.stdin.write("COMMIT;\n")
            close()
            said, _ = step.communicate(timeout=120)
        self.assertEqual(step.returncode, 0, said)
        self.assertRegex(said, self.SAME)

    def test_a_transaction_in_another_database_writes_no_row_here(self):
        other, close = self.held("BEGIN", "SELECT 1", db=self.copy)
        code, said = self.step("fix_window\necho \"$LO $HI\"")
        close()
        self.assertEqual(code, 0, said)
        self.assertRegex(said, r"^\d{4}-\d\d-\d\dT[\d:.]+Z \d{4}-\d\d-\d\dT[\d:.]+Z\n$")

    def test_a_window_without_a_row_is_no_proof(self):
        """No row between LO and HI: every row before HI is compared. No row before HI: the run fails."""
        later = dict(LO="2090-01-01T00:00:00.000000Z", HI="2100-01-01T00:00:00.000000Z")
        _, said = self.tables(**later)
        self.assertIn("comparing from the beginning", said)
        m = self.SAME.search(said)
        self.assertGreater(int(m.group(2)), 0)
        self.assertEqual(m.group(3), "-infinity")
        gone = self.sql(self.copy, "ALTER TABLE AuthAuditLog DISABLE TRIGGER USER",
                        "WITH d AS (DELETE FROM AuthAuditLog WHERE username = 'alice' RETURNING 1) SELECT count(*) FROM d",
                        "ALTER TABLE AuthAuditLog ENABLE TRIGGER USER")
        self.addCleanup(self.sql, self.copy, "INSERT INTO AuthAuditLog SELECT * FROM (SELECT (json_populate_record(NULL::AuthAuditLog, '%s')).*) r"
                        % self.sql(self.live, "SELECT to_json(a) FROM AuthAuditLog a WHERE username = 'alice'").replace("'", "''"))
        self.assertEqual(gone, "1", "fixture")
        code, said = self.step(**later)
        self.assertEqual(code, 1, said)
        self.assertRegex(said, r"the copy differs .* between -infinity and .* public\.authauditlog \(live 1 rows, copy 0\)")
        code, said = self.step(LO="1960-01-01T00:00:00.000000Z", HI="1970-01-01T00:00:00.000000Z")
        self.assertEqual(code, 1, said)
        self.assertIn("nothing to compare", said)

    def test_the_script_calls_what_is_tested_here_in_its_place(self):
        code = re.sub(r"^\s*#.*$", "", TEXT, flags=re.M)
        self.assertLess(code.index("\nfix_window\n"), code.index("SELECT pg_switch_wal()"), "the window is settled before the switch")
        self.assertLess(code.index("SELECT pg_switch_wal()"), code.index("\nprove_copy\n\n"))
        self.assertRegex(_function("prove_copy"), r"\n    same_rows\n\}$")

    def test_the_scripts_own_two_calls_are_those_of_this_harness(self):
        """Beside where they connect and as whom."""
        calls = re.findall(r"^(live|copy)\(\) \{ (.*); \}$", TEXT, re.M)
        self.assertEqual([name for name, _ in calls], ["live", "copy"])
        for name, call in calls:
            call = re.sub(r'"\$\{AS_PG\[@\]\}" | -h "\$\w+" -p \S+ -U postgres', "", call).replace('"$DB"', '"$%s"' % name.upper())
            self.assertIn("%s() {{ %s; }}" % (name, call), HARNESS)

    def test_an_empty_window_is_refused_as_an_argument(self):
        for args in (["--window-days", "0"], ["--window-days", "1", "--margin-minutes", "1440"], ["--window-days", "08"]):
            with self.subTest(args):
                r = subprocess.run(["bash", str(SCRIPT), *args], env=self.env, capture_output=True, text=True, timeout=60)
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertRegex(r.stderr, "the window is empty|is not a whole number")


if __name__ == "__main__":
    unittest.main()
