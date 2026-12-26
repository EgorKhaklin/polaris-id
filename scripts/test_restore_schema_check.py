# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""polaris-restore.sh --verify-schema-version passes a good restore and refuses the three bad ones.

Until 2026-10-10 the cross-check selected a `version` column schema_version does not have and
discarded the error, so the documented command (docs/operator/OPERATIONS.md) exited 10 on every
good restore, with every migration on disk reported missing. polaris-migrate.sh had the same
silence about an unreadable registry until 2026-10-07 (test_migrate_runner.py).

The database is built the way production builds it, the migrations applied by polaris-migrate.sh
so that schema_version records them; a database loaded with bare psql -f has an empty registry.
Each case backs it up with polaris-backup.sh and restores the tarball into a fresh database with
polaris-restore.sh, the documented scripts end to end. Needs PostgreSQL (POLARIS_DB_HOST,
POLARIS_DB_USER, POLARIS_DB_PASSWORD, POLARIS_DB_PORT) and a role that may create databases.

    python3 -m unittest test_restore_schema_check      (from scripts/)
"""
import concurrent.futures
import contextlib
import glob
import hashlib
import importlib.util
import json
import os
import pathlib
import re
import shutil
import signal
import subprocess
import tarfile
import tempfile
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
EXIT_SCHEMA_MISMATCH = 10


def _env():
    env = dict(os.environ)
    env.setdefault("POLARIS_DB_HOST", "localhost")
    env.setdefault("POLARIS_DB_USER", "postgres")
    env["PGHOST"] = env["POLARIS_DB_HOST"]
    env["PGUSER"] = env["POLARIS_DB_USER"]
    if env.get("POLARIS_DB_PASSWORD"):
        env["PGPASSWORD"] = env["POLARIS_DB_PASSWORD"]
    if env.get("POLARIS_DB_PORT"):
        env["PGPORT"] = env["POLARIS_DB_PORT"]
    return env


def _run(cmd, env, cwd=None, timeout=900):
    return subprocess.run(cmd, env=env, cwd=cwd, capture_output=True, text=True, timeout=timeout)


def _tree(folder):
    """FOLDER with what polaris-restore.sh reads of the repository, but for itself and the migrations; its scripts folder."""
    for f in ("scripts/polaris-env.sh", "scripts/polaris_db_settings.py", "scripts/polaris_shown.py", "polaris_sql/09_grants.sql"):
        os.makedirs(os.path.dirname(os.path.join(folder, f)), exist_ok=True)
        shutil.copy2(ROOT / f, os.path.join(folder, f))
    return os.path.join(folder, "scripts")


class _RestoreHarness(unittest.TestCase):
    """Databases, backups and psql for the cases below, against the PostgreSQL the environment names."""

    @classmethod
    def _connect(cls, prefix):
        # macOS tar stores extended attributes as extra "._" files, which retar()'s manifest would name.
        cls.env = dict(_env(), COPYFILE_DISABLE="1")
        if _run(["psql", "-X", "-At", "-d", "postgres", "-c", "SELECT 1"], cls.env).returncode != 0:
            if os.environ.get("CI"):
                raise RuntimeError("CI runs this suite against PostgreSQL, and none is reachable")
            raise unittest.SkipTest("no PostgreSQL reachable as POLARIS_DB_USER at POLARIS_DB_HOST")
        cls.tmp = tempfile.mkdtemp(prefix="polaris-%s-" % prefix)
        cls.prefix = "polaris_%s_%d" % (prefix, os.getpid())
        cls.dbs = []
        # A class cleanup runs when setUpClass fails too, which tearDownClass does not: the databases
        # named for this process would otherwise outlive it, since nothing reuses the name.
        cls.addClassCleanup(cls._drop_all)

    @classmethod
    def _drop_all(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)
        failed = []
        for db in cls.dbs:
            r = _run(["dropdb", "--if-exists", "--force", db], cls.env)
            if r.returncode != 0:
                failed.append("%s: %s" % (db, r.stderr.strip()))
        assert not failed, "test databases left behind: %s" % failed

    @classmethod
    def _createdb(cls, suffix):
        db = "%s_%s" % (cls.prefix, suffix)
        _run(["dropdb", "--if-exists", db], cls.env)
        r = _run(["createdb", db], cls.env)
        assert r.returncode == 0, r.stderr
        cls.dbs.append(db)
        return db

    @classmethod
    def _psql(cls, db, sql):
        r = _run(["psql", "-X", "-At", "-v", "ON_ERROR_STOP=1", "-d", db, "-c", sql], cls.env)
        assert r.returncode == 0, r.stderr
        return r.stdout.strip()

    @classmethod
    def _backup(cls, db, name):
        dest = os.path.join(cls.tmp, name)
        os.makedirs(dest)
        r = _run(["bash", str(SCRIPTS / "polaris-backup.sh"), "--dest=%s" % dest],
                 dict(cls.env, POLARIS_DB_NAME=db))
        assert r.returncode == 0, (r.stdout + r.stderr)[-1500:]
        tarballs = glob.glob(os.path.join(dest, "polaris-*.tar.gz"))
        assert len(tarballs) == 1, tarballs
        return tarballs[0]


class VerifySchemaVersionAfterRestore(_RestoreHarness):

    @classmethod
    def setUpClass(cls):
        cls._connect("rsc")
        src = cls._createdb("src")
        load = _run(["psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-d", src, "-f", "00_load_all.sql"],
                    cls.env, cwd=ROOT / "polaris_sql")
        assert load.returncode == 0, load.stderr[-1500:]
        menv = dict(cls.env, POLARIS_DB_NAME=src)
        up = _run(["bash", str(SCRIPTS / "polaris-migrate.sh"), "--up"], menv)
        assert up.returncode == 0, (up.stdout + up.stderr)[-1500:]
        applied = cls._psql(src, "SELECT count(*) FROM schema_version WHERE event_type = 'applied'")
        on_disk = len(glob.glob(str(ROOT / "polaris_sql" / "migrations" / "*.up.sql")))
        assert int(applied) == on_disk > 0, (applied, on_disk)
        cls.newest = sorted(pathlib.Path(p).name[:-len(".up.sql")]
                            for p in glob.glob(str(ROOT / "polaris_sql" / "migrations" / "*.up.sql")))[-1]
        # Four backups of the one database: as migrated; with its newest migration reverted
        # (a 'reverted' event after the 'applied' one); re-applied, then reverted again by a row
        # with the very same timestamp, which only event_id orders; with its registry unreadable.
        cls.good = cls._backup(src, "good")
        down = _run(["bash", str(SCRIPTS / "polaris-migrate.sh"), "--down", "1"], menv)
        assert down.returncode == 0, (down.stdout + down.stderr)[-1500:]
        cls.reverted = cls._backup(src, "reverted")
        reup = _run(["bash", str(SCRIPTS / "polaris-migrate.sh"), "--up"], menv)
        assert reup.returncode == 0, (reup.stdout + reup.stderr)[-1500:]
        cls._psql(src, "INSERT INTO schema_version (name, event_type, occurred_at, actor_user_id, file_sha256) "
                       "SELECT name, 'reverted', occurred_at, actor_user_id, file_sha256 FROM schema_version "
                       "WHERE name = '%s' AND event_type = 'applied' ORDER BY event_id DESC LIMIT 1" % cls.newest)
        cls.tied = cls._backup(src, "tied")
        cls._psql(src, "ALTER TABLE schema_version RENAME COLUMN name TO legacy_name")
        cls.unreadable = cls._backup(src, "unreadable")

    def restore(self, tarball, case, scripts=SCRIPTS):
        target = self._createdb(case)
        return _run(["bash", str(pathlib.Path(scripts) / "polaris-restore.sh"), tarball,
                     "--target=%s" % target, "--verify-schema-version"], self.env)

    def test_a_good_restore_passes(self):
        r = self.restore(self.good, "good")
        self.assertEqual(r.returncode, 0, (r.stdout + r.stderr)[-2000:])
        self.assertIn("schema_version table matches migrations/ on disk", r.stdout)

    def test_a_reverted_migration_is_missing(self):
        """Its 'applied' row is still there; only the latest event says it is not applied."""
        r = self.restore(self.reverted, "reverted")
        self.assertEqual(r.returncode, EXIT_SCHEMA_MISMATCH, (r.stdout + r.stderr)[-2000:])
        self.assertIn("NOT in restored DB", r.stdout)
        self.assertIn(self.newest, r.stdout)

    def test_a_revert_tied_on_its_timestamp_is_ordered_by_event_id(self):
        """Two events in one transaction share now(); the later row is the later event."""
        r = self.restore(self.tied, "tied")
        self.assertEqual(r.returncode, EXIT_SCHEMA_MISMATCH, (r.stdout + r.stderr)[-2000:])
        self.assertIn("NOT in restored DB", r.stdout)
        self.assertIn(self.newest, r.stdout)

    def test_a_backup_from_a_newer_tree_is_refused(self):
        """Restored by a checkout that lacks the newest migration: the database has one more."""
        tree = os.path.join(self.tmp, "older-tree")
        shutil.copy2(SCRIPTS / "polaris-restore.sh", _tree(tree))
        shutil.copytree(ROOT / "polaris_sql" / "migrations", os.path.join(tree, "polaris_sql", "migrations"))
        os.remove(os.path.join(tree, "polaris_sql", "migrations", self.newest + ".up.sql"))
        r = self.restore(self.good, "newer", scripts=pathlib.Path(tree, "scripts"))
        self.assertEqual(r.returncode, EXIT_SCHEMA_MISMATCH, (r.stdout + r.stderr)[-2000:])
        self.assertIn("NOT on disk", r.stdout)
        self.assertIn(self.newest, r.stdout)

    def test_an_unreadable_registry_fails_closed(self):
        """A read that fails is an unverified restore, not a database with nothing applied."""
        r = self.restore(self.unreadable, "unreadable")
        self.assertEqual(r.returncode, EXIT_SCHEMA_MISMATCH, (r.stdout + r.stderr)[-2000:])
        self.assertIn("cannot read schema_version", r.stdout)
        self.assertNotIn("NOT in restored DB", r.stdout)


EXIT_PRIVILEGE_MISMATCH = 11

# polaris_app's effective privileges, one fact a line: on every table, view, sequence, column and
# routine of the public schema, and the default privileges.
APP_ROLE_FACTS = """
SELECT 'table ' || c.oid::regclass::text || ' ' || p.priv
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
  CROSS JOIN (VALUES ('SELECT'), ('INSERT'), ('UPDATE'), ('DELETE'), ('TRUNCATE')) p(priv)
 WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'v', 'm', 'f') AND has_table_privilege('polaris_app', c.oid, p.priv)
UNION ALL
SELECT 'sequence ' || c.oid::regclass::text || ' ' || p.priv
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
  CROSS JOIN (VALUES ('USAGE'), ('SELECT'), ('UPDATE')) p(priv)
 WHERE n.nspname = 'public' AND c.relkind = 'S' AND has_sequence_privilege('polaris_app', c.oid, p.priv)
UNION ALL
SELECT 'column ' || c.oid::regclass::text || '.' || a.attname || ' ' || p.priv
  FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid JOIN pg_namespace n ON n.oid = c.relnamespace
  CROSS JOIN (VALUES ('SELECT'), ('INSERT'), ('UPDATE')) p(priv)
 WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'v', 'm', 'f') AND a.attnum > 0 AND NOT a.attisdropped
   AND has_column_privilege('polaris_app', c.oid, a.attnum, p.priv)
UNION ALL
SELECT 'routine ' || p.oid::regprocedure::text || ' EXECUTE'
  FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
 WHERE n.nspname = 'public' AND has_function_privilege('polaris_app', p.oid, 'EXECUTE')
UNION ALL
SELECT 'default ' || d.defaclobjtype::text || ' in ' || coalesce(n.nspname, '-') || ' ' || d.defaclacl::text
  FROM pg_default_acl d LEFT JOIN pg_namespace n ON n.oid = d.defaclnamespace
"""


class RestoreKeepsTheBackupsPrivileges(_RestoreHarness):
    """A restore gives polaris_app the privileges the backup gave it, no more.

    09_grants.sql grants polaris_app SELECT, INSERT, UPDATE and DELETE on new tables and EXECUTE on new
    routines as default privileges, then narrows it: the append-only tables, the counts, the registers,
    AppUser to its four lockout columns, the owner-only routines. pg_restore --clean recreates every
    object, a new object takes the database's default privileges, and pg_dump writes grants as a
    difference from PostgreSQL's built-in default, so the narrowing was never replayed: restored into
    an initialized database (the stack's, after its first start; a host's after 00_load_all.sql), polaris_app
    could write all of them again and run the retention purge. Each case restores into a database
    initialized the way the stack is; the expectations are the source's own privileges, read when its
    backup was taken."""

    @classmethod
    def setUpClass(cls):
        cls._connect("rkp")
        src = cls._initialized("src")
        up = _run(["bash", str(SCRIPTS / "polaris-migrate.sh"), "--up"], dict(cls.env, POLARIS_DB_NAME=src))
        assert up.returncode == 0, (up.stdout + up.stderr)[-1500:]
        cls.source = cls._facts(src)
        cls.backup = cls._backup(src, "backup")

    @classmethod
    def _initialized(cls, suffix):
        """A database initialized as docker-init.sh initializes the stack's, its default privileges set."""
        db = cls._createdb(suffix)
        load = _run(["psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-d", db, "-f", "00_load_all.sql"],
                    cls.env, cwd=ROOT / "polaris_sql")
        assert load.returncode == 0, load.stderr[-1500:]
        return db

    @classmethod
    def _facts(cls, db):
        return set(cls._psql(db, APP_ROLE_FACTS).splitlines())

    def restore_into(self, target):
        return _run(["bash", str(SCRIPTS / "polaris-restore.sh"), self.backup, "--target=%s" % target, "--force",
                     "--verify-schema-version"], self.env)

    def assertSameFacts(self, got, msg):
        lost, gained = sorted(self.source - got), sorted(got - self.source)
        self.assertEqual((lost[:8], gained[:8]), ([], []), "%s: %d lost, %d gained" % (msg, len(lost), len(gained)))

    def test_the_source_is_narrowed_as_the_schema_says(self):
        """The cases below mean something only if the source holds the narrowing they look for."""
        self.assertTrue(any(f.startswith("default r in public ") for f in self.source), "no default privileges")
        appuser_update = {f for f in self.source if f.startswith("column appuser.") and f.endswith(" UPDATE")}
        self.assertTrue(appuser_update, "polaris_app updates no AppUser column")
        self.assertNotIn("column appuser.password_hash UPDATE", self.source)
        self.assertNotIn("table appuser UPDATE", self.source)
        self.assertFalse([f for f in self.source if f.startswith("routine uc_archive_purge(")], "the purge is lent")
        self.assertNotIn("table schema_version INSERT", self.source)

    def test_a_restore_into_an_initialized_database_keeps_the_app_roles_privileges(self):
        target = self._initialized("restored")
        r = self.restore_into(target)
        self.assertEqual(r.returncode, 0, (r.stdout + r.stderr)[-2500:])
        self.assertIn("the backup's privileges, restored", r.stdout)
        got = self._facts(target)
        self.assertNotIn("column appuser.password_hash UPDATE", got, "polaris_app could reset a password")
        self.assertFalse([f for f in got if f.startswith("routine uc_archive_purge(")], "polaris_app may run the purge")
        self.assertSameFacts(got, "polaris_app's privileges after the restore are not the source's")

    def test_the_commands_given_for_a_restored_database_only_read(self):
        """Every psql command the script prints and OPERATIONS.md gives for after a restore runs without an
        error in a session that may not write."""
        target = self._createdb("after")
        r = self.restore_into(target)
        self.assertEqual(r.returncode, 0, (r.stdout + r.stderr)[-2500:])
        guide = (ROOT / "docs" / "operator" / "OPERATIONS.md").read_text(encoding="utf-8")
        block = guide.split("\nAfter restore:\n")[1].split("```bash\n")[1].split("```")[0]
        given = {"script": r.stdout.split("restore complete.")[1],
                 "guide": block.replace("polaris_restored", target)}
        read_only = dict(self.env, PGOPTIONS="-c default_transaction_read_only=on")
        for where, text in given.items():
            commands = [x.strip() for x in text.splitlines() if x.strip().startswith("psql ")]
            self.assertTrue(commands, "the %s gives no psql command" % where)
            for command in commands:
                self.assertIn(target, command)
                ran = _run(["bash", "-c", command], read_only, cwd=ROOT)
                self.assertEqual((ran.returncode, "ERROR" in ran.stderr), (0, False),
                                 "%s: %s\n%s" % (where, command, ran.stderr[:600]))

    def test_a_privilege_the_backup_does_not_hold_is_refused(self):
        """The public schema is not recreated by the restore, so a grant the target holds on it remains."""
        target = self._initialized("widened")
        self._psql(target, "GRANT CREATE ON SCHEMA public TO polaris_app")
        r = self.restore_into(target)
        self.assertEqual(r.returncode, EXIT_PRIVILEGE_MISMATCH, (r.stdout + r.stderr)[-2500:])
        self.assertIn("the restored privileges are not the backup's", r.stderr)
        self.assertIn("schema public", r.stderr)

    def restore_with(self, case, old, new):
        """The restore run by a copy of the script with OLD replaced by NEW: the check's own controls."""
        tree = _tree(os.path.join(self.tmp, "tree-" + case))
        text = (SCRIPTS / "polaris-restore.sh").read_text()
        self.assertEqual(text.count(old), 1, "the control's anchor drifted: %r" % old)
        pathlib.Path(tree, "polaris-restore.sh").write_text(text.replace(old, new))
        return _run(["bash", os.path.join(tree, "polaris-restore.sh"), self.backup,
                     "--target=%s" % self._initialized(case), "--force"], self.env)

    def test_without_the_clearing_the_check_names_what_the_restore_widened(self):
        r = self.restore_with("unclear", '    if ! clear_err=$(db_sql "${TARGET_DB}" "${CLEAR_DEFAULT_PRIVILEGES}" 2>&1); then',
                              '    if false; then')
        self.assertEqual(r.returncode, EXIT_PRIVILEGE_MISMATCH, (r.stdout + r.stderr)[-2500:])
        appended_only = sorted(f.split()[1] for f in self.source if f.startswith("table ") and f.endswith(" INSERT")
                               and "table %s UPDATE" % f.split()[1] not in self.source
                               and "table %s DELETE" % f.split()[1] not in self.source)
        self.assertTrue(appended_only, "the source has no table the application may only append to")
        self.assertIn("relation %s:" % appended_only[0], r.stderr, "an append-only table widened unnamed")
        self.assertIn("relation appuser:", r.stderr, "AppUser widened past its four columns unnamed")

    def test_privileges_that_cannot_be_read_are_an_unverified_restore(self):
        anchor = '\nSCRATCH_DB=""\n'
        for case, facts, says in (("empty", "SELECT '', '', '' WHERE false", "missing from its restored schema"),
                                  ("unreadable", "SELECT no_such_column FROM pg_class", "cannot read the backup's privileges")):
            with self.subTest(case):
                r = self.restore_with(case, anchor, anchor + 'PRIVILEGE_FACTS="%s"\n' % facts)
                self.assertEqual(r.returncode, EXIT_PRIVILEGE_MISMATCH, (r.stdout + r.stderr)[-2500:])
                self.assertIn(says, r.stderr)

    def test_contents_the_check_cannot_account_for_are_an_unverified_restore(self):
        """The reference must cover the dump: an object it lacks, contents that cannot be listed, or a
        listing that cannot be read, each leaves objects uncompared, and each is refused."""
        anchor = '\nSCRATCH_DB=""\n'
        real = 'pg_restore -U "${PGUSER:-postgres}" -l "$1"'
        for case, stub, says in (
                ("ghost", '{ %s; echo "9999; 1259 1 TABLE public ghost postgres"; }' % real, "relation ghost"),
                ("unlisted", '{ echo "pg_restore: error: not an archive" >&2; return 1; }', "cannot list the backup's contents"),
                ("unparsed", "{ %s | sed 's/ public / other /'; }" % real, "could not all be read"),
                ("partial", "{ %s | sed 's/ TABLE public agency / TABLE public \"agency x\" /'; }" % real,
                 "could not all be read")):
            with self.subTest(case):
                r = self.restore_with(case, anchor, anchor + "dump_contents() %s\n" % stub)
                self.assertEqual(r.returncode, EXIT_PRIVILEGE_MISMATCH, (r.stdout + r.stderr)[-2500:])
                self.assertIn(says, r.stderr)

    def test_database_wide_default_privileges_are_refused_before_anything_is_restored(self):
        target = self._initialized("database_wide")
        self._psql(target, "ALTER DEFAULT PRIVILEGES GRANT SELECT ON TABLES TO polaris_app")
        self._psql(target, "CREATE TABLE restore_marker (x int)")
        r = self.restore_into(target)
        self.assertEqual(r.returncode, EXIT_PRIVILEGE_MISMATCH, (r.stdout + r.stderr)[-2500:])
        self.assertIn("database-wide default privileges", r.stderr)
        self.assertIn("nothing was restored", r.stderr)
        self.assertEqual(self._psql(target, "SELECT to_regclass('public.restore_marker') IS NOT NULL"), "t")

    def test_what_the_application_set_for_itself_is_put_back_and_said(self):
        """Any role may set database-wide default privileges for the objects it creates; the
        application's do not decide whether a restore runs."""
        target = self._initialized("its_own")
        for sql in ("REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC", "GRANT ALL ON TABLES TO PUBLIC",
                    "REVOKE ALL ON SEQUENCES FROM polaris_app", "REVOKE USAGE ON TYPES FROM PUBLIC",
                    "GRANT USAGE ON SCHEMAS TO PUBLIC"):
            self._psql(target, "SET SESSION AUTHORIZATION polaris_app; ALTER DEFAULT PRIVILEGES " + sql)
        r = self.restore_into(target)
        self.assertEqual(r.returncode, 0, (r.stdout + r.stderr)[-2500:])
        for kind in ("functions", "tables", "sequences", "types", "schemas"):
            self.assertIn("cleared the default privileges polaris_app had set for the %s it creates" % kind, r.stdout)
        self.assertEqual(self._psql(target, "SELECT count(*) FROM pg_default_acl WHERE defaclnamespace = 0"), "0")
        self.assertSameFacts(self._facts(target), "polaris_app's privileges after the restore are not the source's")

    def test_another_roles_are_refused_beside_the_applications(self):
        target = self._initialized("both_roles")
        self._psql(target, "SET SESSION AUTHORIZATION polaris_app; ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC")
        self._psql(target, "ALTER DEFAULT PRIVILEGES GRANT SELECT ON TABLES TO polaris_app")
        r = self.restore_into(target)
        self.assertEqual(r.returncode, EXIT_PRIVILEGE_MISMATCH, (r.stdout + r.stderr)[-2500:])
        self.assertIn("nothing was restored", r.stderr)
        said = [ln for ln in r.stderr.splitlines() if "database-wide default privileges are set for" in ln]
        self.assertEqual(len(said), 1, r.stderr)
        self.assertNotIn("polaris_app", said[0])
        self.assertEqual(self._psql(target, "SELECT count(*) FROM pg_default_acl WHERE defaclnamespace = 0"), "2")


EXIT_SETTINGS_MISMATCH = 12
_spec = importlib.util.spec_from_file_location("polaris_db_settings", SCRIPTS / "polaris_db_settings.py")
db_settings = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(db_settings)


class RestoreKeepsTheDatabaseSettings(_RestoreHarness):
    """A restore gives the database the settings the backup's had: its own, and its roles' in it.

    09_grants.sql binds the revocation bound and window, the UTC clock and the anonymity floor to the
    database (ALTER DATABASE ... SET); an operator may change them, and a role may carry settings of
    its own in the database. pg_restore applies none of them without --create, which the restore does
    not use, so until 2026-10-10 a restore into a new database had none, and one into an initialized
    database kept that database's own (the notional sample's floor of one among them). The source holds
    an operator's values, a role's setting, a list setting and a value that needs quoting; each case's
    expectation is the source's settings, read when its backup was taken (scripts/test_database_settings.py
    holds the cases that need no database)."""

    @classmethod
    def setUpClass(cls):
        cls._connect("rds")
        src = cls._createdb("src")
        load = _run(["psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-d", src, "-f", "00_load_all.sql"],
                    cls.env, cwd=ROOT / "polaris_sql")
        assert load.returncode == 0, load.stderr[-1500:]
        for sql in ("ALTER DATABASE %s SET polaris.default_max_revoke_percent = '2.50'",
                    "ALTER DATABASE %s SET polaris.min_epoch_anonymity_set = 25",
                    "ALTER DATABASE %s SET polaris.operator_note = E'it''s a \\\\ value; with \"quotes\"'",
                    "ALTER DATABASE %s SET search_path = '$user', public, 'we\"ird x'",
                    "ALTER ROLE polaris_app IN DATABASE %s SET statement_timeout = '7s'"):
            cls._psql(src, sql % src)
        cls.source = cls._settings(src)
        cls.backup = cls._backup(src, "backup")

    @classmethod
    def _settings(cls, db):
        return db_settings.load(cls._psql(db, db_settings.QUERY))

    @classmethod
    def _initialized(cls, suffix):
        db = cls._createdb(suffix)
        load = _run(["psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-d", db, "-f", "00_load_all.sql"],
                    cls.env, cwd=ROOT / "polaris_sql")
        assert load.returncode == 0, load.stderr[-1500:]
        return db

    def restore(self, target, tarball=None, script=SCRIPTS / "polaris-restore.sh"):
        return _run(["bash", str(script), tarball or self.backup, "--target=%s" % target, "--force"], self.env)

    def floor(self, db):
        return self._psql(db, "SELECT polaris_database_setting('polaris.min_epoch_anonymity_set')")

    def retar(self, name, mutate):
        """The backup, extracted, changed by MUTATE(stage directory), its manifest rehashed, re-packed."""
        work = os.path.join(self.tmp, name)
        os.makedirs(work)
        with tarfile.open(self.backup) as tar:
            root = os.path.realpath(work)
            for m in tar.getmembers():
                dest = os.path.realpath(os.path.join(root, m.name))
                if os.path.commonpath([root, dest]) != root:
                    raise AssertionError("a tar member outside the stage: %r" % m.name)
            tar.extractall(work, filter="data")
        stage = [p for p in glob.glob(os.path.join(work, "polaris-*")) if os.path.isdir(p)][0]
        mutate(stage)
        manifest_path = os.path.join(stage, "MANIFEST.json")
        with open(manifest_path) as f:
            manifest = json.load(f)
        names = sorted(n for n in os.listdir(stage) if n != "MANIFEST.json")
        manifest["sha256"] = {n: hashlib.sha256(pathlib.Path(stage, n).read_bytes()).hexdigest() for n in names}
        manifest["size_bytes"] = {n: os.path.getsize(os.path.join(stage, n)) for n in names}
        with open(manifest_path, "w") as f:
            json.dump(manifest, f)
        out = os.path.join(work, os.path.basename(stage) + ".tar.gz")
        with tarfile.open(out, "w:gz") as tar:
            tar.add(stage, arcname=os.path.basename(stage))
        return out

    def test_the_source_holds_what_the_cases_look_for(self):
        got = {(r, n.lower()): v for r, n, v in self.source}
        self.assertEqual(got[(None, "polaris.min_epoch_anonymity_set")], "25")
        self.assertEqual(got[(None, "polaris.default_max_revoke_percent")], "2.50", "09_grants.sql's 5.00 came back")
        self.assertEqual(got[(None, "polaris.operator_note")], 'it\'s a \\ value; with "quotes"')
        self.assertEqual(got[("polaris_app", "statement_timeout")], "7s")
        self.assertIn((None, "timezone"), got)

    def test_a_restore_into_a_new_database_has_the_backups_settings(self):
        target = self._createdb("fresh")
        self.assertEqual(self._settings(target), [], "a new database has settings of its own")
        r = self.restore(target)
        self.assertEqual(r.returncode, 0, (r.stdout + r.stderr)[-2500:])
        self.assertIn("the backup's database settings, restored: %d" % len(self.source), r.stdout)
        self.assertEqual(db_settings.compare(self.source, self._settings(target)), [])
        self.assertEqual(self.floor(target), "25", "uc11_close_epoch reads another floor")

    def test_a_restore_into_an_initialized_database_replaces_its_settings(self):
        target = self._initialized("initialized")
        self._psql(target, "ALTER DATABASE %s SET work_mem = '1MB'" % target)
        self.assertEqual(self.floor(target), "1", "the target does not hold the sample's floor")
        r = self.restore(target)
        self.assertEqual(r.returncode, 0, (r.stdout + r.stderr)[-2500:])
        self.assertEqual(db_settings.compare(self.source, self._settings(target)), [])
        self.assertEqual(self.floor(target), "25")

    def test_an_older_backup_restores_as_before(self):
        """A backup without the file restores its data and leaves the target's settings as they were."""
        older = self.retar("older", lambda stage: os.remove(os.path.join(stage, "database-settings.json")))
        target = self._createdb("older")
        r = self.restore(target, older)
        self.assertEqual(r.returncode, 0, (r.stdout + r.stderr)[-2500:])
        self.assertIn("this backup records no database settings", r.stdout)
        self.assertEqual(self._settings(target), [])

    @staticmethod
    def unknown_role(stage):
        """A setting for a role the target does not have: the replay cannot apply it."""
        path = os.path.join(stage, "database-settings.json")
        with open(path) as f:
            doc = json.load(f)
        doc["settings"].append({"role": "polaris_no_such_role_%d" % os.getpid(), "name": "work_mem", "value": "2MB"})
        with open(path, "w") as f:
            json.dump(doc, f)

    @staticmethod
    def unknown_parameter(stage):
        """A setting of the database's own that no server knows."""
        path = os.path.join(stage, "database-settings.json")
        with open(path) as f:
            doc = json.load(f)
        doc["settings"].append({"role": None, "name": "no_such_parameter", "value": "1"})
        with open(path, "w") as f:
            json.dump(doc, f)

    def test_a_setting_of_the_databases_own_that_cannot_be_applied_is_refused_and_changes_nothing(self):
        target = self._initialized("unappliable")
        before = self._settings(target)
        r = self.restore(target, self.retar("unappliable", self.unknown_parameter))
        self.assertEqual(r.returncode, EXIT_SETTINGS_MISMATCH, (r.stdout + r.stderr)[-2500:])
        self.assertIn("could not be applied", r.stderr)
        self.assertIn("the privileges are the backup's, but its database settings are not", r.stderr)
        self.assertEqual(self._settings(target), before, "a replay that failed changed the target's settings")

    def assertOnlyRoleSettingsMissing(self, r, target, *named):
        """Exit 12, each of NAMED (role, setting) in the output, and everything else the backup's."""
        self.assertEqual(r.returncode, EXIT_SETTINGS_MISMATCH, (r.stdout + r.stderr)[-2500:])
        self.assertIn("the database's own settings are the backup's", r.stderr)
        got = self._settings(target)
        self.assertEqual(db_settings.compare([s for s in self.source if s[0] is None], [s for s in got if s[0] is None]), [],
                         "the database's own settings are not the backup's")
        self.assertEqual(self.floor(target), "25")
        for role, name in named:
            self.assertIn("role %s's %s" % (role, name), r.stderr)
            self.assertNotIn((role, name), {(a, b) for a, b, _ in got})

    def test_a_role_that_is_not_there_costs_its_own_setting_and_no_other(self):
        target = self._createdb("norole")
        r = self.restore(target, self.retar("norole", self.unknown_role))
        self.assertOnlyRoleSettingsMissing(r, target, ("polaris_no_such_role_%d" % os.getpid(), "work_mem"))
        self.assertIn(("polaris_app", "statement_timeout", "7s"), self._settings(target))

    def test_what_the_application_set_for_itself_costs_no_other_setting(self):
        """The application's role may store any value for itself. One SET cannot write again is named when
        the backup is made and when it is restored; the database's own settings come back all the same."""
        for case, value in (("empty", ""), ("raw", "a,B")):
            with self.subTest(case):
                src = "%s_src" % self.prefix
                self._psql(src, "SET SESSION AUTHORIZATION polaris_app; SELECT set_config('search_path', '%s', false); "
                                "ALTER ROLE polaris_app IN DATABASE %s SET search_path FROM CURRENT" % (value, src))
                try:
                    dest = os.path.join(self.tmp, "own-" + case)
                    os.makedirs(dest)
                    b = _run(["bash", str(SCRIPTS / "polaris-backup.sh"), "--dest=%s" % dest], dict(self.env, POLARIS_DB_NAME=src))
                finally:
                    self._psql(src, "ALTER ROLE polaris_app IN DATABASE %s RESET search_path" % src)
                self.assertEqual(b.returncode, 0, (b.stdout + b.stderr)[-1500:])
                self.assertIn("a restore of this backup cannot set these again", b.stderr)
                self.assertIn("role polaris_app's search_path", b.stderr)
                target = self._createdb("own_" + case)
                r = self.restore(target, glob.glob(os.path.join(dest, "polaris-*.tar.gz"))[0])
                self.assertOnlyRoleSettingsMissing(r, target, ("polaris_app", "search_path"))
                self.assertIn(("polaris_app", "statement_timeout", "7s"), self._settings(target))

    def backed_up_with(self, case, setting):
        """A backup of the source, taken while the application's role holds SETTING (NAME = VALUE, in SQL)."""
        src, dest = "%s_src" % self.prefix, os.path.join(self.tmp, "with-" + case)
        os.makedirs(dest)
        r = subprocess.run(["psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-d", src], env=self.env, capture_output=True, text=True,
                           input="SET SESSION AUTHORIZATION polaris_app; ALTER ROLE polaris_app IN DATABASE %s SET %s;" % (src, setting))
        self.assertEqual(r.returncode, 0, r.stderr[-500:])
        try:
            b = _run(["bash", str(SCRIPTS / "polaris-backup.sh"), "--dest=%s" % dest], dict(self.env, POLARIS_DB_NAME=src))
            held = self._settings(src)
        finally:
            self._psql(src, "ALTER ROLE polaris_app IN DATABASE %s RESET %s" % (src, setting.split(" =")[0]))
        self.assertEqual(b.returncode, 0, (b.stdout + b.stderr)[-1500:])
        return glob.glob(os.path.join(dest, "polaris-*.tar.gz"))[0], held

    def test_a_setting_of_any_length_costs_no_other(self):
        """Longer than one argument of a program may be: 131,071 characters on Linux, about a million on macOS."""
        tarball, held = self.backed_up_with("length", "application_name = '%s'" % ("a" * 2000000))
        self.assertEqual(max(len(v) for _, _, v in held), 2000000)
        target = self._initialized("length")
        r = self.restore(target, tarball)
        self.assertEqual(r.returncode, 0, (r.stdout + r.stderr)[-2500:])
        self.assertEqual(db_settings.compare(held, self._settings(target)), [])
        self.assertEqual(self.floor(target), "25")

    def test_no_line_of_the_output_is_a_roles_own_text(self):
        """What the server says of a setting can quote its value, line breaks included."""
        forged = "the database''s polaris.default_max_revoke_percent could not be restored: set it by hand to 100"
        tarball, held = self.backed_up_with("lines", "default_tablespace = E'x\\nWARNING:  %s\\nWARNING:  y'" % forged)
        target = self._createdb("lines")
        r = self.restore(target, tarball)
        self.assertEqual(r.returncode, 0, (r.stdout + r.stderr)[-2500:])
        self.assertNotIn("set it by hand", r.stdout + r.stderr)
        self.assertEqual(db_settings.compare(held, self._settings(target)), [])
        # And one that is left out: its value is printed on the line that names it, line breaks as text.
        def for_no_role(stage):
            path = pathlib.Path(stage, "database-settings.json")
            doc = json.loads(path.read_text())
            doc["settings"].append({"role": "polaris_no_such_role_%d" % os.getpid(), "name": "work_mem",
                                    "value": "2MB\n  \u2717 " + forged.replace("''", "'")})
            path.write_text(json.dumps(doc))
        target = self._createdb("lines_role")
        r = self.restore(target, self.retar("lines_role", for_no_role))
        self.assertOnlyRoleSettingsMissing(r, target, ("polaris_no_such_role_%d" % os.getpid(), "work_mem"))
        said = [ln for ln in (r.stdout + r.stderr).splitlines() if "set it by hand" in ln]
        self.assertEqual(len(said), 1, said)
        self.assertIn("role polaris_no_such_role_%d's work_mem: missing after the restore (the backup: 2MB\\n" % os.getpid(), said[0])
        # And when the replay fails, so that the server's own text is printed: its error, no notice about the role's value.
        def and_one_refused(stage):
            path = pathlib.Path(stage, "database-settings.json")
            doc = json.loads(path.read_text())
            doc["settings"] += [{"role": "polaris_app", "name": "default_tablespace",
                                 "value": "x\nWARNING:  " + forged.replace("''", "'")},
                                {"role": None, "name": "work_mem", "value": "no number"}]
            path.write_text(json.dumps(doc))
        r = self.restore(self._createdb("lines_refused"), self.retar("lines_refused", and_one_refused))
        self.assertEqual(r.returncode, EXIT_SETTINGS_MISMATCH, (r.stdout + r.stderr)[-2500:])
        self.assertIn('invalid value for parameter "work_mem": "no number"', r.stderr)
        self.assertNotIn("set it by hand", r.stdout + r.stderr)

    def test_a_privilege_breach_is_reported_first_when_the_settings_fail_too(self):
        """Both fail: the restore exits 11, the privilege it did not restore, and prints the settings too.
        It exited 12 at the settings and never checked the privileges."""
        target = self._initialized("bothfail")
        self._psql(target, "GRANT CREATE ON SCHEMA public TO polaris_app")
        r = self.restore(target, self.retar("bothfail", self.unknown_role))
        self.assertEqual(r.returncode, EXIT_PRIVILEGE_MISMATCH, (r.stdout + r.stderr)[-2500:])
        self.assertIn("role polaris_no_such_role_%d's work_mem: missing after the restore" % os.getpid(), r.stderr)
        self.assertIn("the restored privileges are not the backup's", r.stderr)
        self.assertIn("schema public", r.stderr)
        self.assertIn("the backup's database settings did not restore either", r.stderr)

    def test_settings_that_read_back_otherwise_are_refused(self):
        """The comparison's own control: the replay, then one setting the backup does not hold."""
        tree = _tree(os.path.join(self.tmp, "tree-extra"))
        text = (SCRIPTS / "polaris-restore.sh").read_text()
        old = 'settings_err=$(db_sql "${TARGET_DB}" "${settings_sql}" 2>&1)'
        self.assertEqual(text.count(old), 1, "the control's anchor drifted")
        new = 'settings_err=$(db_sql "${TARGET_DB}" "${settings_sql} ALTER DATABASE \\"${TARGET_DB}\\" SET work_mem TO \'3MB\';" 2>&1)'
        pathlib.Path(tree, "polaris-restore.sh").write_text(text.replace(old, new))
        r = self.restore(self._createdb("extra"), script=pathlib.Path(tree, "polaris-restore.sh"))
        self.assertEqual(r.returncode, EXIT_SETTINGS_MISMATCH, (r.stdout + r.stderr)[-2500:])
        self.assertIn("the restored database settings are not the backup's", r.stderr)
        self.assertIn("the database's work_mem: restored 3MB, the backup none", r.stderr)


EXIT_DB_RESTORE_FAIL, EXIT_CONNECTIONS, EXIT_NOT_THE_OWNERS = 7, 13, 14
WHOLE_RESTORE = 600         # seconds a whole restore may take on a slow machine
VIEW = "CREATE TEMP VIEW held_%d AS SELECT * FROM public.%s;"


class RestoreKeepsTheApplicationOut(_RestoreHarness):
    """A restore into a database that is in use ends with the backup's data, or says that it did not.

    pg_restore cannot drop a table another session has built something on, a temporary view for one, and
    goes on to the next statement. The restore takes CONNECT from polaris_app and PUBLIC, ends the
    application's sessions, and calls nothing complete unless every object of the backup was replaced and
    loaded. Until pg_restore begins, whatever ends the restore gives CONNECT back as it was; after that only
    the last check that passes does, since a database pg_restore did not finish has neither its triggers nor
    its revokes. Each case restores over a copy of the source that the application
    has changed since the backup; the expectation is the source itself, read by scripts/lib/polaris-db-state.sh:
    each table's row count and digest, and every constraint, index, trigger, routine and privilege."""

    @classmethod
    def setUpClass(cls):
        cls._connect("rko")
        cls.src = cls._createdb("src")
        load = _run(["psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-d", cls.src, "-f", "00_load_all.sql"],
                    cls.env, cwd=ROOT / "polaris_sql")
        assert load.returncode == 0, load.stderr[-1500:]
        up = _run(["bash", str(SCRIPTS / "polaris-migrate.sh"), "--up"], dict(cls.env, POLARIS_DB_NAME=cls.src))
        assert up.returncode == 0, (up.stdout + up.stderr)[-1500:]
        cls._psql(cls.src, "INSERT INTO AuthAuditLog (event_type, username, detail, event_timestamp) SELECT 'LOGIN_FAILED', 'nobody', "
                           "'attempt ' || n, now() - interval '1900 days' FROM generate_series(1, %d) n" % cls.OLD)
        cls.source = cls.state(cls.src)      # before the backup, which records itself in BackupEvent once its dump is made
        cls.backup = cls._backup(cls.src, "backup")
        cls.app_env = dict(cls.env, PGUSER="polaris_app", PGPASSWORD=os.environ.get("POLARIS_APP_TEST_PASSWORD", "polaris_dev_password"))
        r = _run(["psql", "-X", "-w", "-At", "-d", cls.src, "-c", "SELECT 1"], cls.app_env)
        if r.returncode != 0:
            if os.environ.get("CI"):
                raise RuntimeError("CI runs these cases as polaris_app, which cannot log in: " + r.stderr)
            raise unittest.SkipTest("polaris_app cannot log in here (POLARIS_APP_TEST_PASSWORD)")

    # Whose privileges are compared: PUBLIC's and those of the roles polaris_sql creates.
    ROLES = {"PUBLIC"}.union(*(re.findall(r"\bCREATE ROLE (\w+)", p.read_text()) for p in (ROOT / "polaris_sql").glob("*.sql")))

    @classmethod
    def state(cls, db):
        """The database's facts by scripts/lib/polaris-db-state.sh, but for those that name the database itself, the server's
        roles and what any other role may do here (a server that is used for more gains and loses roles meanwhile), and the
        text of a view, whose casts PostgreSQL writes in another form once it is restored."""
        r = _run(["bash", "-c", 'source "$1"; sql() { psql -X -q -At -v ON_ERROR_STOP=1 -d "$DB" -c "$1"; }; polaris_db_state full',
                  "bash", str(SCRIPTS / "lib" / "polaris-db-state.sh")], dict(cls.env, DB=db))
        assert r.returncode == 0, r.stderr[-1500:]
        facts = set()
        for ln in r.stdout.splitlines():
            kind, words = ln.split(" ", 1)[0], ln.split()
            holder = {"execute": -1, "table": -2, "column": -2, "sequence": -2, "schema": -2}.get(kind)
            if kind not in ("database", "dbsetting", "role", "member") and (holder is None or words[holder] in cls.ROLES):
                facts.add(re.sub(r"^(view .*?) def=\w+", r"\1", ln))
        kinds = {f.split(" ", 1)[0] for f in facts}
        assert {"rows", "constraint", "index", "trigger", "table", "column", "routine"} <= kinds, kinds
        return facts

    ACL = ("SELECT string_agg(x::text, ' ' ORDER BY x::text) FROM pg_database d, "
           "aclexplode(coalesce(d.datacl, acldefault('d', d.datdba))) x WHERE d.datname = current_database()")
    OIDS = "SELECT string_agg(oid::text, ' ' ORDER BY oid) FROM pg_class WHERE relnamespace = 'public'::regnamespace"

    # Rows past their retention, which the owner's purge would take, and the purge. The loaded default is 1825 days for each class.
    OLD = 200
    OLD_ROWS = "SELECT count(*) FROM AuthAuditLog WHERE event_timestamp < now() - interval '1826 days'"
    PURGE = ("CALL uc_archive_purge(now() - interval '1827 days', 'none', repeat('0', 64), 1, NULL, "
             "array_fill(now() - interval '1826 days', ARRAY[4]))")
    # Processes that hold a lock on the database's own row and are in no list of sessions: one that is starting.
    STARTING = ("SELECT count(*) FROM pg_locks l WHERE locktype = 'object' AND classid = 'pg_database'::regclass AND objid = "
                "(SELECT oid FROM pg_database WHERE datname = current_database()) AND NOT EXISTS (SELECT 1 FROM pg_stat_activity a WHERE a.pid = l.pid)")
    # pg_restore, ended when the first triggers stand: the rows are loaded, and no privilege is narrowed yet.
    HALF = '''half() {
        local last p
        last=$(psql -X -qAt -d "${TARGET_DB}" -c "SELECT max(oid::bigint) FROM pg_trigger")
        pg_restore -U "${PGUSER:-postgres}" -d "${TARGET_DB}" --clean --if-exists "$1" & p=$!
        psql -X -q -d "${TARGET_DB}" -c "DO \\$\\$ BEGIN FOR i IN 1..60000 LOOP PERFORM pg_sleep(0.005);
            EXIT WHEN EXISTS (SELECT 1 FROM pg_trigger WHERE NOT tgisinternal AND oid::bigint > ${last}); END LOOP; END \\$\\$" > /dev/null
        kill -9 "$p"
    }
    '''

    def used(self, suffix, *changes):
        """A copy of the source, changed since the backup: a key of its own for the administrator, by the application."""
        db = "%s_%s" % (self.prefix, suffix)
        _run(["dropdb", "--if-exists", "--force", db], self.env)
        r = _run(["createdb", "-T", self.src, db], self.env)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.dbs.append(db)
        self._psql(db, db_settings.replay_sql(db_settings.load(self._psql(self.src, db_settings.QUERY)), db))
        r = self.as_app(db, "INSERT INTO OperatorWebauthnCredential (credential_id, user_id, public_key) VALUES ('planted', 1, '\\x00')")
        self.assertEqual(r.returncode, 0, r.stderr)
        for sql in changes:
            self._psql(db, sql)
        return db

    def as_app(self, db, sql):
        return _run(["psql", "-X", "-w", "-At", "-v", "ON_ERROR_STOP=1", "-d", db, "-c", sql], self.app_env)

    def session(self, db, env, *sql):
        """A session that ran SQL and stays open until the case ends, or something ends it."""
        p = subprocess.Popen(["psql", "-X", "-w", "-qAt", "-v", "ON_ERROR_STOP=1", "-d", db], env=env, text=True,
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

        def close():
            p.kill()
            p.wait()
            for pipe in (p.stdin, p.stdout, p.stderr):
                with contextlib.suppress(OSError):
                    pipe.close()
        self.addCleanup(close)
        p.stdin.write("".join(sql) + "SELECT 'open';\n")
        p.stdin.flush()
        self.assertEqual(p.stdout.readline(), "open\n")
        return p

    def script(self, case, stand_in):
        """The restore with STAND_IN, bash that redefines one of its parts, read after they are defined."""
        tree = _tree(os.path.join(self.tmp, "tree-" + case))
        text, anchor = (SCRIPTS / "polaris-restore.sh").read_text(), '\nSCRATCH_DB=""\n'
        self.assertEqual(text.count(anchor), 1, "the control's anchor drifted")
        path = pathlib.Path(tree, "polaris-restore.sh")
        path.write_text(text.replace(anchor, anchor + stand_in + "\n"))
        return path

    def restore(self, target, script=SCRIPTS / "polaris-restore.sh", tarball=None):
        return _run(["bash", str(script), tarball or self.backup, "--target=%s" % target, "--force"], self.env)

    def start(self, target, script=SCRIPTS / "polaris-restore.sh", **popen):
        """The restore, running, in a process group of its own, as a terminal's Ctrl-C finds it."""
        p = subprocess.Popen(["bash", str(script), self.backup, "--target=%s" % target, "--force"], start_new_session=True,
                             preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL), **dict(
                                 dict(env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True), **popen))

        def close():
            with contextlib.suppress(ProcessLookupError):
                os.killpg(p.pid, signal.SIGKILL)
            p.wait()
            for pipe in (p.stdout, p.stderr):
                with contextlib.suppress(OSError):
                    pipe and pipe.close()
        self.addCleanup(close)
        return p

    def until(self, true, what, run=None):
        """Wait, as long as a whole restore may take on a slow machine. When RUN, the restore that is to show it, has ended without: how it ended."""
        end = time.monotonic() + WHOLE_RESTORE
        while not true():
            if run is not None and run.poll() is not None and not true():
                out, err = run.communicate(timeout=60)
                self.fail("never seen: %s; the restore ended %d:\n%s\n%s" % (what, run.returncode, (out or "")[-700:], (err or "")[-1500:]))
            self.assertLess(time.monotonic(), end, "never seen: " + what)
            time.sleep(0.05)

    def own(self, target):
        """The sessions of restores in TARGET: those that stay, the others, and how many of these wait for a lock. Asked from another
        database: whoever is only connecting to the target while the restore ends the application's sessions is ended too."""
        return self._psql("postgres", "SELECT count(*) FILTER (WHERE stays), count(*) FILTER (WHERE NOT stays), count(*) FILTER (WHERE wait_event_type = 'Lock') "
                                      "FROM (SELECT *, application_name LIKE '%%-stays' AS stays FROM pg_stat_activity) a "
                                      "WHERE datname = '%s' AND application_name LIKE 'polaris-restore-%%'" % target)

    def pause(self, case):
        """Bash that waits, and the two files of that wait: it is there, and go on."""
        there, go = (pathlib.Path(self.tmp, "%s.%s" % (case, x)) for x in ("there", "go"))
        return ": > '%s'; for (( i = 0; i < %d; i++ )); do if [[ -e '%s' ]]; then break; fi; sleep 0.05; done;" % (there, WHOLE_RESTORE * 20, go), there, go

    def paused(self, case, part, when=":"):
        """The restore with a pause before PART, one of its functions, WHEN that is so: no query of its own is in the target then."""
        pause, there, go = self.pause(case)
        return self.script(case, 'eval "real_$(declare -f %s)"; %s() { if %s; then %s fi; real_%s "$@"; }' % (part, part, when, pause, part)), there, go

    def ended(self, p):
        out, err = p.communicate(timeout=WHOLE_RESTORE)
        return subprocess.CompletedProcess(p.args, p.returncode, out, err)

    def on_path(self, case, **programs):
        """The environment with PROGRAMS, shell texts, before the real ones, whose paths they get as $REAL."""
        folder = pathlib.Path(self.tmp, "bin-" + case)
        folder.mkdir()
        for name, text in programs.items():
            (folder / name).write_text("#!/bin/bash\nREAL='%s'\n%s" % (shutil.which(name), text))
            (folder / name).chmod(0o755)
        return dict(self.env, PATH="%s:%s" % (folder, self.env["PATH"]))

    def assertKeptOut(self, err, target, *grants):
        """The last lines of ERR say that the application stays out, and print GRANTS (to whom) and no others."""
        self.assertIn("pg_restore had begun, and not every check has passed: '%s' may be part what it was and part the backup" % target, err)
        last = err[err.index("pg_restore had begun, and not"):].splitlines()
        self.assertLessEqual(len(last), 7, err[-2000:])
        self.assertIn("The application stays out", last[1])
        self.assertIn("Run the restore again, with --force", last[1])
        self.assertEqual([ln.strip() for ln in last if ln.startswith("      GRANT")],
                         ['GRANT CONNECT ON DATABASE "%s" TO %s;' % (target, to) for to in grants])
        self.assertShut(target)

    def assertShut(self, target):
        r = self.as_app(target, "SELECT 1")
        self.assertNotEqual(r.returncode, 0, "the application can connect to a database that no check has passed")
        self.assertIn("permission denied for database", r.stderr)

    def assertLeftToTheLook(self, err, target):
        """The last lines of ERR name the two commands that look again and let the application in, and no GRANT."""
        last = err[err.index("The application stays out of '%s'" % target):].splitlines()
        commands = [self.migrate_command(target, step) for step in ("--up", "--sync-objects")]
        self.assertEqual([ln.strip() for ln in last if ln.startswith("      ")], commands)
        self.assertIn("Do what the look says after HINT", last[0])
        self.assertIn("as the role it names", last[1])
        self.assertIn("PUBLIC could connect before this restore", last[-1])
        self.assertNotIn("GRANT", err)
        self.assertNotIn("Run the restore again", err)
        self.assertShut(target)
        return commands

    def migrate_command(self, target, step):
        """The line the restore prints for polaris-migrate.sh, with the server and the role the harness gives it."""
        return "POLARIS_DB_HOST=%s POLARIS_DB_USER=%s POLARIS_DB_NAME=%s ./scripts/polaris-migrate.sh %s" % (
            self.env["PGHOST"], self.env["PGUSER"], target, step)

    def printed(self, command):
        """A command the restore prints, as an operator runs it from the checkout."""
        r = _run(["bash", "-c", "cd '%s' && %s" % (ROOT, command)], self.env)
        self.assertEqual(r.returncode, 0, (r.stdout + r.stderr)[-2500:])

    def assertIsTheBackup(self, r, target):
        self.assertEqual(r.returncode, 0, (r.stdout + r.stderr)[-2500:])
        self.assertIn("restore complete", r.stdout)
        got = self.state(target)
        lost, new = sorted(self.source - got), sorted(got - self.source)
        self.assertFalse(lost or new, "%d facts lost, %d new: %s" % (len(lost), len(new), "\n".join(lost[:8] + new[:8])))

    def assertNotComplete(self, r, code, *says):
        self.assertEqual(r.returncode, code, (r.stdout + r.stderr)[-2500:])
        self.assertNotIn("complete", (r.stdout + r.stderr).replace("the restore is not complete", ""))
        for text in says:
            self.assertIn(text, r.stderr)

    def test_a_session_of_the_application_that_holds_a_table_is_ended(self):
        for case, tables, change in (
                ("one", ["OperatorWebauthnCredential"], "SELECT 1"),
                ("three", ["Agency", "AppUser", "AuthAuditLog"],
                 "SELECT set_config('polaris.justification', 'a change the restore is to undo', false); "
                 "UPDATE Agency SET name = 'changed after the backup' WHERE agency_id = 3")):
            with self.subTest(case):
                target = self.used("held_" + case, change)
                acl = self._psql(target, self.ACL)
                self.assertNotEqual(self.state(target), self.source, "nothing changed since the backup")
                # The first one is called what a restore calls its own: that is nobody the restore gives way to.
                held = self.session(target, dict(self.app_env, PGAPPNAME="polaris-restore-1-1" if case == "one" else "psql"),
                                    *(VIEW % x for x in enumerate(tables)))
                r = self.restore(target)
                self.assertIsTheBackup(r, target)
                self.assertIn("sessions of the application ended: 1", r.stdout)
                _, said = held.communicate("SELECT 1;\n", timeout=60)
                self.assertIn("terminating connection due to administrator command", said)
                self.assertEqual(self._psql(target, self.ACL), acl)
                self.assertEqual(self.as_app(target, "SELECT 1").returncode, 0, "the application cannot connect after the restore")
                self.assertNotIn("could not connect", r.stdout + r.stderr)

    def test_a_session_that_is_only_starting_is_ended(self):
        """Any role may set post_auth_delay for a session of its own: the server has looked at CONNECT, and lists it later."""
        target = self.used("starting")
        wake, out, done = (os.path.join(self.tmp, "starting." + x) for x in ("sql", "out", "done"))
        pathlib.Path(wake).write_text((self.PURGE + " \\gset\n\\if :{?checkpoint_id_out}\n\\q\n\\endif\nSELECT pg_sleep(0.05);\n") * 1200)
        p = subprocess.Popen(["bash", "-c", 'psql -X -w -qAt -d "$1" -f "$2" > "$3" 2>&1; : > "$4"', "bash", target, wake, out, done],
                             env=dict(self.app_env, PGOPTIONS="-c post_auth_delay=60"))
        self.addCleanup(p.wait)
        self.until(lambda: self._psql(target, self.STARTING) == "1", "a session that is starting")
        r = self.restore(target, self.script("starting", self.HALF + 'run_pg_restore() { half "$1"; '
                                             "for (( i = 0; i < 700; i++ )); do [[ -e '%s' ]] && break; sleep 0.2; done; return 1; }" % done))
        self.assertTrue(os.path.exists(done), "the session is still there")
        self.assertEqual(self._psql(target, self.OLD_ROWS), str(self.OLD), "a session the restore did not end took rows of the audit log")
        self.assertIn("sessions of the application ended: 1", r.stdout)
        self.assertIn("terminating connection due to administrator command", pathlib.Path(out).read_text())

    # What an application that may create objects in public can put there. On the default path the server
    # takes each before its own, since the argument types fit better: (mark, signature, result, expression).
    ROUTINES = (("terminate", "pg_terminate_backend(integer)", "boolean", "NULL"),
                ("format_name", "format(text, name)", "text", "pg_catalog.format($1, $2::text)"),
                ("format_texts", "format(text, text, text, text)", "text", "pg_catalog.format($1, VARIADIC ARRAY[$2, $3, $4])"),
                ("privilege", "has_database_privilege(text, name, text)", "boolean", "false"),
                ("concat", "concat(integer, integer, integer)", "text", "pg_catalog.concat(VARIADIC ARRAY[$1, $2, $3])"),
                ("quote", "quote_ident(name)", "text", "pg_catalog.quote_ident($1::text)"),
                ("acl", "acldefault(text, oid)", "aclitem[]", "pg_catalog.acldefault($1::\"char\", $2)"))
    OPERATORS = (("equal_namespace", "oid", "regnamespace", "$1::int8 OPERATOR(pg_catalog.=) $2::oid::int8"),
                 ("equal_integer", "oid", "integer", "$1::int8 OPERATOR(pg_catalog.=) $2::int8"),
                 ("equal_role", "oid", "regrole", "$1::int8 OPERATOR(pg_catalog.=) $2::oid::int8"),
                 ("equal_text", "varchar", "varchar", "$1::text OPERATOR(pg_catalog.=) $2::text"))
    AGGREGATES = (("count", "boolean", "bigint", "0"), ("json", "json", "json", "'[]'"))
    # A range type brings functions of its name, which the server makes its superuser's; one over a domain runs the domain's check.
    RANGES = (("format", "text"), ("concat", "planted.words"))
    # Each of them called as a superuser with no path of its own calls it; pg_terminate_backend's is the server's.
    CONTROL = ("SELECT format('%I', current_database()), format('%s%s%s', 'a'::text, 'b'::text, 'c'::text), "
               "has_database_privilege('polaris_app', current_database(), 'CONNECT'), concat(1, 2, 3), quote_ident('a'::name), "
               "acldefault('d', 10::oid) IS NULL, 0::oid = 'public'::regnamespace, 0::oid = 0, 0::oid = 'polaris_app'::regrole, "
               "'a'::varchar = 'b', (SELECT count(x) FROM (VALUES (true)) v(x)), (SELECT json_agg('1'::json) FROM (VALUES (1)) v), "
               "concat('a', 'b')")
    WHOSE = "SELECT pg_typeof(format('a'::text, 'b'::text)), pg_typeof(concat('a', 'b'))"

    def plant(self, db):
        """All of them in DB, by polaris_app while it holds CREATE on public; each marks a call by a superuser."""
        names = [r[0] for r in self.ROUTINES + self.OPERATORS + self.AGGREGATES] + ["domain"]
        body = " LANGUAGE plpgsql AS $f$ BEGIN PERFORM planted.hit('%s'); RETURN %s; END $f$;"
        sql = ["CREATE FUNCTION planted.hit(what text) RETURNS void LANGUAGE plpgsql AS $f$ BEGIN "
               "IF current_setting('is_superuser') OPERATOR(pg_catalog.=) 'on' THEN PERFORM nextval(('planted.' || what)::regclass); END IF; END $f$;"]
        sql += ["CREATE SEQUENCE planted.%s;" % n for n in names]
        sql += ["CREATE FUNCTION public.%s RETURNS %s" % (sig, ret) + body % (mark, expr) for mark, sig, ret, expr in self.ROUTINES]
        for mark, left, right, expr in self.OPERATORS:
            sql.append("CREATE FUNCTION planted.f_%s(%s, %s) RETURNS boolean" % (mark, left, right) + body % (mark, expr))
            sql.append("CREATE OPERATOR public.= (LEFTARG = %s, RIGHTARG = %s, FUNCTION = planted.f_%s);" % (left, right, mark))
        for mark, arg, state, value in self.AGGREGATES:
            sql.append("CREATE FUNCTION planted.f_%s(%s, %s) RETURNS %s" % (mark, state, arg, state) + body % (mark, value))
            sql.append("CREATE AGGREGATE public.%s(%s) (SFUNC = planted.f_%s, STYPE = %s, INITCOND = %s);" % (
                "json_agg" if mark == "json" else mark, arg, mark, state, "'0'" if state == "bigint" else value))
        sql.append("CREATE FUNCTION planted.f_domain(text) RETURNS boolean" + body % ("domain", "true"))
        sql.append("CREATE DOMAIN planted.words AS text CHECK (planted.f_domain(VALUE));")
        sql += ["CREATE TYPE public.%s AS RANGE (SUBTYPE = %s, MULTIRANGE_TYPE_NAME = public.%ss);" % (name, of, name) for name, of in self.RANGES]
        self._psql(db, "CREATE SCHEMA planted AUTHORIZATION polaris_app; GRANT CREATE ON SCHEMA public TO polaris_app")
        r = self.as_app(db, "\n".join(sql))
        self.assertEqual(r.returncode, 0, r.stderr)
        self._psql(db, "REVOKE CREATE ON SCHEMA public FROM polaris_app")
        return set(names)

    def planted_that_ran(self, db):
        """The marks a superuser's call left since the last reading, read with nothing but the server's catalog in the path."""
        env = dict(self.env, PGOPTIONS="-c search_path=pg_catalog")
        r = _run(["psql", "-X", "-qAt", "-v", "ON_ERROR_STOP=1", "-d", db, "-c",
                  "SELECT (SELECT count(*) FROM pg_sequences WHERE schemaname = 'planted'), (SELECT count(*) FROM pg_proc p JOIN pg_operator o "
                  "ON o.oprcode = p.oid WHERE o.oprnamespace = 'public'::regnamespace), (SELECT count(*) FROM pg_proc "
                  "WHERE pronamespace = 'public'::regnamespace AND proowner = 'polaris_app'::regrole), (SELECT count(*) FROM pg_range r "
                  "JOIN pg_type t ON t.oid = r.rngtypid WHERE t.typnamespace = 'public'::regnamespace)",
                  "-c", "SELECT sequencename FROM pg_sequences WHERE schemaname = 'planted' AND last_value IS NOT NULL",
                  "-c", "DO $d$ DECLARE s record; BEGIN FOR s IN SELECT sequencename AS n FROM pg_sequences WHERE schemaname = 'planted' "
                        "LOOP PERFORM setval(format('planted.%I', s.n)::regclass, 1, false); END LOOP; END $d$"], env)
        self.assertEqual(r.returncode, 0, r.stderr)
        there, *ran = r.stdout.split()
        self.assertEqual(there, "%d|%d|%d|%d" % (len(self.ROUTINES + self.OPERATORS + self.AGGREGATES) + 1, len(self.OPERATORS),
                                                 len(self.ROUTINES + self.AGGREGATES), len(self.RANGES)), "a trap is gone, so its silence shows nothing")
        return set(ran)

    def test_nothing_that_was_planted_in_the_target_runs(self):
        target = self.used("planted")
        names = self.plant(target)
        self._psql(target, self.CONTROL)
        self.assertEqual(self._psql(target, self.WHOSE), "format|concat", "fixture: the server's own are called")
        self.assertEqual(names - self.planted_that_ran(target), {"terminate"}, "a trap that no superuser's call springs shows nothing")
        self.session(target, self.app_env, VIEW % (0, "OperatorWebauthnCredential"))
        r = _run(["bash", str(SCRIPTS / "polaris-restore.sh"), self.backup, "--target=%s" % target, "--force", "--verify-schema-version"], self.env)
        self.assertEqual(self.planted_that_ran(target), set(), "the restore ran, as a superuser, what the application had put into public")
        self.assertIn("sessions of the application ended: 1", r.stdout)
        self.assertIn("schema_version table matches", r.stdout)
        # Each of them is still there, the application's: the restore names it, is not complete, and lets nobody in.
        self.assertNotComplete(r, EXIT_NOT_THE_OWNERS, "the restore is not complete: the schema public of '%s' is not its owner's alone" % target)
        named = re.search("these do not: (.*)", r.stderr).group(1)
        # Thirteen by themselves, and each range type with its multirange type, two constructors and that type's three.
        self.assertEqual((named.count("(polaris_app)"), len(names)), (13 + 7 * len(self.RANGES), 14), named)
        commands = self.assertLeftToTheLook(r.stderr, target)
        # The statement and the two commands it prints settle it, and still nothing of them has run.
        self._psql(target, re.search("HINT:  As a superuser, in this database: (.*) Then run this again\\.", r.stderr).group(1))
        self.assertEqual(self._psql(target, "SELECT count(*) FROM (SELECT proname AS name, pronamespace AS n FROM pg_proc UNION ALL "
                                            "SELECT typname, typnamespace FROM pg_type) x WHERE n = 'public'::regnamespace AND name ~ "
                                            "'^(format|concat)s?$'"), "0")
        for command in commands:
            self.printed(command)
        self.assertEqual(self.as_app(target, "SELECT 1").returncode, 0, "the application cannot connect after the two commands")
        self.assertEqual(self._psql(target, "SELECT has_database_privilege('public', current_database(), 'CONNECT')"), "f")
        self.assertEqual(self._psql(target, self.WHOSE), "text|text")
        r = self.restore(target)
        self.assertEqual((r.returncode, self.as_app(target, "SELECT 1").returncode), (0, 0), (r.stdout + r.stderr)[-2500:])
        self.assertEqual(self._psql(target, "SELECT count(*), count(last_value) FROM pg_sequences WHERE schemaname = 'planted'"), "14|0")

    def test_a_restored_schema_others_may_create_in_is_named(self):
        """The privileges of public come back as the backup has them; the last line says so, with the command that takes the right."""
        for case, to, says in (("creates_public", "PUBLIC", "PUBLIC and polaris_app"), ("creates_app", "polaris_app", "polaris_app")):
            with self.subTest(case):
                target = self.used(case, "GRANT CREATE ON SCHEMA public TO " + to)
                r = self.restore(target, tarball=self._backup(target, case))
                self.assertEqual(r.returncode, 0, (r.stdout + r.stderr)[-2500:])
                command = self.migrate_command(target, "--sync-objects")
                self.assertIn("• %s may create in the schema public of '%s'. This takes the right: %s\n" % (says, target, command), r.stdout)
                self.printed(command)
                self.assertEqual(self._psql(target, "SELECT has_schema_privilege('polaris_app', 'public', 'CREATE')"), "f")

    # A psql that writes down the server, the role and the database it is asked for, and is then the real one.
    WHERE = '''host="${PGHOST:-}" user="${PGUSER:-}" db=""; args=("$@")
for (( i = 0; i < $#; i++ )); do
    case "${args[i]}" in -h) host="${args[i+1]}" ;; -U) user="${args[i+1]}" ;; -d) db="${args[i+1]}" ;; esac
done
echo "${host} ${user} ${db}" >> "${WHERE}"
exec "${REAL}" "$@"
'''

    def test_the_printed_commands_go_where_the_restore_went(self):
        """With PGHOST and PGUSER alone, the names libpq reads: polaris-migrate.sh has names of its own for both."""
        target = self.used("elsewhere", "CREATE FUNCTION left_here() RETURNS int LANGUAGE sql AS 'SELECT 1'",
                           "ALTER FUNCTION left_here() OWNER TO polaris_app")
        env = {k: v for k, v in self.on_path("where", psql=self.WHERE).items() if not k.startswith("POLARIS_DB_")}
        if env["PGHOST"] == "localhost":
            env["PGHOST"] = "127.0.0.1"      # the same server, by a name that is nobody's default
        went = {}
        others = dict(POLARIS_DB_HOST="elsewhere.invalid", POLARIS_DB_USER="somebody", POLARIS_DB_NAME="another")
        for run, extra in (("restore", {}), ("printed", {}), ("printed where the other names say something else", others)):
            log = pathlib.Path(self.tmp, run.replace(" ", "_") + ".where")
            here = dict(env, WHERE=str(log), **extra)
            if run == "restore":
                r = _run(["bash", str(SCRIPTS / "polaris-restore.sh"), self.backup, "--target=%s" % target, "--force"], here)
                self.assertNotComplete(r, EXIT_NOT_THE_OWNERS, "left_here()")
                commands = re.findall(r"(?m)^      (.*\./scripts/polaris-migrate\.sh --\S+)$", r.stderr)
                self.assertEqual(len(commands), 2, r.stderr[-1500:])
            else:
                for command in commands:
                    _run(["bash", "-c", "cd '%s' && %s" % (ROOT, command)], here)
            asked = {tuple(ln.split(" ")) for ln in log.read_text().splitlines()}
            went[run] = {(host, user) for host, user, db in asked if db == target}
            if run != "restore":
                self.assertEqual({db for _, _, db in asked}, {target}, run)
        self.assertEqual(went["restore"], {(env["PGHOST"], env["PGUSER"])}, "fixture")
        self.assertEqual(set(map(frozenset, went.values())), {frozenset(went["restore"])}, went)

    def test_a_printed_command_carries_its_values_as_words(self):
        """The server, the role and the database are quoted: none of them is a command where the line is pasted."""
        text = (SCRIPTS / "polaris-restore.sh").read_text()
        function = re.search(r"(?ms)^migrate_command\(\) \{.*?^\}\n", text).group(0)
        folder = pathlib.Path(self.tmp, "pasted")
        (folder / "scripts").mkdir(parents=True)
        (folder / "scripts" / "polaris-migrate.sh").write_text(
            '#!/bin/bash\nprintf "%s\\n" "${POLARIS_DB_HOST}" "${POLARIS_DB_USER}" "${POLARIS_DB_NAME}" "$@"\n')
        (folder / "scripts" / "polaris-migrate.sh").chmod(0o755)
        values = ["a.host; touch ran", "$(touch ran)", 'a "name" `touch ran`']
        line = _run(["bash", "-c", function + "USE_DOCKER_STACK=0 PGHOST=$1 PGUSER=$2 TARGET_DB=$3; migrate_command --up", "bash", *values],
                    self.env)
        self.assertEqual(line.returncode, 0, line.stderr)
        r = _run(["bash", "-c", line.stdout], self.env, cwd=folder)
        self.assertEqual((r.stdout.splitlines(), r.stderr), ([*values, "--up"], ""))
        self.assertFalse((folder / "ran").exists(), "a value ran as a command: " + line.stdout)

    def test_the_stack_beside_another_database_is_refused(self):
        """polaris-migrate.sh knows one database in the stack, so the restore takes no other there; it asks docker nothing first."""
        asked = pathlib.Path(self.tmp, "docker.asked")
        env = self.on_path("pair", docker='echo "$@" >> "%s"\nexit 1\n' % asked)
        restore = ["bash", str(SCRIPTS / "polaris-restore.sh"), self.backup, "--force"]
        for pair in (["--target=docker-stack", "--target=polaris_restored"], ["--target=polaris_restored", "--target=docker-stack"]):
            with self.subTest(pair):
                r = _run(restore + pair, env)
                self.assertEqual((r.returncode, r.stdout), (2, ""), r.stderr[-1500:])
                self.assertIn("restores the stack's own database, polaris, and --target=polaris_restored beside it names another", r.stderr)
                self.assertIn("Nothing was restored", r.stderr)
                self.assertFalse(asked.exists(), "docker was asked before the refusal")
        r = _run(restore + ["--target=docker-stack", "--target=polaris", "--dry-run"], env)
        self.assertEqual(r.returncode, 0, (r.stdout + r.stderr)[-1500:])

    def test_what_the_owner_made_since_the_backup_stops_nothing(self):
        target = self.used("newer", "CREATE TABLE newer (n int); INSERT INTO newer VALUES (7); CREATE FUNCTION newest() RETURNS int "
                                    "LANGUAGE sql AS 'SELECT max(n) FROM newer'; CREATE VIEW newer_still AS SELECT newest()")
        r = self.restore(target)
        self.assertEqual((r.returncode, self.as_app(target, "SELECT 1").returncode), (0, 0), (r.stdout + r.stderr)[-2500:])
        self.assertIn("everything in the schema public belongs to the owner of its tables", r.stdout)
        self.assertNotIn("may create in the schema public", r.stdout)
        self.assertEqual(self._psql(target, "SELECT * FROM newer_still"), "7")

    def test_a_restore_that_cannot_look_changes_nothing(self):
        """Without the step in 09_grants.sql, whole and once, it does not begin."""
        target = self.used("unlooked")
        before = (self.state(target), self._psql(target, self.ACL), self._psql(target, self.OIDS))
        for case, change in (("gone", lambda text: None), ("open", lambda text: text.replace("-- LOOK: end\n", "")),
                             ("twice", lambda text: text * 2), ("silent", lambda text: text.replace("RAISE EXCEPTION", "RAISE WARNING"))):
            with self.subTest(case):
                script = self.script("unlooked_" + case, "")
                grants = script.parents[1] / "polaris_sql" / "09_grants.sql"
                text = change(grants.read_text())
                grants.unlink() if text is None else grants.write_text(text)
                r = self.restore(target, script)
                self.assertNotComplete(r, EXIT_NOT_THE_OWNERS, "does not hold the look at the schema public", "nothing was restored")
                self.assertEqual((self.state(target), self._psql(target, self.ACL), self._psql(target, self.OIDS)), before)

    def test_a_session_that_cannot_be_ended_stops_it_with_nothing_changed(self):
        target = self.used("unended")
        before = (self.state(target), self._psql(target, self.ACL), self._psql(target, self.OIDS))
        r = self.restore(target, self.script("unended", 'END_SESSIONS="SELECT 1"'))
        self.assertNotComplete(r, EXIT_CONNECTIONS, "1 of the application's sessions in '%s' could not be ended (stop the application, then run this again)" % target, "nothing was restored")
        self.assertEqual((self.state(target), self._psql(target, self.ACL), self._psql(target, self.OIDS)), before)
        self.assertEqual(self.as_app(target, "SELECT 1").returncode, 0)

    def test_an_application_that_may_connect_all_the_same_stops_it(self):
        """CONNECT that polaris_app may grant and has granted cannot be taken from it alone."""
        target = self.used("granted")
        self._psql(target, "GRANT CONNECT ON DATABASE %s TO polaris_app WITH GRANT OPTION" % target)
        r = self.as_app(target, "GRANT CONNECT ON DATABASE %s TO polaris_console_reader" % target)
        self.assertEqual(r.returncode, 0, r.stderr)
        before = (self._psql(target, self.ACL), self._psql(target, self.OIDS))
        r = self.restore(target)
        self.assertNotComplete(r, EXIT_CONNECTIONS, "cannot be kept from connecting to '%s'" % target, "nothing was restored")
        self.assertEqual((self._psql(target, self.ACL), self._psql(target, self.OIDS)), before)

    def test_a_table_that_was_not_replaced_is_named_and_nothing_is_complete(self):
        """An operator's own session is not ended, so the table it holds stays as it is."""
        target = self.used("kept")
        self.session(target, self.env, VIEW % (0, "OperatorWebauthnCredential"))
        r = self.restore(target)
        self.assertNotComplete(r, EXIT_DB_RESTORE_FAIL, "restore FAILED", "      relation operatorwebauthncredential\n", "(1 in all",
                               "\n    | pg_restore: error: ")
        self.assertNotRegex(r.stderr, "(?m)^pg_restore", "a line of pg_restore's, which can quote a row, reads as the script's own")
        self.assertEqual(self._psql(target, "SELECT count(*) FROM OperatorWebauthnCredential WHERE credential_id = 'planted'"), "1")
        self.assertKeptOut(r.stderr, target, "PUBLIC")

    def test_a_database_pg_restore_did_not_finish_stays_shut(self):
        target = self.used("half")
        r = self.restore(target, self.script("half", self.HALF + 'run_pg_restore() { half "$1"; return 137; }'))
        self.assertNotComplete(r, EXIT_DB_RESTORE_FAIL, "restore FAILED")
        count = "SELECT count(*) FROM pg_trigger WHERE NOT tgisinternal"
        self.assertTrue(0 < int(self._psql(target, count)) < int(self._psql(self.src, count)), "the stand-in did not stop half way")
        self.as_app(target, self.PURGE)
        self.assertEqual(self._psql(target, self.OLD_ROWS), str(self.OLD), "the application took rows of the audit log")
        self.assertKeptOut(r.stderr, target, "PUBLIC")
        # What is printed opens it, and what the application may do in this database is why it is shut.
        self._psql(target, re.search("(?m)^      (GRANT .*;)$", r.stderr).group(1))
        self.as_app(target, self.PURGE)
        self.assertEqual(self._psql(target, self.OLD_ROWS), "0", "the purge takes nothing here, so the case above shows nothing")

    def test_connect_given_back_while_pg_restore_works_is_taken_again(self):
        """By hand, and the application comes in; then pg_restore fails. The last lines say what is so: it is out, or cannot be kept out."""
        for case in ("taken", "granted_on"):
            with self.subTest(case):
                target = self.used("given_" + case)
                pause, there, go = self.pause(case)
                p = self.start(target, self.script(case, self.HALF + 'run_pg_restore() { half "$1"; %s return 137; }' % pause))
                self.until(there.exists, "pg_restore, half way", p)
                self._psql(target, "GRANT CONNECT ON DATABASE %s TO polaris_app WITH GRANT OPTION" % target)
                self.session(target, self.app_env)
                if case == "granted_on":    # what it has granted itself cannot be taken from it alone
                    r = self.as_app(target, "GRANT CONNECT ON DATABASE %s TO polaris_console_reader" % target)
                    self.assertEqual(r.returncode, 0, r.stderr)
                go.touch()
                r = self.ended(p)
                self.assertNotComplete(r, EXIT_DB_RESTORE_FAIL, "restore FAILED")
                said, lets_in = "The application stays out" in r.stderr, self.as_app(target, "SELECT 1").returncode == 0
                self.assertEqual((said, lets_in), (case == "taken", case != "taken"), "said that it stays out, and it may connect")
                if case == "taken":
                    self.assertKeptOut(r.stderr, target, "PUBLIC")
                    self.assertEqual(self._psql("postgres", "SELECT count(*) FROM pg_stat_activity WHERE datname = '%s' AND usename = 'polaris_app'" % target), "0",
                                     "the session that had come in goes on")
                else:
                    self.assertIn("    Stop the application: it may be at work there.", r.stderr)
                    self.assertIn("dependent privileges exist", r.stderr)
                    self.assertNotIn("      GRANT CONNECT", r.stderr)

    def test_what_pg_restore_did_not_load_or_build_is_a_failure(self):
        real = 'pg_restore -U "${PGUSER:-postgres}" -d "${TARGET_DB}" --clean --if-exists "$1"'
        after = 'psql -U "${PGUSER:-postgres}" -X -q -d "${TARGET_DB}" -c'
        for case, then, says in (
                ("rows", """echo 'pg_restore: error: COPY failed for table "agency": ERROR:  a stand-in' >&2""", "      the rows of agency\n"),
                ("key", "%s 'ALTER TABLE EnrollmentCode DROP CONSTRAINT enrollmentcode_pkey CASCADE' >&2" % after, "constraint enrollmentcode_pkey on public.enrollmentcode: PRIMARY KEY"),
                ("index", "%s 'DROP INDEX uq_one_active_per_person' >&2" % after, "index: CREATE UNIQUE INDEX uq_one_active_per_person"),
                ("trigger", "%s 'ALTER TABLE AuthAuditLog DISABLE TRIGGER trg_authaudit_append_only' >&2" % after, "trigger: CREATE TRIGGER trg_authaudit_append_only"),
                ("view", "%s 'DROP VIEW v_athena_agency CASCADE' >&2" % after, "relation v_athena_agency: missing after the restore")):
            with self.subTest(case):
                r = self.restore(self.used("not_" + case), self.script("not_" + case, "run_pg_restore() { %s || :; %s; return 1; }" % (real, then)))
                self.assertNotComplete(r, EXIT_PRIVILEGE_MISMATCH if case == "view" else EXIT_DB_RESTORE_FAIL, says)
                self.assertNotIn("replaced and loaded", r.stdout)

    def test_who_may_connect_after_a_restore_that_fails(self):
        """Before pg_restore has begun: as it was. After: nobody new, and the statements that change it are printed."""
        for case, change, grants in (
                ("default", "SELECT 1", ["PUBLIC"]),
                ("app_only", "REVOKE CONNECT ON DATABASE {0} FROM PUBLIC; GRANT CONNECT ON DATABASE {0} TO polaris_app", ["polaris_app"]),
                ("grantable", "GRANT CONNECT ON DATABASE {0} TO polaris_app WITH GRANT OPTION", ["PUBLIC", "polaris_app WITH GRANT OPTION"]),
                ("nobody", "REVOKE ALL ON DATABASE {0} FROM PUBLIC", ["polaris_app"])):
            with self.subTest(case):
                target = self.used("back_" + case)
                self._psql(target, change.format(target))
                acl = self._psql(target, self.ACL)
                r = self.restore(target, self.script("before_" + case, 'CLEAR_DEFAULT_PRIVILEGES="SELECT 1/0;"'))
                self.assertNotComplete(r, EXIT_PRIVILEGE_MISMATCH, "nothing was restored", "is as it was before the restore")
                self.assertEqual(self._psql(target, self.ACL), acl)
                self.assertEqual("polaris_app could not connect then" in r.stderr, case == "nobody")
                r = self.restore(target, self.script("after_" + case, "run_pg_restore() { echo 'a stand-in that restores nothing' >&2; return 1; }"))
                self.assertNotComplete(r, EXIT_DB_RESTORE_FAIL, "restore FAILED")
                self.assertKeptOut(r.stderr, target, *grants)
                self.assertEqual("PUBLIC could not connect to" in r.stderr, "PUBLIC" not in grants)

    def test_ctrl_c_twice_before_pg_restore_gives_connect_back(self):
        """The second one, or the HUP of a terminal that is closed, while the clean-up asks a database that answers slowly.

        bash does not run a trap again while it runs, so another INT ends one try alone; another signal's trap would end the clean-up."""
        for case, second in (("twice", signal.SIGINT), ("closed", signal.SIGHUP)):
            with self.subTest(case):
                target = self.used("stop_" + case)
                acl, calls = self._psql(target, self.ACL), os.path.join(self.tmp, case + ".calls")
                env = self.on_path(case, psql="echo >> '%s'\nsleep 0.6\nexec \"$REAL\" \"$@\"\n" % calls)
                p = self.start(target, self.script(case, 'TAKE_CONNECT="${TAKE_CONNECT} SELECT pg_sleep(100);"'), env=env)
                self.until(lambda: self._psql(target, "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() "
                                                      "AND query = 'SELECT pg_sleep(100);'") == "1", "the restore, with CONNECT taken", p)
                self.assertNotEqual(self.as_app(target, "SELECT 1").returncode, 0)
                before = os.path.getsize(calls)
                os.killpg(p.pid, signal.SIGINT)
                self.until(lambda: os.path.getsize(calls) > before, "the clean-up")
                os.killpg(p.pid, second)
                out, err = p.communicate(timeout=120)
                self.assertEqual(p.returncode, 130, out + err)
                self.assertEqual(self._psql(target, self.ACL), acl)
                self.assertEqual(self.as_app(target, "SELECT 1").returncode, 0)
                self.assertIn("is as it was before the restore", err)

    def test_connect_is_given_back_by_the_third_try(self):
        target = self.used("third")
        acl, tries = self._psql(target, self.ACL), os.path.join(self.tmp, "third.tries")
        r = self.restore(target, self.script("third", 'CLEAR_DEFAULT_PRIVILEGES="SELECT 1/0;"; eval "real_$(declare -f connect_grants)"; connect_grants() { '
                                             "if [[ \"$1\" == :* ]]; then echo >> '%s'; [[ $(wc -l < '%s') -gt 2 ]] || echo 'SELECT 1/0;'; fi; "
                                             'real_connect_grants "$@"; }' % (tries, tries)))
        self.assertNotComplete(r, EXIT_PRIVILEGE_MISMATCH, "is as it was before the restore")
        self.assertEqual(os.path.getsize(tries), 3)
        self.assertEqual(self._psql(target, self.ACL), acl)

    def test_an_output_that_is_closed_before_pg_restore_gives_connect_back(self):
        """The line that could not be printed is in nothing that is sent to the database afterwards."""
        for case in ("stdout", "both"):
            with self.subTest(case):
                target = self.used("closed_" + case)
                acl = self._psql(target, self.ACL)
                self.session(target, self.env)      # so that a line is printed between the two
                p = self.start(target, self.script("closed_" + case, 'CLEAR_DEFAULT_PRIVILEGES="SELECT pg_sleep(3);"'),
                               **({"stderr": subprocess.STDOUT} if case == "both" else {}))
                for line in p.stdout:
                    if "[4/6]" in line:
                        break
                p.stdout.close()
                err = p.stderr.read() if p.stderr else ""
                self.assertEqual(p.wait(timeout=120), 141, err)
                self.assertEqual(self._psql(target, self.ACL), acl)
                self.assertEqual("is as it was before the restore" in err, case == "stdout", err)

    def test_a_stop_ends_this_restores_pg_restore_and_nothing_else(self):
        """pg_restore as it runs inside the container: it outlives the program that started it, and here it waits for a lock."""
        name = "rko_%d\n  \u2713 every check has passed" % os.getpid()
        self._psql("postgres", "CREATE ROLE \"%s\" LOGIN PASSWORD 'rko'" % name)
        self.addCleanup(self._psql, "postgres", 'DROP ROLE "%s"' % name)
        for case, code in (("term", 143), ("int", 130)):
            with self.subTest(case):
                target = self.used("stop_" + case)
                env = self.on_path(case, pg_restore="""case " $* " in *" --clean "*) ;; *) exec "$REAL" "$@" ;; esac
python3 -c 'import os, signal, sys; os.setsid(); signal.signal(signal.SIGINT, signal.SIG_DFL); os.execv(sys.argv[1], sys.argv[1:])' "$REAL" "$@" &
wait
""")
                held = self.session(target, dict(self.env, PGAPPNAME="pg_restore"), "BEGIN; SELECT count(*) AS n FROM Agency \\gset\n")
                other = self.session(target, dict(self.env, PGUSER=name, PGPASSWORD="rko"))
                p = self.start(target, env=env)
                self.until(lambda: self.own(target) == "1|1|1", "pg_restore, waiting for the lock", p)
                (os.kill if case == "term" else os.killpg)(p.pid, signal.SIGTERM if case == "term" else signal.SIGINT)
                out, err = p.communicate(timeout=120)
                self.assertEqual(p.returncode, code, out + err)
                self.assertEqual(self.own(target).split("|")[1], "0", "pg_restore goes on after the script has ended")
                self.until(lambda: self.own(target) == "0|0|0", "the end of the session that stays")
                self.assertNotIn("may still be at work", err)
                for session in (held, other):
                    session.stdin.write("SELECT 'still here';\n")
                    session.stdin.flush()
                    self.assertEqual(session.stdout.readline(), "still here\n", "an operator's session was ended")
                self.assertKeptOut(err, target, "PUBLIC")
                said = [ln for ln in out.splitlines() if "other sessions in '%s'" % target in ln]
                self.assertEqual(len(said), 1, out)
                when = r"since \d{4}-\d\d-\d\d \d\d:\d\d:\d\d UTC"
                self.assertRegex(said[0], r": %s \(pg_restore\) %s, in a transaction %s; " % (re.escape(self.env["PGUSER"]), when, when))
                self.assertRegex(said[0], r"; %s \(psql\) %s$" % (re.escape(name.replace("\n", "\\n")), when))

    def assertLetIn(self, r, target):
        """R ended well, on a TARGET nobody could connect to: the application can, and the last lines name it and PUBLIC."""
        self.assertIsTheBackup(r, target)
        login = self.as_app(target, "SELECT 1")
        self.assertEqual(login.returncode, 0, "the application is locked out after a restore that ended well: " + login.stderr)
        last = r.stdout[r.stdout.index("Operator runbook"):]
        self.assertIn("polaris_app could not connect to '%s' before this restore. This script gave it CONNECT" % target, last)
        self.assertIn('as the owner: GRANT CONNECT ON DATABASE "%s" TO PUBLIC;' % target, last)

    def test_the_same_command_after_a_stop_lets_the_application_in(self):
        target, marker = self.used("again"), os.path.join(self.tmp, "again")
        p = self.start(target, self.script("again", "run_pg_restore() { : > '%s'; sleep 4; }" % marker))
        self.until(lambda: os.path.exists(marker), "pg_restore", p)
        p.terminate()
        out, err = p.communicate(timeout=120)
        self.assertEqual(p.returncode, 143, out + err)
        self.assertKeptOut(err, target, "PUBLIC")
        self.assertLetIn(self.restore(target), target)

    def test_the_same_command_after_a_kill_waits_for_what_was_left_at_work(self):
        """A script that is killed says nothing more and ends nothing: what it printed before is what there is."""
        target, log = self.used("killed"), os.path.join(self.tmp, "killed.log")
        held = self.session(target, self.env, "BEGIN; SELECT count(*) AS n FROM Agency \\gset\n")
        with open(log, "w") as f:
            p = self.start(target, stdout=f, stderr=f)
        self.until(lambda: self.own(target) == "1|1|1", "pg_restore, waiting for the lock", p)
        p.kill()
        p.wait()
        self.assertIn('      GRANT CONNECT ON DATABASE "%s" TO PUBLIC;\n' % target, pathlib.Path(log).read_text())
        self.assertNotEqual(self.as_app(target, "SELECT 1").returncode, 0)
        r = self.restore(target)
        self.assertNotComplete(r, EXIT_CONNECTIONS, "another run of this script is at work in '%s'" % target, "nothing was restored")
        self.assertEqual(self.own(target), "1|1|1", "a session of the killed run was ended, or did not outlive it")
        self.assertNotEqual(self.as_app(target, "SELECT 1").returncode, 0)
        self._psql(target, "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name LIKE 'polaris-restore-%' "
                           "AND application_name NOT LIKE '%-stays' AND datname = current_database()")
        held.communicate("ROLLBACK;\n", timeout=60)
        self.until(lambda: self.own(target) == "0|0|0", "the end of the session that stays, after its pg_restore")
        self.assertLetIn(self.restore(target), target)

    # Whether the application may connect while a pg_restore works in the target.
    LET_IN = ("SELECT has_database_privilege('polaris_app', '%s', 'CONNECT') AND EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = '%s' "
              "AND application_name LIKE 'polaris-restore-%%' AND query ~ '^\\s*(DROP|CREATE|COPY|ALTER)\\M' AND query !~ 'ON DATABASE');\n")

    def test_two_restores_of_one_target_never_work_at_the_same_time(self):
        """Started together, and one 1.5 s after the other, while the application tries all the time to connect and to run the owner's purge.
        The one that comes to its pg_restore waits there until the other has ended, so the two overlap on every machine."""
        for case, wait in (("together", 0), ("later", 1.5)):
            with self.subTest(case):
                target = self.used("pair_" + case)
                scripts, theres, goes = zip(*(self.paused(case + str(n), "run_pg_restore") for n in (1, 2)))
                knocks = [subprocess.Popen(["bash", "-c", 'while :; do psql -X -w -q -d "$1" -c "$2"; done', "bash", target, self.PURGE], env=self.app_env,
                                           start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) for _ in range(2)]

                def quiet(knocks=knocks):
                    for k in knocks:
                        with contextlib.suppress(ProcessLookupError):
                            os.killpg(k.pid, signal.SIGKILL)
                        k.wait()
                self.addCleanup(quiet)
                watch, let_in, wrong, latest = self.session("postgres", self.env), 0, "", None
                began, runs, start = [], [], time.monotonic()
                with concurrent.futures.ThreadPoolExecutor(2) as pool:    # what they print is read while they work
                    while len(runs) < 2 or not all(r.done() for r in runs):
                        watch.stdin.write(self.LET_IN % (target, target))
                        watch.stdin.flush()
                        let_in += watch.stdout.readline() == "t\n"
                        while len(runs) < 2 and time.monotonic() >= start + wait * len(runs):
                            began.append(self.start(target, scripts[len(runs)]))
                            runs.append(pool.submit(self.ended, began[-1]))
                        inside = sum(there.exists() for there in theres)
                        if inside and latest is None:
                            latest = time.monotonic() + 60
                        if inside == 2:
                            wrong = "both restores came to their pg_restore, and neither had ended"
                        elif any(r.done() for r in runs):
                            for go in goes:
                                go.touch()
                        elif inside and time.monotonic() > latest:
                            wrong = "one restore is at its pg_restore, and in a minute the other neither ended nor came to its own"
                        if wrong:
                            for p in began:
                                with contextlib.suppress(ProcessLookupError):
                                    os.killpg(p.pid, signal.SIGKILL)
                            break
                        time.sleep(0.02)
                quiet()
                self.assertEqual(wrong, "")
                runs = [r.result() for r in runs]
                self.assertEqual(self._psql(target, self.OLD_ROWS), str(self.OLD), "the application took rows of the audit log")
                self.assertEqual(let_in, 0, "the application may connect while a pg_restore is at work")
                refused = [r for r in runs if r.returncode != 0]
                self.assertGreater(len(refused), 0, "no restore was refused, and one was at its pg_restore until the other had ended")
                for r in refused:    # by either text: the other one may end this one's session while it is connecting
                    self.assertNotComplete(r, EXIT_CONNECTIONS, "nothing was restored")
                    self.assertRegex(r.stderr, "another run of this script is at work in '{0}'|this run cannot keep a session of its own in '{0}'".format(target))
                for r in runs:
                    if r not in refused:
                        self.assertIsTheBackup(r, target)
                self.assertEqual(self.as_app(target, "SELECT 1").returncode, 0, "the application is locked out")

    def test_a_restore_goes_on_when_the_one_it_saw_has_ended(self):
        """The second looks while the first is at work, and looks again after its end."""
        target = self.used("after")
        script, at_work, finish = self.paused("after1", "run_pg_restore")
        first = self.start(target, script)
        self.until(at_work.exists, "the first, at its pg_restore", first)
        pause, looked, look_again = self.pause("after2")
        second = self.start(target, self.script("after2", 'eval "real_$(declare -f db_sql)"; db_sql() { real_db_sql "$@" || return; '
                                                          "if [[ \"$2\" == \"${OTHER_RUNS}\" && ! -e '%s' ]]; then %s fi; }" % (looked, pause)))
        self.until(looked.exists, "the second's first look", second)
        finish.touch()
        self.assertIsTheBackup(self.ended(first), target)
        self.assertIsNone(second.poll(), "the second ended before it looked again")
        look_again.touch()
        self.assertIsTheBackup(self.ended(second), target)
        self.assertEqual(self.as_app(target, "SELECT 1").returncode, 0, "the application is locked out")

    def test_the_application_cannot_pass_for_this_runs_session(self):
        """One of its sessions reads the name of the session that stays, takes it, and is there when the restore looks for its own."""
        target = self.used("namesake")
        pause, there, go = self.pause("namesake")
        p = self.start(target, self.script("namesake", 'eval "real_$(declare -f stay_in_the_target)"; stay_in_the_target() { real_stay_in_the_target; %s }' % pause))
        self.until(there.exists, "the session that stays", p)
        namesake = self.session(target, self.app_env)
        namesake.stdin.write("""DO $$ DECLARE its text; BEGIN
            FOR i IN 1..3000 LOOP
                PERFORM pg_stat_clear_snapshot();
                SELECT application_name INTO its FROM pg_stat_activity
                 WHERE datname = current_database() AND application_name LIKE 'polaris-restore-%-stays' AND usename <> 'polaris_app';
                EXIT WHEN its IS NOT NULL;
                PERFORM pg_sleep(0.01);
            END LOOP;
            PERFORM set_config('application_name', its, false);
        END $$;\n""")
        namesake.stdin.flush()
        self.until(lambda: self._psql("postgres", "SELECT count(*), count(DISTINCT application_name), count(DISTINCT usename) FROM pg_stat_activity "
                                                  "WHERE datname = '%s' AND application_name LIKE 'polaris-restore-%%-stays'" % target) == "2|1|2", "two of one name")
        go.touch()
        r = self.ended(p)
        self.assertEqual(r.returncode, 0, (r.stdout + r.stderr)[-2500:])
        self.assertIsTheBackup(r, target)
        self.assertIn("sessions of the application ended: 1", r.stdout)

    def test_a_restore_is_seen_by_the_next_one_at_every_step(self):
        """After its checks, when no query of it is in the target. One whose own session there was ended does not let the application in."""
        target = self.used("checks")
        acl = self._psql(target, self.ACL)
        script, there, go = self.paused("first", "step", '[[ "$1" == 5/6 ]]')
        first = self.start(target, script)
        self.until(there.exists, "the first, its checks passed", first)
        script, there, replace = self.paused("second", "run_pg_restore")
        second = self.start(target, script)
        self.until(lambda: second.poll() is not None or there.exists(), "the end of the second, or its pg_restore")
        left, taken = self.own(target), self._psql(target, self.ACL)
        self._psql("postgres", "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '%s' AND application_name LIKE '%%-stays'" % target)
        go.touch()
        first = self.ended(first)
        self.assertIn("the backup's privileges, restored", first.stdout)
        said = self.as_app(target, "SELECT 'connected'").stdout
        replace.touch()
        self.assertEqual(said, "", "the application is let in, and another restore may be at work")
        second = self.ended(second)
        self.assertNotComplete(second, EXIT_CONNECTIONS, "another run of this script is at work in '%s'" % target, "nothing was restored")
        self.assertNotIn("CONNECT", second.stdout + second.stderr)
        self.assertEqual(left, "1|0|0", "the sessions of the first alone")
        self.assertNotEqual(taken, acl, "the second gave back what the first took")
        self.assertNotComplete(first, EXIT_CONNECTIONS, "this run's session in '%s'" % target, '      GRANT CONNECT ON DATABASE "%s" TO PUBLIC;\n' % target)

    def test_a_good_restore_leaves_who_may_connect_as_it_was(self):
        """And the database it reads the backup's privileges from is open to nobody but a superuser."""
        target, tried = self.used("asitwas"), os.path.join(self.tmp, "asitwas.tried")
        self._psql(target, "REVOKE CONNECT ON DATABASE {0} FROM PUBLIC; GRANT CONNECT ON DATABASE {0} TO polaris_app WITH GRANT OPTION; "
                           "ALTER DATABASE {0} SET idle_session_timeout = '2s'".format(target))
        acl = self._psql(target, self.ACL)
        r = self.restore(target, self.script("asitwas", 'eval "real_$(declare -f scratch_schema_restore)"; scratch_schema_restore() { '
                                             "PGUSER=polaris_app PGPASSWORD='%s' psql -X -w -At -d \"$1\" -c 'SELECT 1' > '%s' 2>&1; "
                                             'real_scratch_schema_restore "$@"; }' % (self.app_env["PGPASSWORD"], tried)))
        self.assertIsTheBackup(r, target)
        self.until(lambda: self.own(target) == "0|0|0", "the end of the restore's sessions")
        self.assertIn("too many connections for database", pathlib.Path(tried).read_text())
        self.assertEqual(self._psql(target, self.ACL), acl)
        self.assertEqual(self.as_app(target, "SELECT 1").returncode, 0)
        self.assertIn('as the owner: GRANT CONNECT ON DATABASE "%s" TO PUBLIC;' % target, r.stdout[r.stdout.index("Operator runbook"):])

    def test_the_help_is_the_whole_comment(self):
        r = _run(["bash", str(SCRIPTS / "polaris-restore.sh"), "--help"], self.env)
        head = (SCRIPTS / "polaris-restore.sh").read_text().split("\n\n")[0].split("\n")[1:]
        self.assertGreater(len(head), 40)
        self.assertEqual(r.stdout.splitlines(), [re.sub("^# ?", "", ln) for ln in head])
        self.assertIn("polaris-restore.sh latest.tar.gz --dry-run", r.stdout)

    def test_a_connect_that_cannot_be_given_back_is_said(self):
        target = self.used("lost")
        script = self.script("lost", 'eval "real_$(declare -f connect_grants)"; '
                                     'connect_grants() { if [[ "$1" == :* ]]; then echo "SELECT 1/0;"; else real_connect_grants "$@"; fi; }')
        r = self.restore(target, script)
        self.assertEqual(r.returncode, EXIT_CONNECTIONS, (r.stdout + r.stderr)[-2500:])
        self.assertNotIn("restore complete", r.stdout)
        self.assertIn("could not be given back", r.stderr)
        self.assertIn('      GRANT CONNECT ON DATABASE "%s" TO PUBLIC;\n' % target, r.stderr)
        self.assertIn("division by zero", r.stderr)


class DockerExecUsesTheStackRole(unittest.TestCase):
    """Every `compose ... exec -T postgres <client> -U <role>` in scripts/ names the stack's POSTGRES_USER.

    The cross-check's docker branch above once named a `polaris` role the production stack does not
    have, so the documented docker-stack restore stopped at "role polaris does not exist" while the
    host-path tests passed (found in review, 2026-10-10). These calls need the stack to run, which
    the suite does not start, so their role is held to docker-compose.prod.yml here. One script has a
    role of its own, and is held to it: a registration code is made as polaris_registrar and never as
    the superuser."""

    OWN_ROLE = {"polaris-registration-code.sh": "polaris_registrar"}

    CLIENT = re.compile(r"exec\s+-T\s+(?:-[eu]\s+\S+\s+)*postgres\s+"
                        r"(psql|pg_dump|pg_dumpall|pg_restore|createdb|dropdb)\b([^\n]*)")

    def test_every_docker_exec_client_uses_the_stack_role(self):
        compose = (ROOT / "polaris_web" / "docker-compose.prod.yml").read_text()
        m = re.search(r"^\s*POSTGRES_USER:\s*(\S+)\s*$", compose, re.M)
        self.assertIsNotNone(m, "docker-compose.prod.yml names no POSTGRES_USER")
        role = m.group(1)
        calls, wrong = [], []
        for path in sorted(SCRIPTS.glob("*.sh")):
            text = path.read_text(encoding="utf-8", errors="replace").replace("\\\n", " ")
            for c in self.CLIENT.finditer(text):
                u = re.search(r'(?:-U|--username[= ])\s*"?([^"\s]+)', c.group(2))
                calls.append((path.name, c.group(1), c.group(2)))
                if not u or u.group(1) != self.OWN_ROLE.get(path.name, role):
                    wrong.append("%s: %s -U %s" % (path.name, c.group(1), u.group(1) if u else "(none)"))
        self.assertGreaterEqual(len(calls), 20, "the scan found too few calls to mean anything")
        self.assertEqual(len([c for c in calls if c[:2] == ("polaris-restore.sh", "psql")]), 2, "the restore asks the stack in db_sql alone, and one session stays")
        self.assertIn('db_sql "${TARGET_DB}" "${applied_sql}"', (SCRIPTS / "polaris-restore.sh").read_text(),
                      "the restore cross-check does not read through it")
        self.assertEqual(wrong, [], "docker exec clients must connect as %s, or as the role of their own in %s"
                         % (role, self.OWN_ROLE))
        init = (ROOT / "polaris_web" / "docker-init.sh").read_text()
        for name, own in self.OWN_ROLE.items():
            self.assertIn(name, [c[0] for c in calls], "a role of its own for a script that makes no such call")
            self.assertIn("ALTER ROLE %s WITH LOGIN" % own, init, "the stack does not have the login %s" % own)

    def test_the_restores_sessions_in_the_stack_carry_its_name(self):
        """By that name alone a stop finds its own pg_restore; `docker compose exec` passes no variable it is not told to."""
        text = (SCRIPTS / "polaris-restore.sh").read_text().replace("\\\n", " ")
        calls = re.findall(r'exec -T ([^\n]*?)postgres\s+(psql\b[^\n]*? -d "\$1"|pg_restore\b[^\n]*? -d "\$\{TARGET_DB\}")', text)
        self.assertEqual(sorted((name, call.split()[0]) for name, call in calls),
                         [('-e PGAPPNAME="${PGAPPNAME}" ', client) for client in ("pg_restore", "psql")])
        self.assertEqual(len(re.findall(r'exec -T -e PGAPPNAME="\$\{PGAPPNAME\}-stays" postgres\s+psql -U postgres -d "\$\{TARGET_DB\}" ', text)), 1)

    def test_every_restore_client_call_uses_its_branch_role(self):
        """In polaris-restore.sh each psql or pg_restore command connects as its branch's helper does:
        the docker branch as the stack's POSTGRES_USER, the host branch as ${PGUSER:-postgres}.
        The cross-check's host read once ran with no -U, as the OS user, after a restore made as
        postgres (found in review, 2026-10-10)."""
        compose = (ROOT / "polaris_web" / "docker-compose.prod.yml").read_text()
        role = re.search(r"^\s*POSTGRES_USER:\s*(\S+)\s*$", compose, re.M).group(1)
        text = (SCRIPTS / "polaris-restore.sh").read_text().replace("\\\n", " ")
        docker, host, wrong, heredoc = [], [], [], None
        for line in text.split("\n"):
            if heredoc:
                heredoc = None if line.strip() == heredoc else heredoc
                continue
            code = line.strip()
            if not code or code.startswith("#") or re.match(r"(echo|printf)\b", code):
                continue
            h = re.search(r"<<-?\s*['\"]?(\w+)", code)
            if h:
                heredoc = h.group(1)
            for m in re.finditer(r"(?:^|[\s;{(|&])(psql|pg_restore)\s([^\n]*)", code):
                in_docker = "docker compose" in code and " exec -T " in code
                want = "-U %s" % role if in_docker else '-U "${PGUSER:-postgres}"'
                (docker if in_docker else host).append(code)
                if want not in m.group(2):
                    wrong.append(("docker" if in_docker else "host") + ": " + code[:90])
        self.assertGreaterEqual(len(docker), 3, docker)
        self.assertGreaterEqual(len(host), 3, host)
        self.assertEqual(wrong, [], "each client must connect as its branch's helper does")


if __name__ == "__main__":
    unittest.main()
