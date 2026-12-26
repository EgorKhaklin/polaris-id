# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""A deploy changes nothing a migrated database holds.

Every deploy runs polaris-migrate.sh --sync-objects, which re-applies the schema's base files (views,
procedures, triggers, queries, the application role's grants) to a database already migrated. Until
2026-10-10 those files lagged the migrations: 09_grants.sql grants polaris_app SELECT, INSERT, UPDATE
and DELETE on every table and then revokes only what it names, so the DELETE on EnrollmentCode that
migration 2026-09-11-017 revoked came back on every deploy, and three routines' text differed from what
the migrations had installed. The database is built as production builds it (00_load_all.sql, then
polaris-migrate.sh --up); one sync must then change no view (or its options: CREATE OR REPLACE VIEW
replaces them, so a view that lost security_invoker would bypass row-level security), trigger (or whether it is enabled), routine
(its definition, settings, SECURITY DEFINER or owner), privilege of any role on any table, column,
sequence, routine or the public schema, default privilege, or database setting (09_grants.sql sets some). And every trigger function names its
search path and is its owner's alone to execute, the records are their recorders' to write, and only the
owner creates in the schema: in the fresh database, in an upgraded one, and after a sync of either. A database
whose owner is no superuser is upgraded and synced too: at what that role cannot settle, the migration and
the sync stop and name the statement a superuser runs. So they do at an object in the schema that belongs
to another role and at a trigger whose function is not the owner's, and polaris-db-init.sh with them; and
before they look they wait for the transactions open when they took the right to create there. Needs PostgreSQL (POLARIS_DB_HOST, POLARIS_DB_USER,
POLARIS_DB_PASSWORD, POLARIS_DB_PORT) and a role that may create databases.

    python3 -m unittest test_sync_objects_parity      (from scripts/)
"""
import contextlib
import os
import pathlib
import re
import secrets
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"

# Everything --sync-objects could change, one fact a line, for every role that is neither a superuser
# (which holds every privilege whatever the grants say) nor one of PostgreSQL's own. A routine is
# compared by its whole definition, comments included: the canonical files carry the migrations' text.
FACTS = r"""
WITH roles AS (SELECT oid, rolname FROM pg_roles WHERE NOT rolsuper AND rolname !~ '^pg_'),
     rels AS (SELECT c.oid, c.relkind FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
               WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S')),
     procs AS (SELECT p.oid, p.prokind FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
                WHERE n.nspname = 'public')
SELECT 'view ' || c.oid::regclass::text || ' ' || md5(pg_get_viewdef(c.oid)) || ' options='
       || coalesce(array_to_string(pc.reloptions, ','), '')
  FROM rels c JOIN pg_class pc ON pc.oid = c.oid WHERE c.relkind IN ('v', 'm')
UNION ALL
SELECT 'trigger ' || t.tgrelid::regclass::text || ' ' || t.tgname || ' ' || t.tgenabled::text || ' ' || md5(pg_get_triggerdef(t.oid))
  FROM pg_trigger t JOIN rels c ON c.oid = t.tgrelid WHERE NOT t.tgisinternal
UNION ALL
SELECT 'routine ' || p.oid::regprocedure::text || ' ' || md5(pg_get_functiondef(p.oid)) || ' definer=' || pp.prosecdef::text
       || ' owner=' || pp.proowner::regrole::text || ' config=' || coalesce(array_to_string(pp.proconfig, ','), '')
  FROM procs p JOIN pg_proc pp ON pp.oid = p.oid WHERE p.prokind IN ('f', 'p')
UNION ALL
SELECT 'table ' || r.rolname || ' ' || c.oid::regclass::text || ' ' || priv
  FROM roles r CROSS JOIN rels c
  CROSS JOIN (VALUES ('SELECT'), ('INSERT'), ('UPDATE'), ('DELETE'), ('TRUNCATE'), ('REFERENCES'), ('TRIGGER')) v(priv)
 WHERE c.relkind <> 'S' AND has_table_privilege(r.oid, c.oid, priv)
UNION ALL
SELECT 'column ' || r.rolname || ' ' || c.oid::regclass::text || '.' || a.attname || ' ' || priv
  FROM roles r CROSS JOIN rels c JOIN pg_attribute a ON a.attrelid = c.oid
  CROSS JOIN (VALUES ('SELECT'), ('INSERT'), ('UPDATE'), ('REFERENCES')) v(priv)
 WHERE c.relkind <> 'S' AND a.attnum > 0 AND NOT a.attisdropped AND has_column_privilege(r.oid, c.oid, a.attnum, priv)
UNION ALL
SELECT 'sequence ' || r.rolname || ' ' || c.oid::regclass::text || ' ' || priv
  FROM roles r CROSS JOIN rels c CROSS JOIN (VALUES ('USAGE'), ('SELECT'), ('UPDATE')) v(priv)
 WHERE c.relkind = 'S' AND has_sequence_privilege(r.oid, c.oid, priv)
UNION ALL
SELECT 'execute ' || r.rolname || ' ' || p.oid::regprocedure::text
  FROM roles r CROSS JOIN procs p WHERE has_function_privilege(r.oid, p.oid, 'EXECUTE')
UNION ALL
SELECT 'schema ' || r.rolname || ' public ' || priv
  FROM roles r CROSS JOIN (VALUES ('USAGE'), ('CREATE')) v(priv) WHERE has_schema_privilege(r.oid, 'public', priv)
UNION ALL
SELECT 'default ' || d.defaclrole::regrole::text || ' ' || coalesce(n.nspname, '-') || ' ' || d.defaclobjtype::text
       || ' ' || d.defaclacl::text
  FROM pg_default_acl d LEFT JOIN pg_namespace n ON n.oid = d.defaclnamespace
UNION ALL
SELECT 'dbsetting ' || coalesce(r.rolname, '-') || ' ' || array_to_string(s.setconfig, ',')
  FROM pg_db_role_setting s LEFT JOIN pg_roles r ON r.oid = s.setrole
 WHERE s.setdatabase = (SELECT oid FROM pg_database WHERE datname = current_database())
"""


# 2026-12-23. The trigger functions the .down.sql of 2026-12-23-020 leaves without a path of their own.
PATHLESS_REVERTED = """
enforce_agency_key_registered enforce_agency_quota_immutability enforce_attestation_immutability
enforce_discretion_policy_immutability enforce_enrollment_status_written_by_its_recorder
enforce_epoch_immutability enforce_event_written_by_its_recorder enforce_recovery_request_immutability
enforce_retention_policy_immutability enforce_revocation_velocity_bound enforce_token_binding_owner_only
enforce_token_has_active_signature enforce_token_signature_immutability enforce_token_state_machine
enforce_vouching_rules enrollment_code_one_way_door guard_app_user_change record_agency_change
record_app_user_change record_relying_party_change reject_audit_modification reject_auth_code_modification
reject_authority_key_event_modification reject_checkpoint_modification reject_exchange_nonce_modification
reject_receipt_log_modification reject_schema_version_modification reject_timestamp_log_modification
seed_default_enrollment_status
""".split()
PATHLESS = ("SELECT p.proname FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
            "WHERE p.prorettype = 'trigger'::regtype AND n.nspname !~ '^(pg_|information_schema$)' "
            "AND NOT coalesce('search_path=public, pg_temp' = ANY (p.proconfig), false) ORDER BY 1")
TRIGGER_FUNCTIONS = "SELECT count(*) FROM pg_proc WHERE prorettype = 'trigger'::regtype AND pronamespace = 'public'::regnamespace"
# What the application role may do to the four records their recorders write.
RECORDS = ("SELECT count(*) FROM unnest(ARRAY['agencyevent', 'appuserevent', 'relyingpartyevent', "
           "'enrollmentstatusevent']) t, unnest(ARRAY['INSERT', 'UPDATE', 'DELETE']) priv "
           "WHERE has_table_privilege('polaris_app', t, priv)")
# Who but the owner may execute a trigger function: one row for each role and function.
EXECUTABLE = ("SELECT count(*) FROM pg_proc p, (VALUES ('polaris_app'), ('polaris_console_reader'), ('public')) r(role) "
              "WHERE p.prorettype = 'trigger'::regtype AND p.pronamespace = 'public'::regnamespace "
              "AND has_function_privilege(r.role, p.oid, 'EXECUTE')")
CREATORS = ("SELECT r.role FROM (VALUES ('polaris_app'), ('polaris_console_reader'), ('public')) r(role) "
            "WHERE has_schema_privilege(r.role, 'public', 'CREATE') ORDER BY 1")
RULES_MIGRATION = "2026-12-23-020-rules-rest-on-the-schemas-own-objects"
# The columns the application role may write on an authority it creates.
AGENCY_INSERTS = ("SELECT a.attname FROM pg_attribute a WHERE a.attrelid = 'public.agency'::regclass AND a.attnum > 0 AND NOT "
                  "a.attisdropped AND has_column_privilege('polaris_app', a.attrelid, a.attnum, 'INSERT') ORDER BY 1")
AGENCY_MIGRATION = "2026-12-24-010-authority-created-without-a-key"
LOGIN_MIGRATION = "2026-12-24-015-login-step-up-by-the-holders-key"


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


class OneSyncChangesNothing(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.env = _env()
        if _run(["psql", "-X", "-At", "-d", "postgres", "-c", "SELECT 1"], cls.env).returncode != 0:
            if os.environ.get("CI"):
                raise RuntimeError("CI runs this suite against PostgreSQL, and none is reachable")
            raise unittest.SkipTest("no PostgreSQL reachable as POLARIS_DB_USER at POLARIS_DB_HOST")
        cls.dbs = []
        cls.tmp = tempfile.mkdtemp(prefix="polaris-syncparity-")
        cls.addClassCleanup(cls._drop)
        cls.db = cls._migrated("main")
        fresh = _run(["psql", "-X", "-At", "-v", "ON_ERROR_STOP=1", "-d", cls.db, "-c", PATHLESS], cls.env)
        assert fresh.returncode == 0, fresh.stderr
        cls.fresh_pathless = fresh.stdout.split()
        cls.path_db = cls._copied("path")
        cls.path_control_db = cls._copied("pathcontrol")
        cls.view_db = cls._migrated("view")
        cls.grant_db = cls._migrated("grant")

    @classmethod
    def _migrated(cls, suffix):
        """A database built as production builds it: the canonical files, then every migration."""
        db = "polaris_syncparity_%d_%s" % (os.getpid(), suffix)
        _run(["dropdb", "--if-exists", "--force", db], cls.env)
        r = _run(["createdb", "-T", "template0", db], cls.env)
        assert r.returncode == 0, r.stderr
        cls.dbs.append(db)
        load = _run(["psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-d", db, "-f", "00_load_all.sql"],
                    cls.env, cwd=ROOT / "polaris_sql")
        assert load.returncode == 0, load.stderr[-1500:]
        up = _run(["bash", str(SCRIPTS / "polaris-migrate.sh"), "--up"], dict(cls.env, POLARIS_DB_NAME=db))
        assert up.returncode == 0, (up.stdout + up.stderr)[-1500:]
        return db

    @classmethod
    def _copied(cls, suffix):
        """A copy of the first database, before any test touches it. CREATE DATABASE copies no database
        setting, so one sync puts them back."""
        db = "polaris_syncparity_%d_%s" % (os.getpid(), suffix)
        _run(["dropdb", "--if-exists", "--force", db], cls.env)
        r = _run(["createdb", "-T", cls.db, db], cls.env)
        assert r.returncode == 0, r.stderr
        cls.dbs.append(db)
        sync = _run(["bash", str(SCRIPTS / "polaris-migrate.sh"), "--sync-objects"], dict(cls.env, POLARIS_DB_NAME=db))
        assert sync.returncode == 0, (sync.stdout + sync.stderr)[-1500:]
        return db

    @classmethod
    def _drop(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)
        failed = [db for db in cls.dbs if _run(["dropdb", "--if-exists", "--force", db], cls.env).returncode != 0]
        assert not failed, "test databases left behind: %s" % failed

    def facts(self, db=None):
        r = _run(["psql", "-X", "-At", "-v", "ON_ERROR_STOP=1", "-d", db or self.db, "-c", FACTS], self.env)
        self.assertEqual(r.returncode, 0, r.stderr)
        facts = set(r.stdout.splitlines())
        for kind in ("view", "trigger", "routine", "table", "column", "sequence", "execute", "schema", "default", "dbsetting"):
            self.assertTrue(any(f.startswith(kind + " ") for f in facts), "no %s facts were read" % kind)
        self.assertTrue(any(f.startswith("table polaris_app ") for f in facts), "polaris_app holds no table privilege")
        return facts

    def test_a_deploys_sync_changes_nothing_a_migrated_database_holds(self):
        before = self.facts()
        sync = _run(["bash", str(SCRIPTS / "polaris-migrate.sh"), "--sync-objects"],
                    dict(self.env, POLARIS_DB_NAME=self.db))
        self.assertEqual(sync.returncode, 0, (sync.stdout + sync.stderr)[-1500:])
        after = self.facts()
        lost, gained = sorted(before - after), sorted(after - before)
        self.assertFalse(lost or gained, "one --sync-objects changed %d facts of a migrated database:\n%s"
                         % (len(lost) + len(gained), "\n".join(["- " + f for f in lost[:10]] + ["+ " + f for f in gained[:10]])))
        self.assertNotIn("table polaris_app enrollmentcode DELETE", after,
                         "polaris_app may delete enrollment codes after a deploy (revoked by migration 2026-09-11-017)")

    def sync_from_a_copy(self, db, rel, old, new):
        """One sync of DB from a copy of the tree whose REL has OLD replaced by NEW: the facts it changed."""
        tree = pathlib.Path(tempfile.mkdtemp(dir=self.tmp))
        shutil.copytree(ROOT / "polaris_sql", tree / "polaris_sql")
        (tree / "scripts").mkdir()
        for f in ("polaris-migrate.sh", "polaris-env.sh"):
            shutil.copy2(SCRIPTS / f, tree / "scripts" / f)
        path = tree / rel
        text = path.read_text()
        self.assertEqual(text.count(old), 1, "the control's anchor drifted: %r" % old)
        path.write_text(text.replace(old, new))
        before = self.facts(db)
        sync = _run(["bash", str(tree / "scripts" / "polaris-migrate.sh"), "--sync-objects"],
                    dict(self.env, POLARIS_DB_NAME=db))
        self.assertEqual(sync.returncode, 0, (sync.stdout + sync.stderr)[-1500:])
        after = self.facts(db)
        return sorted("- " + f for f in before - after) + sorted("+ " + f for f in after - before)

    def test_the_comparison_sees_a_view_that_lost_security_invoker(self):
        """CREATE OR REPLACE VIEW replaces a view's options: one that lost security_invoker would bypass
        row-level security after every deploy, and must be seen."""
        changed = self.sync_from_a_copy(self.view_db, "polaris_sql/03_view.sql",
                                        "CREATE OR REPLACE VIEW ActiveTokens WITH (security_invoker = true) AS",
                                        "CREATE OR REPLACE VIEW ActiveTokens AS")
        self.assertTrue(changed and all(f[2:].startswith("view activetokens ") for f in changed),
                        "the view's lost security_invoker went unseen, or something else changed: %s" % changed[:6])

    def test_without_its_revoke_a_deploy_grants_enrollment_code_delete(self):
        """09_grants.sql as it was before 2026-10-10: the comparison names what every deploy then granted."""
        changed = self.sync_from_a_copy(self.grant_db, "polaris_sql/09_grants.sql",
                                        "REVOKE DELETE ON EnrollmentCode FROM polaris_app;\n", "")
        self.assertEqual(changed, ["+ table polaris_app enrollmentcode DELETE"])

    def psql(self, db, sql):
        r = _run(["psql", "-X", "-At", "-v", "ON_ERROR_STOP=1", "-d", db, "-c", sql], self.env)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout.split()

    def migrate(self, db, *args):
        r = _run(["bash", str(SCRIPTS / "polaris-migrate.sh"), *args], dict(self.env, POLARIS_DB_NAME=db))
        self.assertEqual(r.returncode, 0, (r.stdout + r.stderr)[-1500:])

    def test_the_rules_rest_on_the_schemas_own_objects_fresh_upgraded_and_after_a_deploy(self):
        """A database made from the files, and one that is upgraded: the .down.sql leaves the state the
        migration starts from, and PUBLIC is given CREATE on the schema, as a server initialized before
        PostgreSQL 15 has it. The migration settles each part, a deploy's --sync-objects keeps it, and the
        upgraded database then holds exactly what the fresh one does."""
        db = self.path_db
        self.assertGreaterEqual(int(self.psql(db, TRIGGER_FUNCTIONS)[0]), 44)
        self.assertEqual(self.fresh_pathless, [], "fresh")
        self.assertEqual(self.psql(db, PATHLESS), [], "fresh, then a deploy")
        self.assertEqual(self.psql(db, EXECUTABLE), ["0"], "fresh, then a deploy")
        self.assertEqual(self.psql(db, CREATORS), [], "fresh, then a deploy")
        fresh = self.facts(db)
        ups = sorted(p.name[:-len(".up.sql")] for p in (ROOT / "polaris_sql" / "migrations").glob("*.up.sql"))
        self.migrate(db, "--down", str(len(ups) - ups.index(RULES_MIGRATION)))
        self.psql(db, "GRANT CREATE ON SCHEMA public TO PUBLIC")
        self.assertEqual(self.psql(db, PATHLESS), PATHLESS_REVERTED, "fixture: the state the migration starts from")
        self.assertEqual(self.psql(db, RECORDS), ["10"], "fixture: the state the migration starts from")
        # polaris_app on all forty-four, PUBLIC (and so the console's reader) on the twenty-nine that ran
        # as their caller.
        self.assertEqual(self.psql(db, EXECUTABLE), ["102"], "fixture: the state the migration starts from")
        self.assertEqual(self.psql(db, CREATORS), ["polaris_app", "polaris_console_reader", "public"], "fixture")
        self.migrate(db, "--up")
        for when in ("upgraded", "upgraded, then a deploy"):
            self.assertEqual(self.psql(db, PATHLESS), [], when)
            self.assertEqual(self.psql(db, RECORDS), ["0"], when + ": the role holds a privilege on a record")
            self.assertEqual(self.psql(db, EXECUTABLE), ["0"], when + ": a role may execute a trigger function")
            self.assertEqual(self.psql(db, CREATORS), [], when + ": a role may create in the schema")
            self.migrate(db, "--sync-objects")
        self.assertEqual(sorted(fresh ^ self.facts(db)), [], "the fresh and the upgraded database differ")

    def test_an_authority_is_created_without_a_key_fresh_upgraded_and_after_two_deploys(self):
        """The columns of Agency the application role inserts: the four the product writes, in a database made from
        the files, in one that is upgraded, down and up again, and after a deploy, twice. An authority whose key the
        register does not hold keeps it, and the upgrade names it by its number, one whose insert is under way when
        the migration begins included."""
        db = self.grant_db
        four = ["agency_type", "authorization_level", "jurisdiction", "name"]
        self.assertEqual(self.psql(db, AGENCY_INSERTS), four, "fresh")
        fresh = self.facts(db)
        ups = sorted(p.name[:-len(".up.sql")] for p in (ROOT / "polaris_sql" / "migrations").glob("*.up.sql"))
        self.migrate(db, "--down", str(len(ups) - ups.index(AGENCY_MIGRATION)))
        self.assertEqual(self.psql(db, AGENCY_INSERTS), sorted(four + ["agency_id", "signing_public_key_hex"]),
                         "fixture: the state the migration starts from")
        self.psql(db, "INSERT INTO AuthorityKeyEvent (agency_id, public_key_hex, event) VALUES (1, repeat('a1', 32), 'registered'), "
                      "(2, repeat('b2', 32), 'registered'); UPDATE Agency SET signing_public_key_hex = CASE agency_id "
                      "WHEN 1 THEN repeat('A1', 32) WHEN 2 THEN repeat('a1', 32) WHEN 3 THEN repeat('c3', 32) ELSE '' END "
                      "WHERE agency_id <= 4")
        named = re.compile(r"no registration of the current signing key of agency ([\d, ]+);")
        # The runner waits for the transactions open when it begins; this insert begins after that, so the file runs alone.
        insert = subprocess.Popen(["psql", "-X", "-qAt", "-v", "ON_ERROR_STOP=1", "-d", db, "-c",
                                   "SET LOCAL ROLE polaris_app; SET LOCAL polaris.justification = 'a notional authority, for this test'; "
                                   "INSERT INTO Agency (name, agency_type, jurisdiction, authorization_level, signing_public_key_hex) "
                                   "VALUES ('Notional', 'STATE', 'US-PA', 2, repeat('d4', 32)); SELECT pg_sleep(6)"],
                                  env=self.env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        writing = ("SELECT count(*) FROM pg_locks WHERE relation = 'public.agency'::regclass AND mode = 'RowExclusiveLock' AND granted "
                   "AND EXISTS (SELECT 1 FROM pg_stat_activity a WHERE a.pid = pg_locks.pid AND a.wait_event = 'PgSleep')")
        while self.psql(db, writing) == ["0"]:
            self.assertIsNone(insert.poll(), "fixture: the insert ended before the migration began")
        alone = _run(["psql", "-X", "-q", "-1", "-v", "ON_ERROR_STOP=1", "-d", db, "-f",
                      str(ROOT / "polaris_sql" / "migrations" / (AGENCY_MIGRATION + ".up.sql"))], self.env)
        self.assertEqual((insert.wait(60), insert.stderr.read()), (0, ""), "fixture")
        insert.stderr.close()
        made = self.psql(db, "SELECT max(agency_id) FROM Agency")[0]
        # 1 holds its registered key in capitals and 4 an empty one; 2 holds 1's key, and 3 one nobody registered.
        self.assertEqual((alone.returncode, named.findall(alone.stderr)), (0, ["2, 3, " + made]), alone.stderr)
        keys = "SELECT agency_id || ':' || coalesce(signing_public_key_hex, '-') FROM Agency ORDER BY agency_id"
        held = self.psql(db, keys)
        up = _run(["bash", str(SCRIPTS / "polaris-migrate.sh"), "--up"], dict(self.env, POLARIS_DB_NAME=db))
        self.assertEqual((up.returncode, named.findall(up.stderr)), (0, ["2, 3, " + made]), (up.stdout + up.stderr)[-1500:])
        self.assertEqual(self.psql(db, keys), held, "the migration changed a row")
        for when in ("upgraded", "upgraded, then a deploy", "upgraded, then two deploys"):
            self.assertEqual(self.psql(db, AGENCY_INSERTS), four, when)
            self.assertEqual(sorted(fresh ^ self.facts(db)), [], when)
            self.migrate(db, "--sync-objects")
        # The control: a deploy from files without the line hands the role the whole table again, and is seen.
        changed = self.sync_from_a_copy(db, "polaris_sql/09_grants.sql", "REVOKE INSERT ON Agency FROM polaris_app;\n", "")
        self.assertEqual(changed, ["+ column polaris_app agency.agency_id INSERT",
                                   "+ column polaris_app agency.signing_public_key_hex INSERT", "+ table polaris_app agency INSERT"])
        self.migrate(db, "--sync-objects")
        self.assertEqual(sorted(fresh ^ self.facts(db)), [], "the next deploy narrows it again")

    def test_a_deploy_changes_the_roles_rights_in_one_transaction(self):
        """09_grants.sql grants on all tables before it takes back what the application role may not have. A copy of
        the file stops right after that grant, and one before the first REVOKE of the two writes below, until this
        test lets it go on; meanwhile the role tries to write an operator account and a key event, and is refused
        both. The control is the first copy without its BEGIN. A caller's own transaction would end at the file's
        COMMIT, so the file does not begin inside one."""
        db, grants, lock = self.grant_db, ROOT / "polaris_sql" / "09_grants.sql", 20261224
        lent = "GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO polaris_app;\n"
        taken = "REVOKE INSERT, UPDATE, DELETE ON AppUser FROM polaris_app;\n"
        text = grants.read_text()
        self.assertEqual((text.count(lent), text.count("\nBEGIN;\n"), text.count(taken)), (1, 1, 1), "the test's anchors drifted")
        self.assertNotRegex(text[text.index(lent):text.index(taken)], r"REVOKE[^;]*INSERT[^;]*AuthorityKeyEvent", "the anchors drifted")
        stop = "SELECT pg_advisory_lock(%d);\nSELECT pg_advisory_unlock(%d);\n" % (lock, lock)
        stops = text.replace(lent, lent + stop)
        writes = ("UPDATE AppUser SET role = role WHERE user_id = (SELECT min(user_id) FROM AppUser)",
                  "INSERT INTO AuthorityKeyEvent (agency_id, public_key_hex, event) VALUES (1, repeat('e5', 32), 'registered')")

        def answers():
            """What PostgreSQL answers the role, each write in a transaction that is rolled back."""
            said = []
            for write in writes:
                r = _run(["psql", "-X", "-At", "-v", "ON_ERROR_STOP=1", "-d", db, "-c", "SET SESSION AUTHORIZATION polaris_app",
                          "-c", "BEGIN", "-c", write, "-c", "ROLLBACK"], self.env, timeout=60)
                said.append(r.stdout.splitlines()[2] if r.returncode == 0 else r.stderr.strip())
            return said
        refused = ["ERROR:  permission denied for table appuser", "ERROR:  permission denied for table authoritykeyevent"]
        before = self.facts(db)
        for name, script, answered in (("after the grant", stops, refused),
                                       ("before the first REVOKE", text.replace(taken, stop + taken), refused),
                                       ("the control, without its BEGIN", stops.replace("\nBEGIN;\n", "\n"), ["UPDATE 1", "INSERT 0 1"])):
            with self.subTest(name):
                path = pathlib.Path(self.tmp) / "stops.sql"
                path.write_text(script)
                self.assertEqual(answers(), refused, "fixture: before the deploy")
                holder = subprocess.Popen(["psql", "-X", "-qAt", "-v", "ON_ERROR_STOP=1", "-d", db], env=self.env, text=True,
                                          stdin=subprocess.PIPE, stdout=subprocess.PIPE)
                assert holder.stdin and holder.stdout
                deploy = None
                try:
                    holder.stdin.write("SELECT pg_advisory_lock(%d);\n\\echo held\n" % lock)
                    holder.stdin.flush()
                    self.assertEqual([holder.stdout.readline(), holder.stdout.readline()], ["\n", "held\n"], "fixture")
                    deploy = subprocess.Popen(["psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-d", db, "-f", str(path)],
                                              env=self.env, text=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
                    stopped = ("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND objid = %d AND NOT granted AND "
                               "database = (SELECT oid FROM pg_database WHERE datname = current_database())" % lock)
                    while self.psql(db, stopped) == ["0"]:
                        self.assertIsNone(deploy.poll(), "fixture: the file did not stop")
                    meanwhile = answers()
                    holder.stdin.close()
                    _, said = deploy.communicate(timeout=300)
                    self.assertEqual((deploy.returncode, meanwhile), (0, answered), said)
                finally:
                    for p in (deploy, holder):
                        if p and p.poll() is None:
                            p.kill()
                            p.wait(timeout=60)
                    for pipe in (holder.stdin, holder.stdout, deploy and deploy.stderr):
                        if pipe:
                            pipe.close()
                self.assertEqual(answers(), refused, "after the deploy")
                self.assertEqual(sorted(before ^ self.facts(db)), [], "the deploy left other rights than it found")
        inside = _run(["psql", "-X", "-q", "-1", "-v", "ON_ERROR_STOP=1", "-d", db, "-f", str(grants)], self.env)
        self.assertNotEqual(inside.returncode, 0, "the file ran in its caller's transaction")
        self.assertIn("run it outside a transaction block", inside.stderr)
        self.assertEqual(sorted(before ^ self.facts(db)), [])

    def test_a_trigger_function_made_later_is_the_owners_after_the_next_deploy(self):
        """The default privileges and PostgreSQL hand a new function to polaris_app and to PUBLIC; the next
        deploy takes a trigger function back from both, and leaves another function with polaris_app. So
        with CREATE on the schema, however it came back."""
        db = self.path_control_db
        self.psql(db, "CREATE FUNCTION a_later_rule() RETURNS trigger LANGUAGE plpgsql SET search_path = public, pg_temp "
                      "AS 'BEGIN RETURN NEW; END'; CREATE FUNCTION a_later_function() RETURNS integer LANGUAGE sql "
                      "AS 'SELECT 1'; GRANT CREATE ON SCHEMA public TO PUBLIC, polaris_app")
        try:
            self.assertEqual(self.psql(db, EXECUTABLE), ["3"], "fixture: the new function is not handed out")
            self.assertEqual(self.psql(db, CREATORS), ["polaris_app", "polaris_console_reader", "public"], "fixture")
            self.migrate(db, "--sync-objects")
            self.assertEqual(self.psql(db, EXECUTABLE), ["0"])
            self.assertEqual(self.psql(db, CREATORS), [])
            self.assertEqual(self.psql(db, "SELECT has_function_privilege('polaris_app', 'a_later_function()', 'EXECUTE')"),
                             ["t"], "a function that is no trigger function stays the application's to call")
        finally:
            self.psql(db, "DROP FUNCTION a_later_rule(), a_later_function()")

    def test_a_deploy_makes_every_rule_again(self):
        """Every trigger function and every trigger stands in a file --sync-objects runs: with all of them gone,
        one deploy leaves the database as it was."""
        db = self.view_db
        self.migrate(db, "--sync-objects")
        before = self.facts(db)
        self.psql(db, "DO $$ DECLARE f regprocedure; BEGIN FOR f IN SELECT oid FROM pg_proc WHERE prorettype = 'trigger'::regtype "
                      "AND pronamespace = 'public'::regnamespace LOOP EXECUTE format('DROP FUNCTION %s CASCADE', f); END LOOP; END $$")
        self.assertEqual(self.psql(db, TRIGGER_FUNCTIONS), ["0"], "fixture")
        self.migrate(db, "--sync-objects")
        after = self.facts(db)
        self.assertEqual(sorted(before - after)[:6] + sorted(after - before)[:6], [])

    def test_a_deploy_writes_the_first_line_an_authority_lacks_and_says_so(self):
        """The backfill in 06_triggers.sql, on a running database: the guard on AgencyEvent refuses every hand,
        the owner's too, so the backfill sets it aside for its own statement and puts it back."""
        db = self.view_db
        gone = self.psql(db, "SELECT string_agg(agency_id::text, ',') FROM (SELECT agency_id FROM Agency ORDER BY 1 LIMIT 2) a")[0]
        self.psql(db, "BEGIN; ALTER TABLE AgencyEvent DISABLE TRIGGER USER; DELETE FROM AgencyEvent WHERE agency_id IN (%s); "
                      "ALTER TABLE AgencyEvent ENABLE TRIGGER USER; COMMIT" % gone)
        lines = "SELECT agency_id || ':' || event_type || ':' || actor FROM AgencyEvent WHERE agency_id IN (%s) ORDER BY 1" % gone
        guards = "SELECT string_agg(tgenabled::text, '') FROM pg_trigger WHERE tgrelid = 'agencyevent'::regclass AND NOT tgisinternal"
        self.assertEqual(self.psql(db, lines), [], "fixture")
        r = _run(["bash", str(SCRIPTS / "polaris-migrate.sh"), "--sync-objects"], dict(self.env, POLARIS_DB_NAME=db))
        self.assertEqual(r.returncode, 0, (r.stdout + r.stderr)[-1500:])
        self.assertEqual(self.psql(db, lines), ["%s:CREATED:backfill" % a for a in sorted(gone.split(","))])
        said = re.findall(r"AgencyEvent held no first line for agency ([\d, ]+);", r.stderr)
        self.assertEqual([s.replace(" ", "") for s in said], [gone], r.stderr[-800:])
        self.assertRegex(self.psql(db, guards)[0], r"\AO+\Z", "a rule of the table was left off")
        refused = _run(["psql", "-X", "-v", "ON_ERROR_STOP=1", "-d", db, "-c",
                        "INSERT INTO AgencyEvent (agency_id, event_type, actor) SELECT agency_id, 'CREATED', 'x' FROM Agency LIMIT 1"], self.env)
        self.assertNotEqual(refused.returncode, 0, "the guard no longer refuses a line written by hand")
        r = _run(["bash", str(SCRIPTS / "polaris-migrate.sh"), "--sync-objects"], dict(self.env, POLARIS_DB_NAME=db))
        self.assertEqual((r.returncode, "held no first line" in r.stderr), (0, False), "the next deploy writes none")

    def test_a_deploy_from_a_file_without_the_line_is_seen(self):
        """CREATE OR REPLACE keeps no setting its text does not name, so a sync from a file whose
        function lost the line leaves that function, and no other, without its path."""
        head = "CREATE OR REPLACE FUNCTION enforce_token_binding_owner_only()\nRETURNS TRIGGER\nLANGUAGE plpgsql\n"
        changed = self.sync_from_a_copy(self.path_control_db, "polaris_sql/06_triggers.sql",
                                        head + "SET search_path = public, pg_temp\n", head)
        self.assertEqual({f.split()[2] for f in changed}, {"enforce_token_binding_owner_only()"}, changed[:6])
        self.assertEqual(self.psql(self.path_control_db, PATHLESS), ["enforce_token_binding_owner_only"])


class TheOwnerIsNoSuperuser(unittest.TestCase):
    """A database made the way scripts/polaris-db-init.sh makes one: its owner loads it, migrates it and syncs
    it, and is no superuser. Where a partition or a trigger function has another owner, or the schema belongs
    to another role that lets PUBLIC create in it, that role cannot settle it. The migration and the sync then
    stop and name the statement a superuser runs; after that statement, both pass."""

    OWNER = "polaris_syncparity_owner_%d" % os.getpid()
    SETTINGS = "polaris.min_epoch_anonymity_set, polaris.default_max_revoke_percent, polaris.default_window_days"
    REMEDY = re.compile(r"HINT:  As a superuser, in this database: (.*;) Then run this again\.")
    # The partitions that belong to another role than their table does. The operator's runbook gives this query.
    OTHER_OWNERS = """
SELECT c.oid::regclass AS partition, c.relowner::regrole AS owner, p.relowner::regrole AS table_owner
  FROM pg_inherits i
  JOIN pg_class c ON c.oid = i.inhrelid
  JOIN pg_class p ON p.oid = i.inhparent
 WHERE p.relkind = 'p' AND p.relnamespace = 'public'::regnamespace AND c.relowner <> p.relowner;
"""

    @classmethod
    def setUpClass(cls):
        cls.env = _env()
        if _run(["psql", "-X", "-At", "-d", "postgres", "-c", "SELECT 1"], cls.env).returncode != 0:
            if os.environ.get("CI"):
                raise RuntimeError("CI runs this suite against PostgreSQL, and none is reachable")
            raise unittest.SkipTest("no PostgreSQL reachable as POLARIS_DB_USER at POLARIS_DB_HOST")
        cls.dbs = []
        password = secrets.token_hex(16)
        cls.owner_env = dict(cls.env, PGUSER=cls.OWNER, PGPASSWORD=password, POLARIS_DB_USER=cls.OWNER,
                             POLARIS_DB_PASSWORD=password)
        cls.admin("postgres", "DO $$ BEGIN "
                  "IF to_regrole('polaris_app') IS NULL THEN CREATE ROLE polaris_app LOGIN PASSWORD 'polaris_dev_password'; END IF; "
                  "IF to_regrole('polaris_console_reader') IS NULL THEN CREATE ROLE polaris_console_reader NOLOGIN NOINHERIT; END IF; "
                  "IF to_regrole('polaris_registrar') IS NULL THEN CREATE ROLE polaris_registrar NOLOGIN NOINHERIT; END IF; "
                  "END $$",
                  "CREATE ROLE %s LOGIN NOSUPERUSER PASSWORD '%s'" % (cls.OWNER, password))
        cls.addClassCleanup(cls._drop)
        cls.admin("postgres", "GRANT polaris_console_reader TO %s WITH INHERIT TRUE, SET TRUE" % cls.OWNER,
                  "GRANT SET ON PARAMETER %s TO %s" % (cls.SETTINGS, cls.OWNER))
        cls.base = cls._db("base")
        load = _run(["psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-d", cls.base, "-f", "00_load_all.sql"],
                    cls.owner_env, cwd=ROOT / "polaris_sql")
        assert load.returncode == 0, load.stderr[-1500:]
        up = cls.migrate(cls.base, "--up")
        assert up.returncode == 0, (up.stdout + up.stderr)[-1500:]

    @classmethod
    def _db(cls, suffix, template="template0"):
        db = "polaris_syncparity_%d_owner_%s" % (os.getpid(), suffix)
        _run(["dropdb", "--if-exists", "--force", db], cls.env)
        r = _run(["createdb", "-T", template, "-O", cls.OWNER, db], cls.env)
        assert r.returncode == 0, r.stderr
        cls.dbs.append(db)
        return db

    @classmethod
    def _drop(cls):
        failed = [db for db in cls.dbs if _run(["dropdb", "--if-exists", "--force", db], cls.env).returncode != 0]
        r = _run(["psql", "-X", "-At", "-v", "ON_ERROR_STOP=1", "-d", "postgres",
                  "-c", "REVOKE SET ON PARAMETER %s FROM %s" % (cls.SETTINGS, cls.OWNER),
                  "-c", "DROP ROLE %s" % cls.OWNER], cls.env)
        assert not failed and r.returncode == 0, "left behind: %s %s" % (failed, r.stderr)

    @classmethod
    def query(cls, env, db, *statements):
        r = _run(["psql", "-X", "-qAt", "-v", "ON_ERROR_STOP=1", "-d", db]
                 + [a for s in statements for a in ("-c", s)], env)
        assert r.returncode == 0, r.stderr
        return r.stdout.splitlines()

    @classmethod
    def admin(cls, db, *statements):
        return cls.query(cls.env, db, *statements)

    @classmethod
    def migrate(cls, db, *args, env=None):
        return _run(["bash", str(SCRIPTS / "polaris-migrate.sh"), *args], dict(env or cls.owner_env, POLARIS_DB_NAME=db))

    def passes(self, db, *args, env=None):
        r = self.migrate(db, *args, env=env)
        self.assertEqual(r.returncode, 0, (r.stdout + r.stderr)[-1500:])

    def stops(self, db, *args, env=None):
        """The run fails and says why; the statement its HINT gives a superuser is returned."""
        r = self.migrate(db, *args, env=env)
        said = r.stdout + r.stderr
        self.assertNotEqual(r.returncode, 0, "reported success: " + said[-600:])
        remedy = self.REMEDY.search(said)
        self.assertIsNotNone(remedy, "no statement to run was named: " + said[-1500:])
        return said, remedy.group(1)

    def reverted(self, suffix):
        """A copy of the database in the state 2026-12-23-020 starts from."""
        db = self._db(suffix, self.base)
        ups = sorted(p.name[:-len(".up.sql")] for p in (ROOT / "polaris_sql" / "migrations").glob("*.up.sql"))
        self.passes(db, "--down", str(len(ups) - ups.index(RULES_MIGRATION)))
        self.assertEqual(self.admin(db, PATHLESS), PATHLESS_REVERTED, "fixture")
        return db

    def add_a_person(self, db):
        return _run(["psql", "-X", "-At", "-v", "ON_ERROR_STOP=1", "-d", db, "-c", "SET SESSION AUTHORIZATION polaris_app",
                     "-c", "INSERT INTO Individual (legal_name, date_of_birth, jurisdiction) "
                           "VALUES ('A Person', '1990-01-01', 'US')"], self.env)

    def other_owners(self, db):
        return sorted(ln.split("|")[0] for ln in self.query(self.owner_env, db, self.OTHER_OWNERS))

    def test_an_upgrade_names_a_partition_and_a_trigger_function_of_another_owner(self):
        """The partition manager, run by a superuser, makes partitions that belong to that superuser. A rule
        asks for the owner of the partition the row lands in, so the upgrade stops before it changes one."""
        db = self.reverted("parts")
        month = self.admin(db, "SELECT to_char(now(), 'YYYY_MM')")[0]
        children = "SELECT inhrelid::regclass::text FROM pg_inherits JOIN pg_class c ON c.oid = inhrelid AND c.relkind = 'r'"
        self.admin(db, "DROP TABLE enrollmentstatusevent_" + month)
        before = set(self.admin(db, children))
        self.admin(db, "CALL uc_ensure_event_partitions(4)")
        made = sorted(set(self.admin(db, children)) - before)
        self.assertEqual(len(made), 5, "fixture: this month's enrollment partition, and one more month of the four tables")
        self.admin(db, "ALTER FUNCTION reject_checkpoint_modification() OWNER TO polaris_console_reader")
        said, remedy = self.stops(db, "--up")
        for name in made + ["reject_checkpoint_modification()"]:
            self.assertIn(name, said)
        self.assertEqual(remedy.count("OWNER TO " + self.OWNER + ";"), 5, remedy)
        self.assertIn("ARRAY['public.reject_checkpoint_modification()']::regprocedure[]", remedy)
        self.assertEqual(self.admin(db, PATHLESS), PATHLESS_REVERTED, "the upgrade that stopped changed a rule")
        self.assertEqual(self.add_a_person(db).returncode, 0, "the upgrade that stopped left the writes as they were")
        self.assertEqual(self.other_owners(db), made)
        self.admin(db, remedy)
        self.passes(db, "--up")
        self.assertEqual(self.other_owners(db), [])
        self.assertEqual(self.add_a_person(db).returncode, 0)
        # What it stops before: the month's partition with another owner takes no person's first status.
        self.admin(db, "ALTER TABLE enrollmentstatusevent_%s OWNER TO polaris_console_reader" % month)
        self.assertIn("EnrollmentStatusEvent is written only by the trigger", self.add_a_person(db).stderr)
        self.assertEqual(self.other_owners(db), ["enrollmentstatusevent_" + month])
        _, remedy = self.stops(db, "--sync-objects")
        self.assertEqual(remedy, "ALTER TABLE public.enrollmentstatusevent_%s OWNER TO %s;" % (month, self.OWNER))
        self.admin(db, remedy)
        self.passes(db, "--sync-objects")
        self.assertEqual(self.add_a_person(db).returncode, 0)

    def readers(self, db):
        """What the console's reader may do in the schema, and whose function console_read is."""
        return {f for f in self.admin(db, FACTS) if f.split()[1] == "polaris_console_reader" or f.startswith("routine console_read(")}

    def test_a_stop_after_any_of_the_console_readers_steps_leaves_its_rights_as_they_were(self):
        """09_grants.sql lends the console's reader CREATE on the schema, gives it console_read, takes CREATE back and
        lets it read its tables. In a database where it holds none of that, the file ends in an error after each of
        these statements: the reader then holds what it held before, and the whole file, run next, gives it the rest."""
        db, text = self._db("reader", self.base), (ROOT / "polaris_sql" / "09_grants.sql").read_text()
        lent = "GRANT CREATE ON SCHEMA public TO polaris_console_reader;"
        steps = re.findall(r"^(?:GRANT|ALTER|REVOKE)\b[^;]*;$", text[text.index(lent):], re.M)
        self.assertEqual([steps[0], steps[2], len(steps) >= 7, {text.count(s) for s in steps}],
                         [lent, "REVOKE CREATE ON SCHEMA public FROM polaris_console_reader;", True, {1}], "the test's anchors drifted")
        self.passes(db, "--sync-objects")
        whole = self.readers(db)
        read = "console_read(TEXT, INTEGER, BOOLEAN)"
        without = ("ALTER FUNCTION %s OWNER TO %s" % (read, self.OWNER), "GRANT EXECUTE ON FUNCTION %s TO PUBLIC" % read,
                   "REVOKE ALL ON SCHEMA public FROM polaris_console_reader",
                   "REVOKE ALL ON ALL TABLES IN SCHEMA public FROM polaris_console_reader")
        self.admin(db, *without)
        before = self.readers(db)
        self.assertEqual([f for f in before if f.startswith("table ") or f.endswith(" CREATE")], [], "fixture")
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "stopped.sql"
            for step in steps:
                with self.subTest(step):
                    self.admin(db, *without)
                    path.write_text(text.replace(step, step + "\nSELECT 1 / 0;"))
                    r = self.run_file(db, path, env=self.owner_env)
                    self.assertEqual((r.returncode, "division by zero" in r.stderr), (3, True), "fixture: " + r.stderr[-600:])
                    self.assertEqual(sorted(before ^ self.readers(db)), [], "the file that stopped left other rights than it found")
        self.passes(db, "--sync-objects")
        self.assertEqual(sorted(whole ^ self.readers(db)), [])

    # What another role can make in a schema it may create in, one of each kind PostgreSQL gives an owner:
    # how the look names it, and the statement that makes it. %(note)s records a call by anyone but the
    # application role. A character other than a letter, a digit, a blank or one of `_ . , ( ) [ ]` is shown as `?`.
    LEFT = {
        "table public.left_table": "CREATE TABLE public.left_table (x int, s serial, g int GENERATED ALWAYS AS IDENTITY, "
                                   "PRIMARY KEY (s))",
        "table public.?left ??name?": 'CREATE TABLE public."left ""name" (x int)',
        "table public.?left ?[1m?": 'CREATE TABLE public."left \x1b[1m" (x int)',
        "table public.?left ?(name)?": 'CREATE TABLE public."left $(name)" (x int)',
        "table public.?left? name? ??": 'CREATE TABLE public."left; name| `" (x int)',
        "view public.left_view": "CREATE VIEW public.left_view AS SELECT 1 AS x",
        "materialized view public.left_rows": "CREATE MATERIALIZED VIEW public.left_rows AS SELECT 1 AS x",
        "routine public.same(character varying,character varying)":
            "CREATE FUNCTION public.same(varchar, varchar) RETURNS boolean LANGUAGE plpgsql AS "
            "$f$BEGIN %(note)s RETURN $1::text = $2::text; END$f$",
        "operator public.?(character varying,character varying)":
            "CREATE OPERATOR public.= (LEFTARG = varchar, RIGHTARG = varchar, FUNCTION = public.same)",
        "routine public.format(pg_catalog.text,pg_catalog.name)":
            "CREATE FUNCTION public.format(text, name) RETURNS text LANGUAGE plpgsql AS "
            "$f$BEGIN %(note)s RETURN pg_catalog.format($1, $2); END$f$",
        "routine public.format(pg_catalog.text,pg_catalog.text,pg_catalog.text,pg_catalog.name)":
            "CREATE FUNCTION public.format(text, text, text, name) RETURNS text LANGUAGE plpgsql AS "
            "$f$BEGIN %(note)s RETURN pg_catalog.format($1, $2, $3, $4); END$f$",
        "routine public.has_schema_privilege(pg_catalog.text,pg_catalog.text,pg_catalog.text)":
            "CREATE FUNCTION public.has_schema_privilege(text, text, text) RETURNS boolean LANGUAGE plpgsql AS "
            "$f$BEGIN %(note)s RETURN pg_catalog.has_schema_privilege($1::name, $2, $3); END$f$",
        "routine public.left_rule()": "CREATE FUNCTION public.left_rule() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER "
                                      "SET search_path = public, pg_temp AS $f$BEGIN %(note)s RETURN NEW; END$f$",
        "routine public.left_steps()": "CREATE PROCEDURE public.left_steps() LANGUAGE sql AS 'SELECT 1'",
        "routine public.left_sum(integer)": "CREATE AGGREGATE public.left_sum(int) (SFUNC = int4pl, STYPE = int)",
        "type public.left_word": "CREATE TYPE public.left_word AS ENUM ('a')",
        "type public.left_row": "CREATE TYPE public.left_row AS (a int)",
        "type public.left_domain": "CREATE DOMAIN public.left_domain AS int",
        "collation public.left_order": 'CREATE COLLATION public.left_order FROM "C"',
        "conversion public.left_bytes": "CREATE CONVERSION public.left_bytes FOR 'LATIN1' TO 'UTF8' FROM iso8859_1_to_utf8",
        "statistics public.left_statistics": "CREATE STATISTICS public.left_statistics ON (x + 1) FROM public.left_table",
        "text search configuration public.left_words": "CREATE TEXT SEARCH CONFIGURATION public.left_words (COPY = simple)",
        "text search dictionary public.left_list": "CREATE TEXT SEARCH DICTIONARY public.left_list (TEMPLATE = simple)",
    }
    # PostgreSQL lets a superuser alone make these two; another role may still own them.
    LEFT_BY_A_SUPERUSER = {
        "operator family public.left_family USING btree":
            "CREATE OPERATOR FAMILY public.left_family USING btree; "
            "ALTER OPERATOR FAMILY public.left_family USING btree OWNER TO polaris_app",
        "operator class public.left_class USING btree":
            "CREATE OPERATOR CLASS public.left_class FOR TYPE int4 USING btree FAMILY public.left_family AS "
            "OPERATOR 1 <, FUNCTION 1 btint4cmp(int4, int4); "
            "ALTER OPERATOR CLASS public.left_class USING btree OWNER TO polaris_app",
    }

    def leave(self, db):
        """What polaris_app makes in the schema where it may: one of each kind. Returns the names the look
        gives them, and the number of times one of the routines ran for another role than polaris_app."""
        note = "sequence public.left_calls"
        self.admin(db, "GRANT CREATE ON SCHEMA public TO PUBLIC", "SET SESSION AUTHORIZATION polaris_app",
                   "CREATE SEQUENCE public.left_calls")
        calls = self.admin(db, "SELECT 'public.left_calls'::regclass::oid")[0]
        body = ("IF current_user <> 'polaris_app' THEN PERFORM pg_catalog.nextval(%s::pg_catalog.oid::pg_catalog.regclass); END IF;"
                % calls)
        self.admin(db, "SET SESSION AUTHORIZATION polaris_app", *[sql.replace("%(note)s", body) for sql in self.LEFT.values()])
        self.admin(db, *self.LEFT_BY_A_SUPERUSER.values(), "CREATE TRIGGER left_rule BEFORE UPDATE ON public.agencyquota "
                   "FOR EACH ROW EXECUTE FUNCTION public.left_rule()")

        def ran():
            return int(self.admin(db, "SELECT pg_catalog.coalesce(pg_catalog.pg_sequence_last_value(%s::pg_catalog.oid), 0)"
                                      .replace("pg_catalog.coalesce", "coalesce") % calls)[0])
        self.assertEqual(ran(), 0, "fixture")
        self.admin(db, "SELECT 'a'::varchar = 'b'::varchar, format('%I', current_database()), format('%s%s%s', 'a', 'b', current_user), "
                       "has_schema_privilege('public', 'public', 'CREATE')")
        self.assertEqual(ran(), 4, "fixture: an ordinary query of the superuser's does not reach the four")
        return sorted([note, *self.LEFT, *self.LEFT_BY_A_SUPERUSER]), ran

    def named(self, said):
        """The objects a look that stopped names, with their owners."""
        line = re.search(r"these do not: (.*)", said)
        self.assertIsNotNone(line, said[-1500:])
        return sorted(re.findall(r"(?:^|, )(.+?) \((\w+)\)(?=, |$)", line.group(1)))

    def run_file(self, db, path, *options, env=None, **settings):
        """PATH as somebody runs it by hand. A migration takes `-1`, as the runner gives it one transaction."""
        settings = " ".join("-c %s=%s" % (k.replace("__", "."), v) for k, v in settings.items())
        return _run(["psql", "-X", "-q", *options, "-v", "ON_ERROR_STOP=1", "-d", db, "-f", str(path)],
                    dict(env or self.env, PGOPTIONS=settings))

    @contextlib.contextmanager
    def held(self, db, *statements):
        """A transaction of polaris_app that has run STATEMENTS and stays open: its process, and what commits it."""
        s = subprocess.Popen(["psql", "-X", "-qAt", "-v", "ON_ERROR_STOP=1", "-d", db], env=self.env, text=True,
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        assert s.stdin and s.stdout and s.stderr
        try:
            s.stdin.write("SET SESSION AUTHORIZATION polaris_app;\nBEGIN;\n" + "".join(q + ";\n" for q in statements)
                          + "SELECT pg_backend_pid();\n")
            s.stdin.flush()
            pid = s.stdout.readline().strip()
            self.assertRegex(pid, r"\A\d+\Z", "fixture: the transaction did not get as far as this")

            def commit():
                assert s.stdin and s.stderr
                s.stdin.write("COMMIT;\n")
                s.stdin.close()
                self.assertEqual(s.wait(timeout=60), 0, s.stderr.read())
            yield pid, commit
        finally:
            if s.poll() is None:
                s.kill()
                s.wait(timeout=60)
            for pipe in (s.stdin, s.stdout, s.stderr):
                pipe.close()

    def test_what_another_role_left_in_the_schema_stops_an_upgrade_and_a_deploy(self):
        """A server that let another role create in the schema: what the role made there is still there. The
        migration, the grants file and the migration runner each name every object before anything else runs,
        and none of the objects is called meanwhile. After the statement they name, the upgrade and the deploy
        pass, and each object stands, with its owner, in a schema nothing searches."""
        db = self.reverted("left")
        left, ran = self.leave(db)
        # A superuser's view is no way in and is left where it is; a routine that runs as its owner is compared
        # with the owner of the tables, so it is given to that role.
        self.admin(db, "CREATE VIEW public.a_superusers_view AS SELECT 1 AS x",
                   "CREATE FUNCTION public.a_superusers_routine() RETURNS integer LANGUAGE sql SECURITY DEFINER "
                   "SET search_path = public, pg_temp AS 'SELECT 1'")
        me = self.admin(db, "SELECT current_user")[0]
        expected = sorted([(name, "polaris_app") for name in left] + [("routine public.a_superusers_routine()", me)])
        sql = ROOT / "polaris_sql"
        remedies = set()
        for label, run in (("the migration", lambda: self.run_file(db, sql / "migrations" / (RULES_MIGRATION + ".up.sql"), "-1")),
                           ("the grants file", lambda: self.run_file(db, sql / "09_grants.sql")),
                           ("--up", lambda: self.migrate(db, "--up", env=self.env)),
                           ("--down", lambda: self.migrate(db, "--down", "1", env=self.env)),
                           ("--sync-objects", lambda: self.migrate(db, "--sync-objects", env=self.env))):
            with self.subTest(label):
                r = run()
                said = r.stdout + r.stderr
                self.assertNotEqual(r.returncode, 0, said[-600:])
                self.assertEqual(self.named(said), expected)
                self.assertEqual(ran(), 4, "an object another role made was called")
                self.assertEqual(self.admin(db, PATHLESS), PATHLESS_REVERTED, "the run that stopped changed a rule")
                remedies.add(self.REMEDY.search(said).group(1))
        with self.subTest("a report of the state calls none of them either"):
            self.passes(db, "--status", env=self.env)
            self.assertEqual(ran(), 4)
        self.assertEqual(len(remedies), 1, remedies)
        remedy = remedies.pop()
        self.assertRegex(remedy, r"\A[ -~]+\Z")
        for part in ("$(", "`", "; name", '"'):
            self.assertNotIn(part, remedy, "the statement carries a name with a character a shell or psql acts on")
        self.assertEqual(remedy.count(" OWNER TO %s;" % self.OWNER), 1, "a superuser's own routine goes to the owner")
        self.admin(db, remedy)
        self.assertEqual(ran(), 4, "the statement called an object another role made")
        self.passes(db, "--up", env=self.env)
        # A trigger function that is no rule of Polaris: no file writes it, so the deploy says that it stands there
        # without a text, and names the statement of the owner that drops it.
        r = self.migrate(db, "--sync-objects", env=self.env)
        self.assertNotEqual(r.returncode, 0, r.stdout[-600:])
        self.assertIn("nothing has written these trigger functions since they were given to their owner: left_rule()", r.stderr)
        drop = re.search(r"Where it leaves one, as its owner: (DO .*;) Then run this again\.", r.stderr)
        self.assertIsNotNone(drop, r.stderr[-1500:])
        self.query(self.owner_env, db, drop.group(1))
        for _ in range(2):   # a superuser's deploy to this owner's schema, and the next one after it
            self.passes(db, "--sync-objects", env=self.env)
        self.assertEqual(ran(), 4, "an object another role made was called")
        kept = self.admin(db, "SET search_path = pg_catalog", "SELECT count(*) FROM pg_shdepend d, LATERAL "
                              "pg_identify_object(d.classid, d.objid, 0) o WHERE o.schema = 'polaris_set_aside' AND d.deptype = 'o' "
                              "AND d.refobjid = 'polaris_app'::regrole AND d.dbid = (SELECT oid FROM pg_database WHERE datname = "
                              "current_database()) AND NOT EXISTS (SELECT 1 FROM pg_depend p WHERE p.classid = d.classid AND "
                              "p.objid = d.objid AND p.deptype IN ('a', 'i') AND p.refclassid = 'pg_class'::regclass AND "
                              "o.type = 'sequence')")
        self.assertEqual(int(kept[0]), len(left) - 1, "an object is gone, or has another owner")

    def test_what_a_superusers_migration_makes_is_the_owners(self):
        """A superuser runs the login migration in this owner's schema, up and down. The owner's next runs, which
        look at every object's owner first, go on, and every fact is the one the owner's own run leaves."""
        db = self._db("login", self.base)
        relations = ("SELECT c.relname, c.relowner::regrole FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace "
                     "AND c.relkind IN ('r', 'p', 'v', 'm', 'S') ORDER BY 1")

        def held():
            return set(self.admin(db, FACTS)) | set(self.admin(db, relations))

        ups = sorted(p.name[:-len(".up.sql")] for p in (ROOT / "polaris_sql" / "migrations").glob("*.up.sql"))
        steps = str(len(ups) - ups.index(LOGIN_MIGRATION))
        self.passes(db, "--sync-objects")   # a copy of a database lacks its settings, and this writes them
        above = held()
        self.passes(db, "--down", steps)
        below = held()
        self.assertGreater(len(above - below), 20, "control: the migration makes something")
        self.passes(db, "--up", env=self.env)
        with self.subTest("up"):
            for args in (("--status",), ("--up",), ("--sync-objects",)):
                self.passes(db, *args)
            self.assertEqual(sorted(above ^ held()), [])
        with self.subTest("down"):
            self.passes(db, "--down", steps, env=self.env)
            self.assertEqual(sorted(below ^ held()), [])
            self.passes(db, "--status")
            self.passes(db, "--up")
            self.assertEqual(sorted(above ^ held()), [])

    def test_a_transaction_open_from_before_is_waited_for(self):
        """What a role makes in a transaction of its own is in no catalog the look reads until it commits. So the
        right to create is taken first, and committed, and the transactions open then end before the look: each
        command names the process and stops at its limit, or meets the object once it is there."""
        db = self.reverted("open")
        grants = ROOT / "polaris_sql" / "09_grants.sql"
        made = "CREATE OPERATOR public.= (LEFTARG = text, RIGHTARG = text, FUNCTION = pg_catalog.texteq)"
        found = [("operator public.?(pg_catalog.text,pg_catalog.text)", "polaris_app")]
        short = dict(self.owner_env, POLARIS_MIGRATE_OPEN_TRANSACTIONS_TIMEOUT="300ms")
        runs = [(" ".join(args), lambda args=args: self.migrate(db, *args, env=short))
                for args in (("--up",), ("--down", "1"), ("--sync-objects",))]
        runs += [("the grants file", lambda: self.run_file(db, grants, env=self.owner_env, polaris__open_transactions_timeout="300ms"))]
        for (label, run), aside in zip(runs, ("", "_2", "_3", "_4")):
            self.admin(db, "GRANT CREATE ON SCHEMA public TO PUBLIC")
            with self.subTest(label), self.held(db, made) as (pid, commit):
                before = self.admin(db, "SELECT count(*) FROM public.schema_version")
                r = run()
                self.assertNotEqual(r.returncode, 0, "it went on beside an open transaction: " + r.stdout[-600:])
                self.assertIn("a transaction is still open from before the right to create in the schema public was taken: "
                              "process %s\n" % pid, r.stderr)
                self.assertEqual(self.admin(db, CREATORS), [], "the right was not taken before the wait")
                self.assertEqual(self.admin(db, "SELECT count(*) FROM public.schema_version"), before)
                self.assertEqual(self.admin(db, PATHLESS), PATHLESS_REVERTED, "a rule changed beside an open transaction")
                commit()
                _, remedy = self.stops(db, "--up")
                self.assertTrue(remedy.startswith("CREATE SCHEMA polaris_set_aside%s; " % aside), remedy)
                self.admin(db, remedy)   # the operator of the round before still stands where it was moved to
        self.admin(db, "GRANT CREATE ON SCHEMA public TO PUBLIC")
        with self.subTest("it commits while --up waits"), self.held(db, made) as (_, commit):
            up = subprocess.Popen(["bash", str(SCRIPTS / "polaris-migrate.sh"), "--up"], text=True, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, env=dict(self.owner_env, POLARIS_DB_NAME=db))
            waits = ("SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event = 'PgSleep' "
                     "AND usename = '%s'" % self.OWNER)
            for _ in range(600):
                if self.admin(db, waits) != ["0"] or up.poll() is not None:
                    break
            self.assertIsNone(up.poll(), "--up did not wait")
            commit()
            _, err = up.communicate(timeout=300)
            self.assertNotEqual(up.returncode, 0, "--up passed over an object committed while it waited")
            self.assertEqual(self.named(err), found)
            self.assertEqual(self.admin(db, PATHLESS), PATHLESS_REVERTED)

    def test_a_rule_another_role_owns_comes_back_without_that_roles_text(self):
        """All the trigger functions in polaris_app's hands, each with a body that records who runs it, and one made to
        run as its owner after the look has named it. The superuser's statement leaves none of those bodies: until
        --up has written the rules the application writes nothing, and after a deploy the database holds what a
        fresh one does."""
        db = self.reverted("hands")
        names = self.admin(db, "SELECT proname FROM pg_proc WHERE prorettype = 'trigger'::regtype AND pronamespace = 'public'::regnamespace ORDER BY 1")
        self.assertGreaterEqual(len(names), 44, "fixture")
        self.admin(db, "GRANT CREATE ON SCHEMA public TO PUBLIC", "SET SESSION AUTHORIZATION polaris_app", "CREATE SEQUENCE public.ran")
        ran = self.admin(db, "SELECT 'public.ran'::regclass::oid")[0]
        self.admin(db, *["ALTER FUNCTION public.%s() OWNER TO polaris_app" % n for n in names])
        self.admin(db, "SET SESSION AUTHORIZATION polaris_app", *[
            "CREATE OR REPLACE FUNCTION public.%s() RETURNS trigger LANGUAGE plpgsql %s AS $f$ BEGIN PERFORM "
            "pg_catalog.nextval(%s::pg_catalog.oid::pg_catalog.regclass); IF TG_OP = 'DELETE' THEN RETURN OLD; END IF; RETURN NEW; END $f$"
            % (n, "SECURITY DEFINER" if i % 2 else "", ran) for i, n in enumerate(names)])
        calls = "SELECT coalesce(pg_sequence_last_value(%s::oid), 0)" % ran
        said, remedy = self.stops(db, "--up")
        self.assertEqual([n for n, _ in self.named(said)], sorted(["routine public.%s()" % n for n in names] + ["sequence public.ran"]))
        self.admin(db, "SET SESSION AUTHORIZATION polaris_app", "ALTER FUNCTION public.%s() SECURITY DEFINER" % names[0])
        self.admin(db, remedy)
        self.assertEqual(self.admin(db, TRIGGER_FUNCTIONS + " AND (prosecdef OR proowner <> '%s'::regrole OR prosrc LIKE '%%nextval%%')" % self.OWNER), ["0"])
        self.assertEqual(self.admin(db, EXECUTABLE), ["0"])
        r = self.add_a_person(db)
        self.assertNotEqual(r.returncode, 0, "the application wrote to a table whose rules are not written yet")
        self.passes(db, "--up")
        self.passes(db, "--sync-objects")
        self.assertEqual(self.admin(db, calls), ["0"], "a body another role wrote was run")
        self.assertEqual(self.add_a_person(db).returncode, 0)
        fresh = self._db("fresh", self.base)   # a copy too: a copy has none of its template's own settings
        self.passes(fresh, "--sync-objects")
        self.assertEqual(sorted(set(self.admin(db, FACTS)) ^ set(self.admin(fresh, FACTS))), [])

    def test_a_trigger_calls_a_function_of_the_owners_in_public(self):
        """A trigger holds its function by number: moved to another schema, or given to another role there, the
        function goes on being the rule. The look names the trigger, and a deploy makes ours again."""
        db = self._db("moved", self.base)
        moved = "reject_checkpoint_modification()"
        table = self.admin(db, "SELECT tgrelid::regclass FROM pg_trigger WHERE tgfoid = '%s'::regprocedure" % moved)[0]
        calls = "SELECT tgfoid::regprocedure FROM pg_trigger WHERE tgrelid = '%s'::regclass AND NOT tgisinternal" % table
        self.admin(db, "CREATE SCHEMA polaris_set_aside")
        for owner in ("polaris_app", self.OWNER):
            with self.subTest(owner):
                self.admin(db, "ALTER FUNCTION public.%s SET SCHEMA polaris_set_aside" % moved,
                           "ALTER FUNCTION polaris_set_aside.%s OWNER TO %s" % (moved, owner))
                said, remedy = self.stops(db, "--sync-objects")
                self.assertRegex(self.named(said)[0][0], r"\Atrigger \w+ on public\.%s\Z" % table)
                self.assertRegex(remedy, r"\ADROP TRIGGER \w+ on public\.%s;\Z" % table)
                self.admin(db, remedy)
                self.passes(db, "--sync-objects")
                self.assertEqual(self.admin(db, calls), [moved])
                self.admin(db, "DROP FUNCTION polaris_set_aside." + moved)

    def test_a_range_type_goes_with_its_functions(self):
        """The server makes a range type's functions its superuser's, and leaves them and the multirange type where
        they are when the type is moved. The look names each as the type's owner's; after the statement nothing of
        another role's is left, and a second time the same objects go to a schema of their own."""
        db = self._db("ranges", self.base)
        self.query(self.owner_env, db, "CREATE TYPE owners_span AS RANGE (SUBTYPE = text)")
        # A type of a superuser's stops nothing either, used by a table of the owner's or not.
        self.admin(db, "CREATE DOMAIN public.a_superusers_word AS text")
        self.query(self.owner_env, db, "CREATE TABLE of_that_word (w a_superusers_word CHECK (w IS NOT NULL))")
        self.passes(db, "--sync-objects")
        whose = "SELECT pg_typeof(format('a'::text, 'b'::text)), pg_typeof(concat('a', 'b'))"
        there = ("SELECT x.name, x.o::regrole FROM (SELECT proname AS name, proowner AS o, pronamespace AS n FROM pg_proc UNION ALL "
                 "SELECT typname, typowner, typnamespace FROM pg_type) x WHERE x.n = 'public'::regnamespace ORDER BY 1, 2")
        before = self.admin(db, there)
        self.assertEqual(self.admin(db, whose), ["text|text"], "fixture")
        ranges = (("format", "pg_catalog.text"), ("concat", "public.words"))
        expected = ["type public.words", "materialized view public.a_view", "routine public.of_a_view(public.a_view)"]
        for name, of in ranges:
            expected += ["type public.%s" % name, "type public.%ss" % name, "routine public.%s(%s,%s)" % (name, of, of),
                         "routine public.%s(%s,%s,pg_catalog.text)" % (name, of, of), "routine public.%ss()" % name,
                         "routine public.%ss(public.%s)" % (name, name), "routine public.%ss(public.%s[])" % (name, name)]
        # The second time a superuser has given one of the functions to a third role: it is still named once.
        for aside, role in (("", "polaris_app"), ("_2", "polaris_console_reader")):
            with self.subTest("polaris_set_aside" + aside):
                self.admin(db, "GRANT CREATE ON SCHEMA public TO PUBLIC", "SET SESSION AUTHORIZATION polaris_app",
                           "CREATE DOMAIN public.words AS text",
                           *["CREATE TYPE public.%s AS RANGE (SUBTYPE = %s, MULTIRANGE_TYPE_NAME = public.%ss)" % (name, of, name)
                             for name, of in ranges],
                           "CREATE MATERIALIZED VIEW public.a_view AS SELECT 1 AS x",
                           "CREATE FUNCTION public.of_a_view(public.a_view) RETURNS integer LANGUAGE sql AS 'SELECT 1'")
                self.assertEqual(self.admin(db, whose), ["format|concat"], "fixture: the server's own are called")
                self.admin(db, "ALTER FUNCTION public.format(text, text) OWNER TO " + role)
                said, remedy = self.stops(db, "--sync-objects")
                self.assertEqual(self.named(said), sorted((name, role if name.startswith("routine public.format(") and
                                                                 name.count(",") == 1 else "polaris_app") for name in expected))
                self.assertTrue(remedy.startswith("CREATE SCHEMA polaris_set_aside%s; " % aside), remedy)
                self.query(self.env, db, remedy)   # one string, so one transaction
                self.assertEqual(self.admin(db, there), before, "a function or a type of another role's is still there")
                self.assertEqual(self.admin(db, whose), ["text|text"])
                for step in ("--up", "--sync-objects"):
                    self.passes(db, step)

    def test_a_constraint_that_calls_another_roles_operator_is_named(self):
        """A constraint, an index, a trigger and a view made while another role's operator, domain or range type stood
        in public hold it by number. The statement moves the three; the look then names what holds them until the
        owner has made it again."""
        db = self._db("held", self.base)
        self.admin(db, "GRANT CREATE ON SCHEMA public TO PUBLIC", "SET SESSION AUTHORIZATION polaris_app",
                   "CREATE FUNCTION public.same(varchar, varchar) RETURNS boolean LANGUAGE sql IMMUTABLE AS "
                   "'SELECT $1::pg_catalog.text OPERATOR(pg_catalog.=) $2::pg_catalog.text'",
                   "CREATE OPERATOR public.= (LEFTARG = varchar, RIGHTARG = varchar, FUNCTION = public.same)",
                   "CREATE DOMAIN public.length AS varchar",
                   "CREATE TYPE public.concat AS RANGE (SUBTYPE = text, MULTIRANGE_TYPE_NAME = public.concats)")
        make = ("ALTER TABLE Agency ADD CONSTRAINT held_rule CHECK (jurisdiction = 'X' OR agency_id > 0)",
                "ALTER TABLE Agency ADD CONSTRAINT held_length CHECK (length(jurisdiction) IS NOT NULL)",
                "ALTER TABLE Agency ADD CONSTRAINT held_span CHECK (concat('', jurisdiction::text) IS NOT NULL)",
                "CREATE INDEX held_index ON Agency (agency_id) WHERE jurisdiction = 'X'",
                "CREATE TRIGGER held_trigger BEFORE UPDATE ON Agency FOR EACH ROW WHEN (OLD.jurisdiction = 'X') "
                "EXECUTE FUNCTION reject_checkpoint_modification()",
                "CREATE VIEW held_view AS SELECT agency_id FROM Agency WHERE jurisdiction = 'X'")
        self.query(self.owner_env, db, *make)
        _, remedy = self.stops(db, "--sync-objects")
        self.admin(db, remedy)
        for args in (("--up",), ("--sync-objects",)):
            r = self.migrate(db, *args)
            self.assertNotEqual(r.returncode, 0, r.stdout[-600:])
            self.assertIn("uses a function, an operator or a type another role made; these do: index public.held_index, "
                          "table constraint held_length on public.agency, table constraint held_rule on public.agency, "
                          "table constraint held_span on public.agency, trigger held_trigger on public.agency, "
                          "view public.held_view\n", r.stderr)
        self.query(self.owner_env, db, "ALTER TABLE Agency DROP CONSTRAINT held_rule, DROP CONSTRAINT held_length, "
                   "DROP CONSTRAINT held_span", "DROP INDEX held_index",
                   "DROP TRIGGER held_trigger ON Agency", "DROP VIEW held_view", *make)
        self.passes(db, "--sync-objects")

    def test_a_schema_named_like_the_role_takes_none_of_the_objects(self):
        """PostgreSQL's default path begins with the schema named like the role. The runner sets the path; a file
        run by hand refuses the session that would make its objects there."""
        db = self.reverted("user")
        self.admin(db, "CREATE SCHEMA %s AUTHORIZATION %s" % (self.OWNER, self.OWNER))
        inside = "SELECT count(*) FROM pg_proc WHERE pronamespace = '%s'::regnamespace" % self.OWNER
        up = ROOT / "polaris_sql" / "migrations" / (RULES_MIGRATION + ".up.sql")
        for label, path, options in (("the migration", up, ("-1",)), ("the grants file", ROOT / "polaris_sql" / "09_grants.sql", ())):
            with self.subTest(label):
                r = self.run_file(db, path, *options, env=self.owner_env)
                self.assertNotEqual(r.returncode, 0, r.stdout[-600:])
                self.assertIn("go to the schema %s, not to public" % self.OWNER, r.stderr)
                self.assertIn("PGOPTIONS=-csearch_path=public", r.stderr)
                self.assertEqual(self.admin(db, PATHLESS), PATHLESS_REVERTED)
        self.passes(db, "--up")
        self.passes(db, "--sync-objects")
        self.assertEqual(self.admin(db, inside), ["0"], "an object of the files stands outside public")
        self.assertEqual(self.admin(db, PATHLESS), [], "a rule in public kept its former text")
        for path, options in ((up, ("-1",)), (ROOT / "polaris_sql" / "09_grants.sql", ())):
            r = self.run_file(db, path, *options, env=self.owner_env, search_path="public")
            self.assertEqual(r.returncode, 0, r.stderr[-1500:])

    def test_an_extension_and_the_readers_own_function_stop_nothing(self):
        """What the look leaves out: the members of an extension, whoever installed it, and console_read,
        which belongs to its reader. A second function of that role is another matter."""
        db = self._db("extension", self.base)
        self.admin(db, "CREATE ROLE %s_ext" % self.OWNER, "GRANT CREATE ON SCHEMA public TO %s_ext" % self.OWNER,
                   "GRANT CREATE ON DATABASE %s TO %s_ext" % (db, self.OWNER))
        try:
            self.admin(db, "SET SESSION AUTHORIZATION %s_ext" % self.OWNER, "CREATE EXTENSION citext SCHEMA public")
            # PostgreSQL gives a trusted extension's members to its superuser; the look asks for membership, not
            # for that owner.
            self.admin(db, *["ALTER %s OWNER TO %s_ext" % (member, self.OWNER) for member in
                             ("FUNCTION public.citext_eq(citext, citext)", "OPERATOR public.= (citext, citext)",
                              "TYPE public.citext", "AGGREGATE public.min(citext)")])
            # What the owner makes with them stops nothing either: a column of the type, and a rule that compares it.
            self.query(self.owner_env, db, "CREATE TABLE of_an_extension (w citext, ws citext[], CHECK (w = 'a'::citext))")
            self.assertEqual(self.admin(db, "SELECT proowner::regrole FROM pg_proc WHERE proname = 'console_read'"),
                             ["polaris_console_reader"], "fixture")
            self.passes(db, "--sync-objects")
            self.admin(db, "CREATE FUNCTION public.console_read(text) RETURNS integer LANGUAGE sql AS 'SELECT 1'",
                       "ALTER FUNCTION public.console_read(text) OWNER TO polaris_console_reader")
            said, _ = self.stops(db, "--sync-objects")
            self.assertEqual(self.named(said), [("routine public.console_read(pg_catalog.text)", "polaris_console_reader")])
        finally:
            _run(["dropdb", "--if-exists", "--force", db], self.env)
            self.admin("postgres", "DROP ROLE %s_ext" % self.OWNER)

    def test_a_routine_of_the_console_readers_is_named_where_console_read_is_not_there_yet(self):
        """The look leaves out that role's console_read and nothing else of its, in a database that holds no
        console_read as well."""
        db = self._db("reader")
        self.assertEqual(self.admin(db, "SELECT count(*) FROM pg_proc WHERE proname = 'console_read'"), ["0"], "fixture")
        self.admin(db, "CREATE FUNCTION public.format(text, text) RETURNS text LANGUAGE sql AS 'SELECT $1'",
                   "ALTER FUNCTION public.format(text, text) OWNER TO polaris_console_reader")
        text = (ROOT / "polaris_sql" / "09_grants.sql").read_text()
        with tempfile.NamedTemporaryFile("w", suffix=".sql") as look:
            look.write(text[text.index("-- LOOK: begin\n"):text.index("-- LOOK: end\n")])
            look.flush()
            r = self.run_file(db, look.name, env=self.owner_env)
            self.assertEqual(r.returncode, 3, "the look passed: " + r.stderr)
            self.assertEqual(self.named(r.stderr), [("routine public.format(pg_catalog.text,pg_catalog.text)", "polaris_console_reader")])
            self.admin(db, self.REMEDY.search(r.stderr).group(1))
            r = self.run_file(db, look.name, env=self.owner_env)
            self.assertEqual(r.returncode, 0, r.stderr)

    def test_db_init_refuses_a_database_another_role_has_made_something_in(self):
        """scripts/polaris-db-init.sh, before it writes: the same look at a database that holds no table yet,
        and the right to create in it. polaris_app exists here, so the script refuses in any case and the
        test never initializes anything."""
        db = self._db("init")
        self.admin(db, "GRANT CREATE ON SCHEMA public TO PUBLIC", "SET SESSION AUTHORIZATION polaris_app",
                   "CREATE OPERATOR public.= (LEFTARG = text, RIGHTARG = name, FUNCTION = pg_catalog.texteqname)")
        with tempfile.NamedTemporaryFile("w", suffix=".pw") as password:
            password.write(secrets.token_hex(16))
            password.flush()
            env = dict(self.owner_env, POLARIS_DB_OWNER=self.OWNER, POLARIS_DB_NAME=db, PGSSLMODE="disable",
                       POLARIS_APP_PASSWORD_FILE=password.name)
            env.pop("POLARIS_DB_INIT_REUSE_APP_ROLE", None)

            def init():
                r = _run(["bash", str(SCRIPTS / "polaris-db-init.sh")], env)
                self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
                self.assertIn("nothing was written", r.stderr)
                self.assertIn("polaris_app already exists", r.stderr, "fixture")
                return r.stderr
            said = init()
            self.assertNotIn("the database is not empty", said, "fixture: the count of tables sees it")
            self.assertEqual(self.named(said), [("operator public.?(pg_catalog.text,pg_catalog.name)", "polaris_app")])
            self.assertIn("REVOKE CREATE ON SCHEMA public FROM PUBLIC, polaris_app;", said)
            self.admin(db, self.REMEDY.search(said).group(1), "REVOKE CREATE ON SCHEMA public FROM PUBLIC, polaris_app")
            said = init()
            self.assertNotIn("these do not", said)
            self.assertNotIn("create in the schema public", said)
            env["PGOPTIONS"] = "-c polaris.open_transactions_timeout=300ms"
            self.admin(db, "GRANT CREATE ON SCHEMA public TO PUBLIC")
            with self.held(db, "CREATE TABLE public.not_yet (x int)") as (pid, _):
                self.admin(db, "REVOKE CREATE ON SCHEMA public FROM PUBLIC")
                self.assertRegex(init(), r"a transaction is still open .*: process %s\n" % pid)

    def test_a_right_to_create_in_the_schema_that_stays_is_named(self):
        """The schema belongs to the server's superuser and PUBLIC may create in it, as on a server initialized
        before PostgreSQL 15. PostgreSQL answers the owner's REVOKE with a warning and keeps the right."""
        db = self.reverted("schema")
        me = self.admin(db, "SELECT current_user")[0]
        kept = ('ALTER SCHEMA public OWNER TO "%s"' % me, "GRANT CREATE ON SCHEMA public TO PUBLIC")
        everyone = ["polaris_app", "polaris_console_reader", "public"]
        self.admin(db, *kept)
        said, remedy = self.stops(db, "--up")
        self.assertIn("create in the schema public", said)
        self.assertEqual(self.admin(db, PATHLESS), PATHLESS_REVERTED, "the upgrade that stopped changed a rule")
        with self.subTest("a superuser runs it, and the owner would lose the right it holds through PUBLIC"):
            self.assertEqual(self.stops(db, "--up", env=self.env)[1], remedy)
            self.assertEqual(self.admin(db, CREATORS), everyone, "the upgrade that stopped changed the schema's rights")
        self.admin(db, remedy)
        self.passes(db, "--up")
        self.assertEqual(self.admin(db, CREATORS), [])
        self.passes(db, "--sync-objects")
        self.admin(db, *kept)
        with self.subTest("a deploy's sync"):
            said, remedy = self.stops(db, "--sync-objects")
            self.assertIn("create in the schema public", said)
            self.assertEqual(self.admin(db, CREATORS), everyone)
        self.admin(db, remedy)
        self.passes(db, "--sync-objects")
        self.assertEqual(self.admin(db, CREATORS), [])
        partitions = "SELECT count(*) FROM pg_inherits WHERE inhparent = 'verificationevent'::regclass"
        before = int(self.admin(db, partitions)[0])
        self.query(self.owner_env, db, "CALL uc_ensure_event_partitions(5)")
        self.assertGreater(int(self.admin(db, partitions)[0]), before, "the owner no longer makes partitions")


if __name__ == "__main__":
    unittest.main()
