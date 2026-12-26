# OPERATIONS.md: the Polaris day-2 runbook

**Reader:** the operator who runs a deployed Polaris instance day to day.
**Job:** the routine work (backups, audit review, rotations, migrations, the
certificate watch), the signals to watch, the first steps of an incident, and
the upgrade and retirement paths.

Everything else lives in its own document and is linked from here:
installation in [INSTALL.md](INSTALL.md), [LINUX-SERVER.md](LINUX-SERVER.md),
[DEPLOYMENT.md](DEPLOYMENT.md) and [KUBERNETES.md](KUBERNETES.md); the host in
[HARDENING.md](HARDENING.md); secrets in [SECRETS.md](SECRETS.md); recovery in
[DR.md](DR.md) and the drill ledger [DR-DRILLS.md](DR-DRILLS.md); high
availability in [FAILOVER.md](FAILOVER.md); per-alert runbooks in
[RUNBOOKS.md](RUNBOOKS.md); service objectives in [SLOS.md](SLOS.md); the
threat model in [../design/threat-model.md](../design/threat-model.md)
and [../../SECURITY.md](../../SECURITY.md); the API in
[../reference/API.md](../reference/API.md).

---

## Table of contents

1. [Before day 2](#before-day-2)
2. [The running stack](#the-running-stack)
3. [Day-2 operations](#day-2-operations)
4. [Backup & restore](#backup--restore)
5. [Scaling](#scaling)
6. [Monitoring & alerting](#monitoring--alerting)
7. [Encryption at rest](#encryption-at-rest)
8. [Incident response](#incident-response)
9. [Common errors](#common-errors)
10. [Upgrades](#upgrades)
11. [Decommissioning](#decommissioning)
12. [Related documents](#related-documents)

---

## Before day 2

Deploying is [DEPLOYMENT.md](DEPLOYMENT.md)'s job: the path, the
procedure, the first operator account and the verification block live there.
This checklist is what to have in hand before the first production start.

### Pre-deploy checklist

- [ ] DNS A record for `${POLARIS_DOMAIN}` resolves to this host
- [ ] TCP/80 + TCP/443 reachable from the public internet
- [ ] All secrets generated via `scripts/polaris-generate-secrets.sh`;
      `ls -la secrets/` shows the directory `0700` and each file with the
      mode the generator set (`0600`, or `0644` for the files a non-root
      container user must read; [SECRETS.md](SECRETS.md#1-the-secrets-matrix))
- [ ] `secrets/` is in `.gitignore` (verify: `git check-ignore -v
      secrets/polaris_secret_key`)
- [ ] Backup destination configured (a local directory for
      `polaris-backup.sh --dest` with an off-host copy, or the pgBackRest S3
      repository), and the backup key file set
      (`POLARIS_BACKUP_KEY_FILE`; see [DR.md](DR.md))
- [ ] Pager wired: the webhook URL, or the key or URL file of the native block
      for PagerDuty, Slack or Teams, mounted into Alertmanager (see
      [RUNBOOKS.md, Paging](RUNBOOKS.md#paging-wiring-the-receiver)), and a
      synthetic `PolarisDuressEvent` sent through it with `amtool alert add`
- [ ] Admin operator username and password file ready for the first
      `polaris-create-operator.sh` run (see [the first operator account](DEPLOYMENT.md#the-first-operator-account))
- [ ] Production invariants verified by `python3 -m polaris_checks.run`:
      app-to-DB TLS (`check_app_db_tls`), fail-closed `sslmode`
      (`check_prod_fail_closed`), self-built Caddy (`check_caddy_self_built`),
      the liveness/readiness split of `/api/health`
      (`check_health_liveness_readiness_split`), the prod compose hardening
      set (`check_prod_hardening`), and the edge trust boundary
      (`check_prod_compose_trusts_edge`)
- [ ] Read [SECURITY.md](../../SECURITY.md) once

---

## The running stack

What is up once a deploy succeeds; the reference for every day-2 command
below.

### Services

| Service | Image | Role | Port (internal) |
|---|---|---|---|
| `caddy` | `polaris-caddy:prod` (built from `Dockerfile.caddy`, Caddy 2.11.9 with the rate-limit module) | TLS termination, security headers, rate limit | 80 + 443 (host) |
| `app` | `polaris-app:prod` (built from `Dockerfile.prod`) | Flask + gunicorn (`WEB_CONCURRENCY`, default 4) | 8000 |
| `pgbouncer` | `polaris-pgbouncer:prod` (built from `Dockerfile.pgbouncer`) | Session-mode connection pool in front of Postgres (transaction mode is refused: it would hand one request's operator scope to the next) | 6432 |
| `postgres` | `polaris-postgres:prod` (built from `Dockerfile.postgres`: `postgres:16-alpine` plus pgBackRest) | Database | 5432 |
| `redis` | `redis:8-alpine` (digest-pinned) | Rate-limiter backend | 6379 |

Volumes:
- `pg_data` (named): Postgres data
- `pgbackrest_repo` (named): the local pgBackRest repository when WAL archiving is enabled
- Redis has no volume: it holds only the rate limiter's counters, in memory, with no
  append-only file and no snapshot, and `/data` is a tmpfs
- `caddy_data` (named): Caddy's Let's Encrypt certs + state
- `caddy_config` (named): Caddy's config-time state
- `polaris_state` (named): script state
- `./secrets/`: file-mounted secrets, read-only at `/run/secrets/*`
- `./logs/` (bind mount): gunicorn's `/var/log/polaris`. Caddy logs to stdout (v9.239), where the json-file driver caps and rotates it: `docker compose logs caddy`

---

## Day-2 operations

### Routine maintenance

| Task | Frequency | Command |
|---|---|---|
| Backup | Daily (automated) | `./scripts/polaris-backup.sh` (cron or the `polaris-backup.timer` unit) |
| Verify backup integrity | Weekly | `./scripts/polaris-backup.sh --verify-latest` |
| Restore drill | Quarterly | `./scripts/polaris-restore.sh <latest> --target=polaris_drill` |
| Restore dry-run | Monthly | `./scripts/polaris-restore.sh <latest> --dry-run` (manifest-verify only) |
| RPO/RTO drill | Monthly (automated) | `./scripts/polaris-dr-drill.sh --record`; ledger in [DR-DRILLS.md](DR-DRILLS.md) |
| Audit-log archive | Yearly | `./scripts/polaris-archive.sh --from-policy` (C1-preserving export, one cutoff per retention class) |
| Retention review | Yearly, or when a jurisdiction's schedule changes | `SELECT * FROM RetentionPolicy WHERE superseded_at IS NULL` (the purge refuses any cutoff inside these windows) |
| Verify archive integrity | Quarterly | `./scripts/polaris-archive.sh --verify-latest --dest=DIR` |
| Audit-log purge | Operator-driven, after archive verify | `./scripts/polaris-purge.sh --archive=TARBALL --actor-user-id=N` |
| Audit-log archive, per class | Yearly, when retention differs by class | `./scripts/polaris-archive.sh --from-policy` then the purge above |
| Anchor the transparency logs in Bitcoin | Daily, or at the cadence you choose | `./scripts/polaris-chain-anchor.py checkpoint`, `ots stamp`, later `ots upgrade`, `verify`, `polaris-id anchor-record`; see [Anchoring the logs in Bitcoin](#anchoring-the-logs-in-bitcoin) |
| Certificate transparency check | Daily (cron) | `./scripts/polaris-ct-monitor.sh`: alerts on unexpected cert issuance for `${POLARIS_DOMAIN}`; see [Certificate transparency monitoring](#certificate-transparency-monitoring) |
| Audit-log rotation | Yearly (cron) | `./scripts/polaris-rotate-logs.sh --actor-user-id=N`: archive from the retention policy, verify, purge, in one cron-ready pipeline (`--cutoff-days` overrides the policy with one fixed cutoff) |
| Operator onboarding | As needed | `./scripts/polaris-create-operator.sh --username NAME --role admin\|operator\|auditor --password-file PATH --reason TEXT`: scrypt-hashed AppUser + AuthAuditLog entry |
| Scrape `/metrics` | Continuous (Prometheus) | `curl http://app:8000/metrics` from the stack network: Prometheus text-format exposition; see [Prometheus metrics](#prometheus-metrics-metrics) for the required edge ACL |
| Rotate `POLARIS_SECRET_KEY` | 180 days | `./scripts/polaris-rotate-secret.sh polaris_secret_key` |
| Rotate DB password | 180 days | `./scripts/polaris-rotate-secret.sh polaris_db_password` |
| OS security updates | Monthly | distro-specific (`apt upgrade` / `dnf update`); see [HARDENING.md](HARDENING.md) |
| Docker image refresh | Monthly | `./scripts/polaris-deploy.sh prod` |
| Review AuthAuditLog for anomalies | Weekly | see [Audit review](#audit-review) |

### Audit review

Every state-changing event lands in an append-only audit table. Weekly
review queries (run through `psql` inside the stack, as below, or tail the
auth events with `polaris-id audit-log`):

```bash
# Weekly: failed-login surface
docker compose -f polaris_web/docker-compose.prod.yml exec postgres \
  psql -U polaris_app -d polaris -c "
    SELECT username, count(*) AS attempts,
           min(event_timestamp) AS first, max(event_timestamp) AS last
    FROM AuthAuditLog
    WHERE event_type IN ('LOGIN_FAILED', 'LOGIN_LOCKED')
      AND event_timestamp > now() - interval '7 days'
    GROUP BY username
    ORDER BY attempts DESC LIMIT 20;"

# Weekly: token lifecycle mix
docker compose -f polaris_web/docker-compose.prod.yml exec postgres \
  psql -U polaris_app -d polaris -c "
    SELECT event_type, count(*) FROM TokenLifecycleEvent
    WHERE event_timestamp > now() - interval '7 days'
    GROUP BY event_type ORDER BY count(*) DESC;"

# Weekly: revocations per issuing agency
docker compose -f polaris_web/docker-compose.prod.yml exec postgres \
  psql -U polaris_app -d polaris -c "
    SELECT t.issuing_agency_id, count(*) AS revocations_7d
    FROM TokenLifecycleEvent e
    JOIN IdentityToken t USING (token_id)
    WHERE e.event_type = 'REVOKED'
      AND e.event_timestamp > now() - interval '7 days'
    GROUP BY t.issuing_agency_id ORDER BY revocations_7d DESC LIMIT 5;"
```

The per-agency velocity alerts in
[polaris-alerts.yml](../../deploy/observability/polaris-alerts.yml) watch the
same signal continuously; see
[Per-agency quotas and velocity alerts](#per-agency-quotas-and-velocity-alerts).

### Reading container logs

```bash
# Live tail of the app
docker compose -f polaris_web/docker-compose.prod.yml logs -f --tail=100 app

# Last 24h of access log
docker compose -f polaris_web/docker-compose.prod.yml logs --since=24h app | grep -E "GET|POST"

# Caddy (TLS + reverse proxy)
docker compose -f polaris_web/docker-compose.prod.yml logs --tail=100 caddy

# Postgres
docker compose -f polaris_web/docker-compose.prod.yml logs --tail=100 postgres
```

The app's persistent log files are written to `./logs/` (mounted into the app
container as `/var/log/polaris/`). Caddy's access and error logs go to its
stdout: the edge runs as an unprivileged user with no writable host directory
(v9.239), and `docker compose logs caddy` is where its log is read. Container
stdout is capped by the json-file driver (`max-size` x `max-file`), so logs
cannot fill the disk.

**The Athena self-test leaves expected errors in the Postgres log.** An administrator or auditor
who presses "Run the self-test" on `/athena` makes the database refuse six forbidden writes on
purpose, each rolled back. Each refusal is a normal Postgres ERROR line (a permission denied, a
check or unique violation, a trigger's message), tagged `application_name=polaris-athena-selftest`
when the log line prefix includes `%a`, and the app log records who ran it and the result. A run
is a check of the database, not an incident; a refusal from any other application name is.

### Operator authentication (WebAuthn-MFA)

Operator login for admin accounts is two-factor: password + WebAuthn
assertion. The rollout, phase by phase, is
[WEBAUTHN-ROLLOUT.md](WEBAUTHN-ROLLOUT.md); the enrollment and recovery
procedures are [SECRETS.md, WebAuthn operator MFA](SECRETS.md#9-webauthn-operator-mfa).

**Enrollment cadence:**
- New admin accounts via `polaris-create-operator.sh --role admin` get
  `webauthn_required_after = now() + 30 days`
- During the grace period: password-only login completes; the user sees a
  warning banner with the day count
- After the deadline with no credential: login refused with operator guidance
- After the deadline with a credential enrolled: password + WebAuthn assertion
  required

**Enroll a credential:**
1. Log in via `/login`
2. Navigate to `/settings/webauthn`
3. Press *Register a key* and follow the browser prompt
4. Optionally enroll a second credential as backup

**Operator emergency recovery (locked-out admin):**

If an admin loses their authenticator AND the deadline has passed, a second
admin runs:

```bash
./scripts/polaris-recover-admin.sh \
    --target <username-of-locked-out-admin> \
    --authorizing-user-id <your-admin-user-id> \
    --window-minutes 15
```

The grant is audited as `EMERGENCY_PASSWORD_LOGIN_AUTHORIZED`. The target
must enroll a new credential at `/settings/webauthn` before the window closes,
otherwise the refusal returns.

For solo-admin deployments (no second admin available), generate a printed
mnemonic at enrollment time via `./scripts/polaris-generate-recovery-code.sh`
and store it offline; `polaris-recover-admin.sh --recovery-code` then stands in
for the second admin. The incident-time procedure is
[DR.md, section 4.6](DR.md).

**Audit the WebAuthn surface:**

```sql
-- Last 20 WebAuthn-class events
SELECT event_timestamp, event_type, username, detail
  FROM AuthAuditLog
 WHERE event_type LIKE 'WEBAUTHN_%'
    OR event_type = 'EMERGENCY_PASSWORD_LOGIN_AUTHORIZED'
 ORDER BY event_timestamp DESC LIMIT 20;

-- Enrolled credentials per admin and operator
SELECT u.username, u.role, count(c.credential_id) AS credentials
  FROM AppUser u
  LEFT JOIN OperatorWebauthnCredential c ON c.user_id = u.user_id
 WHERE u.role IN ('admin', 'operator') AND u.is_active = TRUE
 GROUP BY u.username, u.role
 ORDER BY u.username;

-- Accounts approaching their enrollment deadline (next 7 days)
SELECT username, role, webauthn_required_after
  FROM AppUser
 WHERE role IN ('admin', 'operator')
   AND webauthn_required_after IS NOT NULL
   AND webauthn_required_after > now()
   AND webauthn_required_after < now() + interval '7 days'
 ORDER BY webauthn_required_after;
```

### Bulk enrollment (population onboarding)

Onboarding an authority's existing population is a set-based operation, not a
loop over the single-issue path. Records are staged with `COPY` and the whole
batch is issued in one transaction: every row passes the same constraint set a
single issuance passes, and a single violation rolls the entire batch back (all
issued, or none). One batch is one issuing agency under one algorithm. The
mechanism is [bulk-enrollment.md](../design/bulk-enrollment.md).

**The extract.** A pipe-delimited file, one line per person, columns in order:

```
legal_name|date_of_birth|jurisdiction|biometric_binding_type|token_value|physical_serial|permitted_contexts
```

`biometric_binding_type` is one of `NONE`/`FINGERPRINT`/`FACE`/`IRIS`;
`permitted_contexts` is a Postgres array literal (`{}` or `{1,4}`). Each row's
`token_value` and `physical_serial` are the credential's own identifiers and
must be unique across the registry.

**Dry run first.** Stage and validate the extract without issuing; it rolls
back and reports the row count:

```bash
polaris-id bulk-enroll ./population.csv --agency 1 --algorithm 1 --dry-run
```

**Issue the batch.** The issuing agency must hold `ISSUE` or `BOTH` on the
algorithm (`AgencyAlgorithmAuth`); an unauthorized agency is refused with exit
3 and nothing is issued:

```bash
polaris-id bulk-enroll ./population.csv --agency 1 --algorithm 1 --note '2026 Q3 migration'
# -> ✓ Batch #7: issued and activated 240418 tokens set-based (agency 1, algorithm 1).
```

A duplicate serial anywhere in the file, or two rows for one person, takes the
**whole** batch down (exit 3, nothing issued): fix the extract and re-run. The
batch row itself is rolled back on failure, so a failed run leaves no trace.

**After a run.** Issued tokens are ordinary `IdentityToken` rows and are
`ACTIVE` immediately. The staging rows are scratch and can be removed once you
have confirmed the import; they do not cascade from the batch, so clear them
explicitly:

```sql
DELETE FROM BulkEnrollmentStaging WHERE batch_id = 7;
```

To onboard people who are already in the registry (a re-card), set the staged
`individual_id` to the existing person; C3 still holds, so their prior token
must already be inactive (lost, revoked, or expired) or the batch rolls back.
Retiring the old credential is a separate, audited step.

### Retire a cryptographic algorithm

An algorithm is retired by its `deprecation_date`. Once the date has passed,
`uc1_issue_token` refuses to mint a new token under it and
`uc6_migrate_algorithm` refuses to migrate a token onto it; existing tokens
keep verifying until they are migrated. Run it as the schema owner: since 1.0.0-rc.58 the
application role cannot write the algorithm registry, so a compromised application cannot
revive a retired algorithm:

```sql
UPDATE CryptographicAlgorithm
SET deprecation_date = CURRENT_DATE
WHERE name = 'ECDSA-P256';
```

To move a holder onto a new algorithm, run UC-6 (`polaris-id migrate-algorithm`
on the CLI, or `POST /uc6/migrate`; see [API.md](../reference/API.md)); to move a
population, [QUANTUM-EVENT.md](QUANTUM-EVENT.md). The new signature is made by a key
under the algorithm named, the authority's own or the one provisioned for the
migration, and recorded under that algorithm; with no such key nothing is recorded.
The algorithm inventory and the post-quantum posture are in
[PQC-POSTURE.md](../reference/PQC-POSTURE.md).

### Schema migrations

Polaris ships its own migration runner. State lives in the `schema_version`
table (an append-only audit-of-record table) and migration files are
hand-written SQL pairs under `polaris_sql/migrations/`.

**What it is:**

- Each schema change is two files:
  `<YYYY-MM-DD>-<NNN>-<slug>.up.sql` and `.down.sql`
- Files apply in lexicographic order via `scripts/polaris-migrate.sh`
- SHA-256 of every applied file is recorded for tamper detection
- The `schema_version` registry is append-only (UPDATE/DELETE forbidden);
  reverts append a new `event_type='reverted'` row rather than mutating

Authoring a new migration is a development task; the workflow and the
expand-contract policy are in the
[migrations README](../../polaris_sql/migrations/README.md). The file pair
is committed together.

**Inspect state on the production stack:**

```bash
# What's on disk and what's currently applied
./scripts/polaris-migrate.sh --target=docker-stack --status
```

**Apply pending migrations:**

```bash
# Apply ALL pending, recording your operator user_id in the registry
./scripts/polaris-migrate.sh --target=docker-stack \
    --actor-user-id <your-user-id> --up

# Apply only the next N pending
./scripts/polaris-migrate.sh --target=docker-stack \
    --actor-user-id <your-user-id> --up 1

# Preview what would be applied without writing
./scripts/polaris-migrate.sh --target=docker-stack --dry-run --up
```

The `--actor-user-id` flag records WHO authorized the change. Use your own
`AppUser.user_id`; do not share accounts. Find your id with:

```bash
docker compose -f polaris_web/docker-compose.prod.yml exec postgres \
    psql -U postgres -d polaris -c \
    "SELECT user_id, username FROM AppUser WHERE role='admin'"
```

**Revert the most recent applied migration:**

```bash
./scripts/polaris-migrate.sh --target=docker-stack \
    --actor-user-id <your-user-id> --down 1
```

The runner refuses to revert if the `.up.sql` file has been edited since the
recorded SHA-256 was taken (exit code 6, tamper detection). If you legitimately
need to change an already-applied migration, write a new one that fixes the
problem; do not edit history.

**Exit codes** (greppable for incident response and CI):

| Code | Meaning |
|------|---------|
| 0    | success (or `--status` / `--dry-run` finished) |
| 2    | usage error |
| 3    | migrations directory missing/empty (only an issue for `--up`/`--down`) |
| 4    | filename validation error (must match `YYYY-MM-DD-NNN-slug`) |
| 5    | database call failed (migration content or psql error), the schema `public` holds an object that is not its owner's, or a transaction from before stayed open ("One owner", below) |
| 6    | SHA-256 mismatch on revert: file edited post-apply, refusing |
| 7    | invalid argument (e.g., `--down 0`) |

**One owner.** The database's routines and rules look their tables, functions,
operators and types up in the schema `public`, so everything in it belongs to
the role that owns the tables, or to an extension (`console_read` alone belongs
to `polaris_console_reader`), and every trigger on the tables calls a function of
the owner's in `public`. `--up`, `--down` and
`--sync-objects` (every deploy) take three steps before they run anything else,
and stop with exit code 5 at the first that does not pass:

1. They take the right to create in `public` from PUBLIC and from `polaris_app`,
   and commit that.
2. They wait until each transaction that was open in the database then has
   ended, 60 seconds at most, and name the process of one that has not.
   `POLARIS_MIGRATE_OPEN_TRANSACTIONS_TIMEOUT` sets another limit (`5min`). A
   dump holds a transaction open for as long as it runs, so deploy when it is
   done, or set the limit above its duration.
3. They list what in `public` is not its owner's. (A superuser that deploys to
   another owner's schema makes some views and plain routines of its own there;
   those stop nothing.)

A dry run takes the third step alone. `polaris-db-init.sh` refuses, before it
writes, a database that does not pass them. The third step's message names each
object with its owner, and after `HINT:` the statement a superuser runs in that
database:

- A partition, or an object of a superuser's, is given to the owner of the
  tables.
- A trigger function of the tables is given to the owner without the other
  role's text, which the server's log keeps. Until a deploy has written the rule
  again, its tables take no write from the application: run `--up` and
  `--sync-objects` right after the statement. Where `--sync-objects` then names
  a trigger function that nothing has written, it is no rule of Polaris, and the
  message has the statement that drops it.
- A trigger whose function stands outside `public` is dropped. Stop the
  application first and run `--sync-objects` right after: it makes the triggers of
  Polaris again, and until then the table is without that rule.
- Any other object is moved, as it is and with the owner it has, to a new schema,
  which nothing searches: `polaris_set_aside`, or where that exists
  `polaris_set_aside_2`, and so on.

A table of Polaris's own that another role made is moved like any other object.
The next deploy stops where it needs that table, except for `OperatorSession` and
`ZkVerificationNonce`: without them it passes, and sign-in or zero-knowledge
verification answers with an error. So make the table again before you start the
application.

A constraint, an index, a default, a policy, a view or a trigger holds the
functions, operators and types it uses by number, so one that was made beside
another role's goes on using it after the move. The third step stops at such a
one too, and names it. As its owner, drop it and make it again in one
transaction, with the search path `public` and its text from the release the
database was last deployed from: the file in `polaris_sql/` that makes it, or the
migration that did. Then look into how the other role's object came there.

A name is shown only as far as it consists of letters, digits, blanks and
`_ . , ( ) [ ]`. Any other character appears as `?`, and the statement then finds
the object by its number. Look at what was moved, and drop it once nobody needs
it. Create no objects of your own in `public`: give them a schema of their own.

Read the list before you run the statement. A routine of Polaris's own that
another role loaded stays in `public`, and its text is written anew, never taken
over as it stands:

1. Stop the application.
2. As a superuser, with the search path `public`, run for each such routine, in
   one transaction: `BEGIN;`, `ALTER ROUTINE <routine> OWNER TO <table_owner>;`,
   its whole definition, `COMMIT;`. The definition is the one in the numbered
   files of `polaris_sql/`, not an older one in `migrations/`: the
   `CREATE OR REPLACE` text, and for `civic_enrollment_summary` the
   `DROP FUNCTION` before it as well. `uc_convert_event_table_to_partitioned`
   alone has its text in `migrations/2026-09-05-003-event-table-partitioning.up.sql`.
3. Run `--up` again. Its statement no longer names these routines. Run that
   statement, then `--up` and `--sync-objects`.
4. Start the application.

The runner sets the search path `public` for every file. If you run one by hand,
start `psql` with `PGOPTIONS=-csearch_path=public`, and run `09_grants.sql`
outside a transaction block, because its first step commits.

**An authority without a first line.** `AgencyEvent` holds a `CREATED` line for
each authority. Where one is missing, `--sync-objects` writes it from the row as
it stands, with the actor `backfill`, and prints a `WARNING` with the numbers of
those authorities. It cannot say when the authority was created or who created
it: look for that in a backup.

**Backups + migrations.** Take a backup BEFORE applying a migration on
production. Polaris does not pause writes during the migration's transaction;
PostgreSQL transactional DDL handles isolation correctly, but if anything goes
wrong at the application-state level (a constraint that fails halfway through
a batched UPDATE, for example), restoring from the most recent pre-migration
backup is the recovery path. See [Backup & restore](#backup--restore).

**The registry itself is the audit-of-record.** Querying it shows exactly
which migrations have run, when, by whom, and against which file content (the
recorded SHA-256). It is append-only at the database level, so even a
compromised admin role cannot silently rewrite migration history.

### Certificate transparency monitoring

Polaris's TLS certs are issued by Let's Encrypt via Caddy's ACME client. Any
cert for `${POLARIS_DOMAIN}` issued by a DIFFERENT issuer is a sign of:

- A misconfigured Caddy that re-issued instead of renewed
- Compromised DNS allowing rogue ACME validation by a third party
- A CA mis-issuance attack (rare but real)

The CT monitor polls the public crt.sh log, compares against an
operator-maintained allowlist (`$STATE_DIR/ct-monitor/known.txt`, where
`STATE_DIR` is `POLARIS_STATE_DIR`, default `/tmp/polaris-state`), and alerts
on anything unexpected.

**Initial setup:**

```bash
# 1. Capture the current legitimate cert's SHA-256 fingerprint
echo | openssl s_client -connect ${POLARIS_DOMAIN}:443 \
                        -servername ${POLARIS_DOMAIN} 2>/dev/null \
    | openssl x509 -noout -fingerprint -sha256 \
    | awk -F= '{print $2}' | tr -d ': ' | tr '[:upper:]' '[:lower:]'

# 2. Add to allowlist
./scripts/polaris-ct-monitor.sh --add-known <fingerprint>

# 3. Verify
./scripts/polaris-ct-monitor.sh --list-known
```

**Daily cron** (recommended):

```cron
# /etc/cron.d/polaris-ct-monitor
# Run at 06:00 UTC daily; CT logs have ~2h propagation latency,
# so once a day catches every unexpected issuance within 24h.
0 6 * * * polaris cd /opt/polaris && ./scripts/polaris-ct-monitor.sh \
              --window-days 1 \
              --check ${POLARIS_DOMAIN} \
              >> /var/log/polaris/ct-monitor.log 2>&1
```

**On alert** (exit code 5):

The script logs anomalies to `$STATE_DIR/ct-monitor/anomalies.log`.
Investigate via the TLS procedure in [DR.md, section 4.5](DR.md). If the new
cert is a legitimate renewal (Caddy auto-renews about 30 days before expiry,
which produces a fresh fingerprint), add it to the allowlist:

```bash
./scripts/polaris-ct-monitor.sh --add-known <new-fingerprint>
```

If unfamiliar, treat as a SEV-2 incident; the cert may have been issued to an
attacker who controls a different CA path or the operator's DNS.

**Exit codes:**

| Code | Meaning |
|------|---------|
| 0    | No anomalies (all certs in window are in the allowlist OR no certs in window) |
| 2    | Usage error |
| 3    | `POLARIS_DOMAIN` not set + no `--check` argument |
| 4    | Network error (crt.sh unreachable; treat as inconclusive and retry next cycle) |
| 5    | Anomaly: UNKNOWN cert detected; investigate immediately |
| 6    | Malformed allowlist file |

### Anchoring the logs in Bitcoin

Decision 013 ([transparency-log.md](../design/transparency-log.md#public-chain-anchoring-decision-013)).
A checkpoint is the canonical JSON of the three logs' signed tree heads at one moment. Its
SHA-256 goes to public OpenTimestamps calendars, which commit many digests at once in a Bitcoin
transaction. Only the digest leaves the machine, and there is no key, account or fee. Once a
block holds it, anyone with the checkpoint and its proof can show what the logs held by that
block's time, and any later head of the same logs must extend it. The OpenTimestamps client is
your tool, not a Polaris dependency: `pip install opentimestamps-client`.

```bash
./scripts/polaris-chain-anchor.py checkpoint --url https://$POLARIS_DOMAIN --out anchors/$(date -u +%F)
ots stamp anchors/$(date -u +%F)/checkpoint.json
# Usually one to three hours later, once the calendars' transaction has six confirmations:
ots upgrade anchors/<day>/checkpoint.json.ots
./scripts/polaris-chain-anchor.py verify anchors/<day>/checkpoint.json anchors/<day>/checkpoint.json.ots \
    --out anchors/<day>/anchor.json
POLARIS_DB_USER=<schema owner> polaris-id anchor-record anchors/<day>/anchor.json
```

`verify` reads each block header from two public Esplora services, which must return the same
80 bytes, or from your own node: `--header HEIGHT=$(bitcoin-cli getblockheader $(bitcoin-cli
getblockhash HEIGHT) false)`. Exit 0 is anchored, 1 is still pending (upgrade again later), 2 is
refused. `anchor-record` decides the anchor again from the file before writing; it runs as the
schema owner, and the application role is refused with exit 3. The instance then publishes it at
`/api/v1/transparency/anchors`.

Anyone can check an instance against its anchors, with no account and no Polaris code beyond the
script and the detached verifier:

```bash
./scripts/polaris-chain-anchor.py check --url https://$POLARIS_DOMAIN
```

Every published anchor must verify, and each anchored head must be a prefix of that log today
(an RFC 6962 consistency proof). Exit 2 means an anchor does not verify or a log no longer
extends what was anchored. The second is the finding anchoring exists for: history was
rewritten after it was committed. `check` does not authenticate today's heads;
`polaris-transparency-monitor.py` does that against the log's key.

---

## Backup & restore

This section is the routine: take, verify, and restore a backup. Recovery
targets, the WAL-archiving path, and the incident procedures are
[DR.md](DR.md); the measured numbers are [DR-DRILLS.md](DR-DRILLS.md).

### Backup

`scripts/polaris-backup.sh` produces a single timestamped tarball containing
every durable component:

- `pg_dump` of the Polaris database (custom format), encrypted with the key
  in `POLARIS_BACKUP_KEY_FILE` (the script warns loudly when the key is unset
  and the dump goes out in plaintext)
- `database-settings.json`: the database's own settings (`ALTER DATABASE ... SET`
  and `ALTER ROLE ... IN DATABASE ... SET`: the revocation bound, the UTC clock,
  the anonymity floor and any you set), which `pg_restore` applies only with
  `--create`; the restore replays them
- `MANIFEST.json` with timestamps + SHA-256 hashes of each component

```bash
./scripts/polaris-backup.sh                    # writes /var/backups/polaris-<timestamp>.tar.gz
./scripts/polaris-backup.sh --dest /path/to/dir   # a different local directory
./scripts/polaris-backup.sh --verify-latest    # extracts + verifies most recent backup
```

### Backup schedule

The Linux installer wires `polaris-backup.timer` (daily 03:00 UTC) and
`polaris-backup-verify.timer` (Sunday 04:00 UTC). The cron equivalent:

```bash
# /etc/cron.d/polaris-backup
0 3 * * * polaris /opt/polaris/scripts/polaris-backup.sh --dest /var/backups/polaris
0 4 * * 0 polaris /opt/polaris/scripts/polaris-backup.sh --dest /var/backups/polaris --verify-latest
```

`/var/backups/polaris` is on the same disk as the database; copy the tarballs
off-host or enable the pgBackRest S3 repository
([HARDENING.md, section 11](HARDENING.md)).

Retention policy:

| Layer | Window | Where |
|---|---|---|
| Daily | 30 days | Local + offsite |
| Weekly | 12 weeks | Offsite (S3 / Glacier) |
| Monthly | 12 months | Cold storage |
| Yearly | Indefinite | Cold storage |

### Restore

`scripts/polaris-restore.sh` is the scripted counterpart to
`polaris-backup.sh`. It verifies every component's SHA-256 hash against the
in-band `MANIFEST.json`, then restores PostgreSQL. It fails closed without the
backup key and refuses to clobber a non-empty target database without
`--force`. While it runs it keeps the application out of the target: it takes
CONNECT from `polaris_app` and PUBLIC and ends the application's sessions before
it replaces anything. If it ends before `pg_restore` has begun, it gives CONNECT
back as it was. After that it gives CONNECT back only when every check has
passed, and `polaris_app` then has it also when it had none before. It restores a
target one run at a time: a run that finds another at work there changes nothing,
and two that start together may both stop so. A run whose own session there was
ended does not give CONNECT back, and says so. Run it as a superuser of the
database server.

```bash
# Standard path: restore into a fresh database
createdb polaris_restored
./scripts/polaris-restore.sh \
    /var/backups/polaris-20260514T030000Z.tar.gz \
    --target=polaris_restored

# Verify-only mode (manifest check, then list what would be restored)
./scripts/polaris-restore.sh \
    /var/backups/polaris-20260514T030000Z.tar.gz \
    --dry-run

# Restore into the running production stack. --force is required: the
# pre-flight refuses a non-empty target (exit 6) and the live DB always
# has tables.
./scripts/polaris-restore.sh \
    /var/backups/polaris-20260514T030000Z.tar.gz \
    --target=docker-stack --force

# Also cross-check the restored schema_version table against migrations/
./scripts/polaris-restore.sh <backup> --target=docker-stack --verify-schema-version
```

Exit codes (greppable for incident response):

| Code | Meaning |
|---|---|
| 0 | Restore succeeded |
| 2 | Usage error; `--target=docker-stack` beside the name of a database other than the stack's own, `polaris`, is one |
| 3 | Backup file not found |
| 4 | MANIFEST.json missing inside archive |
| 5 | Manifest hash verification failed |
| 6 | Target DB not empty; `--force` required |
| 7 | The target is not the backup (state may be partial): `pg_restore` failed, did not replace a table, view, sequence or routine of the backup, did not load a table's rows, or did not restore a constraint, index or trigger. Or the target could not be read, and nothing was restored |
| 8 | Filesystem audit-of-record restore failed |
| 9 | `docker` not available (when `--target=docker-stack`) |
| 10 | `schema_version` diverges from `migrations/`, or cannot be read (`--verify-schema-version`) |
| 11 | The restored privileges are not the backup's, or cannot be checked: every table, column, routine and sequence the dump holds, the public schema and the default privileges must carry the ACLs the same dump gives a new database. Also refused before anything is restored: a target with database-wide default privileges, other than those `polaris_app` set for the objects it creates itself, which are put back to PostgreSQL's built-in default and printed |
| 12 | The restored database settings are not the backup's (`database-settings.json`), or cannot be read or applied, or the backup records none (every Polaris database carries `09_grants.sql`'s). The target's own settings are replaced by the backup's and read back. A setting a role carries in the database that cannot be set again is left out and named, and the database's own are restored all the same; `polaris-backup.sh` names such a setting when the backup is made. A backup taken before 2026-10-10 records none and leaves the target's as they are. Decided after 11: when the privileges fail too, the restore prints both failures and exits 11 |
| 13 | The application could not be kept out of the target, or another run of the script is at work in it, so nothing was restored; or the restore is done and CONNECT was not given back (why, and the statements that give it back, are printed) |
| 14 | Something in the restored schema `public` is not its owner's, or the look for it failed; it is named, and after `HINT:` what to do about it and as which role; the last lines print the two commands that let the application in after that. Or the script's checkout has no such look in `polaris_sql/09_grants.sql`, and nothing was restored |

**When the application stays out.** A restore that was stopped, or that failed,
after `pg_restore` had begun leaves a database that may be part old and part
backup. So the script takes CONNECT again, ends the application's sessions, and
its last lines say that the application stays out. If it cannot do that, they
say so: stop the application. Put right what the restore named, then run the
same command again, with `--force`: when every check has passed, `polaris_app`
may connect. To let the application in without that, say when only a setting a
role carries is missing (exit 12), run the printed `GRANT` statements as the
database's owner. A restore that was stopped may have taken CONNECT from PUBLIC
too; the next one cannot know, so its last lines print the statement for the
roles of yours that connect through PUBLIC.

**When the schema is not its owner's alone.** `pg_restore` replaces what the
backup holds and leaves the rest of the target as it was, so what another role
had made in `public` is still there. The restore ends with the look
`polaris-migrate.sh` takes (its third step, "One owner" above): it stops with exit
code 14 at such an object, and the application stays out. What the owner made and
the backup does not hold stops nothing. Every other check has passed then, so the
way on is not another restore:

1. Do what the look says after `HINT:`, as the role it names, in the restored
   database. Where it printed none, it could not be read, and its lines say why.
2. Run the two commands the last lines print, `polaris-migrate.sh --up` and
   `polaris-migrate.sh --sync-objects`, with the server, the role and the database
   of this restore. Each looks again before it runs a migration or an object file,
   and the second gives `polaris_app` CONNECT.
3. PUBLIC does not get CONNECT back. Give it to each role of yours that needs it,
   by name: `GRANT CONNECT ON DATABASE polaris_restored TO your_role;`.
4. Take a new backup: the one you restored may hold the object itself, and a
   restore of it would bring the object back.
5. Look into how the object came there.

The privileges of the schema `public` come back as the backup has them. When they
let PUBLIC or `polaris_app` create there, the last line of a complete restore says
so: `polaris-migrate.sh --sync-objects` takes that right.

After restore:

```bash
# Count what the restored database holds; both commands only read
psql -d polaris_restored -c "SELECT count(*) FROM IdentityToken;"
psql -d polaris_restored -c "SELECT count(*), max(event_timestamp) FROM AuthAuditLog;"
```

Never run the SQL self-tests (`polaris_sql/08_tests.sql`) on a restored database: they write
sample records into it. They are for a test database.

If this was a real recovery (not a drill), **rotate every secret next**;
assume the prior secrets are also compromised. `--drop-old` keeps no retired
session key, so every session the old key signed ends:

```bash
./scripts/polaris-rotate-secret.sh polaris_secret_key --drop-old
./scripts/polaris-rotate-secret.sh polaris_db_password
./scripts/polaris-rotate-secret.sh polaris_db_root_password
```

Recovery objectives (RPO, RTO), the continuous WAL-archiving path that
tightens them (pgBackRest, offsite by env alone), point-in-time restore, and
the drill that measures them are owned by [DR.md, section 1](DR.md); do not
quote a number that is not in [DR-DRILLS.md](DR-DRILLS.md).

### What NOT to back up

- The codebase itself: that is in git
- `./logs/`: captured by your log aggregator
- Docker images: rebuilt from the Dockerfiles
- `secrets/`: sealed outside the backup tarball; generate fresh via
  `scripts/polaris-generate-secrets.sh` and use the same DB password as the
  restore source, OR rotate everything after restore (preferred)

### Retention policy

How long each class of audit row is kept is a decision recorded in the
database, not a number typed at the purge. `RetentionPolicy` holds one
effective row per (table class, jurisdiction) with the retention in days, a
justification, and the operator who set it. A fresh deployment ships with five
years for every class.

The CLI is the shortest path; the SQL below it is the same thing by hand.

```bash
# What is in force, and the cutoff each class resolves to.
polaris-id retention-show
polaris-id retention-show --jurisdiction=US-CA --history   # + superseded decisions

# Adopt a profile, or record a decision of your own. Both append: the previous
# decision is superseded, never edited. Admin only.
polaris-id retention-set --actor-user-id=7 --jurisdiction=US-CA --template=MINIMIZED
polaris-id retention-set --actor-user-id=7 --jurisdiction=US-CA \
    --table-class=AUTH_AUDIT --days=1095 \
    --justification="State retention schedule 4.2 for operator access records."
```

```bash
# What is in force right now.
psql -d polaris -c "
    SELECT table_class, COALESCE(jurisdiction, '(default)') AS jurisdiction,
           retention_days, set_by_user_id, effective_from
    FROM RetentionPolicy
    WHERE superseded_at IS NULL
    ORDER BY table_class, jurisdiction NULLS FIRST"

# What the purge will use for one class.
psql -d polaris -c "SELECT retention_days_for('VERIFICATION'), retention_cutoff('VERIFICATION')"

# Adopt a named profile for a jurisdiction. STANDARD-5Y is 1825 days for every
# class; MINIMIZED keeps the civic record at 1825 and holds operational
# history for 730. Admin only; both are engineering defaults, not legal
# determinations.
psql -d polaris -c "CALL uc_apply_retention_template('MINIMIZED', 'US-CA', <admin user_id>)"

# Or record a decision of your own. The justification is required and must be
# at least twenty characters: it is what an assessor reads.
psql -d polaris -c "
    INSERT INTO RetentionPolicy (table_class, jurisdiction, retention_days,
                                 justification, set_by_user_id)
    VALUES ('AUTH_AUDIT', 'US-CA', 1095,
            'State retention schedule 4.2 for operator access records.', 7)"
```

**Three things the database will refuse.**

- A retention shorter than 365 days. The floor is a CHECK constraint, so no
  configuration reaches below it. Lowering it is a schema change.
- Editing or deleting a policy row. Only `superseded_at` may change, and only
  forward. Replacing a decision appends a row; the previous decision and its
  justification stay readable.
- A purge inside the window. `uc_archive_purge` resolves the retention for
  every class it would delete from and raises if the cutoff is younger,
  naming the class and the earliest cutoff it would accept. It refuses rather
  than quietly purging less than asked.

If a purge fails with "cutoff is inside the retention window", the cutoff is
wrong or the policy is: either purge at an older cutoff, or record a shorter
retention first and say why. The design record is
[docs/design/retention.md](../design/retention.md).

### Audit-log archive + purge

The audit-log retention decision selected archive-then-delete via a dedicated
procedure. C1's append-only invariant is preserved at the constitutional level
by the archive + checkpoint chain; the table-level invariant is loosened for
DELETE on every table whose trigger runs `reject_audit_modification()` when
and only when `uc_archive_purge()` is running, and the procedure itself
deletes from four high-volume audit tables (`TokenLifecycleEvent`,
`VerificationEvent`, `EnrollmentStatusEvent`, `AuthAuditLog`).

**Purging per class (v9.235).** If the retention schedule differs by class,
a single cutoff cannot express it: a five-year purge leaves behind operational
history the schedule says can go, and a two-year purge is refused because it
falls inside the civic record's window. Archive from the policy instead, and
the purge follows it.

```bash
# Resolves a cutoff per class from RetentionPolicy and exports each table at
# its own boundary. --jurisdiction selects a jurisdiction's policy set.
./scripts/polaris-archive.sh --from-policy --dest=/var/backups
./scripts/polaris-archive.sh --from-policy --jurisdiction=US-CA --dest=/var/backups

# The purge reads the per-class cutoffs back out of the manifest. Nothing else
# changes: same verification, same coverage pre-check, same checkpoint.
./scripts/polaris-purge.sh \
    --archive=/var/backups/polaris-archive-<TIMESTAMP>.tar.gz \
    --actor-user-id=<admin user_id>

# What was actually deleted, and under which decision.
psql -d polaris -c "
    SELECT checkpoint_id, cutoff_source, COALESCE(jurisdiction, '(default)') AS jurisdiction,
           cutoff_lifecycle, cutoff_verification, cutoff_enrollment, cutoff_authaudit,
           rows_purged_total
    FROM LifecycleArchiveCheckpoint ORDER BY purged_at DESC LIMIT 5"
```

The purge refuses an archive whose per-class cutoffs fall inside the retention
now in force, so an archive taken under a longer-lived policy cannot be used to
purge under a shorter one. It also verifies every file in the archive against
the manifest before deleting anything: the carve-out's justification is that
the archive reconstitutes every purged row, and an archive edited after it was
written does not. Then it compares every row it would delete with the archive's,
by id and timestamp, in the transaction that deletes them. If one is not in the
archive it deletes nothing, prints the table, the two counts and the first ids,
and exits 3: read those rows, archive again, and purge with
the new archive.

To rehearse the whole chain on a database you can afford to change:
`bash scripts/polaris-retention-drill.sh`. It runs on every CI push.

**Two-step retention workflow (one cutoff for every class):**

```bash
# Step 1: produce a manifest-hashed archive of rows older than the
#         retention floor (5y = 1825 days; polaris-archive.sh's own default
#         is 365, polaris-rotate-logs.sh's is 1825).
./scripts/polaris-archive.sh --cutoff-days=1825 --dest=/var/backups

# Step 2: verify the archive (re-hashes every component against MANIFEST.json).
./scripts/polaris-archive.sh --verify-latest --dest=/var/backups

# Step 3: actually purge the matching rows from hot tables. This is
#         the deletion step; it requires --actor-user-id (must be admin).
./scripts/polaris-purge.sh \
    --archive=/var/backups/polaris-archive-<TIMESTAMP>.tar.gz \
    --actor-user-id=<admin user_id>

# Step 4: smoke. The hot tables now exclude the purged rows; the
#         LifecycleArchiveCheckpoint table has one new row recording
#         the SHA-256 + cutoff + per-table row counts.
psql -d polaris -c "
    SELECT checkpoint_id, purged_at, cutoff_timestamp,
           rows_purged_total, archive_uri
    FROM LifecycleArchiveCheckpoint
    ORDER BY purged_at DESC LIMIT 5"
```

**Non-repudiation chain.** Operators who need to answer "did event X
happen?":

1. Query the hot tables. If found, done.
2. If not, query `LifecycleArchiveCheckpoint` for cutoffs that would have
   covered when X was expected.
3. Retrieve the archive tarball at `archive_uri`; verify its SHA-256 matches
   `archive_sha256` in the checkpoint.
4. Extract; read the matching CSV file in the tarball; locate X.

**Archive custody is operator-discretion.** The procedure stores the URI
verbatim in `archive_uri`; the operator is responsible for keeping the archive
accessible at that URI for the chain to remain whole. If the archive moves,
append a new checkpoint row recording the move (the table is append-only; the
move itself is audit-of-record).

**What the GUC carve-out does and does not allow:**

| Action | Outside `uc_archive_purge` | Inside `uc_archive_purge` |
|---|---|---|
| DELETE on protected audit tables | rejected (insufficient_privilege) | permitted |
| UPDATE on protected audit tables | rejected | rejected |
| DELETE on LifecycleArchiveCheckpoint | rejected | rejected (no carve-out at this layer) |
| UPDATE on LifecycleArchiveCheckpoint | rejected | rejected |

`SET LOCAL polaris.purge_in_progress` is transaction-scoped; if the procedure
rolls back, the deletes and the checkpoint roll back together, atomically.

**Coverage.** `uc_archive_purge()` deletes from four tables:
`TokenLifecycleEvent`, `VerificationEvent`, `EnrollmentStatusEvent`,
`AuthAuditLog`. The GUC carve-out lives in `reject_audit_modification()`
itself and keys only on `polaris.purge_in_progress`, so while the transaction
is inside the procedure DELETE is open on all nine tables that share the
function: those four plus `IndividualErasureEvent`, `AnchorBatch`,
`TokenStateEpochLeaf`, `DuressEvent`, and `AuditAccessLog`. The procedure
simply does not delete from the other five. Only `AgencyTrustAttestation`
(`trg_attestation_immutable`, `enforce_attestation_immutability()`) and
`LifecycleArchiveCheckpoint` (`reject_checkpoint_modification()`) have
separate, carve-out-free triggers.

---

## Scaling

### When to scale

The measured single-host numbers are in
[PERFORMANCE-BASELINE.md](../reference/PERFORMANCE-BASELINE.md) (the
end-to-end baseline CI re-runs) and [SCALING.md](../reference/SCALING.md)
(the atlas at 10 million events). Past those, the architecture supports the
moves below. Each subsection names the inflection point at which it pays off
and the concrete recipe to apply.

### Connection pooling (pgbouncer): the default

**Inflection:** roughly 30-50 concurrent operators, 100 concurrent sessions,
or sustained 100+ verifications/sec. Without pgbouncer, Polaris's per-request
connection pattern saturates Postgres's `max_connections` ceiling (default
100). pgbouncer runs in session-pooling mode (transaction mode would leak the
operator's row-level-security scope from one client to the next; see
[per-authority-isolation.md](../design/per-authority-isolation.md)), so each
client connection holds one backend connection while it is open.

**Already shipped:** the production stack (`docker-compose.prod.yml`) places
pgbouncer between the app and Postgres by default. The app reads
`POLARIS_DB_HOST=pgbouncer` and `POLARIS_DB_PORT=6432`; pgbouncer forwards to
`postgres:5432` over TLS (`verify-ca`). No operator action needed for standard
deployments.

**The application's own pool** (`POLARIS_DB_POOL_SIZE`, lab record 017 phase 2d). Each
gunicorn worker keeps up to this many idle connections and hands one back to the next
request instead of opening a new one; every checkout resets the session (`DISCARD ALL`)
before the statement timeout and the operator's scope are applied again, and a pool is
keyed on the exact connection settings, so a connection opened as one role never serves a
request configured as another. The production compose file and the Helm chart set it to 1,
which is what a sync worker needs (it serves one request at a time); unset, the code opens a
connection per request as before. Measured on one host (below, and
[PERFORMANCE-BASELINE.md](../reference/PERFORMANCE-BASELINE.md#the-connection-pool)): 300 to
at least 800 verifications/s, p50 37 ms to 1.6 ms.

Because pgbouncer is in session mode, every idle pooled connection holds a backend
connection. Size it so that colours x workers x `POLARIS_DB_POOL_SIZE` plus the busy
connections stay within `PGBOUNCER_DEFAULT_POOL_SIZE`: the shipped 2 colours x 4 workers x 1
is 8 idle plus at most 8 busy, inside the default 20.

**Tuning knobs** (defaults in `docker-compose.prod.yml`):

| Setting | Default | Raise when |
|---|---|---|
| `PGBOUNCER_DEFAULT_POOL_SIZE` | 20 | App workers x 1.5 above this (so 30+ for 20 gunicorn workers) |
| `PGBOUNCER_MIN_POOL_SIZE`     | 5  | Cold-start latency matters; a pre-warmed pool reduces first-request P99 |
| `PGBOUNCER_RESERVE_POOL_SIZE` | 5  | Bursty traffic; the reserve absorbs spikes |
| `PGBOUNCER_MAX_CLIENT_CONN`   | 500 | Clients see "no more connections allowed" |
| `PGBOUNCER_MAX_DB_CONNECTIONS` | 50 | Must stay below Postgres `max_connections` minus admin headroom (~10) |
| `PGBOUNCER_SERVER_LOGIN_RETRY` | 1 | Never above a few seconds. PgBouncer's own default is 15 s, and on it the chaos drill measured a half-second Postgres crash as a 16.2 s outage for the application (v9.242); at 1 s it measures 1.9 s |
| `PGBOUNCER_DNS_NXDOMAIN_TTL` | 1 | Docker unregisters a container's name while it restarts; PgBouncer's 15 s default caches that failure for 15 s (v9.242) |
| `PGBOUNCER_SERVER_CONNECT_TIMEOUT` | 3 | Never above a few seconds: a connect that has not completed in 3 s is a dead or demoted peer. On the 15 s default the failover drill measured a connect started just before HAProxy marked the old leader down stalling every client for 15 s (v9.243) |
| `PGBOUNCER_TCP_USER_TIMEOUT` | 5000 ms | Never above a few seconds: a backend that stops answering mid-query (a frozen node) is retired in 5 s instead of TCP's minutes. On Kubernetes nothing else cuts the pool's connections to a frozen leader; the kind drill found the writes hanging until it was set (v9.244) |
| `PGBOUNCER_QUERY_TIMEOUT` | 15 s | A query with no answer for this long is cancelled and its server connection recycled: the backstop for a backend that vanishes mid-query (a deleted pod, a hung node) and is still TCP-healthy at every visible hop, so nothing else times out. Polaris's transactions are one short statement, so 15 s is pathological on any substrate (v9.244) |

**Operator commands:**

The pgbouncer admin console (`SHOW POOLS`, `SHOW CLIENTS`, `SHOW STATS`) is
intentionally disabled: the runtime `pgbouncer.ini` written by
[polaris_web/pgbouncer-entrypoint.sh](../../polaris_web/pgbouncer-entrypoint.sh)
sets no `admin_users` or `stats_users`, so the application role cannot issue
`PAUSE`/`RELOAD`/`SHUTDOWN` (least privilege), and the alpine pgbouncer image
ships no `psql`. Observe the pool from the outside instead:

```bash
# pgbouncer's own log (pool open/close, waits, auth failures)
docker compose -f polaris_web/docker-compose.prod.yml logs pgbouncer | tail -50

# Server-side view of the pooled connections
docker compose -f polaris_web/docker-compose.prod.yml exec -u postgres postgres \
    psql -d polaris -c "SELECT usename, state, count(*) FROM pg_stat_activity
                        WHERE usename = 'polaris_app' GROUP BY 1, 2;"
```

**Transaction pooling is always wrong here**, in this pooler and in any other you put in
front of the database: the operator's scope (`polaris.operator_agency_id`) is a session
setting, and a pooler in that mode hands it to the next client. Run it in session mode with
`server_reset_query = DISCARD ALL`, as the shipped one does. A revocation feed, a status
bundle or a signed document that answers `503` with `the revocation status cannot be signed
right now` was read under another authority's scope: look at the pooler's mode first.

### gunicorn worker tuning: `WEB_CONCURRENCY`

**Inflection:** sustained CPU utilization above ~70% on the app container, OR
p95 latency creeping above the request budget.

**Recipe:**

```bash
# In polaris.env (or the shell that runs the deploy):
export WEB_CONCURRENCY=8

# Then deploy as usual:
./scripts/polaris-deploy.sh prod
```

Rule of thumb: `WEB_CONCURRENCY = (2 x vCPU) + 1` for the gunicorn default
sync worker class. The default is 4 (suitable for 2-vCPU hosts). On an
8-vCPU host raise to 17. Above 16 workers, also raise
`PGBOUNCER_DEFAULT_POOL_SIZE` proportionally.

### Event-table partitions

The four append-only event tables (TokenLifecycleEvent, VerificationEvent,
EnrollmentStatusEvent, AuthAuditLog) are monthly range-partitioned on
`event_timestamp` ([../design/partitioning.md](../design/partitioning.md),
roadmap P2.1). New rows route to a monthly partition automatically; nothing in
the application changes.

- **Premaking months.** `uc_ensure_event_partitions(months_ahead)` creates the
  current month plus a buffer. The deploy calls it on every upgrade, and
  `polaris-partition-maintenance.timer` runs it monthly (the 2nd at 04:00 UTC).
  A month with no partition is not data loss (the row lands in the DEFAULT
  partition) but forfeits fast detach-based purge for that month, so keep the
  timer running. Run it by hand against the stack with
  `scripts/polaris-partition-maintenance.sh`.
- **Who makes them.** The role that owns the event tables. A partition belongs
  to the role that makes it, and the rules compare the current role with the
  partition's owner: in a month whose partition of `EnrollmentStatusEvent`
  belongs to another role no person can be added, in one whose partition of
  `VerificationEvent` does no verification can be recorded, and the purge of
  the rows in such a partition is refused. The script above and the timer run
  as `postgres`, which owns the tables of the shipped stack; on a database
  with another owner, call the manager as that owner. This lists every
  partition with another owner and should return nothing; a deploy stops at
  one and names the statement a superuser runs,
  `ALTER TABLE <partition> OWNER TO <table_owner>`:

  ```sql
  SELECT c.oid::regclass AS partition, c.relowner::regrole AS owner, p.relowner::regrole AS table_owner
    FROM pg_inherits i
    JOIN pg_class c ON c.oid = i.inhrelid
    JOIN pg_class p ON p.oid = i.inhparent
   WHERE p.relkind = 'p' AND p.relnamespace = 'public'::regnamespace AND c.relowner <> p.relowner;
  ```
- **Fast purge.** `uc_detach_event_partitions_before(cutoff)` detaches every
  whole month at or below the cutoff in O(1) (metadata only) and re-adds the
  append-only trigger to each detached table, which stays immutable until you
  archive and drop it. The retention purge (`uc_archive_purge`) still works by
  row-level DELETE; detach is the fast complement for whole months.
- **Inspect.** `\d+ verificationevent` lists the partitions; a row's home is
  `SELECT tableoid::regclass FROM verificationevent WHERE …`.
- **Upgrading a large pre-v9.245 deployment.** The migration converts the tables
  in place (it attaches the existing table as the DEFAULT partition, no copy);
  its only non-instant step is re-creating the indexes on that partition. On a
  very large table, build them `CONCURRENTLY` out of band before the migration
  so it adopts them instead of rebuilding.

### Read replica: for atlas-dominated read load

**Inflection:** the atlas API (`/api/atlas/*`) dominates request volume AND
p99 latency is above 200ms.

**Status (v9.246, roadmap P2.2):** shipped. When a replica is configured the
app routes its read-only surfaces (the atlas API, the verification list, the
token export) to it; correctness-critical reads (a verification decision,
issuance, a token's current state) stay on the primary. On the HA profile the
app dials the pooler's `polaris_ro` database, routed to the router's
`/replica` endpoint (`pg-router:5433`); a failover moves the replica the
router picks. Single node (no replica configured) is unaffected: every read
uses the primary.

**Configure it.** Set `POLARIS_DB_REPLICA_NAME` (the pooler's read database,
`polaris_ro` on the HA profile) on the app, and `POLARIS_DB_REPLICA_HOST` /
`POLARIS_DB_REPLICA_PORT` on the pooler so it serves `<db>_ro` onward to the
replica. Unset means single node.

**The staleness contract.** A read routed to the replica is eventually
consistent: at most `POLARIS_REPLICA_MAX_LAG_S` seconds behind the primary
(default 10). Beyond that, or if the replica is unreachable or cannot say how
far behind it is, the read falls
back to the primary (fresh) so the surface stays available; the fallback is
counted on `polaris_replica_failback_total`. These surfaces do not guarantee
read-your-writes, which is why only analytical reads route there. Every routed
response carries `X-Polaris-Data-Source` (`replica` or `primary-failback`) and,
when served from the replica, `X-Polaris-Replica-Lag-Seconds`; `/api/health`
reports the replica's lag and whether it is serving reads under the contract (a
lagging replica is informational, not unhealthy). `polaris-failover-drill.sh`
asserts the app serves reads from the replica, and that the surfaces stay up
across a failover.

### The HA profile: living with Patroni

Under [`docker-compose.ha.yml`](../../polaris_web/docker-compose.ha.yml)
([DEPLOYMENT.md](DEPLOYMENT.md#automated-database-failover-ha-profile)) the
database is two Patroni members behind `pg-router`. The day-2 surface is
`patronictl`, run inside either member:

```bash
P="docker compose -f polaris_web/docker-compose.prod.yml -f polaris_web/docker-compose.bluegreen.yml -f polaris_web/docker-compose.ha.yml exec postgres patronictl -c /var/lib/postgresql/patroni.yml"
$P list                                   # members, roles, timeline, lag
$P switchover --primary postgres --candidate postgres2   # planned; asks to confirm
$P history                                # every timeline change and why
$P show-config                            # the cluster parameters in the DCS
$P edit-config                            # change them (Patroni restarts what needs a restart)
```

A planned switchover is the way to restart or upgrade the leader's host:
switch the lease to the other member, work on the idle one, switch back. A
lost member rebuilds itself when it starts again (`pg_rewind`, or a fresh
clone if rewind cannot apply); `$P reinit postgres2` forces a fresh clone.
Never edit `postgresql.conf` on a member: Patroni owns it. The stack-level
proof that this holds under a leader loss, a lease partition, a switchover
and an etcd crash is [`scripts/polaris-failover-drill.sh`](../../scripts/polaris-failover-drill.sh),
run on every push; the measured numbers are in [FAILOVER.md](FAILOVER.md).

### Redis cluster: for high-QPS rate limiting

**Inflection:** sustained 500+ req/min/IP across distinct clients, OR
rate-limiter Redis latency p95 above 5ms.

**Status:** not shipped. The app's rate-limiter selection in `security.py`
discovers Redis via `POLARIS_REDIS_URL`; a Sentinel or Cluster endpoint can be
pointed at the same way. The shipped single instance runs with
`maxmemory 256mb` and `allkeys-lru`.

### PostGIS: withdrawn

The optional PostGIS path (`polaris_sql/13_postgis.sql`: a generated `geo` column on each event
table, GiST-indexed) served the Atlas's bounding-box layers. The Atlas reads no location since
step 4 of lab/strategy/009, and step 4c withdrew the path: migration 2026-10-02-005 drops the two
GiST indexes, and the file now creates nothing. There is nothing to enable. A database that had
it keeps the `geo` columns, unindexed, until the contract step drops them with `latitude` and
`longitude`; leave the extension installed until then, since the columns depend on it
([atlas-scaling.md](../design/atlas-scaling.md), "The PostGIS path, withdrawn").

### Vertical alternative

For most deployments the cheaper move is vertical scaling first, horizontal
second:

- More vCPU for the app, with the gunicorn workers raised to match: more throughput while the
  app tier is what binds (one replica at 1 vCPU served 1.96 times one at 0.5), and then the
  database binds ([SCALING.md](../reference/SCALING.md#sizing-a-deployment))
- 4 GB to 16 GB: enables larger `shared_buffers` for Postgres
- SSD to NVMe: cuts atlas p99 at large cardinality

These changes are operator-driven and do not require app code changes.

### Storage growth

`VerificationEvent` grows fastest. Planning rule (an estimate carried from the
v8.77 runbook, not a measurement; measure your own instance with
`pg_total_relation_size('verificationevent')`):

- ~300 bytes per VerificationEvent row (including indexes)
- 1M verifications/day gives ~330 MB/day, ~120 GB/year

Plan 5-year retention; the
[archive + purge pipeline](#audit-log-archive--purge) moves older rows to
cold storage with the non-repudiation chain intact.

---

## Monitoring & alerting

### Health check

`GET /api/health` (no auth; the shipped edge answers it 404 outside
`POLARIS_METRICS_ALLOW`, so read it at the app's own address) returns
structured JSON; the full payload and the per-component semantics are
specified in
[API.md](../reference/API.md#get-apihealth). The fields the thresholds hang
on:

- `status`: the worst per-component status; `healthy` or `degraded` answer
  HTTP 200, `unhealthy` answers HTTP 503
- `checks.database.latency_ms`: above 500 ms the component is `degraded`
- `checks.database.table_count`: below 20 is `degraded`, zero is `unhealthy`
- `checks.disk.free_gb` and `checks.disk.used_pct`: below 5 GB free or above
  85% used is `degraded`; below 0.5 GB free is `unhealthy`
- `checks.redis.status`: an unreachable Redis backend is `degraded` (the
  limiter fails closed), and so is a limiter that fell back to per-worker memory
  while `POLARIS_REDIS_URL` is set (Redis unreachable, or refusing the
  credentials, at start)
- `checks.zk_binary.status`: the prover binary present and executable
- `checks.clock.status`: this instance's clock against the database's (`skew_seconds`); `degraded` beyond 2 s, never `unhealthy`, since a wrong database clock skews every instance at once

`/api/health/live` (is the process alive) is what the container healthcheck and
the Kubernetes liveness and startup probes use. `/api/health/ready` (can this
instance serve: custody, the second witness, local disk) is what Caddy and the
Kubernetes readiness probe route on; it leaves the shared database to
`/api/health`, so a database failover does not take every instance out of
rotation. The contract is enforced by `HealthEndpointTests` in
`polaris_web/test_app.py`.

### Alerts and thresholds

The alert rules are a shipped, promtool-validated artifact:
[polaris-alerts.yml](../../deploy/observability/polaris-alerts.yml), its rules
labeled by the SEV ladder in [DR.md](DR.md). Every rule has
a runbook in [RUNBOOKS.md](RUNBOOKS.md), and the availability, latency, and
database-latency objectives the thresholds derive from are in
[SLOS.md](SLOS.md). Do not maintain a second threshold table here.

### Prometheus metrics (`/metrics`)

A Prometheus-compatible `/metrics` endpoint exposes time-series data
complementing `/api/health`'s point-in-time view. No authentication; it
carries the duress signal, so it must be reachable only by the operator's
monitoring, never the public internet ([HARDENING.md, section 10](HARDENING.md)).

**Edge exposure.** The shipped [polaris_web/Caddyfile](../../polaris_web/Caddyfile) answers
`/metrics`, `/api/metrics` and the three health answers with 404 unless the client address is in
`POLARIS_METRICS_ALLOW`, and unset it names no client. The rule keys on the address the edge sees, and behind a load
balancer or NAT that is a private address for every client on the internet, so a private-ranges
default would serve them all; `scripts/polaris-metrics-edge-drill.sh` asks through such a hop in
CI. A Prometheus on the stack's network scrapes `app:8000` directly; name a monitoring network
elsewhere in `POLARIS_METRICS_ALLOW` ([operability gate](../PRODUCTION-READINESS.md#operability-gate), OP-26).

**Scrape config example** (Prometheus `prometheus.yml`; the shipped one is
[deploy/observability/prometheus.yml](../../deploy/observability/prometheus.yml)).
Scrape the app directly on the stack network, as
[polaris_web/docker-compose.observability.yml](../../polaris_web/docker-compose.observability.yml)
does, rather than through the public domain:

```yaml
scrape_configs:
  - job_name: polaris
    metrics_path: /metrics
    scheme: http
    dns_sd_configs:
      - names: ['app', 'app-green']   # every app container, blue-green included
        type: A
        port: 8000
```

The shipped `deploy/observability/prometheus.yml` is exactly this, so the
overlay scrapes the stack it joins with no edit.

**Exposed metrics:**

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `polaris_requests_total` | counter | route, method, status | HTTP requests served |
| `polaris_request_latency_seconds` | histogram | route | Per-route request latency |
| `polaris_verifications_total` | counter | disclosure_level | VerificationEvent rows recorded through the app |
| `polaris_duress_events_total` | counter | | Duress-code matches recorded; `PolarisDuressEvent` pages on any increase |
| `polaris_agency_events_total` | counter | kind, agency_id | Issuances, revocations (by the token's issuing agency), and verifications (by the requesting agency): the per-agency velocity signal the `Polaris*Velocity` alerts compare against each agency's own trailing week |
| `polaris_quota_refusals_total` | counter | kind, agency_id | Writes refused by an `AgencyQuota` cap (`PolarisQuotaRefusals` pages on any increase) |
| `polaris_db_query_latency_seconds` | histogram | | DB round-trip (sampled on `/api/health` probes) |
| `polaris_app_info` | gauge | version | App metadata; value always 1; the label carries the data |
| `polaris_verify_witness_disagreements_total` | counter | | Sampled verifications where the second ML-DSA witness disagreed (`PolarisWitnessDisagreement` pages on any increase) |
| `polaris_replica_failback_total` | counter | | Read-only queries that fell back from the replica to the primary |
| `polaris_db_replica_lag_seconds` | gauge | replica | How far the read replica trails the primary; NaN when it did not answer; present where a replica is configured (`PolarisReplicaBehind`) |
| `polaris_db_replica_lag_limit_seconds` | gauge | replica | The staleness limit, `POLARIS_REPLICA_MAX_LAG_S`, beyond which reads go to the primary |
| `polaris_clock_skew_seconds` | gauge | | This instance's clock minus the database's; NaN when unmeasured (`PolarisClockSkew`) |
| `polaris_state_filesystem_bytes` | gauge | kind | Size (`size`) and free space (`free`) of the filesystem holding the state directory (`PolarisDiskFilling`) |
| `polaris_backup_last_success_timestamp_seconds` | gauge | kind | Unix time of the newest `dump`, `pgbackrest`, `dump-verified` and `restore-verified` backup on record; 0 for none (`PolarisBackupStale`, `PolarisBackupUnverified`, `PolarisRestoreUnverified`) |
| `polaris_db_archive_last_timestamp_seconds` | gauge | outcome | Unix time the database last archived (`archived`) or failed to archive (`failed`) a WAL segment; 0 for never (`PolarisArchiveFailing`) |

`/metrics` aggregates across all gunicorn workers (Prometheus multiprocess
mode), so an absolute counter is whole-app.

**Alerting stack:** the rules file ships alongside a
[prometheus.yml](../../deploy/observability/prometheus.yml) scrape config
wired to the shipped [alertmanager.yml](../../deploy/observability/alertmanager.yml)
routing and pager receiver, and a [README](../../deploy/observability/README.md).
CI runs `promtool` and `amtool` on all three and drills the duress page path
end to end (`scripts/polaris-page-drill.sh`); weekly, the chaos drill stops
both app colours until `PolarisAppDown` reaches the webhook through the same
rules and routing ([CHAOS-DRILLS.md](CHAOS-DRILLS.md)); the pager URL itself is yours
(a mounted file; [RUNBOOKS.md, Paging](RUNBOOKS.md#paging-wiring-the-receiver)).

### Per-agency quotas and velocity alerts

Quotas are the database's bound on what an AGENCY may do; the alerts are the
early sight of an agency changing behaviour before a quota exists or engages.
Both are per agency, never per person.

**Quotas.** `AgencyQuota` holds up to three caps per agency: issuances per
rolling day, revocations per rolling day (of the tokens that agency issued),
verifications per rolling hour (as the requesting agency). NULL = no cap of
that kind, no row = no caps, so nothing changes until you set one. Run
`quota-set` as the schema owner (`POLARIS_DB_USER`): the application's role
cannot set the bounds on an authority's own power, and is refused.

```bash
polaris-id quota-set 5 --verify-per-hour 500 --justification "First National Bank: contracted verification volume is ~300/h"
polaris-id quota-set 2 --issue-per-day 200 --revoke-per-day 20 --justification "PA bureau: enrollment capacity of two offices"
polaris-id quota-set 5 --verify-per-hour 0 --justification "verification cap lifted after the audit"   # 0 clears one cap
polaris-id quota-show
polaris-id quota-show --history          # what each cap replaced, and why
```

Setting a cap never overwrites the last one. The live row is superseded and a new
row appended, so who raised an agency's ceiling, when, and on what stated reason
stays readable; `quota-show` answers what is enforced now, `quota-show --history`
answers what it replaced. The database holds that shape rather than trusting the
writer: `uq_effective_agency_quota` allows one un-superseded row per agency and
`trg_agency_quota_immutable` refuses an edit of any decided field, refuses DELETE,
and makes superseding one-way (v9.424).

The `enforce_agency_quota` trigger binds every write path (the stored
procedures, the SQL console, a bulk loader) and is exact under concurrent
writers; a refused write is an HTTP 429 with the trigger's own sentence
(`quota exceeded: agency 5 has reached its verify quota of 500 per hour (AgencyQuota)`),
a `quota.refused` structured log line, and a `polaris_quota_refusals_total`
increment. The percentage bound on revocation velocity
(`trg_enforce_revocation_velocity`) still applies; whichever trips first
refuses. An uncapped agency pays one primary-key lookup per write.

**Revocation bounds.** `uc8_revoke_token` caps the share of an issuing agency's
tokens that may be revoked in a rolling window: 5.00% over 30 days by default,
overridable per agency. Raising an agency's ceiling is the single most consequential
per-agency setting in the schema, so it is kept, not edited, and it is set as
the schema owner (the application's role is refused, so a compromised application
cannot lift the bound it is held to):

```bash
polaris-id discretion-show                     # every bound, against the system default
polaris-id discretion-set 6 --max-revoke-percent 3 \
    --justification "county authority held below default to limit single-county exposure"
polaris-id discretion-set 6 --max-revoke-percent 40 --window-days 7 \
    --justification "coordinated reissue after the hardware recall, one cycle only"
polaris-id discretion-show 6 --history         # what each bound replaced, and why
```

`discretion-set` prints `LOOSENED from N%` in red when the new bound is higher than
the one it replaces, and `discretion-show` flags any agency sitting looser than the
system default. The previous bound is superseded rather than overwritten, and
`trg_discretion_policy_immutable` refuses an edit or a delete, so the record of who
raised a ceiling and on what stated reason survives at the database rather than by
convention. An agency with no bound in force is under the system default, which
`discretion-show` prints first so that case never reads as unconfigured.

**Relying parties.** Registering an outside relying party grants it standing to ask
this system about people, so `polaris-id rp-register` requires a `--justification` and
records it. Changing its policy afterwards is recorded too:

```bash
polaris-id rp-register "First National Bank" --require-holder-key \
    --justification "contracted verification volume, ~300/h, step-up required by contract"
polaris-id rp-policy <client_id> --no-require-holder-key \
    --justification "the bank's customers register their keys by Q4; step-up returns then"
polaris-id rp-history <client_id>              # every decision, and who made it
polaris-id rp-history --weakened-only          # only the bars that were lowered
```

On the Docker stack the database answers only on the stack's network, so
[`scripts/polaris-rp-register.sh`](../../scripts/polaris-rp-register.sh) runs `rp-register`'s
statements as the schema owner through the postgres container, with the same options; `rp-policy`
and `rp-history` still need a connection as the schema owner.

A change that REDUCES what the party must satisfy (the step-up turned off, a required
enrollment dropped, the context restriction lifted, the scope widened, the credential
re-enabled, the rate limit raised) is refused by the DATABASE without a 20-character
justification, so it is refused through psql as well. A tightening needs none. The record is
written by `trg_relying_party_audited` rather than by this CLI, so a change made any other
way appears in `rp-history` on the same terms.

**A relying party's login subjects.** What a relying party knows each holder by is made under a key of
its own. When it asks for the next one:

```bash
polaris-id rp-subject-renew <client_id> --overlap-days 90 \
    --justification "the bank asked for new subjects, letter of 3 March; it moves its accounts by June"
```

For those days a login gives the bank both subjects, and it moves each account it finds under the old
one ([auth-broker.md](../design/auth-broker.md)). The bank picks the length (0 to 366 days), because an
account whose holder does not log in by then is a new one afterwards. Renew once every application
process runs this release. On the Docker stack, as the schema owner:

```bash
cd polaris_web && docker compose -f docker-compose.prod.yml exec -T postgres psql -U postgres -d polaris -1 \
    -c "SET LOCAL polaris.actor = '<you>'" -c "SET LOCAL polaris.justification = '<why, at least 20 characters>'" \
    -c "SELECT * FROM uc_renew_login_subject('<client_id>', 90)"
```

To delete a relying party's row, delete its rows of `RelyingPartySubjectKey` first: the database refuses
the other order.

**Registration codes.** A holder registers a first key with a one-time code, made at the counter once
the person is identified and shown there once, to go on the slip they take home:

```bash
./scripts/polaris-registration-code.sh <credential> --days 30     # on the Docker stack
polaris-id registration-code <credential> --days 30               # where the database is reachable,
                                                                  # as polaris_registrar
```

The code lives 30 days unless `--days` says otherwise, 90 at most. A new code replaces one that was
not used, and none is made for a credential that is not live, or whose key was registered with a
code and is still live: that key is changed by its own signature. The login, its password and its
logging are in [SECRETS.md](SECRETS.md#41-the-login-that-makes-registration-codes).

**Velocity alerts.** `PolarisIssuanceVelocity`, `PolarisRevocationVelocity`,
and `PolarisVerificationVelocity` fire when one agency's last hour exceeds an
absolute floor (20 / 5 / 200) AND four times that agency's own trailing 7-day
hourly mean; `PolarisQuotaRefusals` fires on any refusal. The rules are
unit-tested with `promtool test rules` in CI, and the whole path (a cap held
under real traffic from the load generator, the database, `/metrics`, and the
log agreeing) is `scripts/polaris-abuse-drill.sh`. Runbooks:
[RUNBOOKS.md](RUNBOOKS.md).

### Changing the edge or database configuration

A Caddyfile change is applied live (v9.240). Edit
[`polaris_web/Caddyfile`](../../polaris_web/Caddyfile) and either run the
deploy, which reloads the edge as its step 5a, or reload it yourself:

```bash
docker compose -f polaris_web/docker-compose.prod.yml exec -T caddy \
    caddy reload --config /etc/caddy/Caddyfile --adapter caddyfile --address unix//config/admin.sock
```

A Caddyfile that fails to adapt is refused and the running configuration keeps
serving. Recreating the edge container (an image update) is a sub-second gap
for clients; `scripts/polaris-window-drill.sh` measures it on every push.

A PostgreSQL parameter that is reloadable takes effect with
`SELECT pg_reload_conf()` after `ALTER SYSTEM SET`; one that requires a restart
(`shared_buffers`, `wal_level`) needs `docker compose restart postgres`, which
the pooler turns into a second of latency rather than errors, as the same
drill shows. Pick a quiet minute for it all the same.

### Distributed tracing

Opt-in OpenTelemetry traces across the app and the database, joined to the
structured logs by the correlation id. OFF by default; one knob:

```bash
POLARIS_OTEL=1                                   # the switch (announced in the log stream)
OTEL_EXPORTER_OTLP_ENDPOINT=http://tempo:4318    # your collector (this is the overlay default)
```

With it on, every request gets a server span (name = the route template;
`http.target` is the query-stripped path; `polaris.request_id` carries the
correlation id) and every psycopg2 call a client span inside it carrying the
parameterized statement template only: never values, never identity. An
inbound `traceparent` is honoured only behind `POLARIS_TRUST_PROXY`,
symmetric with `X-Request-ID`. Health probes are excluded by default
(`POLARIS_OTEL_EXCLUDE=/api/health/live,/api/health/ready`). Sampling uses
the standard `OTEL_TRACES_SAMPLER[_ARG]` knobs.

### The Atlas basemap

The Atlas draws its events over a vector basemap. By default that is CARTO's
free dark-matter style, and the operator's browser fetches the style and its
tiles from `basemaps.cartocdn.com` on that one page: the tile coordinates of
an investigation, and the operator's address, leave the estate. Nothing else
in the console reaches a third party. A deployment that cannot allow even
that (an air-gapped network, or a privacy posture that forbids it) points the
Atlas at a self-hosted MapLibre style, and the page's Content-Security-Policy
follows the configured origin (v9.237):

```bash
POLARIS_ATLAS_BASEMAP_STYLE_URL=https://tiles.internal.example/dark/style.json
# or, served by the app itself from polaris_web/static:
POLARIS_ATLAS_BASEMAP_STYLE_URL=/static/basemap/style.json
```

Any MapLibre-compatible style works; the map falls back to plotted markers
over an empty globe if the style cannot be fetched.

**The join, in practice:** a caller quotes an `X-Request-ID`; TraceQL
`{span.polaris.request_id="<id>"}` finds the trace; a log line's `trace_id`
field finds the same trace; `docker logs polaris-app | jq
'select(.trace_id=="<id>")'` goes the other way. `tracing.py` documents the
vocation constraints (ephemeral ids, nothing persisted to the DB, exception
class names only).

### Grafana dashboards-as-code

The dashboards are committed JSON, not UI state:
[deploy/observability/grafana/](../../deploy/observability/grafana/)
provisions two dashboards (`polaris-overview`, the /metrics headliners with
the alert thresholds drawn in; `polaris-traces`, TraceQL panels keyed on the
correlation id) plus the Prometheus and Tempo datasources. Run the whole
stack as an overlay:

```bash
docker compose -f docker-compose.prod.yml -f docker-compose.observability.yml up -d
```

(Prometheus, Alertmanager, Tempo, Grafana on the stack network; Grafana on
`127.0.0.1:3000` only, because it can display the duress signal and so never
faces the public internet. See
[deploy/observability/README.md](../../deploy/observability/README.md).)
CI validates the dashboards and drills the OTLP wire path on every push
(`scripts/polaris-trace-drill.sh`).

---

## Encryption at rest

The production stack's `pg_data` volume is not encrypted by Polaris; at-rest
protection of the live database is host-level and operator-gated. What is
sensitive on disk, what is already protected (backups, transit), why the
control is the volume rather than the column, and the LUKS / managed-TDE /
fscrypt recipes with their verification step are all in
[ENCRYPTION-AT-REST.md](ENCRYPTION-AT-REST.md).

---

## Incident response

The severity ladder, the decision tree, and the recovery procedures by
failure class are [DR.md](DR.md); every alert has a runbook in
[RUNBOOKS.md](RUNBOOKS.md). The triage paths below are the ones that
start from a symptom rather than an alert.

### Database unreachable

`/api/health` returns 503 (`database: unhealthy`) and application pages fail
with the app's own error responses. Caddy keeps proxying, because its upstream
probe is `/api/health/live` (process liveness, no DB touch); a Caddy 502 means
the app itself is down (see [DR.md](DR.md), section 4.1).

1. `docker compose -f polaris_web/docker-compose.prod.yml ps`:
   is the postgres container up?
2. `docker compose -f polaris_web/docker-compose.prod.yml logs
   postgres | tail -50`
3. Check disk space: `df -h` (most common cause)
4. Check `pg_stat_activity` for stuck queries:
   `docker compose ... exec postgres psql -U polaris_app -c "SELECT
   pid, state, query_start, query FROM pg_stat_activity WHERE state
   != 'idle';"`
5. If recoverable, `docker compose ... restart postgres`. If not,
   restore from the latest backup ([DR.md, section 4.3](DR.md)).

### Suspected operator-credential compromise

1. **Immediate:** lock the affected operator account:

   ```sql
   UPDATE AppUser SET locked_until = now() + interval '30 days'
   WHERE username = '<compromised>';
   ```

2. **Audit:** review `AuthAuditLog` for the suspected window:

   ```sql
   SELECT event_timestamp, event_type, ip_address, user_agent, detail
   FROM AuthAuditLog
   WHERE username = '<x>'
     AND event_timestamp > now() - interval '7 days'
   ORDER BY event_timestamp DESC;
   ```

   Look for unusual IPs, unusual times.

3. **Review token actions** in the window (operators are not bound to an
   agency; review every lifecycle event and match the actor from the audit
   trail):

   ```sql
   SELECT event_id, token_id, actor_agency_id, event_type, event_timestamp, reason_code
   FROM TokenLifecycleEvent
   WHERE event_timestamp > '<compromise window start>'
   ORDER BY event_timestamp DESC;
   ```

   Any tokens issued / revoked / lost during the window need re-validation
   by an uncompromised operator.

4. **Rotate:** new password (`polaris-id user-passwd <username>`), new session
   secret if the compromise is widespread
   (`./scripts/polaris-rotate-secret.sh polaris_secret_key --drop-old` keeps no
   retired key, so every session ends; without `--drop-old` the retired key
   still verifies the sessions it signed).

5. **Document:** record a dated post-mortem
   ([DR.md, section 9, Post-incident review](DR.md); the internal summary
   template is section 8.4). If a new attack class was used, also update
   [DEVNOTES/known-gotchas.md](../../DEVNOTES/known-gotchas.md).

### Suspected takeover of the application

The edge stays shut from step 1 until step 6. Do not restart the host or
`polaris.service` before that. If the host must restart, run
`systemctl disable polaris` first, and enable it again at the end.

Work in the install's checkout, as root, in one bash shell. The commands are the
same on the single node, the blue-green profile and the HA profile:

```bash
source scripts/polaris-env.sh
C="docker compose -f polaris_web/docker-compose.prod.yml -f polaris_web/docker-compose.bluegreen.yml -f polaris_web/docker-compose.ha.yml"
sql() { $C exec -T "$1" psql -X -U postgres -d polaris -c "$2"; }
```

1. **Stop** the edge, the application and the pooler:

   ```bash
   $C stop caddy app app-green pgbouncer
   ```

2. **Keep the logs, then end the database sessions.** Repeat the second command
   until it returns no row; on the HA profile, with `postgres2` as well:

   ```bash
   (umask 077; $C logs --no-color --timestamps caddy app app-green pgbouncer >> ~/takeover.log)
   sql postgres "SELECT pid, client_addr, state, pg_terminate_backend(pid) AS ended FROM pg_stat_activity WHERE usename = 'polaris_app'"
   ```

   If the images are in doubt, run
   `POLARIS_BUILD_ARGS=--no-cache ./scripts/polaris-image-build.sh --stack prod`
   now, in a checkout you trust of the release that runs. If the host is in doubt,
   this section is not enough: go to
   [DR.md, section 4.7](DR.md#47-ransomware--encrypted-volume).

3. **Change the database password.** On the HA profile make `postgres` the leader
   first: the script writes through that member. `$P list` shows the leader, and
   `$P switchover --primary postgres2 --candidate postgres` moves the lease to
   it ([The HA profile](#the-ha-profile-living-with-patroni) defines `$P`).

   ```bash
   ./scripts/polaris-rotate-secret.sh polaris_db_password
   ```

4. **Withdraw** the sessions, the other secrets and the signing key:

   ```bash
   ./scripts/polaris-rotate-secret.sh polaris_secret_key --drop-old
   ./scripts/polaris-rotate-secret.sh polaris_redis_password
   ```

   Replace the signing key and declare the old one compromised
   ([KEY-CEREMONY.md](KEY-CEREMONY.md#the-old-key-may-be-known-to-somebody-else)).

   Give every operator who signed in during the window a new password. Then lock
   the accounts in doubt ([the section above](#suspected-operator-credential-compromise),
   step 1), in this order, because a new password lifts a lock:

   ```bash
   docker compose -f polaris_web/docker-compose.prod.yml run --rm --no-deps -u root --entrypoint sh \
     -v "$PWD/polaris_cli:/cli:ro" -v "$(polaris_secrets_dir)/polaris_db_root_password:/pw:ro" \
     --cap-add DAC_READ_SEARCH -e POLARIS_DB_HOST=postgres -e POLARIS_DB_USER=postgres \
     app -c 'POLARIS_DB_PASSWORD=$(cat /pw) exec python /cli/polaris.py user-passwd "$1"' sh <username>
   ```

   Give every enabled relying party a new secret in its own entry. The first line
   lists them; repeat the others for each. The last one prints the party's name and
   then its secret: without a name nothing was changed. Hand each party its secret
   by the way you use for that.

   ```bash
   sql postgres "SELECT client_id, org_name, scope, last_used_at FROM RelyingParty WHERE enabled ORDER BY org_name"
   SECRET=$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')
   HASH=$(printf %s "$SECRET" | $C exec -T app python -c 'import sys; from werkzeug.security import generate_password_hash as h; print(h(sys.stdin.read(), method="scrypt"))' | tail -n 1)
   [[ $HASH =~ ^scrypt:[0-9:]+[$][A-Za-z0-9]+[$][0-9a-f]+$ ]] && sql postgres "UPDATE RelyingParty SET client_secret_hash = '$HASH' WHERE client_id = '<client_id>' RETURNING org_name" && echo "$SECRET"
   ```

5. **Review** the window:

   - the sign-ins ([the section above](#suspected-operator-credential-compromise),
     step 2, without the line on the user name) beside Caddy's lines in
     `~/takeover.log`, and every lifecycle event (step 3 there);
   - every operator's security keys, with that operator, and every holder key
     recorded in the window, with its holder (`<window start>` is in UTC). The
     last line removes a security key that nobody knows:

     ```bash
     sql postgres "SELECT u.username, c.device_label, c.enrolled_at, c.credential_id FROM OperatorWebauthnCredential c JOIN AppUser u USING (user_id) ORDER BY 1, 3"
     sql postgres "SELECT token_id, event, recorded_at, left(public_key_hex, 16) AS key FROM HolderKeyEvent WHERE recorded_at >= '<window start>' ORDER BY recorded_at"
     sql postgres "DELETE FROM OperatorWebauthnCredential WHERE credential_id = '<credential_id>'"
     ```

   - the constraints, the triggers and the row counts
     ([the section below](#suspected-schema-tampering-dba-level-compromise),
     steps 2 to 4);
   - `Agency`, `AgencyTrustAttestation`, `IdentityToken` and `Individual` beside a
     backup from before the window, by hand. Restore it on another machine into a
     database of its own ([Restore](#restore), `--target=polaris_restored`), never
     into the stack.

6. **Open** when the way in is found and closed. If it reached further than the
   edge and the application (the host, the secrets directory, a backup), close it
   there and do steps 3 and 4 again first. If no release changes:

   ```bash
   docker start polaris-caddy
   ```

   For a corrected release, or after a build in step 2, run
   `$C stop app app-green`, then deploy
   ([Polaris version upgrade](#polaris-version-upgrade)): the deploy starts the
   edge. If it ends with an error, run `$C stop caddy` at once.

   Then replace the credentials that the old signing key signed, as
   KEY-CEREMONY.md says.

7. **Document:** record a dated post-mortem
   ([DR.md, section 9, Post-incident review](DR.md)). When it is done, delete
   `~/takeover.log`: it holds the address of everybody who used the edge.

### Suspected schema tampering (DBA-level compromise)

1. **Stop writes:** stop the application, on the blue-green profile both of
   them, and the pooler:

   ```bash
   source scripts/polaris-env.sh
   docker compose -f polaris_web/docker-compose.prod.yml -f polaris_web/docker-compose.bluegreen.yml stop app app-green pgbouncer
   ```

2. **Verify constraints intact:**

   The production image ships no `test_*.py` (see
   `check_prod_image_no_test_deps`), so run the suite from a repo checkout
   with the Python 3.12 venv, pointing the `POLARIS_DB_*` environment at the
   stack's database. The postgres container publishes no host port, so give
   the checkout reach into `polaris-net` first (a temporary forward such as
   `docker run --rm --network polaris_web_polaris-net -p 127.0.0.1:5432:5432
   alpine/socat TCP-LISTEN:5432,fork TCP:postgres:5432`, torn down afterwards):

   ```bash
   cd polaris_web && \
   POLARIS_DB_HOST=127.0.0.1 POLARIS_DB_PORT=5432 POLARIS_DB_NAME=polaris \
   POLARIS_DB_USER=postgres \
   POLARIS_DB_PASSWORD="$(cat secrets/polaris_db_root_password)" \
     python3 -m unittest test_check_constraints
   ```

   Every test should pass. A failure means a constraint the suite tests is
   not in force in this schema.

3. **Check append-only triggers:**

   ```sql
   SELECT t.tgname AS trigger_name, c.relname AS table_name,
          CASE WHEN t.tgenabled IN ('O', 'A') THEN 'on' ELSE 'OFF' END AS state
   FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid
   WHERE NOT t.tgisinternal
     AND (t.tgname LIKE '%\_append\_only' OR t.tgname LIKE '%\_immutable')
   ORDER BY trigger_name, table_name;
   ```

   Expected: every trigger named in the instances table of
   [audit-of-record.md](../design/audit-of-record.md), on the table that row
   names, with `state` `on` in every row. The partitions of an event table
   repeat their parent's trigger under the same name. A trigger that is
   missing or `OFF` means that table is not guarded.

4. **Check audit-table row counts:**

   ```sql
   SELECT 'lifecycle' AS table, count(*) FROM TokenLifecycleEvent
   UNION ALL SELECT 'verification', count(*) FROM VerificationEvent
   UNION ALL SELECT 'enrollment', count(*) FROM EnrollmentStatusEvent
   UNION ALL SELECT 'anchor-batch', count(*) FROM AnchorBatch
   UNION ALL SELECT 'attestation', count(*) FROM AgencyTrustAttestation
   UNION ALL SELECT 'duress', count(*) FROM DuressEvent;
   ```

   Compare against the latest backup. Any unexplained decrement indicates
   tampering.

5. **If tampering confirmed:** restore from backup. The audit log is the
   source of truth; if it has been tampered with, the system has lost its
   non-repudiation guarantee and a public disclosure may be required.

### Unbounded resource consumption

Symptom: gunicorn workers hung; CPU 100%; atlas API slow.

1. **Check the cache:** `GET /api/atlas/cache-stats`; a high miss rate
   suggests a query pattern not benefiting from the cache.
2. **Check for an attacker:** `docker compose logs caddy | grep 429`;
   Caddy rate-limiter rejections indicate brute-force.
3. **Check connection count:** `SELECT count(*) FROM
   pg_stat_activity WHERE usename = 'polaris_app';` If above 100, a
   connection leak; restart gunicorn:
   `docker compose ... restart app`.
4. **Check the ZK queue:** the Plonky2 prover is CPU-bound; a backed-up
   epoch close queue can starve other requests. Defer non-urgent epoch
   closes.

---

## Common errors

Start with the doctor. It judges every component of the Docker stack in the order a failure
propagates (each service and its healthcheck, the secret files, the production configuration
contract in a one-off container, the TLS edge, the app's own roll-up, the key register) and its
last line names the failing components, the first one first:

```bash
./scripts/polaris-doctor.sh        # exit 0: nothing failing; 1: something is, and it says which
```

`lab/strategy/006/doctor.sh` holds it to that in CI: with Redis stopped, PostgreSQL stopped, a
secret file emptied, or a setting production refuses, it names that first, and nothing after
each repair.

### "Caddy could not get certificate"

Cause: Let's Encrypt HTTP-01 challenge failed. Most often DNS has not
propagated, or TCP/80 is firewalled.

```bash
# Verify DNS
dig +short ${POLARIS_DOMAIN}
# Should match this host's public IP

# Verify port 80 is open from outside
curl -fsS http://${POLARIS_DOMAIN}/
# From a different host; should return 308 redirect to https

# Tail Caddy logs
docker compose -f polaris_web/docker-compose.prod.yml logs caddy | tail -50
```

### "/api/health reports zk_binary degraded (zk binary not present)"

`_health_check_zk_binary` reports `degraded`, not `unhealthy`, when the prover
is missing or not executable, so HTTP stays 200 and the overall status is
`degraded`. Cause: the production image was built without the Rust toolchain,
or the prover binary was not bundled.

```bash
# Verify binary exists in the running container
docker compose -f polaris_web/docker-compose.prod.yml exec app \
  ls -la /opt/polaris/zk

# If missing, force rebuild
docker compose -f polaris_web/docker-compose.prod.yml build --no-cache app
docker compose -f polaris_web/docker-compose.prod.yml up -d --force-recreate app
```

`Dockerfile.prod` has a `--build-arg POLARIS_ZK_BUILD=1` (default on) that
includes a release build of the Plonky2 prover in the builder stage. Set
`--build-arg POLARIS_ZK_BUILD=0` to skip if you do not need ZK epochs (for a
development restore, for example).

### "Postgres docker volume drift"

Cause: the password in `secrets/polaris_db_password` does not match what the
`pg_data` volume was initialized with. Common after restore-from-backup if
backups were taken under different secrets.

```bash
# OPTION A: rotate the secret to match the volume's expected password
echo "<the original password>" > secrets/polaris_db_password
chmod 0600 secrets/polaris_db_password
docker compose -f polaris_web/docker-compose.prod.yml up -d --force-recreate

# OPTION B: nuke the volume and re-initialize (destroys all data!)
docker compose -f polaris_web/docker-compose.prod.yml down -v
./scripts/polaris-deploy.sh prod
```

### "Login redirects to /login again"

Cause: `POLARIS_SECRET_KEY` was rotated with `--drop-old`, or rotated twice. A
plain rotation keeps the retired key, so the sessions it signed still verify;
after `--drop-old`, or a second rotation, they fail validation. Expected
behavior; operators must sign in again.

### "ZK prove takes >30 seconds"

The Plonky2 prover is CPU-bound. To improve:

1. Pin more CPUs to the app container (Compose `cpus:` on the `app` service)
2. Reduce leaves per epoch (close more often)

---

## Upgrades

### Polaris version upgrade

```bash
# Standard path, in the install's checkout (on a Linux host, /opt/polaris, as root)
git fetch --tags && git checkout vX.Y.Z    # or, following a branch: git pull --ff-only
bash scripts/polaris-generate-secrets.sh   # writes only the secret files a release adds
./scripts/polaris-deploy.sh prod --no-pull
```

Update the checkout first, so the secrets step and the deploy are the new
release's. `polaris-generate-secrets.sh` writes only the secret files that are
missing and never overwrites one; a release can add one. An install made at
v1.0.0-rc.70 or earlier lacks three files that `docker-compose.prod.yml` mounts
(`polaris_secret_key_fallbacks`, `polaris_redis_password` and
`redis_users.acl`), six with the HA/DR overlays; the generator writes all six.
It refuses, and names, a directory where a secret file belongs: Docker Compose
before 2.30 creates one at a secret file that is missing when the stack starts
(2.30 and later refuse to start instead), and every version creates one at a
missing bind-mounted file such as the pgBackRest fragment; the operator removes
it. The deploy refuses to start while a secret
file the stack mounts is missing, and names it: it reads the stack as
`docker compose config` resolves it, with the overlays in
`POLARIS_COMPOSE_EXTRA`, and checks again after its own `git pull`. A tag checkout has no branch,
so the deploy's own `git pull --ff-only` would fail; `--no-pull` skips it.
On a host whose secrets are sealed (age or awskms), the generator writes to
`polaris_web/secrets` in plaintext, and as adopting the store removed that
directory it writes every secret anew: seal only the files the deploy names as
missing, each with `./scripts/polaris-secrets.sh seal --only <name>`
(`redis_users.acl` is derived from `polaris_redis_password`: seal both or
neither), then
remove the plaintext directory as
[SECRETS.md, section 5.1](SECRETS.md#51-adopting-a-sealed-store) does (a full
`seal` would replace the live database passwords and signing key).

The deploy rebuilds every Polaris image (the app, the
edge, the pooler and the database), applies schema migrations idempotently,
re-applies the database objects (procedures, triggers, grants), recreates the
infrastructure containers whose image changed, and then the app
container(s). The DB volume is preserved.
[`scripts/polaris-upgrade-drill.sh`](../../scripts/polaris-upgrade-drill.sh)
runs this path from the previous release's own stack: nothing pending, every
image rebuilt, and a credential issued before the upgrade still verifies. With the
[blue-green profile](DEPLOYMENT.md#zero-downtime-deploys-blue-green-profile)
(`polaris_web/docker-compose.bluegreen.yml`, proven by
`scripts/polaris-rolling-drill.sh`) the roll is measured at zero dropped
requests; without it, service pauses while the single `app` container is
recreated.

**Under the HA profile, make `postgres` the leader first.** The deploy and
`polaris-migrate.sh` write to the database through the `postgres` member only,
and a replica refuses their writes. `$P list` shows the leader and
`$P switchover --primary postgres2 --candidate postgres` moves the lease to it
([The HA profile](#the-ha-profile-living-with-patroni) defines `$P`). The deploy
recreates `postgres` when its image changed, which can hand the lease to
`postgres2`; if the deploy then stops at its migrations (step 5b), it has not
replaced the app yet: switch back to `postgres` and run it again. Of this
profile's own services the deploy recreates `postgres` alone: `postgres2`,
`pg-router` and the three etcd members run the images they have until you
recreate them, one at a time.

Read [CHANGELOG.md](../../CHANGELOG.md) for the version you are upgrading to
before you upgrade: a line marked **Breaking** can ask for a step of yours.

**Upgrading from 1.0.0 or a release candidate of it.** Once the upgraded stack serves, do these five steps
once, in this order. The commands are for the Docker stack: run them in `/opt/polaris`, in one shell, and stop at
the first one that reports an error. The words in capitals are yours to fill in.

1. If the signing key lies in a file, [replace it](KEY-CEREMONY.md#replacing-a-key-that-lies-in-a-file) and declare the
   old one compromised with `SINCE='2000-01-01T00:00:00'`, as
   [The old key may be known to somebody else](KEY-CEREMONY.md#the-old-key-may-be-known-to-somebody-else) describes, for
   each authority that issues under it. Every credential the old key signed is then refused, and its holder needs a new
   one, so read that section to its end before you begin. A key in a PKCS#11 token or a KMS stays.
   If step 3 of that section refuses, it names the numbers of the authorities still on the old key. For each one you do
   not know, do step 2 of that section too, with its number, and run step 3 again. Step 4 below ends the trust in it.
2. List the authorities' keys, the trust in force, the accounts, the relying parties and the ended credentials, and compare each list with your own records:

   ```bash
   sql() { sudo docker exec polaris-postgres psql -X -U postgres -d polaris -c "$1"; }
   sql "SELECT a.agency_id, a.name, left(encode(sha256(convert_to(x.key, 'UTF8')), 'hex'), 16) AS key_sum, x.key = lower(a.signing_public_key_hex) AS current, COALESCE(k.status, 'not registered') AS status, (SELECT min(e.recorded_at)::date FROM AuthorityKeyEvent e WHERE e.agency_id = a.agency_id AND e.public_key_hex = x.key) AS recorded FROM Agency a LEFT JOIN LATERAL (SELECT lower(a.signing_public_key_hex) AS key WHERE a.signing_public_key_hex IS NOT NULL UNION SELECT e.public_key_hex FROM AuthorityKeyEvent e WHERE e.agency_id = a.agency_id) x ON true LEFT JOIN AuthorityKeyCurrent k ON k.agency_id = a.agency_id AND k.public_key_hex = x.key ORDER BY 1, 4 DESC"
   sql "SELECT t.attestation_id, x.name AS vouches, y.name AS vouched_for, c.context_type, t.attested_date::date, u.username AS signed_by FROM AgencyTrustAttestation t JOIN Agency x ON x.agency_id = t.attesting_agency_id JOIN Agency y ON y.agency_id = t.attested_agency_id JOIN VerificationContext c ON c.context_id = t.context_id JOIN AppUser u ON u.user_id = t.signed_by WHERE t.revocation_date IS NULL ORDER BY 1"
   sql "SELECT user_id, username, role, is_active, created_at::date FROM AppUser ORDER BY 1"
   sql "SELECT rp_id, client_id, org_name, enabled, created_at::date FROM RelyingParty ORDER BY 1"
   sql "SELECT token_id, status, issued_date::date, expiration_date FROM IdentityToken WHERE status IN ('REVOKED', 'LOST', 'EXPIRED') ORDER BY 1"
   ```
   `key_sum` is computed from the whole key. Compute it for the key you expect, and compare all 16 characters. For an
   authority that signs here:

   ```bash
   sudo docker exec polaris-app python custody.py public-key --agency NUMBER | tail -n 1 | tr -d '\n' | sha256sum | cut -c1-16
   ```

   For any other authority, from the public key it sent you:

   ```bash
   printf %s PUBLIC_KEY_HEX | tr A-F a-f | sha256sum | cut -c1-16
   ```

   Compare these sums, not the beginnings of the keys.
3. Where the first list shows a key that is not that authority's own, compute the sum of the key you expect once more. If
   the listed one still differs, declare the listed key compromised. An earlier key of that authority that your records
   name is not strange: leave it. One they do not name is strange, also when it is marked `current`, `retired` or
   `compromised`. Declaring a key cannot be taken back, so copy the authority's number and the 16 characters of `key_sum`
   from the list into the first line:

   ```bash
   AUTHORITY=NUMBER SUM=KEY_SUM
   OWN=$(sudo docker exec polaris-app python custody.py public-key --agency "$AUTHORITY" | tail -n 1)
   OTHER=$(sudo docker exec polaris-postgres psql -X -U postgres -d polaris -qtAc "SELECT key FROM (SELECT lower(signing_public_key_hex) AS key FROM Agency WHERE agency_id = $AUTHORITY UNION SELECT public_key_hex FROM AuthorityKeyEvent WHERE agency_id = $AUTHORITY) k WHERE left(encode(sha256(convert_to(key, 'UTF8')), 'hex'), 16) = '$SUM' AND key <> '${OWN:?this install could not read its own key}'")
   sudo scripts/polaris-key-event.sh compromise "$AUTHORITY" "$OTHER" --effective-at 2000-01-01T00:00:00
   ```

   If it answers `PUBLIC_KEY_HEX must be hex` or `no accepted public key`, nothing was recorded. First check the number and
   the 16 characters you copied: with a wrong one it finds no key and answers the same. If both are right, it is the key
   this install signs with, or the text there is no key. Run the line below before you go on with the next one. It takes
   out a text that is not hex, because a checker refuses the whole trust list while one stands there. `UPDATE 0` means
   there was none:

   ```bash
   sql "UPDATE Agency SET signing_public_key_hex = NULL WHERE agency_id = $AUTHORITY AND signing_public_key_hex ~ '[^0-9A-Fa-f]' RETURNING name"
   ```

   Leave a key alone that the list also shows under the authority it belongs to: a compromised key
   counts as compromised for every authority. If the strange key was the current one of an authority you know, register that
   authority's own key again, from the day it was first used, in UTC; without the date it counts only from now:

   ```bash
   sudo scripts/polaris-key-event.sh register "$AUTHORITY" OWN_KEY --effective-at YYYY-MM-DDT00:00:00
   ```

   For an authority that signs here, `sudo docker exec polaris-app python custody.py public-key --agency "$AUTHORITY"` prints
   that key. For any other authority it prints this install's key, so take the one the authority sends you.
4. End each trust you did not give, and each trust in an authority you do not know: `sql "CALL uc10_revoke_attestation(TRUST, 'not given by us', YOUR_USER_ID)"`, with the `attestation_id` from the second list and the `user_id` of your own admin account. A trust ended by mistake is given again by signing a new one. A trust list or manifest fetched earlier stays valid until it expires.
5. End what else is not yours: `sql "UPDATE AppUser SET is_active = false WHERE user_id = ACCOUNT RETURNING username"` for an account, `sql "UPDATE RelyingParty SET enabled = false WHERE rp_id = PARTY RETURNING org_name"` for a relying party. The holder of a credential in the last list that you did not end needs a new one, through the [recovery ceremony](../design/recovery-ceremony.md).

When all five are done, take a new backup (`sudo scripts/polaris-backup.sh`). One made earlier holds the state
before these steps, and restoring it brings back what they ended.

A revocation feed or status bundle signed before the upgrade runs out within its own window, at most 24 hours by
default; a new one can be fetched as soon as the upgraded stack serves.

**The anonymity floor.** A production database initialised before 2026-10-08
(every release up to 1.0.0-rc.70) kept the notional sample's
`polaris.min_epoch_anonymity_set` of 1, so `uc11_close_epoch` could close epochs
smaller than 20. The object sync this upgrade runs raises exactly that 1 to 20 and stops
the upgrade if the floor then reads below 20; a floor you set to another value
stays, with a warning when it is below 20. A floor of exactly 1 is taken to be
the sample's and raised: a production floor of 1 does not survive an upgrade. The Linux installer and the chart's
migration Job do the same
([epoch-cadence.md](../design/epoch-cadence.md)).

**Upgrading across v9.239.** The edge now runs as uid 1000 and listens on
8080/8443 behind the host's 80/443. A deployment created earlier has
`caddy_data` and `caddy_config` volumes owned by root, which the new edge could
neither read (the ACME account and certificates) nor write (renewals).
`polaris-deploy.sh` re-owns both volumes once before it starts the edge. If
you bring the stack up some other way, do it by hand first:

```bash
for v in polaris_web_caddy_data polaris_web_caddy_config; do
    docker run --rm -v "$v:/v" \
      alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc \
      chown -R 1000:1000 /v
done
```

**Upgrading across the Redis ACL (lab record 017, phase 4a).** Redis now loads
its users from `redis_users.acl`, and the app authenticates as `polaris` with
`polaris_redis_password`; production refuses to start without the password
file. A deployment created earlier has neither file. Run
`./scripts/polaris-generate-secrets.sh` once before the upgrade: it writes the
two missing files and leaves every existing one as it is. A Helm release adds
both keys to its generated Secret on upgrade; an `existingSecret` must gain
them (`kubectl create secret ... --from-file=polaris_web/secrets/` again).

**Upgrading across the Redis persistence change.** Redis now writes no
append-only file and no snapshot, and its `/data` is in memory. A deployment
created earlier keeps the old Redis volume, and the files written to it before
the upgrade name the credential-hash prefixes, client IPs and client_ids the
rate limiter counted. Delete it once the upgraded stack is running. Compose,
in the project the deploy runs (`polaris_web` unless you set another name):

```bash
docker volume ls --filter label=com.docker.compose.volume=redis_data   # names it
docker volume rm polaris_web_redis_data
```

On Kubernetes the upgrade replaces the Redis pod, and its emptyDir goes with
it. A release first installed with the Redis StatefulSet still has its claim:
`kubectl -n <namespace> delete pvc data-<release>-redis-0`. A copy of the
Docker volumes or of a node's disk taken before the upgrade holds the same
files.

### Postgres version upgrade

The `postgres` service is a built image (`Dockerfile.postgres`, pinned to a
`postgres:16-alpine` digest). A major-version move (16 to 17) is a
dump-and-restore with the shipped scripts. Plan a window; the database is
down for the duration.

```bash
# 1. Backup, and keep the tarball's path
./scripts/polaris-backup.sh --dest /var/backups/polaris

# 2. Stop the stack
docker compose -f polaris_web/docker-compose.prod.yml down

# 3. Change the FROM line in polaris_web/Dockerfile.postgres to the new major

# 4. Set the old cluster aside, keeping it until step 6. Run this step once: it refuses when
#    the copy already exists, because a second run would copy the new cluster over the only
#    copy of the old one. The volume is found by its compose labels, and the project is read
#    as polaris-deploy.sh reads it, with polaris.env loaded (scripts/polaris-env.sh); the
#    domain only lets the file parse and does not name the project. A name match can pick
#    another stack's volume on the same host.
P=$(. scripts/polaris-env.sh && cd polaris_web && POLARIS_DOMAIN="${POLARIS_DOMAIN:-x}" docker compose -f docker-compose.prod.yml config | sed -n 's/^name: //p')
V=$(docker volume ls -q --filter "label=com.docker.compose.project=$P" \
      --filter label=com.docker.compose.volume=pg_data)
if [ -z "$P" ]; then
  echo "docker compose config failed: run this from the repository root, and check the compose file parses. Stop here."
elif [ "$(printf '%s\n' "$V" | grep -c .)" -ne 1 ]; then
  echo "expected one pg_data volume in project '$P', found: '$V'. Stop here."
elif docker volume inspect "${V}_old" >/dev/null 2>&1; then
  echo "${V}_old already exists (step 4 ran before, or an earlier upgrade left it). Stop here."
else
  docker volume create "${V}_old" &&
  docker run --rm -v "$V:/from:ro" -v "${V}_old:/to" \
    alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc \
    cp -a /from/. /to/ &&
  docker volume rm "$V"
fi

# 5. Rebuild and bring the stack up on an empty cluster, upgrade pgBackRest's stanza to it, then
#    restore into it and take the new major's first full backup. Until the stanza is upgraded
#    the deploy's pgBackRest step reports error [028] (the old cluster's stanza), and WAL would
#    accumulate during the restore. Whether the stack archives (POLARIS_PGBACKREST_ENABLED, on
#    unless 0) is asked of the stack: polaris.env sets it, and this shell may not have read it.
./scripts/polaris-deploy.sh prod --no-pull
ARCHIVING=$(docker compose -f polaris_web/docker-compose.prod.yml exec -T postgres printenv POLARIS_PGBACKREST_ENABLED)
[ "$ARCHIVING" = 0 ] ||
  docker compose -f polaris_web/docker-compose.prod.yml exec -u postgres postgres \
    pgbackrest --stanza=polaris stanza-upgrade
./scripts/polaris-restore.sh /var/backups/polaris/<step-1 tarball> \
    --target=docker-stack --force --verify-schema-version
[ "$ARCHIVING" = 0 ] ||
  docker compose -f polaris_web/docker-compose.prod.yml exec -u postgres postgres \
    pgbackrest --stanza=polaris --type=full backup

# 6. Only once step 5 printed "schema_version table matches migrations/ on disk" and the
#    stack serves, delete the old cluster's copy. The names are looked up again, without
#    needing the deploy's variables, so a new shell works; compose names the volume <project>_pg_data.
P=$(. scripts/polaris-env.sh && cd polaris_web && POLARIS_DOMAIN="${POLARIS_DOMAIN:-x}" docker compose -f docker-compose.prod.yml config | sed -n 's/^name: //p')
if [ -n "$P" ]; then docker volume rm "${P}_pg_data_old"
else echo "docker compose config failed: run this from the repository root, and check the compose file parses."; fi
```

Until step 6, `<project>_pg_data_old` holds the old major's cluster untouched. To go back,
restore the `FROM` line, then put the copy back into the cluster's volume (created with
compose's labels if step 5 never made it), redeploy, and upgrade pgBackRest's stanza to the
old cluster (step 5 moved it to the new one) with a full backup. A new shell works here too:

```bash
P=$(. scripts/polaris-env.sh && cd polaris_web && POLARIS_DOMAIN="${POLARIS_DOMAIN:-x}" docker compose -f docker-compose.prod.yml config | sed -n 's/^name: //p')
V="${P}_pg_data"
if [ -z "$P" ] || ! docker volume inspect "${V}_old" >/dev/null 2>&1; then
  echo "docker compose config failed (run from the repository root, check the compose file parses), or no ${V}_old to roll back to. Stop here."
else
  docker compose -f polaris_web/docker-compose.prod.yml down
  docker volume inspect "$V" >/dev/null 2>&1 ||
    docker volume create --label com.docker.compose.project="$P" \
      --label com.docker.compose.volume=pg_data "$V"
  docker run --rm -v "${V}_old:/from:ro" -v "$V:/to" \
    alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc \
    sh -c 'find /to -mindepth 1 -delete && cp -a /from/. /to/' &&
  ./scripts/polaris-deploy.sh prod --no-pull &&
  ARCHIVING=$(docker compose -f polaris_web/docker-compose.prod.yml exec -T postgres printenv POLARIS_PGBACKREST_ENABLED) &&
  if [ "$ARCHIVING" != 0 ]; then
    docker compose -f polaris_web/docker-compose.prod.yml exec -u postgres postgres \
      pgbackrest --stanza=polaris stanza-upgrade &&
    docker compose -f polaris_web/docker-compose.prod.yml exec -u postgres postgres \
      pgbackrest --stanza=polaris --type=full backup
  fi
fi
```

### TLS certificate renewal

Caddy auto-renews about 30 days before expiry. No manual action is needed.
Confirm the live certificate's dates:

```bash
openssl s_client -connect ${POLARIS_DOMAIN}:443 -servername ${POLARIS_DOMAIN} </dev/null 2>/dev/null \
  | openssl x509 -noout -issuer -dates
```

If `notAfter` is under 30 days out, renewal is failing: read the Caddy logs
(the "Caddy could not get certificate" entry above) and follow
[DR.md, section 4.5](DR.md). A renewal produces a new fingerprint for the
[CT monitor](#certificate-transparency-monitoring) allowlist.

---

## Decommissioning

If you ever need to retire a Polaris instance:

1. **Final backup**, then copy the tarball off the host

   ```bash
   ./scripts/polaris-backup.sh --dest /var/backups/polaris
   ```

2. **Notify dependent verifiers.** Anyone consuming `/api/federation/*` or
   `/api/zk/*` needs the migration window.

3. **Set all operators to read-only**

   ```sql
   UPDATE AppUser SET role = 'auditor' WHERE role != 'auditor';
   ```

4. **Stop accepting new tokens** by deprecating every algorithm;
   `uc1_issue_token` refuses issuance under a deprecated algorithm while
   verification of existing tokens continues:

   ```sql
   UPDATE CryptographicAlgorithm SET deprecation_date = CURRENT_DATE
   WHERE deprecation_date IS NULL OR deprecation_date > CURRENT_DATE;
   ```

5. **Cool-down window** (recommended 30 days): verifications continue
   working; no new issuance.

6. **Final audit export**

   ```bash
   pg_dump -Fc polaris -t TokenLifecycleEvent -t VerificationEvent \
     -t AuthAuditLog -t DuressEvent -t AnchorBatch \
     -t AgencyTrustAttestation -f final-audit-$(date +%Y%m%d).dump
   ```

7. **Tear down**

   ```bash
   docker compose -f polaris_web/docker-compose.prod.yml down -v
   ```

8. **Preserve audit volumes.** `pg_data` should be archived per your
   retention policy. The audit-of-record discipline requires that these never
   be destroyed without a documented sunset decision.

---

## Related documents

For each task below, see the document named.

- Application code internals: [CONTRIBUTING.md](../../CONTRIBUTING.md), [DEVNOTES/](../../DEVNOTES/README.md)
- Cryptographic algorithm choice: [PQC-POSTURE.md](../reference/PQC-POSTURE.md), [SECURITY.md](SECURITY-CONTROLS.md)
- Schema design: [DATA-MODEL.md](../reference/DATA-MODEL.md)
- Threat model: [docs/design/threat-model.md](../design/threat-model.md)
- API reference: [API.md](../reference/API.md)
- Privacy posture: [PRIVACY.md](PRIVACY.md)
- WebAuthn and hardware-token operator auth: [WEBAUTHN-ROLLOUT.md](WEBAUTHN-ROLLOUT.md)
- Disaster recovery targets and the drill ledger: [DR.md](DR.md), [DR-DRILLS.md](DR-DRILLS.md)
- Restore procedures by failure class: [DR.md](DR.md)
- High availability (streaming standby, failover): [FAILOVER.md](FAILOVER.md)
- Developer tooling (pre-commit hooks, test discipline): [CONTRIBUTING.md](../../CONTRIBUTING.md)

---

*Last verified against the code: 2026-09-02 (v9.199).*
