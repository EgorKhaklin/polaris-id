# DEVNOTES/known-gotchas.md

Traps in this codebase and its tools, for a contributor. Add an entry when something
costs you an hour. An accepted security finding, a new attack class seen in an incident,
or a temporary logging change is recorded here too.

## Database

### The test suites empty the database they are pointed at

`reload_sample_data()` in `polaris_web/test_app.py` truncates and reloads the database
`POLARIS_DB_NAME` names (default `polaris_test`). Point it at a database you can lose.
The reload runs as the schema owner: when the application connects as `polaris_app`,
set `POLARIS_TEST_RELOAD_USER` to the owner role.

### A test run can lock the admin account

Five wrong passwords within ten minutes lock an account for fifteen minutes. To unlock
it in a development database:

```sql
UPDATE AppUser SET locked_until = NULL, failed_login_count = 0;
```

### Most instants are `TIMESTAMP` without a time zone, in UTC

The default of such a column reads `(CURRENT_TIMESTAMP AT TIME ZONE 'UTC')`; a
`TIMESTAMPTZ` column takes the instant itself. A routine that reads the clock carries
`SET timezone = 'UTC'`. Keep that line in a
`CREATE OR REPLACE`; `check_database_instants_read_the_utc_clock` requires both. The
application sets `PGTZ=UTC` on its own sessions, and compares stored instants with the
database's clock (`_db_now()`), not with Python's.

### A changed parameter list makes a second function

`CREATE OR REPLACE FUNCTION` replaces only an identical signature. When you change the
parameters, `DROP FUNCTION IF EXISTS` the old signature first, as
`polaris_sql/11_atlas.sql` does.

### The algorithm's column is `name`

`CryptographicAlgorithm` has `name`, not `algorithm_name`.

### Peer authentication refuses `psql -U postgres`

On Linux a local socket connection checks the operating-system user, not the `-U` flag.
Run the command as that user: `sudo -u postgres psql`.

### A Docker volume keeps its first password

If the database password in the environment differs from the one the volume was
initialized with, the application cannot connect. `./polaris.sh reset` removes the volume
after asking, **with the data in it**, and the next start makes a new one.

## Web application

### `script-src 'self'` blocks inline JavaScript

The Content-Security-Policy set by `apply_security_headers()` in
`polaris_web/security.py` blocks inline `<script>` blocks and inline handlers
(`onclick=`, `onsubmit=`, `onchange=`). Put JavaScript in `polaris_web/static/` and
load it with `src`. For a confirmation or a submit on change, use `data-confirm="..."`
or `data-submit-on-change`, served by `static/confirm-submit.js`. The
`application/json` data block in `atlas.html` is data, and the browser does not run it.

`check_csp_forbids_unsafe_inline` reads the policy, not the templates: try a new page
in a browser.

### Jinja reads inside HTML comments

`{{ ... }}` and `{% ... %}` run inside `<!-- -->`. Use a Jinja comment, `{# ... #}`.

## Shell and tools

- **Bash on macOS is 3.2.** A here-document inside `$( ... )` with an unpaired backtick
  in its body fails to parse, even with a quoted delimiter.
- **`stat` differs.** macOS: `stat -f %m file`. Linux: `stat -c %Y file`.
- **`awk`.** The array argument to `match()` is a GNU extension; macOS `awk` refuses it.
- **`setsid`** is not on macOS. Use `nohup`.
- **Git hooks export `GIT_DIR` and `GIT_INDEX_FILE`.** A test that runs `git` in a
  scratch repository drops every `GIT_*` variable first.

## The laptop stack (`polaris.sh`)

### One session key, kept

`polaris.sh` keeps the key that signs sign-in cookies in `polaris-state/secret_key`,
readable by its owner only, and hands it to `docker-compose.yml` as `POLARIS_SECRET_KEY`.
Sign-ins last from start to start; delete the file and start again to end them all. A
`POLARIS_SECRET_KEY` already set in your shell takes precedence.

The `check_launcher_*` checks hold this.
