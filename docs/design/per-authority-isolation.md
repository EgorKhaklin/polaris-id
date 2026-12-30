# Per-authority isolation: the review, and what it changed

**Reader:** an assessor asking whether one authority's operators can see another's data, or an
operator deciding whether to host two authorities in one instance. **Job:** report what the
review found, what was added, and the part that cannot be fixed by adding anything.

## What the review found

A Polaris instance can hold many agencies. The schema permits it and the shipped seed
demonstrates six.

Before this work, an operator was **global**:

- `AppUser` had no agency binding. The roles are `admin`, `operator` and `auditor`, and none of
  them names an authority.
- Of 74 operator routes behind `login_required`, **sixteen read credential or holder data with
  no issuing-agency filter at all**. The token list is the plainest example: it selects every
  token, joined to every holder, with no notion of whose it is.

In the topology the [ADR](federation-topology.md) chose, each authority runs its **own**
instance, which makes a global operator correct. Nothing enforced that assumption, stated it at
the operator surface, or would have noticed a deployment that violated it.

## What was added, and where it lives

The isolation is a **database guarantee**, not an application one. The application sets a
session value saying who is asking; the policies decide what they see.

That division is the point. Patching sixteen query bodies would be exactly the
application-level policy this schema exists to refuse, and it would be correct only until the
seventeenth route. A policy the database enforces cannot be forgotten.

| Table | Scoped by | Why that column |
|---|---|---|
| `IdentityToken` | `issuing_agency_id` | A credential belongs to the authority that issued it. Everything credential-bearing joins through this table, so a row an operator cannot see contributes nothing to any join. |
| `VerificationEvent` | `requesting_agency_id` | An event belongs to the authority that asked, which is a different relation from issuance. |
| `TokenLifecycleEvent` | `actor_agency_id`, or NULL | Who acted, not who issued. A NULL actor stays visible to everyone: hiding a transition nobody is recorded as having made would make the audit trail read as though it never happened, which is the opposite of what an append-only audit of record is for. |

`AppUser.agency_id` is nullable, and **NULL means unscoped**. That is the default and it is
correct for a single-authority instance. Every policy is permissive when the session value is
empty, so unauthenticated API paths, the relying-party surface and the test suites are
unaffected by this change.

A request sets the value itself, as the first statement on every connection it uses: the authority the
signed-in operator is bound to, or the empty value. The scope shares the timeout's statement. The
statement is a transaction of its own, so a rollback leaves both in place. What a connection was left
with is therefore never what a request reads under.

## Holder isolation: one instance per authority

Policies scope credentials and events by authority. **An individual is not owned by an
authority:** two authorities may both have issued to the same person over time, and C3's
one-active-credential rule constrains credentials, not people. A deployment that needs holder
isolation runs one instance per authority.

## One trap, recorded

The natural way to write a policy with a permissive default is:

```sql
USING (coalesce(current_setting('polaris.operator_agency_id', true), '') = ''
       OR issuing_agency_id = current_setting('polaris.operator_agency_id', true)::INTEGER)
```

It is wrong. PostgreSQL does not guarantee that `OR` short-circuits, so the cast on the right is
evaluated even when the left branch is true, and an unscoped session dies with
`invalid input syntax for type integer: ""`. The failure is not confined to the isolation: every
query against the table raises, so an unauthenticated instance stops serving entirely. The
shipped form never lets the cast see an empty string:

```sql
USING (issuing_agency_id = coalesce(
           NULLIF(current_setting('polaris.operator_agency_id', true), '')::INTEGER,
           issuing_agency_id))
```

`NULLIF` turns the empty or missing setting into `NULL`, and the `coalesce` then compares the
column with itself, which is true for every row. The isolation drill caught this on its first
run, before the change left the working tree. `check_per_authority_isolation` refuses any
`current_setting` cast that is not guarded, so it cannot come back.

## What a bound operator can make an authority do

Row-level policy bounds what a bound operator READS. It cannot bound what they make an
authority DO: issuing, revoking and signing are not reads. `_operator_authority_permits` is the
rule for that half: an operator bound to an authority may only act as that authority.

Until 1.0.0-rc.15 two exchange routes called it. Nine routes let the request name the authority
that acts, and none asked:
- issuance;
- reserve activation;
- revocation;
- recovery;
- verification;
- the duress API;
- a token transition;
- both federation routes.

An admin bound to agency 2 could issue a credential as agency 1, revoke agency 1's credentials,
and record a trust attestation as agency 1, which the ceremony then signed under agency 1's own
key. Each now refuses with 403 before anything happens. `check_operator_acts_only_as_its_authority`
fails on any route that reads `issuing_agency_id`, `actor_agency_id`, `requesting_agency_id` or
`attesting_agency_id` from the request and does not call the guard. The other parties to an act
(a witness, a co-signer, the attested authority) are not the operator's own and are not guarded.

An unbound operator is unaffected, as before: that is the single-authority default.

## Where the policies did not reach (1.0.0-rc.41 to rc.44)

A policy filters the rows of the table it is on, for the role and session that query it. Four
paths went around that, each measured as the application role for an operator bound to one
authority, and each found only because the test ran as that role (every other test in
`test_app.py` connects as the owner, whom no policy binds):

- **Views (rc.41).** A view is evaluated with its owner's rights, so the policy beneath it applied
  to the owner. `v_ontology_token` showed another authority's credential, with its timeline, to
  `/investigate/token/<id>`. Every view is now `security_invoker`, in every definition, because
  `CREATE OR REPLACE VIEW` without the option resets it (`check_views_run_as_their_caller`).
- **Rules that read (rc.42).** A procedure or trigger that enforces a rule by reading a secured
  table, as its caller, saw nothing to refuse under the binding: a recovery opened for a holder
  with a live credential elsewhere, and another authority's active credential went onto the
  revocation list (a hidden row's NULL status passed `NOT IN`). Such routines run as their owner
  (`check_rule_routines_see_past_the_binding`).
- **Gates in front of those routines (rc.43).** A route's binding check that reads a secured
  table sees nothing for another authority's credential, and "not found" is not "not permitted":
  once rc.40 made the device-binding procedure run as its owner, the procedure saw what the gate
  could not, and a device was bound to another authority's credential. For a bound operator, a
  credential the lookup cannot see is refused.
- **The session (rc.44).** The binding was copied into the cookie at sign-in and never re-read,
  so binding an operator, which is how an incident narrows what they reach, did not reach their
  live session. It is re-read on every request, and a change ends the session.

One read of an operator's form is made without the scope on purpose: the hash of the duress code a
holder typed. The code is the holder's, not the operator's, so `_enrolled_duress_hash` reads it
whichever authority issued the credential. It returns the hash alone, its one caller compares it and
answers the operator the same for every code, and the request's other reads keep the scope.
`DuressEvent` has no policy of its own: `/duress`, `/api/duress/events` and the overview's figures
show a bound account a signal when it can read the credential or its own authority made the
verification, and the holder's name only where it can read the credential. The overview looks for
them among the newest signals; where it finds none there and older ones exist, it says that they are
not counted and links the list.

A route below `/api/v1` that asks for no operator's login has no operator's session at all. Its caller is
a holder, a relying party or a stranger, whatever cookies the browser adds. The app's session interface
asks the router which view a request reaches and the login guards' own mark whether that view asks for a
login; where it does not, the session is empty and read-only. So the route's reads carry no scope, it is
answered and logged as without the cookies, and the operator's session is neither renewed nor ended by
it. Nobody is answered more there with an operator's session than without one, because the views ask
nothing of a session. The two routes behind the login, `POST /api/v1/sign/<id>` and
`POST /api/v1/exchange-receipt/<id>`, keep the operator's session and its scope.

What an authority signs, it signs from whole rows. The one list a policy can shorten on the way to a
signature is the revocation feed's, also in the status bundle and beside a signed document. The statement
that reads it says the scope it ran under: under none, or the authority's own, the list is signed; under
any other the answer is `503` and nothing is signed. Every other statement on the way to a signature
reads one credential by its number or its value, and finds it or refuses. The session's rule and the
feed's each hold where the other is taken out, and `check_per_authority_isolation` holds both.

The general lesson: the policy is the guarantee only for a query that runs as the application
role, under the operator's session, against the table itself. Every mechanism that changes one
of those (a view, `SECURITY DEFINER`, a cached value) has to be asked about separately.

## Placement

A deployment that runs several authorities in one instance must bind each operator account to
its authority itself. A boot-time refusal would refuse an instance that legitimately holds several
agencies for a single-issuer topology, or the shipped seed itself, for a configuration that is
not wrong, so the instance does not refuse at boot. Placement is the operator's decision, as the
ADR already says of everything else in this layer.

## Proven by

`scripts/polaris-authority-isolation-drill.py` on every push: in the session the application
scopes to an operator's authority, a **raw SQL query** cannot read another authority's credentials,
not merely the application's own queries, which is the only version of that claim worth making.
SQL the operator writes is outside it, as the drill's header says: the scope is a session setting,
and the SQL console refuses a bound account. It also asserts the permissive default, and that
holder identity is still visible, so that boundary stays demonstrated rather than merely
written down.

The policies on the partitioned event tables (TokenLifecycleEvent, VerificationEvent) live on
the parent; a partition carries none. So the application role holds no privilege on any partition
(`polaris_lock_event_partitions`, which the partition manager and the detach both apply): a query
reaches event rows only through the parent, where the policy applies. Until 2026-10-10 it kept
SELECT on the partitions, which no product path used.

`check_per_authority_isolation` pins the policies, the operator binding, the permissive default,
the unguarded-cast trap above, the fact that the scope is applied to every connection `get_db`
hands out, the one caller of the form's read without it,
and the pairing between `is_local=false` and the per-request connection: put a pool
behind `get_db` without resetting the scope on checkout and one operator's authority is inherited
by the next request on that connection, which is a cross-authority read attributed to the wrong
person. The pooler in front of the database is such a pool: PgBouncer in transaction mode hands a
server connection to the next client with its session unreset, and until 2026-09-27 the
production profile shipped it that way. It now runs in session mode with `server_reset_query =
DISCARD ALL`, refuses transaction and statement pooling at start, and
`check_pooler_keeps_the_operator_scope` pins all three.

`BoundOperatorRouteIsolationTests` runs the application's own routes as the application role for
an operator bound to authority 1: no single-token route and no page shows authority 3's
credential (with the policy disabled, the page sweep names five pages, so it can fail), and no
state-changing route alters it. `TestC1PrivilegeBoundary` holds the views and the rule routines to
the same, and `SessionLimitTests` the session.
