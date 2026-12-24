# The constitution of Polaris ID

*Fixus inter mutabilia*: fixed among things that change.

Polaris ID is an open-core identity system: an authority signs an ID, a person
holds it, and anyone can check the signature, also without internet. This page
says what the person is owed, and who owes it.

---

<a id="vocation"></a>

## I. The vocation

**No person may be compelled to renounce, transfer or surrender their
identity.**

Everything below serves this sentence: no feature may help to compel anyone,
and the authority must never do it. The authority is whoever runs Polaris and
issues the IDs.

---

## II. The six rules

**Each of the six rules says who must keep it.**

1. **One active ID per person per issuer, never per world.** An issuer is one
   installation of Polaris, with its own database and keys, however many
   agencies share it. Each issuer runs its own installation, and there is no
   central database of people.
   - *The software:* the database refuses a second active ID on a person's
     record.
   - *The authority:* keep one record for each person, and never count or
     match people beyond its own installation.

2. **Nobody is forced to take an ID or to show one.**
   - *The authority:* force nobody, keep a way open for people without an ID,
     and give no access to an organization that forces them.

3. **A failed check never cuts off food, care or school by itself.**
   - *The authority:* never let a failed check alone end any of these, and
     give no access to an organization that does.

4. **No shared biometric database.**
   - *The software:* the database has no field for a fingerprint, face or
     iris, or for a template made from one. It records which kind was checked
     and the result. The build fails when a table or a column is added whose
     name says one of these.
   - *The authority:* build no shared one beside Polaris.

5. **No fields for religion, race or ethnicity.**
   - *The software:* the database has none, and the build fails when a table
     or a column is added whose name says one of these.
   - *The authority:* write none of them into another field, such as a reason
     or a note.

6. **Canceling an ID needs a notice, a reason and an appeal.**
   - *The software:* the database refuses to put an ID on the revocation list
     without one of six listed reasons, and records every change of an ID's
     status.
   - *The authority:* give the person notice and the reason, and hear an
     appeal.

---

## III. The five guarantees

**Five guarantees protect the person, and the code holds each one.**

- **The record stands.** Every change of an ID's status is recorded, and the
  application cannot change or erase an entry. (C1)
- **A private check stays private.** It shows that an ID is on an active list
  the authority published, not which one, and the database refuses to store an
  ID number with it. (C2)
- **One active ID on a person's record.** Two operators acting at once cannot
  activate two. (C3)
- **A private check cannot be turned into a full one.** The server enforces
  it, not the one who asks: it drops an ID number sent with a private check.
  (C6)
- **An ID is not money.** The database has no table and no column for money.
  (C10)

Beside the five, an ID is permitted only for named purposes: when a check that
names the ID is for any other, the database refuses to record a success.

---

## IV. What runs today

**Polaris runs end to end today, on test data.**

Every code change is tested. Before real people's data goes in, the authority
records its decision on each point of
[a written list](docs/PRODUCTION-READINESS.md#decisions-only-the-operator-can-make)
for its own installation, an outside penetration test included.

- Anyone can check an ID's signature with
  [published software](packages/polaris-verify/README.md).
- A copy in a phone wallet can prove that a person is over 18
  [without showing the name or the birth date](lab/strategy/005/STEP6.md).
- An authority can
  [accept the IDs of another](lab/federation/two-authorities/README.md) it
  chooses to trust, for one purpose such as banking, until a set date.
- A person who has lost everything can go through
  [recovery](docs/design/recovery-ceremony.md) and receive a new ID.
- An ID on a card with a PIN is checked
  [without a smartphone or internet](lab/card/without-a-phone/README.md); the
  card is an emulator.
- Software can act for a person with
  [a permission that person signed](docs/design/holder-side-keys.md). It names
  the actions, limits and end date, and the person can end it without asking
  the authority.
- An ID is signed with ML-DSA-65, from a post-quantum standard published by
  NIST. In production, two independent implementations must agree on the
  signature before the ID is stored, and an ID can
  [move to a new algorithm](docs/design/multi-sig-migration.md).
- Polaris is duress-aware: [a second code](docs/design/duress-codes.md) is
  accepted like the first and, online, records a signal for the authority.

---

## V. What is still an aim

**An aim is called an aim until it runs.**

- The aim is that authorities accept each other's IDs this way for real people,
  with no shared record of people and no matching of people between them. It is
  never one ID for the world.
- The aim is a real card for a person without a phone.
- The aim is a private check for real people, once its proof system has been
  reviewed.

---

## VI. What Polaris will never be

**Polaris will never force people, watch them, judge them or hold their
money.**

- **Never a tool to force people.** No feature that helps anyone make a person
  take, show or give up an ID.
- **Never money.** No payments, no balance, and no authority to spend.
- **Never a judge.** Polaris answers whether an ID is valid. Who may vote,
  borrow or cross a border is decided elsewhere.
- **Never surveillance.** No tracking of people, no matching of people between
  authorities, no central collection of their data, no scoring, no sorting of
  a population by personal traits, no advertising. A change toward
  surveillance, central collection or unbounded retention is refused.
- **Never the keeper of a person's signing key.** The database holds only the
  public half.

A request to build any of these is refused, whoever makes it.

**What a check leaves behind.** When an ID is checked offline or through the
API, the database keeps no record of who checked whom. A check that an operator
records is stored: the ID, who asked, the purpose, the time and the result, and
the place and a note if the operator gives them. A private check is stored without the ID.
Every page that shows an operator a person's history of checks leaves a record
of its own.

---

## VII. How this page changes

**Only a recorded decision of the project's maintainer amends this
constitution. An authority that runs Polaris cannot.**

Each amendment is logged in the [CHANGELOG](CHANGELOG.md) with its cost, and
none is approved before it is written. The vocation stands first, then the
rules and guarantees, then the engineering. A request that conflicts with this
page is refused, or the page is openly amended first.

---

*Systems change. A person's right to their own identity does not.*

---

## The table of ten

The constitutional rows are the five guarantees of article III. The
engineering rows keep them true under load and attack. A row changes only
together with the object that enforces it and the check that pins it, and the
build fails when this table names an object the code does not define.

| # | Constraint | Tier | Where enforced |
|---|------------|------|----------------|
| C1 | `VerificationEvent` and `TokenLifecycleEvent` are append-only; UPDATE and DELETE are rejected by trigger | Constitutional | `06_triggers.sql::reject_audit_modification()` |
| C2 | `ZERO_KNOWLEDGE` events have `token_id IS NULL` | Constitutional | `01_schema.sql::chk_disclosure_token_consistency` CHECK constraint + form-layer coercion |
| C3 | At most one `ACTIVE` token per `Individual` | Constitutional | `02_indexes.sql::uq_one_active_per_person` partial unique index |
| C4 | Failed login increments are atomic (no TOCTOU) | Engineering | `security.py::authenticate()` uses `UPDATE … SET col = col + 1 RETURNING …` |
| C5 | CSP is `script-src 'self'`, with no `'unsafe-inline'` for production scripts | Engineering | `security.py::apply_security_headers()` |
| C6 | Disclosure level is enforced server-side; client cannot upgrade | Constitutional | `verification_routes.py::verifications_new()` coerces `token_id` to NULL for ZERO_KNOWLEDGE; the C2 CHECK constraint rejects anything else; the Atlas returns no location at all, reading the activity rollups, which hold none (`polaris_checks::check_c6_atlas_redacts_zk_location`) |
| C7 | Cryptographic algorithm metadata flows through `CryptographicAlgorithm`, never hardcoded in app code | Engineering | `01_schema.sql::CryptographicAlgorithm` table |
| C8 | All `/api/atlas/*` endpoints have hard caps preventing unbounded result sets | Engineering | `atlas_routes.py::_ATLAS_MAX_*` constants cap the categories, the regions and a series' buckets; every Atlas endpoint returns counts summed from the activity rollups, none an event row, and withholds any count below five |
| C9 | Tests for concurrency hazards use real threading, not mocks | Engineering | `test_app.py::ConcurrencyTests` |
| C10 | Identity attestation never carries spending authority | Constitutional | Structural absence: no `MonetaryClaim` table exists, pinned by `polaris_checks` |
