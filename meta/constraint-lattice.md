# meta/constraint-lattice.md

The mapping from MISSION.md's 10 hard constraints (C1-C10) onto a
fixed 10-node lattice. The lattice encodes a structural claim: that
the constraint set is COMPLETE and INTERDEPENDENT.

The structural claim is what's load-bearing. Read
`meta/structural-architecture.md` for why we use this framework at
all and the safeguard against decorative drift. The original
inspiration is traced in `meta/lineage.md`. The machine-checkable
enforcement of the constraints themselves lives in `polaris_checks/`.

---

## The structural claim

Two propositions, each testable:

1. **The constraint set is closed.** Adding C11 requires either
   replacing one of C1-C10 or extending the lattice topology
   beyond its 10-node form. Closure is a feature: it forces
   explicit justification before adding constraints, so the set
   doesn't accumulate ad-hoc additions over time.

2. **Each constraint depends on its neighbors in the lattice.**
   Removing one collapses parts of the structure that other
   constraints relied on. The dependency graph is the test:
   walking the lattice, you can find a path from any constraint
   to any other through shared structural concerns.

If both propositions hold under audit, the framework is load-bearing.
If proposition 1 fails (constraints get added freely), the framework
became decorative. If proposition 2 fails (the constraints are
actually independent), the structural claim was wrong.

---

## The topology

Three pillars by four tiers, plus one APEX and one MANIFEST:

```
                       [C10] APEX
                            │
            [C7] EXPAND·1 ──┼── CONTRACT·1 [C2]
                            │
            [C5] EXPAND·2 ──┼── CONTRACT·2 [C4]
                            │
                       [C3] BALANCE·2
                            │
            [C8] EXPAND·3 ──┼── CONTRACT·3 [C6]
                            │
                       [C1] BALANCE·3
                            │
                       [C9] MANIFEST
```

- **APEX** is the architectural intent, not a code-level check: the
  principle from which the other constraints derive meaning.
- **EXPAND pillar** (right) names what the system *permits*: more
  algorithms (C7), more script sources within bounds (C5), bounded
  query results (C8). Expansion lives on this side.
- **CONTRACT pillar** (left) names what the system *forbids*: the
  ZK / token-id NULL invariant (C2), atomic counter increments
  (C4), server-side disclosure enforcement (C6). Hard edges live
  on this side.
- **BALANCE pillar** (center) names the reconciliation: one ACTIVE
  per individual (C3) reconciles issuance and uniqueness;
  append-only audit (C1) reconciles change and history.
- **MANIFEST** is the test-layer reality check: real-thread
  concurrency tests (C9) make the abstract concurrency claims
  empirically true rather than merely argued.

---

## Each constraint, mapped

### C10 ↔ APEX

**Constraint:** Identity ≠ money. Polaris does not carry value;
adding a `MonetaryClaim` table is forbidden.

**Position:** Apex of the lattice. Not an action; an INTENTION
that constrains everything below.

**Why this position:** C10 isn't a code-level check; it's the
architectural intention from which the other constraints derive
meaning. The append-only audit (C1) matters because identity is
sovereign-grade, which it would not be if it were also a payment
instrument. Every other constraint is downstream of C10's choice
to keep the identity layer pure.

**Removal effect:** Removing C10 means Polaris becomes a CBDC. C1
through C9 remain technically enforced, but the system they
protect is now financial-surveillance infrastructure. The
constraints don't disappear; they become protections of a
different system entirely. This is why C10 is at the apex.

---

### C7 ↔ EXPAND·1 (right pillar, tier 1)

**Constraint:** Cryptographic algorithm metadata flows through
the `CryptographicAlgorithm` table; never hardcoded.

**Position:** Expand-pillar top. The expansive principle: the
catalog of trusted primitives before it gets categorized.

**Why this position:** Algorithm choice is the system's expansive
knowledge: which cryptographic primitives are trusted, which are
deprecated, which are post-quantum. Putting this in a table (vs
hardcoding) makes the knowledge ENUMERABLE and EXPANDABLE: new
algorithms can be added by inserting a row, not by changing code.

**Removal effect:** Hardcoding algorithm choice freezes the system
at one cryptographic moment. Quantum cryptanalysis advances and
the system can't migrate without code change. The expansive
principle is lost.

**Complement:** C2 (the CONTRACT·1 across the tier). Expansion of
algorithms is balanced by contraction of leakage; both are
required for the system to remain coherent.

---

### C2 ↔ CONTRACT·1 (left pillar, tier 1)

**Constraint:** ZERO_KNOWLEDGE verifications have `token_id IS
NULL`; the CHECK constraint enforces both directions.

**Position:** Contract-pillar top. The structuring principle: the
discipline that gives the catalog form.

**Why this position:** C2 is a CONSTRAINT in the strict sense:
it says "you may not record this combination." It contracts the
space of permitted states. Where the EXPAND pillar opens (more
algorithms allowed), the CONTRACT pillar disciplines (these
specific combinations are forbidden).

**Removal effect:** Without C2, the verification log records
token_id even for ZK events, which lets the verification graph
be reconstructed by anyone with read access. Privacy by structure
collapses; what's left is privacy by promise. The structure-vs-
promise distinction is exactly what the contract pillar holds.

**Complement:** C7 (EXPAND·1 across the tier).

---

### C5 ↔ EXPAND·2 (right pillar, tier 2)

**Constraint:** CSP is `script-src 'self'`. No third-party scripts.

**Position:** Expand-pillar middle. Conditional openness: not
unbounded, but open within a chosen boundary.

**Why this position:** CSP `'self'` is open within the boundary of
the application's own origin. Operators can use the system fully;
they're trusted within Polaris's own walls. Outside scripts are
denied entry. This is openness with a limit, not unconditional
permissiveness.

**Removal effect:** Loosening CSP to `'unsafe-inline'` or external
sources opens the door to XSS. The conditional openness becomes
unconditional, and the failure becomes catastrophic. EXPAND
without its CONTRACT counterpart is destructive; that's why these
two pillars must balance.

**Complement:** C4 (CONTRACT·2 across the tier).

---

### C4 ↔ CONTRACT·2 (left pillar, tier 2)

**Constraint:** `failed_login_count` increments are atomic.
`UPDATE … SET col = col + 1 RETURNING …`, no TOCTOU.

**Position:** Contract-pillar middle. The principle of the hard
edge: no, this is bounded; there is no intermediate.

**Why this position:** Atomic increment is a HARD edge: you cannot
get past 5 failed attempts because the count is incremented and
checked in the same operation. There is no interval where a
parallel attacker can squeeze through.

**Removal effect:** A non-atomic check-then-increment pattern
leaves a window where N+1 concurrent requests all see "4 failures"
and proceed. Brute-force defenses become probabilistic. The hard
edge softens to a soft one and the protection collapses.

**Complement:** C5 (EXPAND·2 across the tier).

---

### C3 ↔ BALANCE·2 (middle pillar, tier 2)

**Constraint:** At most one ACTIVE token per Individual, enforced
by partial unique index `uq_one_active_per_person`.

**Position:** Balance-pillar middle. The reconciling center, where
the four nodes above (APEX, EXPAND·1, CONTRACT·1,
EXPAND·2/CONTRACT·2) synthesize into balance.

**Why this position:** "One ACTIVE per individual" is the central
balance of the system. Two active tokens would let the same
person both authorize and repudiate the same transaction. The
partial unique index resolves the tension between expansion
(issuing tokens) and contraction (only one valid at a time).

**Removal effect:** Without C3, the system can't distinguish "this
person" from "this person at this point in time." Succession
becomes unknowable. The balance dissolves.

---

### C8 ↔ EXPAND·3 (right pillar, tier 3)

**Constraint:** Atlas API endpoints have hard caps (`_ATLAS_MAX_*`)
preventing unbounded result sets.

**Position:** Expand-pillar bottom. Endurance: sustainability
rather than peak strength.

**Why this position:** Hard caps protect the system's ability to
KEEP RUNNING under attack or accident. A 6.5M-cluster query
without a cap would OOM the worker; with a cap, the worker
survives and serves the next request.

**Removal effect:** Removing caps means a single bad request can
take down the worker pool. The system loses its endurance under
load. Operations becomes a fire drill.

**Complement:** C6 (CONTRACT·3 across the tier).

---

### C6 ↔ CONTRACT·3 (left pillar, tier 3)

**Constraint:** Disclosure level is enforced server-side. Client
cannot upgrade.

**Position:** Contract-pillar bottom. The principle of NOT
trusting one's own (or the client's) representation.

**Why this position:** Server-side disclosure enforcement says
"don't trust the client's claim about what disclosure level it
wants." The client's representation is not authoritative; the
server's truth is the truth.

**Removal effect:** Trusting client-side disclosure means a
malicious client can upgrade ZK to FULL and exfiltrate identity
data.

**Complement:** C8 (EXPAND·3 across the tier).

---

### C1 ↔ BALANCE·3 (middle pillar, tier 3)

**Constraint:** TokenLifecycleEvent and VerificationEvent are
append-only; UPDATE/DELETE rejected by trigger.

**Position:** Balance-pillar bottom, the FOUNDATION. The layer
that gathers everything above and channels it into manifestation.

**Why this position:** Append-only audit is the bedrock claim of
the system. Every other constraint's enforcement gets recorded
HERE. Without this foundation, the actions of EXPAND/CONTRACT/
BALANCE have no record: they happened, but they're forgotten.
This is the memory that makes the rest meaningful.

**Removal effect:** Without C1, the trail of token issuance,
revocation, and verification can be retroactively rewritten.
Non-repudiation collapses. Every other constraint's enforcement
becomes unprovable in retrospect.

---

### C9 ↔ MANIFEST (bottom)

**Constraint:** Concurrency tests use real threading
(`ConcurrencyTests` with `threading.Thread`), not mocks.

**Position:** Manifest, the system as it actually runs, not as the
upper abstractions describe it. The empirical layer.

**Why this position:** Concurrency tests with real threading are
the empirical manifestation of the abstract concurrency arguments.
The arguments in DEVNOTES say "this is atomic"; MANIFEST proves
it under actual parallel load. Mock-based tests live in the upper
tiers of theory; real-thread tests live here.

**Removal effect:** Without real-threading tests, the concurrency
arguments are arguments only. They might be right; they might
not. Manifestation is what tests them.

---

## Dependency walk: removing any node cascades

The structural claim says: removing any C breaks the others. Walk:

- Remove C10 (identity ≠ money) → entire system becomes financial
  surveillance; the meaning of every other constraint changes.
- Remove C7 (algorithm metadata) → can't migrate algorithms;
  eventually all keys are weak; signatures stop being trustworthy;
  C1's audit becomes audit of unverifiable signatures.
- Remove C2 (ZK → token NULL) → privacy collapses; the system's
  value proposition (privacy-preserving identity) is gone.
- Remove C5 (CSP) → XSS leaks operator session; attacker can
  exfiltrate tokens; C3's uniqueness guarantee no longer matters
  because the attacker has one of the legitimate tokens.
- Remove C4 (atomic increment) → brute force succeeds; legitimate
  operators are locked out; C5 + C9 protections become moot when
  the attacker is in.
- Remove C3 (one active per individual) → repudiation defense
  collapses for any individual whose token is duplicated.
- Remove C8 (hard caps) → atlas DoS takes down the worker pool;
  C9's concurrency tests pass but production crashes anyway.
- Remove C6 (server-side disclosure) → client upgrades ZK to FULL;
  C2's privacy guarantee broken at the application layer (even
  though the trigger still enforces).
- Remove C1 (append-only) → audit history is mutable; non-
  repudiation collapses; every other constraint's enforcement
  becomes retroactively deniable.
- Remove C9 (real-threading tests) → concurrency arguments are
  unverified; production failures will reveal them eventually,
  expensively.

The point: this isn't a list. It's a graph. Removing any node
ripples through the others.

---

## Complement pairs (across tiers)

The structural insight that gives the lattice its leverage is
that every EXPAND constraint has a CONTRACT complement on the
opposite pillar at the same tier. When you change one, check the
other.

- **Tier 1**: C7 (EXPAND: algorithm flexibility) ↔ C2 (CONTRACT:
  ZK leakage forbidden)
- **Tier 2**: C5 (EXPAND: same-origin scripts allowed) ↔ C4
  (CONTRACT: atomic counter blocks brute force)
- **Tier 3**: C8 (EXPAND: bounded result sets, system endures) ↔
  C6 (CONTRACT: client cannot upgrade disclosure)

If you loosen C5 (allow more script sources), you almost certainly
need to strengthen C4 (or related defenses) or the loosening turns
catastrophic. The complement is the early-warning system.

---

## How this gets used

The constraints themselves are enforced where `MISSION.md` places
each one: C1, C2, C3, C7 and C10 in the schema, the others in the
application, a response header or the threaded tests. All are checked
in CI by `polaris_checks/` (one `check_*(repo_root)` function per
constraint, run via `python3 -m polaris_checks.run`). This document
is the mapping that explains WHY each constraint sits where it does
and what its neighbors and complement are. Consult it when you're
about to change a constraint and want to know what else might need
to move.

The mapping and `MISSION.md` must stay in sync: if you change one,
change the other. Adding C11 requires updating this document.

---

## Adding C11 (or beyond)

If a future audit finds a missing constraint, the addition process:

1. Justify why the constraint is needed (what threat does it
   address, what test would fail without it?).
2. Map the new constraint to a lattice position. Either:
   - Replace an existing constraint's position if the new one fits
     better (rare; requires re-justifying the old one's location).
   - Extend BEYOND the 10-node lattice, and document what new
     topology supplements it (the lattice has 10 nodes; if you
     need 12, you've moved to a different framework, and that
     needs justification).
3. Update both this document and `MISSION.md`.
4. Add the corresponding `check_*` to `polaris_checks/` so the new
   constraint is enforced, not just documented.
5. The lattice mapping is now the test that the addition was
   justified, not arbitrary.

This is the protection against drift. C1-C10 close because the
lattice closes. Closing-then-extending is a deliberate act, not
an accidental drift.
