# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""polaris_web/capacity.py - do the stated national targets survive contact with the schema (P7.3).

docs/design/capacity-model.md states four planning targets for national operation and says
that they are to be validated, not asserted. This validates them, and the answer is not the
one the throughput numbers alone would give.

EVERY THROUGHPUT TARGET IS MET WITH ENORMOUS MARGIN. Real ML-DSA-65 single-witness verification
was measured at ~7,848/s per core, so the 50,000/s peak target is about six and a half cores,
and verification needs only a public key, so it fans out across replicas without touching
custody. Enrollment at a measured ~372 tokens/s covers a 200,000/day surge in nine minutes of
signing. Judged on throughput this system clears its targets by more than an order of magnitude.

AND IT CANNOT RUN FOR A WEEK AT THE SUSTAINED TARGET, because `VerificationEvent.event_id` is a
32-bit `SERIAL`. Two billion is five days at 5,000 verifications a second and twelve hours at
the 50,000/s peak, after which every insert on the verification path fails. Nothing is slow.
Nothing is overloaded. The column simply runs out of integers.

That is why a capacity model reads the schema rather than a spreadsheet of throughput figures.
A spreadsheet says the system is ten times faster than it needs to be. It is, and that is not
the question.

The same arithmetic applied to `TokenStateEpochLeaf.leaf_id` needs no assumption about cadence
at all: the table holds one row per token per epoch, so a 350M-credential population exhausts a
32-bit leaf id on the SIXTH epoch closure, whenever those happen.

HOW A FIGURE IS LABELLED IS THE POINT OF THE MODEL. Four kinds:

  MEASURED     a number from an actual run on real code (docs/reference/BENCHMARK.md).
  EXTRAPOLATED a measured number carried somewhere it was not measured, under an assumption
               printed beside it. The core counts below are this: the per-core verification
               rate is measured on one core, and "six and a half cores" assumes those cores
               add up. Roadmap P1.18 item 6 names that move by its worst form -- "no
               one-core x8" -- and it is a move this file used to make while labelling the
               result MEASURED.
  DERIVED      arithmetic on a MEASURED number, a stated target, or the schema itself. It
               carries no assumption anybody has to agree with. The two id-space blockers above
               are DERIVED, which is why they are not arguable.
  ASSUMED      a deployment's own behaviour the repository cannot know: how often a credential
               is reissued, how often an algorithm migration runs. Stated, and overridable.
  UNVALIDATED  nothing here can establish it. The availability target is the whole of this
               category, and the model REFUSES to call such a target met.

A target is reported MET only when its throughput is met, no blocker stands against it, and no
link in its derivation is UNVALIDATED. A model that reported 50,000/s as met because six cores
can do the arithmetic would be reporting the half of the picture that flatters the system.

See docs/design/capacity-model.md.
"""
from __future__ import annotations

import re

INT4_MAX = 2 ** 31 - 1
INT8_MAX = 2 ** 63 - 1
SECONDS_PER_YEAR = 365.25 * 24 * 3600

#: Provenance labels. See the module docstring; the distinction between DERIVED and
#: ASSUMED is what separates a finding somebody must act on from one they can argue with.
MEASURED = "MEASURED"
EXTRAPOLATED = "EXTRAPOLATED"
DERIVED = "DERIVED"
ASSUMED = "ASSUMED"
UNVALIDATED = "UNVALIDATED"

#: Measured on real code. Every value here must match the figure published in
#: docs/reference/BENCHMARK.md; check_capacity_model resolves them against that
#: file, so a re-benchmarked number cannot leave a stale constant behind here.
BENCHMARK = {
    "verify_per_core_single_witness": 7848,   # verifications/s per core, verify-at-use
    "verify_per_core_two_witness": 745,       # verifications/s per core, issuance grade
    "issue_per_second": 372,                  # signing-bound under real ML-DSA-65
    "event_ingest_per_second": 25970,         # audit-row writes; NOT a signature check
}

#: The planning targets docs/design/capacity-model.md states, quoted rather than paraphrased so
#: that a target changing on that page and not here is visible as a difference in words.
#: `quote` is the page's own words. check_capacity_model requires each to be a literal
#: fragment of its quoted block, so a target that is reworded there and not here
#: shows up as a difference in language rather than passing as a difference in
#: nobody's attention. `statement` is the readable form for the published report.
TARGETS = {
    "population": {
        "statement": "350M persons",
        "quote": "350M persons",
        "value": 350_000_000,
    },
    "verification_sustained": {
        "statement": "5,000 sustained verifications/s nationally across federated instances",
        "quote": "5,000 sustained and 50,000 peak verifications/s nationally across "
                 "federated instances",
        "value": 5_000,
    },
    "verification_peak": {
        "statement": "50,000 peak verifications/s nationally across federated instances",
        "quote": "5,000 sustained and 50,000 peak verifications/s nationally across "
                 "federated instances",
        "value": 50_000,
    },
    "enrollment_surge": {
        "statement": "an enrollment surge of 200,000/day sustained during rollout years",
        "quote": "an enrollment surge of 200,000/day sustained during rollout years",
        "value": 200_000,
    },
    "availability": {
        "statement": "99.99% availability on the verification path",
        "quote": "99.99% availability on the verification path",
        "value": 0.9999,
    },
}

#: How fast each sequence-backed table gains rows at the stated targets.
#:
#: `per_second` is a callable over the resolved targets so a changed target moves the
#: answer. `basis` is the provenance: DERIVED rows need no agreement, ASSUMED rows do,
#: and the report prints the assumption next to the number rather than in a footnote.
GROWTH = {
    "VerificationEvent": {
        "rate": lambda t: t["verification_sustained"],
        "basis": DERIVED,
        "why": "one row per verification, at the stated sustained target",
    },
    "TokenStateEpochLeaf": {
        # Deliberately expressed per EPOCH rather than per second: the table holds one
        # row per token per epoch, so the exhaustion point is a count of closures and
        # needs no assumption about how often they happen.
        "per_epoch": lambda t: t["population"],
        "basis": DERIVED,
        "why": "one leaf per live credential per epoch closure",
    },
    "TokenSignature": {
        "rate": lambda t: t["population"] / SECONDS_PER_YEAR,
        "basis": ASSUMED,
        "why": "one row per credential per algorithm migration, assuming one migration a year",
    },
    "TokenLifecycleEvent": {
        "rate": lambda t: 5 * t["enrollment_surge"] / 86400.0,
        "basis": ASSUMED,
        "why": "about five lifecycle rows per credential, at the enrollment surge rate",
    },
    "IdentityToken": {
        "rate": lambda t: t["enrollment_surge"] / 86400.0,
        "basis": ASSUMED,
        "why": "one row per credential issued, at the enrollment surge rate",
    },
    "Individual": {
        "rate": lambda t: t["enrollment_surge"] / 86400.0,
        "basis": ASSUMED,
        "why": "one row per person enrolled, at the enrollment surge rate",
    },
    "RevocationList": {
        "rate": lambda t: 0.02 * t["population"] / SECONDS_PER_YEAR,
        "basis": ASSUMED,
        "why": "one row per revocation, assuming 2% of the population a year",
    },
    "AuthAuditLog": {
        "rate": lambda t: 10.0,
        "basis": ASSUMED,
        "why": "operator authentication events, assuming ten a second nationally",
    },
    "PopulationCountDelta": {
        # lab/strategy/008. Folded rows are deleted, but the id keeps counting: every statement
        # that moves a credential count appends one row per key it moves, a status change two.
        "rate": lambda t: 4 * t["enrollment_surge"] / 86400.0,
        "basis": ASSUMED,
        "why": "two rows per status change (the status left, the status entered) and one per "
               "signature added or deprecated, at about four changes per enrollment",
    },
    "EnrollmentCountDelta": {
        # lab/strategy/008, step 4. Folded rows are deleted, but the id keeps counting: a person
        # created appends one row, a change of status or jurisdiction two.
        "rate": lambda t: 3 * t["enrollment_surge"] / 86400.0,
        "basis": ASSUMED,
        "why": "one row per person created and two per change of enrolment status or "
               "jurisdiction, at about three rows per enrollment",
    },
    "VerificationRollupDelta": {
        # lab/strategy/009, step 4. Folded rows are deleted, but the id keeps counting: every
        # statement that records verifications appends one row per hour and cell it touches.
        "rate": lambda t: t["verification_sustained"],
        "basis": DERIVED,
        "why": "at most one row per verification: a statement recording one appends one, and a "
               "bulk statement one per hour and cell",
    },
    "LifecycleRollupDelta": {
        # lab/strategy/009, step 4. As above, for each statement recording lifecycle events.
        "rate": lambda t: 5 * t["enrollment_surge"] / 86400.0,
        "basis": ASSUMED,
        "why": "at most one row per lifecycle event, so TokenLifecycleEvent's rate and its "
               "assumption of about five per credential",
    },
    "DuressEvent": {
        "rate": lambda t: 1.0 / 86400.0,
        "basis": ASSUMED,
        "why": "duress activations, assuming one a day nationally",
    },
    # 2026-09-24. Nine drivers covered forty sequences; the other thirty-one were skipped
    # without a word, and among them were tables that grow faster than one row per person.
    "EnrollmentProofing": {
        "rate": lambda t: t["enrollment_surge"] / 86400.0,
        "basis": ASSUMED,
        "why": "one proofing event per enrollment, at the enrollment surge rate",
    },
    "EnrollmentEvidence": {
        "rate": lambda t: 3 * t["enrollment_surge"] / 86400.0,
        "basis": ASSUMED,
        "why": "up to three evidence pieces per proofing (800-63A's IAL2 and IAL3 combinations "
               "take one to three), at the enrollment surge rate",
    },
    "EnrollmentStatusEvent": {
        "rate": lambda t: 3 * t["enrollment_surge"] / 86400.0,
        "basis": ASSUMED,
        "why": "a NOT_ENROLLED row seeded by trigger for every person, then PENDING and "
               "ENROLLED: at least three per enrollment",
    },
    "HolderKeyEvent": {
        "rate": lambda t: 2 * t["enrollment_surge"] / 86400.0,
        "basis": ASSUMED,
        "why": "a binding and a rotation per credential over its life, at the enrollment "
               "surge rate",
    },
    "HolderRegistrationCode": {
        "rate": lambda t: 2 * t["enrollment_surge"] / 86400.0,
        "basis": ASSUMED,
        "why": "a registration code per credential and one made again, at the enrollment surge rate",
    },
    "CredentialCopy": {
        # A wallet copy lives at most thirty days (docs/design/oid4vci-issuer.md), so the
        # stress case is every holder keeping one and renewing it monthly. copy_id is 64-bit
        # for this reason: at this rate a 32-bit id would run out in about half a year.
        "rate": lambda t: t["population"] / (30 * 86400.0),
        "basis": ASSUMED,
        "why": "one wallet copy per holder per month, assuming every holder keeps one",
    },
    "DeviceBinding": {
        "rate": lambda t: t["enrollment_surge"] / 86400.0,
        "basis": ASSUMED,
        "why": "one device binding per credential issued",
    },
    "CardPersonalization": {
        "rate": lambda t: t["enrollment_surge"] / 86400.0,
        "basis": ASSUMED,
        "why": "one personalization per card issued",
    },
    "EnrollmentCode": {
        "rate": lambda t: t["enrollment_surge"] / 86400.0,
        "basis": ASSUMED,
        "why": "one code per enrollment by post or message",
    },
    "RefereeVouching": {
        "rate": lambda t: 0.05 * t["enrollment_surge"] / 86400.0,
        "basis": ASSUMED,
        "why": "vouching for the one enrollment in twenty with no documents",
    },
    "ExchangeReceiptLog": {
        "rate": lambda t: t["verification_sustained"],
        "basis": ASSUMED,
        "why": "at most one receipt per verification-scale exchange",
    },
    "TimestampLog": {
        "rate": lambda t: t["verification_sustained"],
        "basis": ASSUMED,
        "why": "at most one timestamp per verification-scale event",
    },
    "AuditAccessLog": {
        "rate": lambda t: 10.0,
        "basis": ASSUMED,
        "why": "audited reads by operators, assuming ten a second nationally",
    },
    "BulkEnrollmentStaging": {
        "rate": lambda t: t["enrollment_surge"] / 86400.0,
        "basis": ASSUMED,
        "why": "one staged row per bulk-issued credential",
    },
    "RecoveryRequest": {
        "rate": lambda t: 0.01 * t["population"] / SECONDS_PER_YEAR,
        "basis": ASSUMED,
        "why": "catastrophic-loss recovery for 1% of the population a year",
    },
    "IndividualErasureEvent": {
        "rate": lambda t: 0.01 * t["population"] / SECONDS_PER_YEAR,
        "basis": ASSUMED,
        "why": "erasure for 1% of the population a year",
    },
}

#: Sequences whose table does NOT grow with the population or its traffic, each with the
#: reason. Every sequence in the schema is in GROWTH or here: an unclassified one fails
#: check_capacity_model, because skipping it is how thirty-one went unexamined.
BOUNDED = {
    "schema_version": "one row per applied migration",
    "Agency": "one row per issuing authority",
    "CryptographicAlgorithm": "one row per parameter set",
    "VerificationContext": "one row per verification context an authority defines",
    "AppUser": "one row per operator account",
    "RelyingParty": "one row per registered relying party",
    "RelyingPartySubjectKey": "one row per registered relying party, and one more per renewal",
    "AgencyEvent": "changes to authorities, an administrative rate",
    "AppUserEvent": "changes to operator accounts, an administrative rate",
    "RelyingPartyEvent": "changes to relying parties, an administrative rate",
    "AuthorityKeyEvent": "authority key rotations",
    "BlockchainAnchor": "one anchor per anchoring interval",
    "AnchorBatch": "one batch per anchoring interval",
    "ChainAnchor": "one row per checkpoint committed to a public chain, at the operator's cadence",
    "BackupEvent": "one row per backup and per verified dump, daily or at the operator's cadence",
    "RestoreRecord": "one row per reconciliation after a restore to an earlier point, rare",
    "IssuerDiscretionPolicy": "one row per policy an authority sets",
    "AgencyQuota": "one row per authority quota",
    "AgencyTrustAttestation": "one row per trust edge between authorities",
    "TokenStateEpoch": "one row per epoch closure, a few a day at most",
    "LifecycleArchiveCheckpoint": "one row per archive run",
    "RetentionPolicy": "one row per retention decision",
    "BulkEnrollmentBatch": "one row per bulk-issuance batch, not per credential",
}


def unclassified(schema_sql):
    """Sequences in neither GROWTH nor BOUNDED: an id space nobody has sized."""
    return sorted({(t, c) for t, c, _ in sequence_columns(schema_sql)
                   if t not in GROWTH and t not in BOUNDED})


#: The horizon a national identity system plans over. A judgment, not a measurement:
#: credentials are valid for years and the program outlives the people who start it, so
#: an id space that runs out inside a working career is a defect rather than a tradeoff.
DEFAULT_HORIZON_YEARS = 25


def schema_text(sql_dir):
    """The schema as the database is built: 00_migrations_table.sql, 01_schema.sql, then every
    up-migration in order (1.0.0-rc.34).

    01_schema.sql alone was the model's input, and a table a MIGRATION creates is not in it:
    AuditAccessLog and schema_version were sequences the database owned and the model never
    saw, while the check reported every sequence sized. Both happen to be BIGSERIAL; the next
    migration-added SERIAL would not have been caught."""
    import glob
    import os
    parts = []
    for name in ("00_migrations_table.sql", "01_schema.sql"):
        path = os.path.join(sql_dir, name)
        if os.path.isfile(path):
            with open(path) as fh:
                parts.append(fh.read())
    for path in sorted(glob.glob(os.path.join(sql_dir, "migrations", "*.up.sql"))):
        with open(path) as fh:
            parts.append(fh.read())
    return "\n".join(parts)


def sequence_columns(schema_sql):
    """Every SERIAL / BIGSERIAL column in the schema, with its owning table.

    Parsed from the schema rather than listed here, so a table added next year is
    analysed without anybody remembering to add it. A line scanner is used instead of a
    whole-statement regex because the partitioned tables do not end their CREATE TABLE
    the way the others do, and VerificationEvent -- the one that matters most -- is one
    of them.
    """
    out, table = [], None
    for line in schema_sql.splitlines():
        # IF NOT EXISTS: until 2026-09-24 this read the table name as "IF", so every
        # sequence on a table declared that way was attributed to a table called IF and
        # silently skipped (there is no growth driver for IF).
        m = re.match(r"\s*CREATE TABLE (?:IF NOT EXISTS )?(\w+)", line)
        if m:
            table = m.group(1)
            continue
        c = re.match(r"\s+(\w+)\s+(BIGSERIAL|SERIAL)\b", line)
        if c and table:
            out.append((table, c.group(1), c.group(2)))
            continue
        # A later migration widening a column (ALTER COLUMN ... TYPE BIGINT) changes what the
        # database runs, so it changes the entry, in order.
        w = re.match(r"\s*ALTER TABLE\s+(\w+)\s+ALTER COLUMN\s+(\w+)\s+TYPE\s+BIGINT\b",
                     line, re.I)
        if w:
            out.append((w.group(1), w.group(2), "WIDEN"))
    # One entry per column, the LAST statement winning: with the migrations read after
    # 01_schema.sql, a table both define is the migration's, which is what the database runs.
    last = {}
    for table, column, kind in out:
        key = (table.lower(), column)
        if kind == "WIDEN":
            if key in last:
                last[key] = (last[key][0], column, "BIGSERIAL")
            continue
        last[key] = (table, column, kind)
    return list(last.values())


def exhaustion(schema_sql, targets=None, horizon_years=DEFAULT_HORIZON_YEARS):
    """When each sequence runs out of integers at the stated targets.

    Returns a list of dicts, worst first. A row whose `basis` is DERIVED rests on the
    schema and a stated target only; an ASSUMED row rests on a growth assumption printed
    beside it.
    """
    t = {k: v["value"] for k, v in (targets or TARGETS).items()}
    horizon_seconds = horizon_years * SECONDS_PER_YEAR
    rows = []
    for table, column, kind in sequence_columns(schema_sql):
        driver = GROWTH.get(table)
        if driver is None:
            continue
        cap = INT4_MAX if kind == "SERIAL" else INT8_MAX
        row = {
            "table": table, "column": column, "width": kind,
            "basis": driver["basis"], "why": driver["why"],
            "capacity": cap,
        }
        if "per_epoch" in driver:
            per_epoch = driver["per_epoch"](t)
            row["unit"] = "epoch closures"
            row["lifetime"] = cap / per_epoch
            row["per_unit"] = per_epoch
            # A count of closures is not a duration, so it cannot be compared with the
            # horizon in years. It is flagged on its own terms: an id space that holds
            # six of an operation the system performs routinely is exhausted.
            row["exhausts_within_horizon"] = row["lifetime"] < 100
        else:
            rate = driver["rate"](t)
            row["unit"] = "seconds"
            row["per_unit"] = rate
            row["lifetime"] = cap / rate if rate else float("inf")
            row["exhausts_within_horizon"] = row["lifetime"] < horizon_seconds
        rows.append(row)
    return sorted(rows, key=lambda r: (not r["exhausts_within_horizon"], r["lifetime"]))


def human_lifetime(row):
    """A duration or a count of operations, whichever the row is measured in."""
    if row["unit"] == "epoch closures":
        return f"{row['lifetime']:.1f} epoch closures"
    s = row["lifetime"]
    if s == float("inf"):
        return "never"
    if s < 86400:
        return f"{s / 3600:.1f} hours"
    if s < 86400 * 365:
        return f"{s / 86400:.1f} days"
    return f"{s / SECONDS_PER_YEAR:.1f} years"


def throughput(targets=None, benchmark=None):
    """Cores and seconds needed to meet each throughput target.

    All MEASURED-derived. Verification fans out because verify-at-use needs only the
    public key; signing does NOT, because it needs the private key and therefore the
    custody boundary, which is why the enrollment figure is stated as time on one signer
    rather than as a number of signers.
    """
    t = {k: v["value"] for k, v in (targets or TARGETS).items()}
    b = benchmark or BENCHMARK
    return {
        "verification_sustained": {
            "cores": t["verification_sustained"] / b["verify_per_core_single_witness"],
            "per_core_measured": b["verify_per_core_single_witness"],
            "provenance": EXTRAPOLATED,
            "assumption": LINEAR_FANOUT,
            "note": "single-witness verify-at-use. The PER-CORE rate is measured; the "
                    "core COUNT is division",
        },
        "verification_peak": {
            "cores": t["verification_peak"] / b["verify_per_core_single_witness"],
            "per_core_measured": b["verify_per_core_single_witness"],
            "provenance": EXTRAPOLATED,
            "assumption": LINEAR_FANOUT,
            "note": "same path at the peak target",
        },
        "enrollment_surge": {
            "signer_seconds_per_day": t["enrollment_surge"] / b["issue_per_second"],
            "provenance": MEASURED,
            "note": "signing-bound under real ML-DSA-65, and signing does NOT fan out the "
                    "way verification does: it needs the private key, so an HSM's rate is "
                    "the ceiling",
        },
        "population": {
            "years_to_enroll": t["population"] / (t["enrollment_surge"] * 365.25),
            "provenance": DERIVED,
            "note": "the rollout duration the enrollment target implies, which the target "
                    "does not say out loud",
        },
    }


#: The assumption every core count here rests on. Plausible and unmeasured, and the
#: difference between those two words is the whole reason this constant has a name.
#: Verification needs only a public key: no custody, no private key, no shared state
#: between requests, so nothing in the path obviously serialises. What is measured is
#: one core. What is NOT measured is eight of them, or a fleet, or the network and the
#: trust-list distribution that a real federated deployment puts in front of them.
#: docs/design/capacity-model.md carries what has actually been measured on a real
#: multi-node topology, which is a two-member cluster on CI hardware and not a fleet.
LINEAR_FANOUT = (
    "verification fans out linearly across cores and replicas because it needs only a "
    "public key and shares no state between requests. Plausible, and measured on ONE "
    "core: the multiplication has never been run."
)

#: What the repository cannot establish, and what would establish it. Each entry is a
#: reason a target CANNOT be reported met, however comfortable the other numbers look.
UNVALIDATED_LINKS = {
    "availability": (
        "99.99% is 52.6 minutes of downtime a year on the verification path. Establishing "
        "it needs a failure rate and a recovery time from a multi-region deployment under "
        "real traffic. What is measured is narrower and says so: the rolling-deploy drill "
        "drops zero verifications, and the failover drill induces four failures and "
        "demonstrates recovery, on a TWO-MEMBER topology on CI hardware. A figure "
        "extrapolated from that would be an assertion wearing a measurement's clothes."
    ),
}


def validate(schema_sql, targets=None, benchmark=None,
             horizon_years=DEFAULT_HORIZON_YEARS):
    """Per-target verdicts: MET, BLOCKED, or UNVALIDATED.

    A target is MET only when its throughput is met, no id-space blocker stands against
    it, and no link in its derivation is UNVALIDATED. Throughput alone never earns a MET,
    which is the whole reason this function exists rather than a table of core counts.
    """
    tgt = targets or TARGETS
    tp = throughput(tgt, benchmark)
    ex = exhaustion(schema_sql, tgt, horizon_years)
    blocking = [r for r in ex if r["exhausts_within_horizon"]]

    # Which tables each target's traffic actually writes to.
    touches = {
        "verification_sustained": ("VerificationEvent",),
        "verification_peak": ("VerificationEvent",),
        "enrollment_surge": ("IdentityToken", "Individual", "TokenLifecycleEvent",
                             "TokenSignature"),
        "population": ("IdentityToken", "Individual", "TokenStateEpochLeaf",
                       "TokenSignature"),
        "availability": (),
    }

    verdicts = {}
    for key, target in tgt.items():
        blockers = [r for r in blocking if r["table"] in touches.get(key, ())]
        entry = {
            "statement": target["statement"],
            "throughput": tp.get(key),
            "blockers": blockers,
        }
        if key in UNVALIDATED_LINKS:
            entry["verdict"] = UNVALIDATED
            entry["because"] = UNVALIDATED_LINKS[key]
        elif blockers:
            entry["verdict"] = "BLOCKED"
            entry["because"] = (
                "the throughput is met; the id space is not. "
                + "; ".join(f"{r['table']}.{r['column']} is {r['width']} and lasts "
                            f"{human_lifetime(r)}" for r in blockers))
        else:
            entry["verdict"] = "MET"
            # A MET that rests on an extrapolation carries the extrapolation. The
            # verdict and the assumption travel together or the verdict is a claim
            # the reader cannot grade.
            if entry["throughput"] and entry["throughput"].get("assumption"):
                entry["rests_on"] = entry["throughput"]["assumption"]
        verdicts[key] = entry
    return {"targets": verdicts, "exhaustion": ex, "throughput": tp,
            "horizon_years": horizon_years}


def nearest_survivor(report):
    """The 32-bit column closest to exhaustion that the horizon does not yet flag.

    Reported on purpose. A column that clears the horizon by a few years has not been
    shown to be safe; it has been shown to be outside the window somebody chose, and a
    model that printed only what it flagged would hide the next one to go.
    """
    survivors = [r for r in report["exhaustion"]
                 if r["width"] == "SERIAL" and not r["exhausts_within_horizon"]
                 and r["unit"] == "seconds"]
    return min(survivors, key=lambda r: r["lifetime"]) if survivors else None


def render_markdown(report):
    """The published model. Leads with what blocks, not with what passes."""
    v = report["targets"]
    lines = [
        "# National capacity model",
        "",
        f"Horizon: {report['horizon_years']} years. Every throughput figure is MEASURED on "
        "real code; every id-space figure is DERIVED from the schema and a stated target.",
        "",
        "## Verdicts",
        "",
        "| Target | Verdict |",
        "| --- | --- |",
    ]
    order = [k for k in TARGETS if k in v] + [k for k in sorted(v) if k not in TARGETS]
    for key in order:
        lines.append(f"| {v[key]['statement']} | **{v[key]['verdict']}** |")
    blocked = [k for k in order if v[k]["verdict"] != "MET"]
    resting = [k for k in order if v[k].get("rests_on")]
    if resting:
        lines += ["", "## What the MET verdicts rest on", ""]
        seen = []
        for key in resting:
            note = v[key]["rests_on"]
            if note in seen:
                continue
            seen.append(note)
            lines.append(f"- {note}")
    if blocked:
        lines += ["", "## Why the verdicts that are not MET", ""]
        for key in blocked:
            lines += [f"### {v[key]['statement']}", "", v[key]["because"], ""]
    lines += [
        "## Id-space headroom",
        "",
        "How long each sequence-backed table takes to run out of integers at the stated "
        "targets. A DERIVED row rests on the schema and a target alone and carries no "
        "assumption to argue with; an ASSUMED row prints its assumption beside it.",
        "",
        "These are the figures that decide the verdicts above. The throughput targets "
        "clear by more than an order of magnitude; what stops a system reaching them is "
        "running out of integers, and nothing is slow when that happens. Every insert on "
        "the path simply fails.",
        "",
        "| Table | Column | Width | Lasts | Basis | Driver |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for r in report["exhaustion"]:
        mark = "**" if r["exhausts_within_horizon"] else ""
        lines.append(
            f"| {r['table']} | {r['column']} | {r['width']} | "
            f"{mark}{human_lifetime(r)}{mark} | {r['basis']} | {r['why']} |")
    nearest = nearest_survivor(report)
    if nearest is not None:
        lines += [
            "",
            f"Closest column still inside 32 bits: **{nearest['table']}.{nearest['column']}**, "
            f"{human_lifetime(nearest)}. It sits outside the "
            f"{report['horizon_years']}-year horizon rather than comfortably beyond it, and "
            "it is referenced by foreign keys across the schema, so widening it is a wider "
            "change than widening a surrogate nobody points at. The model reports it rather "
            "than deciding it.",
        ]
    tp = report["throughput"]
    lines += [
        "",
        "## Throughput",
        "",
        f"- Sustained verification: {tp['verification_sustained']['cores']:.1f} cores "
        f"({tp['verification_sustained']['provenance']}; "
        f"{tp['verification_sustained']['per_core_measured']:,}/s per core is the "
        f"measured part).",
        f"- Peak verification: {tp['verification_peak']['cores']:.1f} cores "
        f"({tp['verification_peak']['provenance']}). "
        f"{tp['verification_peak']['note']}.",
        f"- Enrollment surge: "
        f"{tp['enrollment_surge']['signer_seconds_per_day'] / 60:.1f} minutes of one "
        f"signer a day. {tp['enrollment_surge']['note']}.",
        f"- Reaching the population target at the enrollment target takes "
        f"{tp['population']['years_to_enroll']:.1f} years. "
        f"{tp['population']['note']}.",
        "",
    ]
    return "\n".join(lines)
