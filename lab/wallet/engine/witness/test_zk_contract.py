# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""The zero-knowledge contract test: a membership proof through the format interface, then the
product's verifier, and a record with no token identifier.

1. The product's own prover (polaris_web/zk.py over the polaris_zk binary built from this tree)
   makes a membership proof for a member of an epoch this test builds.
2. The proof's bundle is piped to the engine's `zk-contract` command, which runs the Kotlin format
   ZkMembership: the planner states the predicate, the builder wraps the bundle's bytes unread, and
   the inspector, given only the built bytes, prints what it read from them.
3. The verifier adapter (zk_adapter.py) hands the built bytes to the product as a client: POST
   /api/zk/verify, then, only on `verified: true`, the verification form at the ZERO_KNOWLEDGE level.

Asserted: what crossed names no token and no subject, by key and by value; the inspector's facts are
the harness's own values (epoch, context, nonce, scope, the scoped nullifier), with no visible leaf,
no subject, no serial, no holder signature and no online lookup; a verified proof makes exactly one
VerificationEvent, at ZERO_KNOWLEDGE, in its context, with a NULL token_id; a proof with one hex digit
changed is refused as a failed proof (200, `verified: false`, no reason) and records nothing.

Needs what the product's own database tests need (the POLARIS_DB_* variables, a database loaded
from polaris_sql with its migrations, POLARIS_SECRET_KEY, POLARIS_PQC_PROFILE), POLARIS_ZK_BINARY
naming a cargo build of this tree's polaris_zk, and what run.sh sets for the engine. A missing one
is red, never a skip. The test sets the database's anonymity floor to 20, the production default,
for its run, and puts the previous value back.
"""

import json
import os
import secrets
import sys

import psycopg2
import pytest
from psycopg2.extras import RealDictCursor

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.realpath(os.path.join(HERE, "..", "..", "..", ".."))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "polaris_web"))
import zk  # noqa: E402  (the product's prover)
import app as flask_app  # noqa: E402  (the product, called as a client)
from engine_process import engine  # noqa: E402
from zk_adapter import FORMAT_ID, Adapter  # noqa: E402
from polaris_oid4vp.sdjwt import b64u_decode  # noqa: E402  (on the path zk_adapter adds)

FLOOR = 20  # the production default (09_grants.sql); the notional sample data sets 1
ADMIN_PASSWORD = "Admin@123!"  # 10_auth.sql's development seed, as the product's tests use it
# Keys nothing that crosses may carry: the structural test's names, and the harness's own secrets.
IDENTIFYING_KEYS = {
    "subject", "sub", "serial", "serialNumber", "serial_number", "identifier", "tokenId", "token_id",
    "holderId", "holder_id", "document_number", "documentNumber", "holder_signature", "holderSignature",
    "token", "token_value", "holder_secret", "secret", "secret_hex",
}


def owner():
    """A connection as the schema owner, the identity the product's own fixtures write with."""
    connection = psycopg2.connect(cursor_factory=RealDictCursor, **flask_app.DB_CONFIG)
    connection.autocommit = True
    return connection


def one(connection, sql, args=()):
    with connection.cursor() as cur:
        cur.execute(sql, args)
        return cur.fetchone()


def keys_in(value):
    """Every mapping key at any depth."""
    if isinstance(value, dict):
        for key, inner in value.items():
            yield key
            yield from keys_in(inner)
    elif isinstance(value, (list, tuple)):
        for inner in value:
            yield from keys_in(inner)


def assert_names_nothing(world, what, value):
    """(1): no identifying key at any depth, and none of the harness's own values anywhere in it."""
    found = sorted(set(keys_in(value)) & IDENTIFYING_KEYS)
    assert found == [], "%s carries %s" % (what, found)
    text = value if isinstance(value, str) else json.dumps(value)
    for name in ("token_value", "secret", "token_id"):
        assert str(world[name]) not in text, "%s carries the harness's %s" % (what, name)


def assert_the_proof_failed(status, verdict):
    """The negative arm's assertion. Of the six sources of `verified: false` in
    _zk_verify_and_consume, only the proof failing answers 200 with no reason."""
    assert status == 200, status
    assert verdict.get("verified") is False, verdict
    assert "reason" not in verdict, verdict


@pytest.fixture(scope="module")
def world():
    # The prover boundary: the product's prover from this tree, over a cargo build of this tree.
    assert os.path.realpath(zk.__file__) == os.path.join(ROOT, "polaris_web", "zk.py"), zk.__file__
    binary = os.path.realpath(os.environ["POLARIS_ZK_BINARY"])
    assert binary.startswith(os.path.join(ROOT, "polaris_zk", "target") + os.sep), binary
    assert os.access(binary, os.X_OK), binary
    print("\nprover  %s\nbinary  %s" % (os.path.realpath(zk.__file__), binary))

    connection = owner()
    previous = one(connection, "SELECT polaris_database_setting('polaris.min_epoch_anonymity_set') AS v")["v"]
    database = one(connection, "SELECT current_database() AS d")["d"]
    with connection.cursor() as cur:
        cur.execute('ALTER DATABASE "%s" SET polaris.min_epoch_anonymity_set = %d' % (database, FLOOR))
    admin = one(connection, "SELECT user_id FROM AppUser WHERE role = 'admin' ORDER BY user_id LIMIT 1")["user_id"]
    context_id = one(connection, "SELECT context_id FROM VerificationContext ORDER BY context_id LIMIT 1")["context_id"]
    agency_id = one(connection, "SELECT agency_id FROM Agency ORDER BY agency_id LIMIT 1")["agency_id"]

    # The harness's own member, in a crowd of FLOOR, none of them in the product's tables.
    token_id = 10**11 + secrets.randbelow(9 * 10**11)
    token_value = "wallet-engine-contract-" + secrets.token_hex(16)
    secret = zk.derive_holder_secret(token_id, token_value, context_id)
    crowd = [zk.derive_holder_secret(10**11 + secrets.randbelow(9 * 10**11), secrets.token_hex(16), context_id)
             for _ in range(FLOOR - 1)]
    index = secrets.randbelow(FLOOR)
    members = crowd[:index] + [secret] + crowd[index:]
    leaves = [zk.derive_leaf_commitment(s, context_id) for s in members]
    root = zk.compute_epoch_root(leaves)

    def epoch(committed):
        # valid_until ahead by the database's own clock, which the product's check reads (_db_now).
        return one(connection,
                   "INSERT INTO TokenStateEpoch (merkle_root, valid_from, valid_until, committed_count, "
                   "closed_by_user_id) VALUES (%s, LOCALTIMESTAMP - INTERVAL '1 minute', "
                   "LOCALTIMESTAMP + INTERVAL '1 hour', %s, %s) RETURNING epoch_id",
                   (root, committed, admin))["epoch_id"]

    flask_app.app.config["TESTING"] = True
    client = flask_app.app.test_client()
    login = client.post("/login", data={"username": "admin", "password": ADMIN_PASSWORD})
    assert login.status_code == 302, login.status_code
    try:
        yield {
            "connection": connection, "client": client, "context_id": context_id, "agency_id": agency_id,
            "token_id": token_id, "token_value": token_value, "secret": secret, "index": index,
            "leaves": leaves, "crowd_epoch": epoch(FLOOR), "thin_epoch": epoch(3),
            # A per-verifier scope, not zero: zero is one global nullifier space (zk.generate_proof).
            "scope": 1 + secrets.randbelow(2**31 - 1),
        }
    finally:
        with connection.cursor() as cur:
            if previous is None:
                cur.execute('ALTER DATABASE "%s" RESET polaris.min_epoch_anonymity_set' % database)
            else:
                cur.execute('ALTER DATABASE "%s" SET polaris.min_epoch_anonymity_set = %s' % (database, previous))
        connection.close()


def present(world, nonce):
    """The product's prover, then the engine's format: (the bundle, the pipe's JSON, the engine's output)."""
    bundle = zk.generate_proof(world["secret"], world["index"], world["leaves"], epoch_id=world["crowd_epoch"],
                               context_id=world["context_id"], nonce=nonce, scope=world["scope"])
    pipe = json.dumps(bundle)
    run = engine(["zk-contract", str(world["crowd_epoch"]), str(world["context_id"]), str(nonce), str(world["scope"])],
                 stdin=pipe.encode())
    assert run.returncode == 0, run.stderr.decode()
    return bundle, pipe, json.loads(run.stdout)


def events(world):
    return one(world["connection"], "SELECT count(*) AS n, COALESCE(max(event_id), 0) AS last FROM VerificationEvent")


@pytest.fixture(scope="module")
def positive(world):
    nonce = 1 + secrets.randbelow(2**31 - 1)
    bundle, pipe, out = present(world, nonce)
    adapter = Adapter(world["client"], world["agency_id"])
    before = events(world)
    status, verdict, recorded = adapter.verify_and_record(
        b64u_decode(out["built"]), world["crowd_epoch"], world["context_id"], nonce)
    after = events(world)
    with world["connection"].cursor() as cur:
        cur.execute("SELECT event_id, token_id, context_id, disclosure_level, outcome FROM VerificationEvent "
                    "WHERE event_id > %s ORDER BY event_id", (before["last"],))
        rows = cur.fetchall()
    return {"nonce": nonce, "bundle": bundle, "pipe": pipe, "out": out, "sent": adapter.sent, "status": status,
            "verdict": verdict, "recorded": recorded, "before": before["n"], "after": after["n"], "rows": rows}


@pytest.fixture(scope="module")
def negative(world):
    nonce = 1 + secrets.randbelow(2**31 - 1)
    bundle, pipe, out = present(world, nonce)
    proof = bundle["proof_hex"]
    at = len(proof) // 2
    changed = dict(bundle, proof_hex=proof[:at] + ("1" if proof[at] == "0" else "0") + proof[at + 1:])
    run = engine(["zk-contract", str(world["crowd_epoch"]), str(world["context_id"]), str(nonce), str(world["scope"])],
                 stdin=json.dumps(changed).encode())
    assert run.returncode == 0, run.stderr.decode()
    built = b64u_decode(json.loads(run.stdout)["built"])
    adapter = Adapter(world["client"], world["agency_id"])
    before = events(world)
    status, verdict, recorded = adapter.verify_and_record(built, world["crowd_epoch"], world["context_id"], nonce)
    after = events(world)
    # The control: the same changed proof against an epoch below the floor.
    thin = Adapter(world["client"], world["agency_id"]).verify_and_record(
        built, world["thin_epoch"], world["context_id"], nonce)
    return {"status": status, "verdict": verdict, "recorded": recorded, "before": before["n"], "after": after["n"],
            "sent": adapter.sent, "thin": thin}


# ----------------------------------------------------------------------- (1) what crossed

def test_nothing_that_crossed_names_a_token_or_a_subject(world, positive):
    assert_names_nothing(world, "the pipe to the engine", positive["pipe"])
    assert [(m, p) for m, p, _ in positive["sent"]] == [("POST", "/api/zk/verify"), ("POST", "/verifications/new")]
    for method, path, body in positive["sent"]:
        assert_names_nothing(world, "%s %s" % (method, path), body)


# ----------------------------------------------------------------------- the inspector

def test_the_inspector_reads_the_built_bytes(world, positive):
    out, facts = positive["out"], positive["out"]["facts"]
    assert out["format"] == FORMAT_ID
    assert facts["binding"] == {"epoch_id": str(world["crowd_epoch"]), "context_id": str(world["context_id"]),
                                "nonce": str(positive["nonce"]), "scope": str(world["scope"])}
    assert facts["visible_leaf_count"] == 0 and facts["visible_leaves"] == []
    for absent in ("subject", "serial", "holder_signature", "online_lookup"):
        assert facts[absent] is None, absent
    # The scoped nullifier is a public input: present, and scoped to this verifier.
    expected = zk.derive_nullifier(world["secret"], world["scope"], world["crowd_epoch"])
    assert facts["nullifier"] == {"present": True, "hex": expected, "scope": str(world["scope"])}


# ----------------------------------------------------------------------- (2) the record

def test_a_verified_proof_records_one_zero_knowledge_event_with_no_token(world, positive):
    assert positive["status"] == 200 and positive["verdict"] == {"verified": True}, positive["verdict"]
    assert positive["recorded"] == 302, positive["recorded"]
    assert positive["after"] == positive["before"] + 1
    assert len(positive["rows"]) == 1, positive["rows"]
    row = positive["rows"][0]
    assert row["disclosure_level"] == "ZERO_KNOWLEDGE", row
    assert row["context_id"] == world["context_id"], row
    assert row["token_id"] is None, row


def test_a_proof_with_one_digit_changed_is_refused_and_records_nothing(negative):
    assert_the_proof_failed(negative["status"], negative["verdict"])
    assert negative["recorded"] is None
    assert negative["after"] == negative["before"]
    assert [(m, p) for m, p, _ in negative["sent"]] == [("POST", "/api/zk/verify")]


def test_the_negative_assertion_tells_the_reasons_apart(negative):
    """Control: below the floor the product refuses with a reason, and the negative arm's assertion
    rejects that answer, so a pass above is the proof failing and not another refusal."""
    status, verdict, recorded = negative["thin"]
    assert verdict.get("verified") is False and "privacy unavailable" in verdict.get("reason", ""), verdict
    assert recorded is None
    with pytest.raises(AssertionError):
        assert_the_proof_failed(status, verdict)


def test_control_the_check_refuses_a_token_on_a_zero_knowledge_row(world):
    """A re-showing of chk_disclosure_token_consistency, which check_c2_zk_token_null and the database
    suites already pin; not the adapter's witness. Inside a transaction that is rolled back."""
    connection = psycopg2.connect(**flask_app.DB_CONFIG)
    try:
        with connection.cursor() as cur:
            cur.execute("SELECT token_id FROM IdentityToken ORDER BY token_id LIMIT 1")
            token = cur.fetchone()[0]
            with pytest.raises(psycopg2.errors.CheckViolation) as refused:
                cur.execute("INSERT INTO VerificationEvent (token_id, requesting_agency_id, context_id, outcome, "
                            "disclosure_level) VALUES (%s, %s, %s, 'SUCCESS', 'ZERO_KNOWLEDGE')",
                            (token, world["agency_id"], world["context_id"]))
        assert refused.value.diag.constraint_name == "chk_disclosure_token_consistency"
    finally:
        connection.rollback()
        connection.close()
