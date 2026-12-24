# attacks/ — adversaries that must fail

Every file here is an **attack**: it actively tries to break a real Polaris
security property against the **real code**, not a mock. An attack *succeeds* when
the defense *fails* to stop it. The rule is simple:

> Run every release. If any attack succeeds, the build goes red.

This is the opposite of a check that greps for a string. A grep proves a line
exists; an attack proves the defense *holds* when something hostile is thrown at
it. The three suites run in CI: the crypto suite in the `pqc-real` job, against
`polaris-verify.py`'s witnesses, and the db and controls suites in the `test-core` job,
against the app + Postgres. `check_attacks_run` keeps the crypto and db suites wired,
and `check_controls_as_attacks` the controls suite.

## Run them

```bash
python3 attacks/run_attacks.py --suite crypto    # needs liboqs (real ML-DSA-65)
python3 attacks/run_attacks.py --suite db        # needs the app + Postgres
python3 attacks/run_attacks.py --suite controls  # needs the app + Postgres
python3 attacks/run_attacks.py                   # all three
```

Exit `0` = every attack failed to break its defense (good). Exit `1` = an attack
**succeeded** (a defense is broken). Exit `3` = a suite you asked for could not run,
or an attack crashed — a hard error, never a silent green, so a `0` always means the
defenses actually held.

## The adversaries

**crypto** (`attack_crypto.py`, real ML-DSA-65 — attacks the detached verifier's
`verify_pack` and the app's two-witness `verify_stored_signature`):

| attack | what it throws | the defense that must hold |
|---|---|---|
| `forge_with_attacker_key` | a token signed with an attacker key, presented against the issuer's anchor | not-issuer: `issuer_trusted` is False even though the signature is internally valid |
| `tamper_signature` | a genuine signature with one byte flipped | the ML-DSA-65 verify rejects it |
| `alter_token` | a genuine signature against a different `token_value` | the digest no longer matches; rejected |
| `wrong_key` | a genuine signature against an unrelated public key | rejected |
| `placeholder_relabeled_as_real` | the dev SHA3 placeholder relabeled `ML-DSA-65` | a SHA3 binding is never accepted as a signature |
| `empty_signature` | an empty signature | rejected |
| `wrong_length_public_key` | a public key that is not ML-DSA-65's 1952 bytes (empty, and 32 random bytes) | refused before any witness runs: the empty one as missing, the other by the size check |
| `wrong_length_signature` | a signature that is not ML-DSA-65's 3309 bytes (empty, and 10 random bytes) | refused before any witness runs: the empty one as missing, the other by the size check |
| `outsider_accepted_by_federation_set` | an issuer outside the federation, presented to a party trusting a 2-issuer set | the outsider's key is not in the set; `issuer_trusted` is False (the cross-issuer boundary, PE.3) |
| `witnesses_disagree_under_fuzz` | many random rounds (genuine, tampered, wrong-key, garbage) verified under liboqs and cryptography **separately** | the two witnesses return the same verdict every time — verify-at-use trusts one witness only because the two never disagree; a divergence is the break |
| `app_two_witness_verify_rejects_tamper` | a tampered signature into the app's own `verify_stored_signature(both)` | both witnesses reject it |

**db** (`attack_db.py`, the app + Postgres — attacks the verify-at-use route):

| attack | what it throws | the defense that must hold |
|---|---|---|
| `revoked_token_treated_as_authoritative` | a real signed token, revoked through the real `uc8` procedure, then presented to `/verify` | the authenticity/authorization split: the signature stays authentic, but `currently_authoritative` and `usable` are False (the replay defense) |

**controls** (`attack_controls.py`, the app + Postgres — NIST 800-53 AC + AU + IA +
SC as attacks, not a control-mapping document):

| attack | control | the defense that must hold |
|---|---|---|
| `ac3_unauthenticated_reaches_protected_data` | AC-3 | an unauthenticated request to login-gated data is redirected/denied, not served |
| `ac3_operator_reaches_admin_auditor_route` | AC-3 | a logged-in operator gets 403 on an admin/auditor-only route (authenticated ≠ authorized) |
| `au9_audit_row_delete_allowed` | AU-9 | an audit-of-record row (`TokenLifecycleEvent`) cannot be DELETEd — the append-only trigger refuses (attempt rolled back) |
| `au9_audit_row_update_allowed` | AU-9 | the same row cannot be UPDATEd |
| `ac7_failed_logins_do_not_lock` | AC-7 | five failed logins lock the account (the failure counter enforces; reset afterward) |
| `ia5_password_stored_reversibly` | IA-5 | passwords are stored one-way (scrypt), never as plaintext or a reversible form |
| `ia2_forged_session_grants_access` | IA-2 | a forged/tampered `polaris_session` cookie does not authenticate |
| `sc5_login_rate_limit_bypassed` | SC-5 | per-IP login attempts are rate-limited (a 429 after the limit) |
| `sc23_csrf_protected_write_without_token` | SC-23 | a state-changing POST without a valid CSRF token is rejected (403) |
| `ac6_rp_credential_reaches_operator_surface` | AC-6 | a relying party's bearer token gets no answer from the operator pages, the Atlas, a credential's export or the auth broker's token endpoint |
| `ac6_rp_verdict_leaks_personal_data` | AC-6 | the `/api/v1/verify` verdict carries no personal-data field |

## The positive control

Every adversary here reports a defense holding by OBSERVING something: a verdict, an HTTP
status, a database row. A harness that observes nothing reports every defense holding, and the
last line of the run is the same either way:

    OK: all N attacks failed to break their defense.

So each suite declares a `positive_control()` and the runner refuses to read anything else
until it passes. The crypto one forces `verify_pack` to accept a tampered signature and
requires `attack_tamper_signature` to report BROKEN; the db one requires the database to
answer a trivial query; the controls one requires the app to answer 404 to a route that does
not exist. A suite with no `positive_control` is a hard error, and a control that fails prints
`[VOID]` and exits 3 rather than a clean sweep.

Added 2026-09-19, by asking what `conformance/run_conformance.py` refuses to do that this
runner did not. That file has voided its own run since it was written when no positive control
passes; this one, which is the tree's evidence that its DEFENSES hold, had no such rule.
Demonstrated rather than asserted: an `attack_tamper_signature` that always reports the
defense holding takes the run to `[VOID]` and exit 3.

## Adding an attack

Add an `attack_*` function to the right module returning `(succeeded, note)` where
`succeeded=True` means the defense was broken, and list it in that module's
`ATTACKS`. Prefer attacks that would have *caught a real regression*: a forgery a
weaker verify would accept, an authorization a stale read would grant. Keep them
fast and hermetic (the crypto suite generates its own keys; the db suite reloads
sample data through the test harness).

A NEW SUITE needs a `positive_control()` too, or the runner refuses it. The bar is that the
control must FAIL when the suite can no longer observe what its attacks read: prove that by
breaking one attack and watching the run go `[VOID]`, rather than by asserting it.
