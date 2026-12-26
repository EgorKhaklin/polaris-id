# The auth broker (P8.4)

**Reader:** an engineer integrating "log in with a Polaris credential" into a relying
party, or an assessor asking how that can exist without the identity system becoming a
login record.

**Status:** shipped v9.326. `POST /api/v1/auth/authorize` (the holder) and
`POST /api/v1/auth/token` (the relying party); the wallet's `login` command; verified
offline by `scripts/polaris-verify.py` (`verify_id_token`) and both SDKs.

## The flow

Authorization code with PKCE, the protocol core only. A relying party holding the
`authenticate` scope starts a login with a nonce and an S256 challenge. The holder, through
its wallet, presents its issued credential at its issuing authority's instance -- the same
possession proof a status assertion needs -- with the relying party's client id, the
context, the disclosure level and, if the relying party demands step-up, a proof signed for
this one login by the holder's own registered key. The instance answers with a short-lived,
signed, stateless **authorization code**. The relying party exchanges the code with its client
credentials and the PKCE verifier and receives a `polaris-id-token/1` signed by the **issuing
agency's** ML-DSA-65 key, which it verifies offline: signature, audience, nonce, freshness,
issuer trust.

## The guards that make it not a login product

- **The subject is the relying party's own.** For a relying party registered since 1.1.1, `sub` is
  HMAC-SHA256, in hex, over `polaris-login-subject/2|token_value|client_id`, under a random key of
  that one relying party.
  Stable at one relying party, so an account works across visits, and unrecognizable at the next:
  without that key nobody can compute it, a relying party that was shown the whole credential
  included. It is never a person identifier and never a token. The subject is the value a relying
  party *writes down*, and written-down values are the ones that get pooled, sold, subpoenaed and
  breached.

  The key is a row of `RelyingPartySubjectKey`, written by the statement that registers the relying
  party, so a backup holds both or neither. It is the schema owner's: the application asks
  `uc_login_subjects` for the finished subjects and can neither read nor change a key. A relying
  party that was there before the table has an empty key, and its subjects stay as they are,
  `SHA3-256("polaris-pairwise/1|" || token_value || "|" || client_id)`, until its key is renewed.

  **Renewing a key** is the owner's act, at the relying party's request:
  `polaris-id rp-subject-renew <client_id> --overlap-days N --justification "..."`, with an overlap of
  0 to 366 days, one renewal at a time. During the overlap the token answer carries two ID tokens
  that differ in `sub` alone: `id_token` with the new subject and `previous_id_token` with the one it
  replaces. The relying party verifies both and looks up the new subject; if it has no such account,
  it looks up the old one and writes the new one into it. An account whose holder does not log in
  during the overlap is a new one afterwards, so the relying party picks the length.
  `RelyingPartyEvent` records who renewed it, why, and until when both are answered.

  The cost is the standard one for pairwise subjects and is worth stating: a relying party
  that loses its registration and re-registers gets a new client id and a new key, and every one
  of its accounts becomes a stranger. That is the price of not handing out a global identifier.
  Note also what this does not do: a full-credential presentation still shows a verifier a
  stable `token_value`, so cross-verifier correlation is bounded, not eliminated. See
  [holder-side-keys.md](holder-side-keys.md).
- **What the issuer's service sees and keeps.** At each login it sees which credential logs in to
  which relying party, because the holder names both in the request, and it keeps the hash of the
  used code with its instant, its servers' access lines (the route, the instant, the caller's address
  and user agent and, where a relying party authenticates with HTTP Basic, its client id), for about a minute the rate limiter's counters described below, and, when a duress
  code was given, the duress event, which names the credential and no relying party.
- **No claim beyond the vocabulary.** The token carries the context, the disclosure level,
  the assurance reached (`acr`: possession, or possession plus a proof by the holder's
  registered key), the holder's enrollment status, and the instants. No name, no attribute,
  nothing the context's C6 vocabulary would have to redact.
- **The consumed-code register names nobody.** The code is stateless and signed under a salt
  distinct from access tokens; the token endpoint's only database write is the code's hash into
  `AuthCodeConsumed`, which holds no subject and no relying party. The rate limiter counts
  both routes in Redis memory, under keys naming a credential-hash prefix, the client IP and
  the relying party's client_id, until 61 seconds (the default 60-second window plus one)
  after the last request each counts. Redis persists nothing (no append-only file, no
  snapshot, `/data` in memory), so none of those keys reaches disk. What remains: anyone who
  can read Redis memory during that time (the application, an operator with access to
  Redis) sees them. Checks pin that the register's columns name nothing but the hash and the
  instant, and that both deployment substrates run Redis without persistence.
- **Duress served identically.** A presented duress code is recorded silently through the
  same helper every verification uses, and the response is byte-for-byte the same shape as
  a normal one; the test proves both the identical response and the recorded event, for an
  ordinary login and for a stepped-up one. The code is read once the login is proved, by the
  credential and by `login_proof` where one is asked for or sent, and before the credential's state
  is judged: a login refused because the credential is revoked, suspended or expired records it
  too, and a code beside a login that is not proved is not read.
- **The scope bound stays a schema CHECK**, widened deliberately from `verify` to exactly
  `verify | authenticate | verify authenticate`, so a fourth value is a constitutional
  change, not a configuration one. A verify bearer cannot reach the broker; the AC-6
  adversary probes the token endpoint with one.
- **Fresh possession every time.** There is no session at the authority: each login is a
  new presentation. A relying party may keep its own session; that is its business.

## Step-up, and the registered policy that binds it

**What the step-up is for.** It protects a relying party's logins against another relying
party that has seen the credential. Every relying party that takes a full showing has seen what
an ordinary login presents; none of them has the holder's key. The proof names the relying party
it is made for, its nonce and its PKCE challenge, so a proof made for one login does not step up
another.

**What stops a login that is passed on** is the wallet's question. Before `polaris-wallet login`
signs or sends anything, it names the client id and the context the login is for and asks once.
The holder says no to a login they did not start themselves, at that service. Only a typed yes
goes on: any other answer, and no terminal to ask on, sends nothing and exits with 4. `--yes`
answers for drills and scripts.

`require_holder_key` makes the holder present `login_proof`: the signature of the holder's own
key over a `polaris-login-proof/1` statement (WIRE-SPEC 3.21), made within 300 seconds. The
instance rebuilds the statement from the request it is answering and checks the signature under
the credential's live holder key, with both ML-DSA implementations; the token then carries
`acr = polaris:possession+key`. A login that does not meet it is refused with
`insufficient_assurance` before the credential's state, its contexts and the enrollment are
judged. Only a key registered with the one-time code its holder was
handed in person counts, or a key rotated from one that was
([holder-side-keys.md](holder-side-keys.md)). A key bound without a code keeps working in
ordinary showings and does not step a login up. `required_enrollment` demands a current
enrollment status (for example `ENROLLED`).

The proof has no server nonce, because the PKCE challenge already ties it to the one login its
relying party can redeem, and it does not cover the presented code, so a login under duress
carries the same proof an ordinary one does. An instance under the placeholder profile refuses
the step-up.

A ZK membership proof steps no login up: it says that some member made it, not which one. `zk`
and `require_zk` in a request are answered with 400 naming the fields that do. A relying party
registered with `require_zk` has a required step-up: the migration carries it over as
`require_holder_key`.

The relying party's demand is REGISTERED on its row (`require_holder_key`,
`required_enrollment`, `required_context_id`; `polaris rp-register --require-holder-key
--required-enrollment ENROLLED --required-context 1`, or `rp-policy` later), so it binds
whatever a holder-side request says. The route applies the registered policy
first: a request may add a requirement (a stricter ask), never remove one, and a context
other than the registered one is `403 policy_violation`. Enrollment statuses are exclusive
populations, not a ladder, so a registered status and a different requested one both apply
and the login is refused. Until 2026-09-30 the registered status replaced the requested one,
and a malformed request value was ignored rather than refused. The credential must also be
permitted in the context (a `TokenPermission` row), since the token names it; before that
date any context was signed. The token still reports the
assurance actually reached (`acr`, `enrollment`), so a relying party can also inspect it.

The authorization code is encrypted, not merely signed (Fernet under a key derived from the
instance secret and a code-only salt): its payload names the subject, the relying party,
the context, the assurance and the instant, none of which a bearer needs to read, and before
this flow is ever used through a browser rather than the wallet, an opaque code is the floor.

## What runs

The two-instance drill registers a relying party on B and runs the whole flow over HTTP with
B's real-signed credential: authorize by possession, exchange with client credentials and
PKCE, verify the ID token offline under B's key, then replay (refused), a wrong verifier
(refused), a verify-only relying party (refused), a wrong presentation (refused), an unmet
step-up (refused), a request that names `require_zk` (refused with 400), and the register
holding exactly the consumed hashes. The standalone
drill (`pqc-real`) drives the relying party's side of the contract on real signatures. DB
tests cover the flow under the placeholder profile and duress indistinguishability, and the
step-up under real ML-DSA-65: another person's proof, another relying party's, another nonce or
challenge, an old proof and a key bound without a code are each refused. The token
is in the canonical-equivalence oracle, the wire spec (3.13), the conformance suite (both
SDKs verify it, each with an ID-token helper), and the metamorphic fuzzer; the wallet's
`login` command drives the authorize step. `check_auth_broker` pins all of it, and
`check_relying_party_api` pins the widened scope set, with detection tests.

## Boundaries

The protocol core, not a session product: no browser redirect choreography, no consent
screen, no discovery document; a relying party integrates from the wire spec and the
registry. Attribute claims beyond the vocabulary are not issued here; selective disclosure
of attributes is the presentation layer's concern (P8.6).
