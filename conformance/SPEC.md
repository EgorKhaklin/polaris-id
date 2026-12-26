# Polaris verification conformance suite

**What this is:** the integration contract for verifying a Polaris identity
credential. A relying party (or an SDK author) certifies its own verifier -- in
any language -- by making it pass this suite. Passing it is what "conformant"
means (ROADMAP P3.5).

The suite covers the **offline** checks over the protocol's signed artifacts, each
specified normatively in [`docs/reference/WIRE-SPEC.md`](../docs/reference/WIRE-SPEC.md). It
certifies the **authenticity** of the app-signed artifacts a relying party, a service or an
auditor holds (28 artifact types, listed in `cases.json` and held to that file by
`check_conformance_spec_counts_its_artifacts`, because this sentence said sixteen for eleven
releases after the suite had grown past it); among them:

- the **authenticity pack** (is the ML-DSA signature genuine under the declared, accepted
  parameter set, and -- with a trusted issuer anchor set -- is the signing key trusted?);
- the **status assertion** (genuine, fresh, and ACTIVE?);
- and the **epoch checkpoint**, **revocation feed**, **federation manifest**, **status
  bundle**, and **transparency STH**, each verified through one generic signed-statement
  check: the signature over `SHA3-256(canonical)`, freshness for a windowed artifact, and
  the artifact's own commitment (feed/bundle) or self-consistency (manifest).

It also certifies the composite federation **trust decision** (`artifact: cross-authority`):
given a foreign credential's pack, the federation manifests the relying party trusts, a
trusted anchor set, and a presented context, decide accept or reject -- accept only when the
credential is authentic AND a trusted manifest attests its key in that context AND (if a
revocation feed is supplied) it is not revoked. No context presented (`context_id` null) is a reject: it is not a
wildcard over every context. An attestation that states a `valid_until` counts only until it,
and one whose `valid_until` cannot be read not at all, signed or unsigned; an unsigned (legacy)
attestation that states no window is accepted, as `cross-authority-accept` publishes. The
`cross-authority-edge-window-*` cases pin the window for both kinds of edge, each with an open
edge as its positive control (1.0.0-rc.66). The `cross-authority-variants-*` cases take one
genuine setup and change one fact each: a stale manifest, trust placed only in an anchor the
manifest lists as retired, an edge that attests another key, an edge whose signature does not
verify, and a supplied feed that is stale, signed by another key than the issuer's, or not
authentic; each must reject, and the base setup, with no feed and with a clean one, must accept
(1.0.0-rc.66). Until then a verifier could skip any of those seven checks and still pass every
published case. A cross-authority case may set `require_signed_attestation: true`, the relying
party's option to refuse legacy (unsigned) edges; an adapter passes it through, and absent means
false. The `cross-authority-require-signed-*` cases refuse a legacy edge under the option,
accept a signed one under it, and accept the same legacy edge without it (1.0.0-rc.66).
The same decision made with the relying party's trust list is an artifact of its own
(`artifact: cross-authority-trust-list`, since 1.1.0; WIRE-SPEC section 4, rule 4), so a runner or
a verifier that predates the rule answers that it does not know the artifact.
Online authorization (a live call to
`POST /api/v1/verify`, specified in [`docs/reference/API.md`](../docs/reference/API.md)) is
the only check not in these offline vectors, because it depends on live issuer state.

It certifies the **timestamp anchor** (`artifact: timestamp-anchor`, P9.6). A timestamp on
its own does not settle long-term validation: whoever holds the timestamp authority's key
can mint a backdated one. An anchored timestamp is an entry in the authority's append-only log,
and a witness cosigns only a head that extends the last one it accepted, so for a verifier that
names witnesses a stolen key alone cannot anchor a timestamp. A conformant verifier decides, offline, that the
inclusion proof is for this timestamp's own hash, that it reconstructs a head the expected
log key signed, and (when the case names trusted witnesses) that enough distinct trusted
witnesses cosigned that exact head. Which timestamps then count for a signed document is decided by
WIRE-SPEC section 3.12, each at its own instant and none that is the signer's own, by key or by the
name a trust list gives; the `signed-document` cases are about the document's signature.

## The verifier contract

A verifier is a command that reads ONE case as JSON on **stdin**. The case names the
`artifact` it is about (default `authenticity-pack` when absent), and the verifier
dispatches on it, printing its verdict as JSON on **stdout**. The runner checks every
key the case's expected verdict names; the verifier may report additional keys.

```json
{ "artifact": "authenticity-pack",
  "pack": { "...": "a polaris-authenticity-pack/1" },
  "anchors": ["<issuer public key hex>", "..."] }
   -> { "authentic": true, "issuer_trusted": true }

{ "artifact": "status-assertion",
  "assertion": { "...": "a polaris-status-assertion/1" },
  "now": "2026-06-01T00:00:00Z" }
   -> { "authentic": true, "fresh": true, "active": true }

{ "artifact": "trust-attestation",
  "object": { "...": "a polaris-trust-attestation/1" },
  "attesting_agency_id": 2,
  "expected_key": "<the attested public key the relying party actually holds>" }
   -> { "authentic": true, "fresh": null }

{ "artifact": "id-token",
  "object": { "...": "a polaris-id-token/1" },
  "audience": "<the relying party this verifier IS>",
  "nonce": "<the nonce from the login this verifier started>",
  "now": "2026-05-01T12:01:00Z" }
   -> { "authentic": true, "audience_matches": true, "nonce_matches": true, "fresh": true }

{ "artifact": "timestamp-anchor",
  "timestamp": { "...": "a polaris-timestamp/1 carrying an unsigned `anchor`" },
  "log_key": "<the timestamp log's public key hex>",
  "trusted_witnesses": ["<witness public key hex>", "..."],
  "threshold": 2 }
   -> { "anchored": true, "witnessed": true }

{ "artifact": "cross-authority-trust-list",
  "pack": { "...": "the foreign credential's polaris-authenticity-pack/1" },
  "manifests": [ { "...": "the polaris-federation-manifest/1 objects this party holds" } ],
  "trusted_anchors": ["<public key hex of an authority this party trusts>", "..."],
  "trust_list": { "...": "the polaris-trust-list/1 this party holds" },
  "context_id": 1,
  "now": "2026-06-01T00:00:00Z" }
   -> { "authentic": true, "decision": "accept", "via": { "...": "the authority that vouches" },
        "key_status": "active", "voucher_key_status": "active" }

{ "artifact": "agent-grant-use",
  "grant": { "...": "a polaris-agent-grant/1" },
  "requested_action": "read:status",
  "revocation": { "...": "a polaris-grant-revocation/1, only when the case asks about it" },
  "agent_proof": { "...": "a polaris-agent-proof/1, only when the case asks about it" },
  "expected_nonce": "<the nonce this service issued>",
  "binding": { "...": "a polaris-holder-binding/1, with the credential it binds" },
  "credential": { "...": "the credential's polaris-authenticity-pack/1" },
  "verifier_scope": "<this relying party's scope>",
  "expected_context": "<this service's context id>",
  "now": "2026-05-01T00:00:30Z" }
   -> { "authentic": true, "fresh": true, "action_in_scope": true, "revoked": false,
        "agent_proved": true, "principal_bound": true, "pairwise_handle": "<hex>",
        "correlation": "exposed", "context_matches": true }

{ "artifact": "exchange-use",
  "object": { "...": "a polaris-exchange-request/1, polaris-exchange-receipt/1 or polaris-exchange-mint/1" },
  "requester_key": "<the requester's key this party expects (an envelope)>",
  "responder_key": "<the responder's key this party expects (a receipt or a mint)>",
  "manifests": [ { "...": "the polaris-federation-manifest/1 objects this party trusts" } ],
  "body": { "...": "the request body this party holds (an envelope)" },
  "request_body": "<the request body, as exchanged (a receipt)>",
  "response_body": "<the response body, as exchanged (a receipt)>",
  "now": "2026-05-01T00:00:30Z" }
   -> envelope: { "authentic": true, "requester_matches": true, "requester_authorized": true,
                  "body_bound": true }
   -> receipt:  { "authentic": true, "responder_matches": true, "requester_authorized": true,
                  "via": { "...": "the attesting manifest's authority" }, "request_bound": true,
                  "response_bound": true,
                  "responder": { "...": "the receipt's signed responder, once responder_key confirms the signer" } }
   -> mint:     { "authentic": true, "responder_matches": true }
```

For a grant in use (since 1.0.0-rc.63) each link is answered separately, and `null` where the
case did not supply what the question needs:

- `action_in_scope`: the requested action is in the grant's signed `actions`; an absent or
  empty list grants nothing.
- `revoked`: the revocation is genuine AND signed by the grant's holder key AND names this
  grant. A genuine revocation by any other key ends nothing.
- `agent_proved`: the proof is genuine AND signed by the agent key the grant names, under the
  algorithm the holder authorized, naming this grant, the requested action and this
  service's nonce. Anything else is a copied grant or a replay. Since 1.1.0 the proof's
  signed `issued_at` also falls inside the grant's window, `[issued_at, expires_at)`, and is
  at most 60 seconds ahead of `now`: a proof made before the grant, at or after its
  `expires_at`, or further ahead of the clock proves nothing.
- `principal_bound`: the grant is signed by the holder key the credential's issuer bound to
  it, under a binding that is genuine, fresh and `active`. A revoked binding speaks for nobody, and
  neither does a genuine issuer-signed object of another type carrying a binding's fields.
- `pairwise_handle`, `correlation`: with `verifier_scope`, the handle this relying party keys
  the principal by (`pairwise_handle` of the bound holder key) and `"exposed"`, because a
  grant's handle is a stable value the relying party can store. When `principal_bound` is false
  the handle is `null` (1.1.0; case `agent-grant-use-principal-binding-of-another`).
- `context_matches` (since 1.1.0): with `expected_context`, the grant's signed `context_id`
  names this service's context. Ids compare as ids, so the text `"1"` is not context 1. A
  grant its holder scoped to another context grants nothing here.

For an exchange in use (since 1.0.0-rc.64) the verifier dispatches on the object's `format`.
Each question is answered only when the case supplies what it needs (`null` otherwise), and
none past `authentic` for an object its signer did not sign:

- `authentic`: the signature is genuine. For an envelope, the key that verifies must also be
  the requester key the signed statement names; a stranger's genuine signature in the
  requester's name is not the requester's envelope.
- `requester_matches`, `responder_matches`: the signing key is the one this party expected.
- `requester_authorized`: some manifest among those supplied is genuine and fresh at `now`
  and attests the requester's key in EXACTLY the object's context, inside the attestation's
  own `valid_until` (the section 4 rule of the wire spec, applied to the requester). A
  receipt that states no context is not authorized by an attestation from another context.
  The decision is made at the case's `now`, never at the verifier's clock.
- `via` (receipt): the `authority` of the manifest that authorized the requester; `null`
  when none did, including when that manifest names no authority.
- `body_bound` (envelope): `request_hash` is the SHA3-256 of the body's canonical JSON
  (sorted keys, compact separators), as wire spec section 3.11 defines it.
- `request_bound`, `response_bound` (receipt): the commitment is the SHA3-256 of the body
  bytes AS EXCHANGED (a string is hashed as its UTF-8), with no re-serialization, so a
  receipt case supplies each body as the exact string. The two rules differ: `body_bound`
  hashes canonical JSON, the receipt's fields hash the raw body.
- `responder` (receipt): the receipt's signed `responder`, reported only for a genuine
  receipt; a forged receipt names nobody.

For a foreign credential decided with a trust list (since 1.1.0) the verdict adds what the list
knew of the two keys the decision rests on, on an accept as on a refusal:

- `key_status` (the issuer's key) and `voucher_key_status` (the key of the authority that vouches):
  `active`, `retired`, `compromised`, `unknown` for a status word outside the vocabulary, or
  `unlisted` for a key the list does not carry at `now`. The voucher's key is the one that signed its
  manifest and, where the attestation is signed, the one that signed the attestation too; for two
  keys the word is the first that either has of `compromised`, `unknown`, `unlisted`, `retired`,
  `active`. Every entry of the list that carries a key counts for it (WIRE-SPEC 3.19). Both fields
  are `null` when the list is not usable: a list that is not authentic, fresh and signed by one of
  `trusted_anchors`, or that has an entry whose key cannot be read, is a `reject`, never a decision
  made without a list. Both are `null` for a credential that is not authentic, and
  `voucher_key_status` is `null` when no authority vouched.
- `decision`: `reject` when `key_status` is `compromised` or `unknown`. An attestation made with a
  voucher's key that is either is passed over, and the decision rejects when no other one vouches.
  `retired` and `unlisted` refuse nothing.
- `via`: the authority that vouches, on an accept; a passed-over voucher is never named.

For the timestamp anchor the verdict is:

- `anchored` (bool) -- the anchor's inclusion proof is for `SHA3-256(canonical timestamp)`,
  the proof and the head describe the same tree, the head is an authentic
  `polaris-transparency-sth/1` for `polaris-timestamp-log` signed by `log_key`, and the
  RFC-6962 path reconstructs the head's root. A case with no `log_key` is not anchored.
- `witnessed` (bool or null) -- `null` when no `trusted_witnesses` were supplied; otherwise
  whether at least `threshold` DISTINCT trusted witnesses have cosigned that exact head
  (same log, tree size and root). A stolen log key can sign a fabricated head, so a
  fabricated anchor is `anchored: true, witnessed: false`, and that is the verdict a relying
  party doing long-term validation MUST act on.

`anchors` is present only when the case supplies a trusted issuer set; `now` pins the
evaluation time for a windowed artifact (so a published vector stays verifiable). For the
authenticity pack the verdict is:

```json
{ "authentic": true, "issuer_trusted": true }
```

- `authentic` (bool) -- the signature verifies as a genuine ML-DSA signature under the
  pack's declared `algorithm` (ML-DSA-65 or ML-DSA-87; a genuine ML-DSA-44 signature MUST
  be `false`, the set is below the floor) over `SHA3-256(token_value.encode("utf-8"))`
  under the pack's `public_key_hex`.
  A placeholder pack (`algorithm` is the placeholder label, or a null
  `public_key_hex`) is **not** authenticatable offline and MUST be `false`.
  A pack whose `token_value` is not a credential serial (non-empty, at most 128 bytes of
  UTF-8, first character not `{`, no control character; WIRE-SPEC 3.7) MUST be `false`,
  whatever its signature (1.0.0-rc.64).
- `issuer_trusted` (bool or null) -- `null` when no `anchors` were supplied;
  otherwise whether the pack's `public_key_hex` is in the anchor set. A genuine
  signature by a key that is NOT in the anchors is `authentic: true,
  issuer_trusted: false` -- a valid signature by an untrusted key, which a relying
  party MUST reject.

The reference implementation of this contract is the Python SDK's
`python -m polaris_verify.conformance` ([`sdk/python/`](../sdk/python/)).

## The cases

[`cases.json`](cases.json) lists every case: an authenticity pack (referenced from
the published [`vectors/`](../vectors/), which CI independently re-verifies under
liboqs and OpenSSL), an optional anchor set (`"self"` means the pack's own key is
trusted), and the verdict a conformant verifier MUST return:

A case marked `"optional_algorithm"` applies only to a verifier that implements that algorithm, which it declares with `--algorithm NAME` (`--self` detects it). Since 1.0.0-rc.71 the one such algorithm is `Falcon-padded-1024`, the FN-DSA family: a verifier without it skips the genuine-Falcon case, reported as skipped, and must still reject every Falcon artifact, which the other Falcon cases check. A verifier that declares an algorithm is held to its cases.

| case | authentic | issuer_trusted | why |
|---|---|---|---|
| genuine-no-anchors | true | null | a real signature, trust not asked |
| genuine-trusted-anchor | true | true | real signature, key in the anchors |
| genuine-untrusted-anchor | true | false | real signature, key NOT in the anchors |
| tampered-signature | false | null | one byte flipped; MUST fail |
| tampered-token | false | null | genuine signature over a different token_value |
| wrong-key | false | null | genuine signature checked against an unrelated key |
| placeholder | false | null | the dev/CI placeholder; not authenticatable offline |
| pack-transplanted-artifact-signature | false | | a genuine federation-manifest signature and its statement, re-wrapped as a pack under a trusted key (1.0.0-rc.64) |
| pack-transplant-control-valid | true | true | the same authority's key over a credential serial (1.0.0-rc.64) |

Trust-attestation cases (`artifact: trust-attestation`, v9.421). An attestation is an EDGE
between two agencies, and a genuine edge between two OTHER agencies verifies perfectly. So the
case supplies the agency and the key the relying party actually has, and a verifier that checks
only the signature accepts an attestation that is not the one it is relying on.

Timestamp-anchor witnessing (`artifact: timestamp-anchor`, v9.421). A cosignature counts toward
the witness threshold only when it verifies. `timestamp-anchor-forged-cosignature` trusts both
cosigners, corrupts one signature, and requires `witnessed: false` at a threshold of two:
counting a cosignature without checking it makes the quorum arithmetic rather than evidence.
A cosignature that verifies must also be OF this head: the `timestamp-anchor-variants-*` cases
(1.0.0-rc.66) take one genuinely signed, twice-witnessed anchor and change one signed fact. A
head for another log does not anchor, and a genuine cosignature over another tree size or
another root does not count toward the threshold; the base anchor is their positive control.

Hostile shapes (1.0.0-rc.68). Six cases take a published vector and change one field to a shape
the wire specification does not allow, with no new signature: an inclusion proof whose index is
`false`, whose tree size is the string `"1"` or whose path is an object
(`timestamp-anchor-proof-*`, on the one-leaf anchor, so a verifier that coerces the field reads
the genuine proof back); a status bundle whose members match its root and whose signed
`member_count` does not (`federation-status-bundle-count-mismatch`); and a grant whose
credential's signature does not verify, or whose binding arrives with no credential
(`agent-grant-use-principal-credential-forged`, `agent-grant-use-principal-no-credential`).
Each was accepted by at least one of the three verifiers in this repository, and each MUST be
refused.

Who signed (1.0.0-rc.68). Three cases, each beside its positive control, ask who put a key's
weight behind a statement. `cross-authority-manifest-lists-trusted-anchor` is a manifest signed by
an attacker's root that LISTS the relying party's anchor: it is not trusted, because a manifest is
trusted when a trusted key signed it (WIRE-SPEC 3.1, section 4). `cross-authority-edge-signed-by-a-stranger`
carries a trust edge validly signed by a key that is none of the authority's anchors: it is not
the authority's edge (WIRE-SPEC 3.14). `holder-chain-proof-for-another-credential` is the holder's
genuine proof naming another credential: it proves nothing about this one (WIRE-SPEC 3.15). Every
verifier in this repository accepted all three before these cases.

Statement rules (1.0.0-rc.68). Three rules a correctly signed statement can still break, each
beside a control signed by the same key: a timestamp's digest is lowercase SHA3-256
(`timestamp-digest-algorithm-not-sha3`, `timestamp-digest-hex-uppercase`) at a real instant
(`timestamp-issued-at-not-an-instant`), WIRE-SPEC 3.9; a revocation feed's `revoked_count` is the
number of its distinct leaves (`revocation-feed-count-mismatch`, `revocation-feed-count-not-a-number`),
3.3; and a manifest is signed by one of its own active anchors
(`federation-manifest-signed-by-a-stranger`), 3.1. Every verifier here enforced the last and
nothing pinned it: an audit removed it from all three and every suite still passed.

Trust roots (1.0.0-rc.68). Eleven cases ask, of four decisions, what they trust that the relying
party never gave them, each refusal beside a control that differs in the one thing the rule
reads. A timestamp anchor's head is a signed tree head, not any artifact the log key signed
(`timestamp-anchor-head-is-not-an-sth`). A holder chain proves only against the verifier's own
nonce, with a credential whose signature verifies and a binding inside its window
(`holder-chain-no-nonce`, `holder-chain-credential-signature-forged`, `holder-chain-binding-expired`). A receipt's `responder` is the name its signer wrote,
reported only once `responder_key` confirms the signer (`exchange-use-receipt-responder-unconfirmed`).
A grant in use reports its own window as `fresh` (`agent-grant-use-grant-expired`), and a binding
with no window binds nothing (`agent-grant-use-binding-without-window`). Before these cases both
SDKs failed five of the six attacks (all but the expired binding) and the detached verifier four:
its receipt named the unconfirmed responder, and its contract adapter composed the holder chain
without the nonce, the credential or the binding's window. No verifier reported a grant's window. A cross-authority case always names its trusted anchors:
without them the SDKs trust no manifest, while the detached verifier's function takes the
manifests it is handed as the relying party's own (its parameter is `trusted_manifests`).

SDK parity (1.0.0-rc.70). Ten cases pin signed bytes on which a function-by-function comparison of
the two reference SDKs found them answering differently. One instant grammar, read the same way:
ASCII digits only, no surrounding whitespace, offsets below 24 hours, and years 1 to 99 as written
(`timestamp-issued-at-*`). The canonical form writes a small non-integral number as Python does,
1.5e-05 (`agent-grant-small-amount-limit`), and orders keys by code point
(`registry-keys-outside-the-bmp`). An agency id matches only the same string or integer
(`registry-publisher-agency-id-missing`, `trust-list-publisher-agency-id-*`). Before these cases
the Python verifiers failed four and the TypeScript SDK a different five.

SDK parity, reviewed (1.0.0-rc.70). Twenty-two cases pin what three hostile reviews of that fix found. A
holder proof's nonce is text, so the boolean true and the number 1e-05 match no nonce
(`holder-chain-verifier-nonce-*`). A context or attesting agency of true is not 1
(`holder-chain-context-boolean`, `trust-attestation-attesting-agency-*`,
`cross-authority-edge-context-*`). A value with no wire text matches nothing, which the fix itself
had opened (`agent-grant-use-proof-names-no-nonce`), and an integer beyond 2**53, which JavaScript
reads as the nearest double, is no id (`agent-grant-use-grant-id-beyond-safe-integer`). A grant names
itself: its grant_id is its revocation handle, so a grant without one as text is refused
(`agent-grant-without-grant-id`, `agent-grant-grant-id-boolean`), and a revocation or a principal
binding names its grant or credential as text (`agent-grant-use-revocation-*`,
`agent-grant-use-principal-token-*`). A grant's action is text, so a list, true or null among its
actions covers nothing (`agent-grant-use-action-*`). Before these cases the Python verifiers failed
ten and the TypeScript SDK eight.

Hex text (1.0.0-rc.70). Six cases pin that a key or a digest is a hex string and nothing else.
JavaScript's String() reads a one-element list as its element where Python's str() writes the
brackets, so a manifest anchor, an agent key, a holder key, an attested key or a feed root signed
as [K] matched K in the TypeScript SDK alone (`*-a-list`). Before these cases the TypeScript SDK
failed five; both Python verifiers passed them, and a missing key on either side of their
comparisons no longer matches a missing key on the other.

Signed counts (1.1.0). Five cases pin that a count or size a signature covers is an integer from 0
to 2**53 - 1 (WIRE-SPEC section 1), each refusal beside a control signed by the same key.
JavaScript's JSON.parse reads 2**53 + 1 as 2**53 and `1.0` as 1, so past the bound, or written
`1.0`, one signed number has two readings. A tree head of size 2**53 or 10**20 is refused
(`transparency-sth-size-2-53`, `transparency-sth-size-10-20`, beside a head of size 2**53 - 1), and
so is a revocation feed whose signer wrote its count of one leaf as `1.0`
(`revocation-feed-count-one-point-zero`, beside the same feed counted as 1). Before these cases
both SDKs accepted both heads and the Python SDK the feed; the detached verifier refused all three.

A pack's format (`pack-format-*`, 1.1.0). Two cases take the published genuine pack; one names
major 2 in its `format`, the other drops the field, and nothing else changes. The signature covers
the token value alone, so it is genuine in both. The first is refused, because a verifier refuses a
major it does not implement (WIRE-SPEC section 6); the second is read as version 1 and is authentic
(3.7).

The trust list in the foreign-credential decision (`cross-authority-trust-list-*`, 1.1.0).
Twenty-eight cases decide one credential, vouched for by two authorities, against lists that differ
in one thing.
The issuer's key compromised, the voucher's key compromised (for this issuer, and for one no list
carries), a list altered after it was signed, past its window or signed by a stranger, and a status
word outside the vocabulary on either key: each a `reject`. The controls accept: both keys active, a
second authority that vouches in place of a compromised one, a key the list does not carry, a retired
key. A credential whose signature does not verify is refused under the same usable list. One list
dates both compromises ahead, and its three cases accept before the first, then refuse from each
instant on. Four cases carry one key for two agencies, active for one and compromised for the other,
for each of the two keys and in both orders: each a `reject`; beside them a key retired for one
agency and active for the other is `active`. A compromise dated before the key's registration, one
stated beside the status `active`, and an unknown word dated before the registration are each a
`reject`, and so is a list with an entry whose key cannot be read. Three cases decide on an
attestation signed under the vouching authority's second root, in a manifest its first root signed:
accepted while the list gives both roots as active, refused when it gives either as compromised.
Six more cases hold how one entry is read. The status `compromised` with no instant, a compromise
whose instant cannot be read beside the status `active`, and an entry that writes the key in upper
case are each a `reject`. A retirement whose instant cannot be read is `retired` from the key's
registration on and `unlisted` before it. A registration that cannot be read leaves the key
`unlisted`, or `retired` where the entry states a retirement that has passed. The sixth list writes
its instants as an instance does: with no offset, which is UTC, and null where there is none.

WIRE-SPEC rules (1.0.0-rc.69). Eleven cases pin three rules a read of every verifier requirement
found split or unenforced. A revoked leaf and an epoch leaf are 64 hex digits (3.3, 3.16): a feed
with a `null` leaf, rooted as Python spells it or as JavaScript does, was accepted by one language's
verifiers and refused by the other's (`revocation-feed-leaf-*`, `epoch-leaves-leaf-not-hex`). A
signed document binds a lowercase SHA3-256 digest (3.12), which no verifier checked
(`signed-document-digest-*`). A window is read to the microsecond (2.2): the TypeScript SDK rounded
instants to the millisecond, and read a checkpoint issued 100 microseconds after `now` as fresh
(`epoch-checkpoint-issued-microseconds-*`). Each refusal sits beside a control signed by the same
key.

Status values (1.0.0-rc.69). A `status` that is absent means active, and one that is present has
to be the string `active`; `false` and `""` name no state. Thirteen cases pin that wherever a
signed status decides: a manifest's own signer (`manifest-signer-status-*`), a registry's
publisher (`registry-publisher-status-*`), the binding under a holder chain and under a grant in
use (`holder-chain-binding-status-*`, `agent-grant-use-binding-status-*`), and the anchor that
signed a trust edge (`cross-authority-edge-anchor-status-*`), each refusal beside a control signed
`active`. Before these cases the Python SDK and the detached verifier read both values as active
and failed all eight refusals, and the TypeScript SDK refused them: two answers on the same
signed bytes.

Holder-proof window (`artifact: holder-chain`, 1.0.0-rc.66). A holder proof is fresh from one
minute before its `issued_at` (clock skew) until five minutes after it, both ends inclusive.
The `holder-chain-proof-window-*` cases take a chain whose binding opens a day before the proof,
so only the proof's own window decides, and decide it at the four edges: five minutes after and
one second more, one minute before and one second more.

No signed window (`*-unsigned-window`, 1.1.0). `fresh` answers only from fields the artifact's
format signs. Eight cases take the published valid vector of each type that signs no validity
window, or only one end of one and has no replay window (the transparency STH, the timestamp,
the exchange request, receipt and mint statement, the signed document, the grant revocation and
the agent proof), and add whichever of `issued_at` and `expires_at` it does not sign beside the
signature, with no new signature. Each is as authentic as its published vector, and its `fresh`
is `null`: a field outside the signed statement is one a verifier ignores for its decision
(WIRE-SPEC 2.1 and section 6).

Revoked leaves are hex and compared without regard to case, as the feed's own commitment is
(`cross-authority-uppercase-leaf-*`, 1.0.0-rc.66): an authentic feed that lists a credential's
leaf in upper case revokes it, and the same credential with no feed is the positive control.

ID-token cases (`artifact: id-token`, verdict `{authentic, audience_matches, nonce_matches,
fresh}`, v9.420). An ID token is the one artifact whose signature being valid is not the
question. A token minted for relying party A carries a perfectly good signature when it is
replayed at relying party B, and a token from an earlier login carries one too. So the contract
asks three things and not one: is it authentic, was it issued to THIS relying party, and does it
carry the nonce from THIS login. Before v9.420 an ID token was checked as a generic signed
artifact, and a verifier that looked only at the signature passed every case in this suite.

Status-assertion cases (`artifact: status-assertion`, verdict `{authentic, fresh, active}`):

| case | expects | why |
|---|---|---|
| status-assertion-active | authentic true, fresh true, active true | a genuine ACTIVE assertion inside its window |
| status-assertion-expired | authentic true, fresh false | genuine, but `now` is past `expires_at` |
| status-assertion-tampered | authentic false | one signature byte flipped; MUST fail |

## Outside the contract

Measured by `scripts/polaris-contract-reach-drill.py`, which runs every case and records which
of the reference SDK's public functions execute: **the 344 cases enter 22 of the SDK's 25
public functions.** Outside the contract: these three functions; an implementation provides
them as it chooses.

| function | why the contract does not ask |
|---|---|
| `nullifiers_link`, `handles_link` | linkability is a question about TWO presentations, and every case carries one artifact. There is no case shaped like "here are two, are they the same holder" |
| `grant_within_limits` | whether a use stays inside a grant's limits depends on the service's own count of uses, which no case carries. Scope, revocation and the agent's proof are asked (`agent-grant-use`, since 1.0.0-rc.63) |

Those three are covered by the SDK's own tests.

The drill refuses to report at all if its measurement collected nothing, because a failed
measurement and a contract that constrains nothing print the same list. `--prove-control`
runs it with collection disabled and requires that refusal.

**The same gap, between the implementations.** Three verifiers here check these artifacts:
the detached verifier a relying party installs, and the two reference SDKs. All three pass all
344 cases, and a case constrains only the keys it names, so on every other key they could
differ and the suite would stay green. `scripts/polaris-sdk-agreement-drill.py` compares them
to EACH OTHER, key for key, on every case, and CI runs it.

It found one defect and one boundary.

The defect: `epoch-leaves-swapped` reported `fresh: true` from Python and `fresh: null` from
TypeScript, because the TypeScript epoch-leaves commitment check returned early where its four
siblings fell through, so one implementation answered the same question two ways. Fixed, and
pinned by a test whose failure message names both values. **The two SDKs now return identical
verdicts, key for key, on every published case.**

The boundary: **100 unconstrained divergences remain, every one of them between the detached
verifier and an SDK**, on two keys and for two reasons.

| key | detached | SDKs | why |
|---|---|---|---|
| `fresh`, on an artifact that failed authentication (35 cases) | `null` | the window's answer | the detached verifier RETURNS at the failure, so freshness is never asked. The SDKs fall through to a tail that answers it regardless, which is separately true of a forgery |
| `issuer_trusted`, on 15 cross-authority cases | `true` | `false` | on the detached side this key is not reported by the verifier at all: the conformance adapter derives it from `key_status`, which asks "is this key revoked or unknown" rather than "is it in the anchor set the caller supplied" |

Neither convention is wrong and this contract does not choose between them. A relying party
gating on `fresh is not false` cannot tell the difference; one gating on `fresh is true` can,
and in every one of those cases `authentic` is already false, so the authenticity gate refuses
first either way. Harmonising them would be a behaviour change justified by nothing but
tidiness, so the drill accounts for these two rules and **fails on any divergence outside
them**. The known ones stay visible rather than being buried in a count.

**The same question on hostile input.** A presenter does not send published cases.
`scripts/polaris-hostile-agreement-drill.py` takes every case, replaces each node of what a
presenter supplies, and of a trust list the relying party fetched, with a value of the wrong JSON
type or deletes it (in a list, the first three items), and has all three verifiers decide each one.
An input that the detached verifier's test adapter cannot express is compared between the two SDKs
only, and the drill prints how many those are. It fails on a verifier that raises, on any
disagreement about the primary decision, and on any other disagreement that is not between two
refusals or one of the conventions it names with its reason; `--prove-control` requires an inverted
verdict to be caught. Its first run, 2026-09-30, found the disagreements the `1.0.0-rc.68` hostile-shape
cases now pin, and one more on the handle: both SDK adapters derived a `pairwise_handle` from an
object whose format says it is not a holder binding, where the detached verifier and this contract
("of the bound holder key") give none. CI runs a third of the variants on every push.

## Self-certifying

```bash
# The bundled Python reference SDK:
python3 conformance/run_conformance.py --self

# Your own verifier, in any language (stdin -> stdout, per the contract above):
python3 conformance/run_conformance.py --verifier "node my_verifier.js"
```

The runner exits non-zero if any case does not match, so it drops straight into a
CI gate. Polaris runs `--self` on every release; a published SDK or an external
integration is conformant exactly when it passes the same cases.

## Versioning

`cases.json` carries `"format": "polaris-conformance/1"`. Cases are only ADDED
within a format version (a new case is a stricter contract, never a looser one);
a breaking change to the verdict schema or an existing expectation bumps the
format version. The `vectors/` a case references are frozen once published.

## Cross-version compatibility (P8.8b)

Every case carries `since`, the protocol release that introduced it. Version 1 is frozen
under [`frozen/v1`](frozen/v1/FREEZE.md): the cases and vectors as published, pinned by
`SHA256SUMS`, with a pinned older detached verifier vendored beside them.
`scripts/polaris-compat-suite.py` runs on every CI push and proves both directions: the
current detached verifier and both SDKs hold every frozen case, and the pinned older
verifier agrees on every current case at or before its release, never accepts what a later
case expects rejected, and may only decline what it predates. A protocol change that would
require changing the frozen set is a new major with its own frozen set.

