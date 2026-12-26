# Polaris wire specification, version 1

**Status:** normative. This document specifies the on-the-wire format and the
verification rules for Polaris's signed artifacts and the federation trust
decision, so that an independent implementation, importing no Polaris code, can
produce and verify them and be certified by the conformance suite. It is the
keystone of the P8 exchange fabric (see [ROADMAP.md](../../ROADMAP.md), P8.1).

Where this document and the implementation in this repository disagree, that is a defect in
one of them; `check_wire_spec_matches_code` fails CI when a format string or a
signed-field list here diverges from the signer in `polaris_web/app.py` and the
detached verifier in `scripts/polaris-verify.py`.

## 1. Conventions

The key words MUST, MUST NOT, SHOULD, SHOULD NOT, and MAY are to be interpreted as
in RFC 2119. A verifier that does not perform a MUST check is not conformant.

All artifacts are UTF-8 JSON objects unless a section states otherwise (the
authenticity pack and the published-head leaf are the two exceptions).

An inclusion proof's index (`index`, `leaf_index`) and `tree_size`, and a signed
`member_count`, `leaf_count` or `revoked_count`, are JSON numbers with no fractional part. A verifier MUST
refuse a boolean, a string or null in their place rather than coerce it: languages coerce
differently, so a coerced field gives one artifact two verdicts.

The values a verifier compares are read one way in every language. A key or a digest is a
non-empty string of hex digits, compared without regard to case. An agency id or a context id
is a string, or an integer of magnitude at most 2^53 - 1, and equals only the same string or the
same integer; a boolean is never a number. A grant id, a nonce, an action or a token value is a
string, or such an integer read as its decimal text. Any other value (null, a boolean, a
fraction, a list, an object, a larger integer) matches nothing on either side of a comparison,
so two absent values are never equal.

## 2. The signature envelope

Every signed artifact except the authenticity pack is a JSON object that carries a
**signed statement** plus a signature envelope. The envelope fields are:

- `algorithm`: the signature algorithm, a FIPS 204 parameter set. Version 1 accepts
  exactly two values, `"ML-DSA-65"` (the default) and `"ML-DSA-87"` (section 6).
  A verifier MUST verify under the declared value, MUST reject an artifact whose
  `algorithm` it does not accept (`"ML-DSA-44"` included: it is below the floor), and
  MUST treat a placeholder algorithm (any value naming a development placeholder) as
  not authenticatable.
- `signature_hex`: the signature, lowercase hex.
- `public_key_hex`: the signer's public key under `algorithm`, lowercase hex.
- `max_window_seconds` (informative): the issuer's declared freshness bound.
- `digest_construction` (informative): a self-describing string naming the digest.

### 2.1 The canonical statement, and the digest

The bytes that are signed are `SHA3-256(canonical)`, where `canonical` is the
**canonical JSON** of the signed statement: the JSON object containing exactly the
signed fields listed for that artifact, serialized with

- keys sorted lexicographically by Unicode code point (`sort_keys`; a key outside the Basic
  Multilingual Plane sorts after `\uffff`, not by its UTF-16 units),
- numbers written as `json.dumps` writes them (a non-integral number below 1e-4 in exponent
  form with at least two exponent digits, `1.5e-05`), and
- the compact separators `,` and `:` (no whitespace).

A JavaScript verifier cannot tell an integral value written with a fraction (`1.0`) from the
integer, nor hold an integer beyond 2^53 exactly, so a signer SHOULD NOT sign either: such a
verifier refuses a `1.0` the signer wrote, and accepts an integer re-encoded as `1.0` in transit,
which a verifier that keeps `1.0` apart from the integer refuses. polaris-verify and both reference
SDKs refuse a signed count or size (a tree head's or a cosignature's `tree_size`, `revoked_count`,
`member_count`, `leaf_count`) that is not an integer from 0 to 2^53 - 1.

Concretely, `canonical = json.dumps(statement, sort_keys=True,
separators=(",", ":")).encode("utf-8")` and `digest = SHA3-256(canonical)`. The
signature envelope fields (`signature_hex`, `public_key_hex`, `max_window_seconds`,
`digest_construction`) are NOT part of the signed statement. A signer MUST include
in the statement exactly the fields listed for the artifact, no more and no fewer:
an extra or missing field changes the canonical bytes and MUST cause verification to
fail. This is the canonical-signing discipline; a one-byte drift means the signer
and every independent verifier disagree.

### 2.2 Freshness

Windowed artifacts carry `issued_at` and `expires_at` as RFC 3339 timestamps. An instant is
read in one grammar: ASCII digits only, the whole string with no surrounding whitespace, a
fraction of at most six digits, and an offset, when present, of at most 23:59. An instant written
with no offset is UTC. Instants are compared at the precision written. A verifier MUST reject an
artifact unless `issued_at <= now < expires_at`. A verifier MAY additionally reject an artifact whose window `expires_at - issued_at` exceeds a
locally configured maximum, to bound replay.

## 3. Signed artifacts

For each artifact, **Signed fields** lists exactly the members of the signed
statement, in a stable order; the canonical form sorts them, so the listed order is
documentary. All are signed as in section 2.

### 3.1 `polaris-federation-manifest/1`

An authority's published trust roots (its anchors) and the attestations it has made.
Signed fields: format, authority, anchors, attestations, epoch, revocation, issued_at, expires_at, algorithm

A verifier MUST: confirm the signature under `public_key_hex`; confirm
`public_key_hex` is one of the manifest's own declared active `anchors` (a manifest
MUST be self-signed by one of its roots, so a stranger key cannot mint one); and
check freshness. With a set of trusted anchor keys, the manifest's authority is
trusted iff the key that signed it (one of its own active anchors) is trusted. An anchor
the manifest merely lists vouches for nothing: the list is the authority's claim about
itself, so a root becomes trusted only when the relying party adds it.

### 3.2 `polaris-epoch-checkpoint/1`

An authority's commitment to a point on its append-only epoch chain: an epoch number,
its Merkle root, and the prior epoch it extends.
Signed fields: format, authority, epoch, prev, as_of, issued_at, expires_at, algorithm

A verifier MUST confirm the signature and freshness. Given two checkpoints from one
authority, a consumer MUST treat two different `epoch.root_hex` at one `epoch.number`
as equivocation (a fork), and MUST treat a later checkpoint that does not extend the
earlier published one as a fork.

### 3.3 `polaris-revocation-feed/1`

The sorted set of revoked-credential leaves (`SHA3-256(token_value)`) an authority has
issued, plus a commitment.
Signed fields: format, authority, epoch_number, as_of, revoked_root_hex, revoked_count, revoked_leaves, issued_at, expires_at, algorithm

`revoked_root_hex` MUST equal `SHA3-256` over the sorted, de-duplicated, lowercase
leaves joined by `\n`, and `revoked_count` MUST equal the number of distinct leaves.
A verifier MUST reject a feed whose commitment does not match its listed leaves before
trusting it. A credential is revoked iff `SHA3-256(token_value)` is a listed leaf.
Because the source is append-only, a newer feed that drops a previously-published leaf,
or moves `as_of` backward, is a rollback and MUST be rejected by a consumer holding the
older feed.

### 3.4 `polaris-federation-status-bundle/1`

A short-lived mirror of many authorities' revocation feeds and epoch checkpoints in one
artifact. The members are committed, not signed inline.
Signed fields: format, publisher, members_root_hex, member_count, issued_at, expires_at, algorithm

`members_root_hex` MUST equal `SHA3-256` over the sorted per-member digests, each the
`SHA3-256` of the member entry's canonical JSON, and `member_count` MUST equal the
number of members. The publisher is UNTRUSTED for correctness: a verifier MUST verify
each embedded member feed in its own right, under that member's own key, and MUST NOT
treat the publisher's envelope as vouching for any member's status. A credential whose
issuer is absent from the bundle MUST be fail-closed (not verifiable), never accepted.

### 3.5 `polaris-status-assertion/1`

A short-lived, issuer-signed statement of a single credential's current status.
Signed fields: format, token_value, status, issued_at, expires_at

A verifier deciding authorization offline MUST require the assertion to be authentic,
bound to the presented credential (the same `token_value`, signed by the credential's own
key), `status == "ACTIVE"`, and fresh. A key the verifier trusts for other credentials does
not answer for this one.
Note that `algorithm` is not a signed field of this artifact; a verifier MUST still
reject a placeholder-signed assertion.

The assertion names no relying party and carries no challenge: until `expires_at`, a copy
presented with the credential passes the checks above at any verifier that trusts its
issuer. The signed window bounds that replay. `max_window_seconds` is not a signed field, so
a verifier takes no bound from it; it MAY refuse a window longer than its own maximum (2.2).
The reference issuer's window is at most 3600 seconds by default
(`POLARIS_STATUS_ASSERTION_TTL`), and an `ACTIVE` assertion ends no later than 00:00Z after the
credential's last valid day. The assertion attests the credential's status, not who
presents it; a verifier that needs the presenter to hold the holder key bound to the
credential requires a holder proof (3.15) over a `verifier_nonce` it issued.

### 3.6 `polaris-transparency-sth/1`

A transparency log's signed tree head: its commitment to its entire history at a size.
Signed fields: format, log_id, tree_size, root_hash_hex, timestamp

A verifier MUST confirm the signature. A monitor MUST reject a newer head that is not a
consistent append-only extension of a head it has cached (a rewrite, a shrink, or a
fork at one size).

### 3.7 `polaris-authenticity-pack/1` (not a JSON statement)

The credential's proof of authenticity. Unlike every other artifact, the pack does NOT
sign a JSON statement: the signed message is `SHA3-256(token_value.encode("utf-8"))`
directly, and the signature is over that digest. Fields: `format`, `token_value`,
`algorithm`, `signature_hex`, `public_key_hex`. A verifier MUST confirm the ML-DSA-65
signature over `SHA3-256(token_value)` under `public_key_hex`; with a set of trusted
issuer keys it MAY additionally report whether the issuer is trusted, but authenticity
and issuer-trust are distinct results and MUST be reported separately.

The signature does not cover `format`. A verifier MUST refuse a pack that states a `format`
other than the string `polaris-authenticity-pack/1` as not authentic, whatever its signature
says (section 6), and MUST read a pack that states none as this format (1.1.0; conformance
cases `pack-format-other-major` and `pack-format-absent`).

`token_value` is a credential serial: a non-empty string of at most 128 bytes of UTF-8
whose first character is not `{` and which contains no control character (U+0000 to
U+001F, U+007F to U+009F). A verifier MUST refuse a pack whose `token_value` is not a
credential serial as not authentic, before it checks the signature, and an issuer MUST NOT
issue one. This is the pack's domain separation: every other artifact signs a JSON
statement, which begins with `{`, so without the rule an authority's signature on any
artifact it publishes, re-wrapped with that statement as the `token_value`, would verify as
a credential it never issued (1.0.0-rc.64; conformance case
`pack-transplanted-artifact-signature`).

### 3.8 `polaris-exchange-receipt/1`

Signed evidence that a responder served an authenticated, authorized request from another
party, committing to the request and response by hash, never by content (P8.2).
Signed fields: format, requester, responder, context_id, request_hash, response_hash, authorized_via, occurred_at, algorithm

`request_hash` and `response_hash` MUST each be the lowercase `SHA3-256` hex of the
respective body; the body itself MUST NOT appear in the receipt. The receipt is signed by
the responder. A verifier MUST confirm the signature. A verifier MUST NOT report the responder a
receipt names until it has confirmed that the signing key is that responder's. With the
requester's trusted manifests,
it MUST confirm the requester's key is attested in the receipt's context (the section 4 trust
decision applied to the requester). A verifier that holds a body MAY confirm the commitment
binds (`request_hash == SHA3-256(request)`); a verifier that does not still obtains proof that
the exchange occurred and was authorized, with no access to the payload. A receipt records a
past event and does not carry a freshness window.

#### 3.8.1 `polaris-exchange-mint/1` (the responder-signed mint request)

The statement a responder's own service signs to mint a receipt with no operator session
(P8.2b). It is signed by the RESPONDER under its registered key, so an instance authenticates
the caller by the signature alone: no shared secret, no server-side nonce store.
Signed fields: format, requester_public_key_hex, context_id, request_hash, response_hash, responder_agency_id, occurred_at

The instance MUST verify the signature under the responder agency's registered key (two-witness
where a second implementation is available), MUST reject a `responder_agency_id` that differs
from the addressed agency, MUST reject an `occurred_at` outside a freshness window (RECOMMENDED
300 seconds), and MUST carry the signed `occurred_at` into the receipt unchanged, so that a
captured request can only re-mint an identical receipt and never re-time the exchange. An
instance without real ML-DSA-65 MUST refuse: a placeholder signature is not authentication.
`algorithm` is not signed: a mint without it is under the accepted algorithm whose public-key
length its key has, and a verifier MUST refuse a declared algorithm outside the accepted set or
a key whose length matches none.
The receipt it yields is section 3.8, unchanged; `request_hash` and `response_hash` obey the
same hash-only rule.

### 3.9 `polaris-timestamp/1`

A timestamp authority's binding of an arbitrary digest to an instant under its registered key
(P8.7a). The authority sees only a digest, never content, and keeps no per-request record
unless the requester asks for an anchor (below).
Signed fields: format, authority, digest_hex, digest_algorithm, nonce, issued_at, algorithm

`digest_hex` MUST be the lowercase SHA3-256 hex of the data being timestamped and
`digest_algorithm` MUST be `SHA3-256`; `nonce` is the requester's own value echoed unchanged
(or null), so a requester can tie the response to its request; `issued_at` is the authority's
instant. A verifier MUST confirm the signature and that `issued_at` parses; a timestamp records
a past instant and carries no freshness window. A verifier that holds the data MUST check the
binding (`SHA3-256(data) == digest_hex`) before treating the timestamp as evidence about that
data; a timestamp over an artifact's canonical bytes (section 3 or 3.8) from an authority other
than the artifact's signer is time evidence independent of that signer. Authority trust is a
relying-party decision over its trusted keys.

**Anchoring (P8.5b, minor 1.1).** At the requester's choice a timestamp MAY carry an unsigned
`anchor` object outside the signed statement: `log_id` (`polaris-timestamp-log`),
`timestamp_hash` (the lowercase SHA3-256 hex of the signed statement's canonical bytes), an
RFC-6962 inclusion `proof` for that hash (its `index` and `tree_size` integers as section 1
defines them, its `proof_hex` a list of node hashes), the log's signed head `sth` (section 4), and
optionally `cosignatures` (section 4) by witnesses. The authority appends the hash to its
append-only timestamp log only for an anchored request. A verifier that relies on an anchor
MUST check that the proof is for this timestamp's hash, that the head is an authentic head of
the timestamp log signed by the log key the relying party names, and that the proof reconstructs the head; a verifier
that names trusted witnesses MUST also require the head cosigned by its threshold of them, since
a stolen key that signs the log's heads too can sign one over a fabricated log, and a witness
cosigns only a head that extends the last one it accepted. For such a verifier a stolen key alone
cannot anchor a timestamp: its hash has to be in the authority's own log. An unanchored timestamp
is authentic evidence of the authority's signature and nothing more.

### 3.10 `polaris-registry/1`

A publishing authority's signed statement of what its instance offers and trusts (P8.3):
`instance.protocol` (the format names it speaks with their majors under `formats` and their
`major.minor` under `versions` (section 6), its algorithms,
where the wire spec and conformance suite live), `instance.services` (kind, path template,
method, and how each authenticates), `instance.transparency_logs`, the `authorities` it knows
(each with its configured key and status and its `keys` register: every key the publisher
knows for that authority, with `public_key_hex`, `algorithm`, `status`), the verification
`contexts` and the proof each requires,
the in-context `trust` graph (attesting agency, attested agency and key, context, validity),
and the `relying_parties` it serves (organization and scope only). Institutional data only.
Signed fields: format, publisher, instance, authorities, contexts, trust, relying_parties, issued_at, expires_at, algorithm

A verifier MUST confirm the signature, MUST require self-consistency (the signing key equals
the active key the registry lists for its own `publisher`, so a stranger cannot publish a
registry in an authority's name), and MUST check freshness (`issued_at <= now < expires_at`).
Whether the publisher is trusted is the consumer's anchor decision. A consumer that has
verified a registry MAY discover services from `instance.services` (substituting the `{...}`
path parameters) and MAY read the in-context trust graph from `trust`; both are non-transitive:
a registry describes its publisher's instance and attestations, never another authority's.

### 3.11 `polaris-exchange-request/1` (the requester-signed exchange envelope)

The statement a requesting institution signs to send a request through the exchange gateway
(P8.2d), under its registered key.
Signed fields: format, requester, target, context_id, request_hash, nonce, issued_at, algorithm

`request_hash` MUST be the lowercase SHA3-256 hex of the request body's canonical JSON
(sorted keys, compact separators); `target` names the addressed agency and the service kind;
`nonce` is a requester-chosen string of 1 to 64 characters a requester MUST NOT reuse. A
gateway MUST refuse without real ML-DSA-65, MUST authenticate the requester by a key it
already knows, MUST verify the signature under that key, MUST authorize the requester
through its in-context trust graph BEFORE forwarding, MUST consume `(requester key, nonce)`
in an append-only register and refuse a replay, MUST forward only to an operator-configured
upstream, MUST bound `issued_at` to a freshness window (RECOMMENDED 300 seconds), and MUST
carry the signed `issued_at` into the receipt as `occurred_at`. The response is the
upstream's body together with a section 3.8 receipt whose `request_hash` equals the
envelope's: the pair (envelope, receipt) is the evidence of the exchange, and a third party
verifies both sides offline with no access to either body. A gateway MUST NOT persist a body.

### 3.12 `polaris-signed-document/1`

A portable, digest-bound signature over an ARBITRARY document (P8.5), signed by an agency
key: the institution itself, or -- on behalf of a holder who proved possession of an issued
credential -- the holder's issuing authority, which records the holder as
`on_behalf_of.credential_hash` (the SHA3-256 of the token value, the same leaf a revocation
feed lists) and never the token.
Signed fields: format, document, signer, on_behalf_of, purpose, signed_at, algorithm

`document.digest_hex` MUST be the lowercase SHA3-256 hex of the document bytes and
`document.digest_algorithm` MUST be `SHA3-256`; the document itself never appears. A verifier
MUST confirm the signature and, holding the document, MUST check the binding. The `signer`, in the
statement and in a verdict, is the signer's own word, as a timestamp's `authority` is: which
authority a key belongs to is for the trust list or the verifier's anchors to say.

**Long-term validation.** The container MAY carry an unsigned `ltv` object of evidence fixed at
the instant of signing: `timestamp` (section 3.9) over the *signature material* -- the
canonical statement, a newline (0x0a), and the lowercase `signature_hex` -- so the timestamp
proves the SIGNATURE existed at its instant; the signer's `manifest` (3.1), `epoch_checkpoint`
(3.2) and `revocation_feed` (3.3) at that instant. A verifier deciding long-term validity MUST
verify the timestamp and its binding to the signature material, MUST verify the signer's manifest and
require the signing key listed active in it, and, for a holder-authorized signature, MUST verify the
signer's feed and require the credential hash absent from it, each as the rule for the instant T
below says.
Validity is decided at the evidence's instant, never at verification time, which is what keeps a
signature valid after its key is rotated or retired.
The time evidence MUST come from a timestamp authority the verifier trusts (a set of anchors
distinct from the signer anchors) and MUST be independent of the signer: it MUST be signed by a key
distinct from the signing key and, with a trust list (3.19), the list MUST give the two keys no
`name` in common. An authentic timestamp is not a trusted one, since anyone can sign one, and a
signer can backdate its own timestamp under any of its keys, so that is convenience evidence only: it
counts neither as the timestamp asked for here, nor as the anchored one, nor toward a quorum.
A verifier given no timestamp-authority anchors MUST report the facts and MUST NOT claim
long-term validity.

**The instant that decides.** The container MAY carry further timestamps under `ltv.timestamps`
(minor 1.1). `ltv` is not signed, so a verifier MUST read those and `ltv.timestamp` alike, and their
order decides nothing. A timestamp shows that the signature existed by the instant it states, and
nothing of an earlier one. It counts only if it is authentic, bound, trusted and independent of the
signer and, with a trust list, its authority's key was active at that same instant. A timestamp that
states an instant more than five minutes before the document's own `signed_at` MUST NOT count: a
signature is no older than the statement it signs, whoever holds only a timestamp authority's key
cannot change that statement, and the five minutes are for clocks that differ. The format does not
require an instant in `signed_at`; one that is absent or cannot be read as an instant (2.2) is not
compared, and is no reason to refuse the document or its timestamps.

With a quorum of k (1 when the verifier asks for none) the document is valid long term when one of the
counted timestamps states an instant T such that

- at least k different authorities have stamped the document no later than T;
- under an anchored policy, one of those timestamps is anchored (3.9), and witnessed when the verifier
  names witnesses;
- the signer's evidence holds at T. The manifest MUST be within its window at T. With a trust list, the
  list MUST give the signer's key as active at T, and the manifest MUST be within its window at T or at
  the instant of an earlier counted timestamp. For a holder-authorized signature the feed MUST be
  within its window at T, with a trust list or without: a list says nothing of a credential.

The verdict names the earliest such T, which need not be the instant of `ltv.timestamp`. A quorum of
independent authorities is what survives one timestamp authority's key being stolen after the fact:
whatever instant a timestamp under that key states, T is no earlier than the others that the quorum
needs. A stolen key alone cannot anchor a timestamp for a verifier that names witnesses, since its hash
has to be in the authority's own log (3.9). The timestamps of a quorum are made together, within the
windows of the manifest and the feed; one made after the manifest's window needs a trust list that gives
the signer's key as active at its instant.

Timestamps under one key are one authority's. With a trust list, two keys that the list gives one
`name` are one authority's too, and a key that it gives several names is the key of any one of them: k
different authorities have stamped the document when no k-1 of the names could account for all the
counted timestamps. The entries that give no name (a non-empty string) count as one name, here and
where the signer's keys are told from the others.

With a trust list (3.19) the verifier MUST require the key of each counted timestamp active at the
instant that timestamp states, and the signer's at T. The list MUST be authentic, fresh, signed by one
of the verifier's trusted anchors, and one whose every entry names its key readably. A list that was
supplied and is not decides nothing: the verifier MUST NOT claim long-term validity, and the verdict
says why.

It judges each key as the authority that signed with it uses it: the document's `signer`, the
timestamp's `authority`. A compromise is a fact about the key, so a key that ANY entry of the list
gives as compromised at the instant, or gives a status word outside the vocabulary of 3.19, MUST NOT
be taken as active. A retirement is one authority's act over its own use of the key, so beside that
the authority's own entries decide, the ones whose `name` is exactly the `name` the evidence gives
for it. The `agency_id` does not decide it, because every instance numbers its agencies itself. A key
that one of those entries gives as retired at the instant, or that none of them carries then, MUST
NOT be taken as active, whatever the entries of other authorities say and in whatever order they
stand. Where no entry for the key has that name, or the evidence gives no name (a non-empty string),
the list does not say whose use a retirement ended: the key is active only if an entry gives it as
active at the instant and none gives it as retired.

### 3.13 `polaris-id-token/1`

The auth broker's ID token (P8.4): the issuing agency's signed statement that a holder of a
credential it issued authenticated, by possession, to a named relying party.
Signed fields: format, iss, sub, aud, nonce, context_id, disclosure_level, acr, enrollment, auth_time, iat, exp, algorithm

`sub` is 64 lowercase hex characters, stable for one credential at one relying party and a different
value at another. It is an HMAC-SHA256 over `polaris-login-subject/2|token_value|client_id` under a
key the issuer keeps for that relying party, so no one else can compute it, or, at a relying party
whose key is empty, `SHA3-256("polaris-pairwise/1|" || token_value || "|" || client_id)`
([auth-broker.md](../design/auth-broker.md)). A relying party compares it and does not compute it. It
is not a person identifier. While the issuer renews that key, the answer that carries this token
carries a second `polaris-id-token/1`, `previous_id_token`, alike but for `sub`, which is the subject
being replaced; a relying party MUST verify it as it verifies the first.

`aud` is the relying party's client id; `nonce` is the value the relying party's login started with;
`acr` is `polaris:possession` or `polaris:possession+key` (the holder's
registered key signed this login, section 3.21), and no other value is issued; `enrollment` is
the holder's current enrollment status;
`auth_time` the instant of the possession proof; `iat`/`exp` the token's validity window. A
relying party MUST confirm the signature, MUST require `aud` to equal its own client id and
`nonce` to equal the one it issued, MUST require `iat <= now < exp`, and decides issuer trust
over its own anchors. The token carries no claim beyond these; whatever the context's
disclosure vocabulary permits is disclosed elsewhere, never here. The code that precedes the
token is stateless and signed under a salt distinct from access tokens, bound to a PKCE
challenge (S256), and single-use: the broker consumes its hash in an append-only register that
holds nothing else, so the broker keeps no record of who authenticated where.

Since 1.1.1 `polaris:possession+zk` is not issued, and `sub` is made with a key wherever the
relying party's key is not empty. The signed fields and every check of a token above are unchanged,
so the format stays `/1`.

### 3.14 `polaris-trust-attestation/1` (a federation trust edge, signed by the agency that made it)

The attesting agency's own signature over a single trust edge (P9.5).
Signed fields: format, attesting_agency_id, attested_agency_id, attested_public_key_hex, context_id, attested_date, valid_until, algorithm

Until v9.348 a trust edge was a row an operator recorded, and the federation manifest that
published it signed whatever the table held, so an edge inserted straight into a database was
indistinguishable from one made through the attestation ceremony. This artifact makes the edge
evidence in its own right, independent of the manifest's freshness window.

The statement binds the edge to the attested KEY, not only to the attested agency: an
attestation naming an agency alone would keep meaning what the attester meant after that
agency rotated to a key the attester never saw. It binds the context, so an edge cannot be
widened after the fact, and the window, so it cannot be extended.

An attestation published inside a federation manifest carries `format`, `signature_hex` and
`public_key_hex` beside the edge's fields. A verifier MUST, when those are present, verify the
signature over the canonical statement, MUST require `attesting_agency_id` to equal the
publishing manifest's authority and the signing key (`public_key_hex`) to be one of that
manifest's active anchors, and MUST require `attested_public_key_hex` to equal the
credential key it is deciding; a present-but-invalid signature MUST refuse the edge, which is
stricter than an absent one. An attestation with no signature is LEGACY, recorded before
v9.348: a verifier MAY accept it for one major and MUST report that it did, and a relying
party that requires signed edges says so (`require_signed_attestation`).

### 3.15 `polaris-holder-binding/1` and `polaris-holder-proof/1` (the holder's own key)

Polaris was issuer-centric until v9.349: a holder held a credential, not a key pair, so
presenting the file was the whole of the proof. Two artifacts change that, and a verifier
checks the chain offline: issuer anchor -> binding -> holder key -> proof.

`polaris-holder-binding/1` is signed by the ISSUING agency.
Signed fields: format, token_value, holder_public_key_hex, holder_algorithm, bound_at, status, issued_at, expires_at, algorithm

It says which holder public key belongs to which credential, from which instant, and whether
that binding is `active` or `revoked`. The issuer signs `active` only while the key is live and
the credential is ACTIVE and not past its expiry date, and `revoked` otherwise. A revoked
binding is published rather than withdrawn, so a verifier sees that the holder has no usable
key instead of inferring it from an absence.
It is short-lived and window-bounded like a status assertion, and an `active` one ends no later
than 00:00Z after the credential's last valid day. The holder's private key never reaches the
issuer.

The FIRST binding, and the first after a revocation, takes a one-time registration code its
holder was handed in person (`polaris-holder-registration/1`, section 3.21). Possession of the
credential binds nothing: every relying party that took a full presentation has seen it. From
then on the binding changes only by the bound key. A key bound without a code stays bound
until it is changed or a registration with a code replaces it; the binding artifact is the same
for both.

`polaris-holder-key-change/1` is signed by the live HOLDER key and sent only to the issuer.
Signed fields: format, token_value, event, holder_public_key_hex, holder_algorithm, issued_at, algorithm

`event` is `rotated`, with `holder_public_key_hex` and `holder_algorithm` naming the new key,
or `revoked`, naming the live one; `algorithm` is the live key's. The issuer MUST verify it
under the live key, MUST refuse one whose `issued_at` is more than 300 seconds from its
clock, and records the change only while that key is live, so a replayed change, signed by a
key no longer live, changes nothing. Like the proof it does not cover the presented code. No
relying party sees one; the binding it results in is what they verify.

`polaris-holder-proof/1` is signed by the HOLDER.
Signed fields: format, token_value, context_id, verifier_nonce, issued_at, algorithm

It says that the party presenting this credential, in this context, right now, holds the key
the issuer bound to it. `verifier_nonce` is the value the relying party issued for this
presentation; a verifier that issued another value refuses the proof.

A verifier MUST verify the binding's signature under its issuer anchors, MUST require the
binding to be about the credential presented and signed by the same issuer key, MUST require
the proof's signing key to equal `holder_public_key_hex` with the binding `active`, MUST
require the proof's `token_value` to be the credential presented, MUST require
`verifier_nonce` to equal the one it issued, and MUST bound the proof's age. A
verifier that requires possession of the KEY, not only of the file, says so
(`require_holder_proof`); until it does, a presentation with no holder proof is decided as
before, which is how credentials issued before v9.349 stay usable.

The proof's statement deliberately does NOT cover the presented code. A coerced presentation
carrying a holder proof is byte-indistinguishable from a consenting one, which is the
anti-coercion vocation this key could otherwise have weakened.

### 3.16 `polaris-epoch-leaves/1` (the published anonymity set)

The authority's signed publication of an epoch's leaf set (P9.2).
Signed fields: format, authority, epoch_id, context_id, merkle_root, leaf_count, leaves_root_hex, issued_at, expires_at, algorithm

A membership proof hides which member is proving inside the set it is proved against, so a
set only the issuer holds is not an anonymity set. This artifact publishes it. Every requester
receives identical bytes, so fetching says nothing about which member is asking, and each
entry is an opaque SHA3-256 only the holder of the matching credential can recognise as
their own.

`all_leaves_hex` rides OUTSIDE the signed statement and is committed to by `leaves_root_hex`,
which is SHA3-256 of the sorted, newline-joined, lower-cased hexes: the same construction the
revocation feed uses for `revoked_root_hex`. A verifier MUST recompute that commitment and
MUST require `leaf_count` to equal the number of leaves published. It MUST NOT be required to
recompute the Poseidon `merkle_root`, because a verifier that needed the proving library
would not be standalone; `merkle_root` is carried so a holder can cross-check the bundle
against the epoch checkpoint the authority published separately.

A holder finds their own leaf in the set on their own device, builds the path there, and
proves there. The issuer is never told which index was used.

### 3.17 `polaris-agent-grant/1`, `polaris-grant-revocation/1` and `polaris-agent-proof/1` (delegation)

Three artifacts that let a person authorize an agent for named actions without handing over
the holder key. The service also checks the credential, so whoever brings the chain to it carries
the credential too. None is signed by the issuer, which is not in this loop and never learns a
grant exists.

`polaris-agent-grant/1` is signed by the HOLDER key.
Signed fields: format, grant_id, agent_public_key_hex, agent_algorithm, actions, limits, context_id, issued_at, expires_at, algorithm

`actions` is the exact list of actions the agent may perform, and `limits` is an object of
constraints on them. Both are INSIDE the signed statement: a grant whose scope or limits
could be edited in transit would be the unbounded credential hand-over that grants exist to
replace. An absent or empty `actions` grants NOTHING; a verifier MUST NOT read it as
unrestricted. `grant_id` is the revocation handle, and it names this grant alone.
`context_id` is the context the holder authorized the agent in: a verifier given its own context
MUST NOT honour a grant whose `context_id` does not name that context, compared as ids (the text
`"1"` does not name context 1).

A verifier MUST refuse a limit key it does not understand rather than ignoring it: a grant
that says `max_transfers: 3` to a service that has never heard of `max_transfers` must not be
treated as unlimited. Two keys are defined. `max_uses` is how many times the grant may be
used. `max_amount` is the largest number one action may carry, in that action's own unit.
Neither is a currency or a payment, and the service that acts compares both.

`polaris-grant-revocation/1` is signed by the HOLDER key.
Signed fields: format, grant_id, revoked_at, algorithm

Four fields, and no reason field. A place to record WHY a grant ended is a place a coercer
can demand be filled in or left empty, and either way it turns a revocation into a signal
about the person. A verifier MUST require the revocation to be signed by the same key that
signed the grant: anyone may publish bytes, but only the holder may end the grant.

Revoking a grant does not revoke the human's credential, and the issuer is not contacted. A
person can end their agent's authority without asking permission from, or being observed by,
the authority that issued their identity.

`polaris-agent-proof/1` is signed by the AGENT key.
Signed fields: format, grant_id, action, service_nonce, issued_at, algorithm

Without it a grant is a bearer token and whoever copies it in transit becomes the agent. The
proof names the action and the nonce the service issued, so a copy is refused wherever another
nonce was issued or another action is asked. A verifier MUST refuse a proof whose
`issued_at` is not an instant, falls outside the grant's `[issued_at, expires_at)`, or is more
than 60 seconds ahead of the verifier's clock.

The detached verifier decides the whole chain from the command line, so a service does not
have to write code to check an agent's authority:

```
polaris-verify.py --pqc-provider auto --agent-grant grant.json --holder-binding binding.json \
    --credential cred.json --agent-proof proof.json --grant-revocation rev.json \
    --action read:status --service-nonce "$NONCE" --issuer-anchor anchor.json
```

A service verifying the chain MUST check all five links and MUST report which one failed,
because "this grant was revoked" and "this agent does not hold the key it names" call for
different responses: the issuer's signature on the credential, the issuer's signature on the
holder binding (section 3.15), the holder's signature on the grant, the holder's signature on
any revocation, and the agent's signature on its proof. The grant's signing key MUST equal
the binding's `holder_public_key_hex`. A link that was not supplied has not passed: a verifier
MUST NOT report a chain usable without all five, nor one whose credential's issuer is outside
the trust anchors it was given. The binding must be `active` and inside its window: one signed
while the credential was ACTIVE counts until its `expires_at` (24 hours after `issued_at` by
default, and no later than 00:00Z after the credential's last valid day), and one fetched after
the credential has ended says `revoked`.

What a service learns is bounded but not nothing. Under a plain holder binding it also sees
the credential's `token_value`, so a verifier reports the correlation as `exposed`, exactly
as for a presentation, and reserves `bounded` for a chain carried by the zero-knowledge path.
A grant hides the human from the agent's ACTIONS; it does not hide the credential from the
service.

### 3.18 `polaris-presentation/1` and `polaris-qr/1` (the holder's presentation and its transfer)

`polaris-presentation/1` is the UNSIGNED wrapper a holder hands a verifier (P8.6):
`credential` (the section 3.7 authenticity pack), an optional `status_assertion` (section
3.5) stapled so authorization is decidable offline, an optional `zk_proof` (a membership
proof bundle), optional `context_id` and `disclosure_level`, and an opaque `presented_code`.
It carries no `token_value` of its own; a verifier MUST refuse one that states a `token_value`
other than its credential's, and one that states a `token_value` and carries no credential. This
document gives the name its meaning here, so it is not a field section 6 has a verifier ignore.
Its authenticity lives entirely in the signed objects inside it. A verifier deciding it
offline MUST verify the credential, MUST, if it requires authorization offline, verify the
stapled assertion and require it BOUND to the credential (same `token_value`, same signing
key) and ACTIVE and fresh, and MUST NOT interpret `presented_code` (by design a verifier cannot
tell a duress code from any other code). A ZK proof is decided against an epoch root (section
3.2) with the prover's verifier.

`polaris-qr/1` carries a presentation over QR or NFC as frames
`PLRS1/<total>/<index>/<digest>/<chunk>`, where the payload is `base64url(zlib(canonical
JSON of the presentation))` without padding, `<digest>` is the lowercase SHA3-256 hex of the
whole payload, and every frame names it. A receiver MAY receive frames in any order and MUST
refuse frames naming different digests (mixed transfers), a missing index, a conflicting
duplicate, or a reassembled payload whose SHA3-256 differs from the named digest. A receiver
MUST bound what it accepts, each bound checked before the work it guards: at most 9,999
frames (the index is four digits), at most 512 KiB of compressed payload, and at most 2 MiB
once inflated, inflating under an output limit so a compressible payload that would expand
beyond the bound is refused at the limit rather than decompressed (a legitimate presentation
is far smaller). No frame
exceeds the emitter's frame budget (RECOMMENDED 1800 bytes). Framing is transport integrity
only; it adds no authenticity.

### 3.19 `polaris-trust-list/1`

A publishing authority's signed statement of every authority key its instance knows, with each
key's lifecycle status (P8.7b).
Signed fields: format, publisher, keys, issued_at, expires_at, algorithm

Each entry of `keys` carries `agency_id`, `name`, `public_key_hex`, `algorithm`, `status`
(`active`, `retired` or `compromised`), and the instants `registered_at`, `retired_at` and
`compromised_at` (null where not applicable; a compromise's instant MAY predate its discovery).
A verifier MUST confirm the signature, MUST require the list to be signed by a key it carries for
its own publisher in an entry whose `status` is `active` (an impostor cannot publish a trust list in
an authority's name; a publisher cannot sign one under a key it has retired), and MUST check
freshness.
Whether the publisher is trusted is the consumer's anchor decision.

A consumer decides a key's status AT AN INSTANT from the list (`key_status_at`). The instants
decide, whichever word of the vocabulary `status` carries beside them. An entry with any other word
gives its key as outside the vocabulary at every instant at which it does not give it as compromised,
before its registration too. An entry gives its key as compromised from `compromised_at`, before its
registration as well; as retired from `retired_at`; as active from `registered_at`; and as not
carried before that. The status `compromised` with no instant is a compromise at every instant; the
status `retired` with no instant is a retirement from the registration on.

An instant that is present and cannot be read counts against the key. Null is absent; an empty
string is present. A `compromised_at` that cannot be read is a compromise at every instant, and a
`retired_at` that cannot be read is a retirement from the registration on. A `registered_at` that
cannot be read gives no registration. Unless it gives its key as compromised or as outside the
vocabulary, the entry then gives it as retired from its `retired_at` on (at every instant when that
cannot be read either, or when the status `retired` has none), and does not carry it before.

One signing key may serve several agencies, so a list MAY carry a key more than once: a consumer MUST
read every entry that carries the key, comparing hex digits without regard to case, and the key's
status is the first of these that any of them gives: compromised, a word outside the vocabulary,
active, retired. A key that no entry gives a status is not carried. Long-term validation asks about
one authority's use of the key instead, and section 3.12 says which entries decide it.

Each entry MUST name its key as a non-empty string of hex digits. An entry that does not may be about
any key, so a list that has one is usable neither for the section 4 decision nor for long-term
validation.

The section 4 trust decision, given a trust list, MUST reject a credential whose issuer key is
compromised, and one vouched for only with a compromised key (section 4, rule 4, in every form of
the decision). Long-term validation of a signed document (section 3.12), given a trust list, MUST
require the signer key active at the evidence's instant per the list, as the signer's own authority
uses it, not only per the signer's own manifest. Statuses in a manifest's `anchors` (3.1) and a
registry's `authorities` (3.10) MUST reflect the same register.

### 3.20 The wallet copy (`dc+sd-jwt`, vct `urn:polaris:wallet-copy:1`) and its status list

Not a Polaris statement: a standard SD-JWT VC, issued over OpenID4VCI to a wallet Polaris did not
write ([oid4vci-issuer.md](../design/oid4vci-issuer.md)). It is signed ES256, not ML-DSA, so it is
a classical credential, and nothing verified from it rests on the Polaris credential's signature.
The two are joined by the issuance record and the status bit.

The issuer-signed JWT has header `alg: ES256`, `typ: dc+sd-jwt` and `x5c`: the agency's leaf
certificate first, then any intermediates, never the trust anchor. The leaf names the credential
issuer as a URI subjectAltName. The payload carries, not disclosable: `iss` (the credential issuer
`https://HOST/api/v1/oid4vci/<agency_id>`), `vct`, `iat`, `exp` (thirty days after issuance, or the
credential's own expiration if sooner), `cnf.jwk` (the P-256 key the wallet proved it holds) and
`status.status_list` `{idx, uri}`; and `_sd` with `_sd_alg: sha-256`. The claims are all
selectively disclosable, one disclosure each with a 128-bit salt: `legal_name`, `birthdate`
(ISO date), `age_over_18`, `age_over_21` (judged on the UTC date of issuance and not recomputed)
and `jurisdiction`. The copy never carries the credential's `token_value`.

A verifier MUST verify the signature from `x5c[0]`, MUST chain `x5c` to an anchor it registered
for the issuer, and SHOULD read the status. The status list at `uri` is a Token Status List token
(`typ: statuslist+jwt`, `status_list.bits: 1`) signed by the same key under the same `x5c`, with
`sub` equal to `uri` and a `ttl`. Each list covers one agency, one UTC day and one list number,
2^20 slots, bits running from the least significant end of each byte. A slot is 0 only while the
copy that holds it is recorded, its credential is ACTIVE and its window is open. Every other slot,
assigned or not, is 1, so a copy the record does not hold reads as revoked.

### 3.21 `polaris-holder-registration/1` and `polaris-login-proof/1` (from the holder's device to the issuer)

Two statements the holder's device makes and only the issuing authority reads. No relying party
sees either: what it verifies is the holder binding (3.15) or the ID token (3.13) that results.

`polaris-holder-registration/1` binds a first holder key. It carries no signature: it is
authenticated with HMAC-SHA256 under a key derived from the one-time registration code.
Statement fields: format, token_value, holder_public_key_hex, holder_algorithm, leaves

- `leaves` is reserved. It MUST be the empty object `{}`, and an issuer MUST refuse any other
  value.
- The code is 27 characters of `0123456789ABCDEFGHJKMNPQRSTVWXYZ`: 26 carry 128 random bits,
  most significant first (26 characters hold 130 bits, so the first character is always `0` to
  `7`), and the last is a Luhn check character modulo 32: from the 26th
  character back to the first, every second value starting with the 26th is doubled, a doubled
  value v counts as `v div 32 + v mod 32`, and the check character makes the sum of all 27 a
  multiple of 32. A reader takes a code without regard to case, spaces and hyphens, and reads
  `O` as `0` and `I` or `L` as `1`.
- The MAC key is `SHA-256("polaris-registration-code/1|" || code)`, over the 27 characters in
  that normal form.
- The MAC is HMAC-SHA256 (RFC 2104) under that key over the exact UTF-8 bytes of the statement
  text sent. The issuer MUST check it over the text as received, not over a text it rebuilt, and
  MUST refuse a statement that names a field twice, names another field, or leaves one out.

The device sends `{statement, mac_hex}`, with `statement` the text itself. It MUST NOT send the
code. A code registers one key; the issuer MUST answer a wrong, used, replaced or expired code
and a missing one alike.

`polaris-login-proof/1` is signed by the HOLDER key and steps ONE login up.
Signed fields: format, token_value, client_id, context_id, nonce, code_challenge, issued_at, algorithm

The statement and digest are those of section 2.1. `client_id`, `nonce` and `code_challenge` are
the relying party's, as in the authorize request; `algorithm` is the holder key's. The device
sends `login_proof {issued_at, signature_hex}` with the request, and the issuer MUST rebuild the
statement from the request it is answering, MUST verify it under the credential's live holder
key, MUST refuse one whose `issued_at` is more than 300 seconds from its clock, and MUST accept
only a key registered with a code, or rotated from one that was. A holder's device SHOULD name
the `client_id` it signs for and sign only on the holder's yes. A `polaris-holder-proof/1` (3.15)
is not a login proof: it is another statement, over other fields. Like that proof, this one does
not cover the presented code, so a login under duress carries the same proof an ordinary one does.

## 4. The federation trust decision

A relying party decides a FOREIGN credential offline, non-transitively and in-context:

1. The credential's authenticity pack MUST be authentic (section 3.7).
2. Some federation manifest the relying party trusts (section 3.1: authentic, fresh,
   and signed by a trusted anchor) MUST carry an attestation whose
   `attested_public_key_hex` equals the credential's signing key AND whose `context_id`
   equals the presented context. Trust is NOT transitive: an attestation by an
   untrusted authority confers nothing. A decision with no presented context MUST reject;
   a missing context is not a wildcard over every context. An attestation that states a
   `valid_until` MUST NOT be used after it, and one whose `valid_until` cannot be read
   MUST NOT be used at all, whether or not the attestation is signed: a fresh manifest does
   not extend an edge its authority has ended. A LEGACY attestation that states no window
   is decided as section 3.14 says.
3. If the relying party supplies the issuer's revocation feed (section 3.3) or a status
   bundle carrying it (section 3.4), the credential MUST NOT be revoked, and the feed
   MUST be authentic, fresh, and bound to the issuer's key; a missing binding, a
   forged or stale feed, or a listed credential all reject (fail-closed).
4. If the relying party supplies a trust list (section 3.19), the list MUST be authentic,
   fresh, signed by a trusted anchor, and one whose every entry names its key readably. A list
   that was supplied and is not MUST reject; it MUST NOT be read as no list. The verifier then
   reads from it the status, at the instant of the decision, of BOTH keys the decision rests
   on: the issuer's key, and the key of the authority that vouches for the issuer. The second
   is the key that signed the manifest of rule 2 and, where the attestation in it is itself
   signed (section 3.14), the key that signed the attestation as well; both are read. A
   credential whose issuer key is `compromised` MUST be rejected. A `compromised` key vouches
   for nobody: a verifier MUST NOT accept on an attestation or a manifest it signed, another
   attestation or trusted manifest MAY satisfy rule 2 in its place, and where none does the
   decision MUST reject, its verdict naming the first voucher refused in the order the
   manifests, and the attestations in each, were given. A status word outside the vocabulary of
   section 3.19 MUST be decided as `compromised` is. This rule does not refuse a key the list gives as `retired`, or one it
   does not carry at that instant. Every accept made with a list, and every refusal that rests
   on a key's status, MUST say what the list knew of both keys, in one word for each: `active`,
   `retired`, `compromised`, `unknown` (a word outside the vocabulary) or `unlisted` (not
   carried at that instant). For an authority that vouched with two keys it is the first that
   either has of: `compromised`, `unknown`, `unlisted`, `retired`, `active`. In any other
   verdict a field is empty when the list was not usable, when the decision ended before that
   key was reached, or, for the voucher's key, when no authority vouched.

Rule 4 holds in every form of the decision: the credential by itself, the credential with a
status bundle, and the zero-knowledge proof, where the issuer's key is the one that signed the
epoch checkpoint. The three forms are described next.

The same decision MAY be made against a status bundle instead of a directly-fetched
feed (section 3.4); the answer MUST equal what the issuer's own feed would give.

A holder MAY instead present a zero-knowledge inclusion proof against a foreign
authority's epoch; the relying party trusts the authority's signed epoch checkpoint
(section 3.2) in-context to obtain the epoch root, requires the proof's public inputs
to bind to it, and verifies the proof. A verifier that cannot check the proof MUST
abstain rather than accept.

## 5. Transparency-infrastructure artifacts

These are produced by the transparency witnesses and ledger, not by an issuing
authority, and are specified in full in
[../design/transparency-log.md](../design/transparency-log.md):

- `polaris-transparency-cosignature/1`: a witness's cosignature over a log head; signed
  fields: format, log_id, tree_size, root_hash_hex.
- `polaris-transparency-publication/1`: a receipt that a head was published into an
  independent ledger (the ledger's own signed tree head plus an inclusion proof; it
  introduces no new signed statement of its own).
- `polaris-published-head/1`: the ledger leaf, which is NOT JSON but the pipe-delimited
  string `polaris-published-head/1|<log_id>|<tree_size>|<root_hash_hex>` with the root
  lowercased.

## 6. Versioning and algorithm agility

An artifact declares its type and protocol MAJOR version in its `format` field, as a
`name/N` suffix, and its algorithm in `algorithm`. The major is `/1` for every type.

**Major and minor.** A breaking change to an artifact's signed fields, semantics,
canonicalization or digest construction MUST bump its `format` to `/2`: adding, removing,
renaming or re-typing a top-level signed field is always major. Within a major, a MINOR
version MAY add fields nested inside an existing signed structure (a registry authority's
`keys`, for example) or add unsigned top-level fields a verifier ignores for its decision
(`max_window_seconds`, `digest_construction`); a conformant verifier ignores what it does
not know, so a minor is never needed to verify. Minors are not carried in the format
string: an instance advertises every format it speaks as `major.minor` in its registry
(`instance.protocol.versions`, 3.10) beside the major under `formats`.

**Negotiation.** There is no handshake; the registry is the capability statement and the
rule is fixed: a consumer MUST reject an artifact whose major it does not implement and
MUST accept any minor of a major it implements; a producer MUST NOT emit a format version
it does not advertise, and MUST NOT send an instance a format that instance does not
advertise (the detached verifier's `registry_speaks` decides this from a registry). An
interactive endpoint that receives a known format at another major MUST answer
`400 unsupported_format_version` listing the versions it `supported`s and where they are
advertised, rather than guess at the sender's meaning; a wrong or missing format is an
invalid request, except that a pack stating none is read as version 1 (3.7).

**Cross-version compatibility** is proven, not assumed. Version 1 is frozen under
[`conformance/frozen/v1`](../../conformance/frozen/v1/FREEZE.md): its cases and vectors
pinned by checksum, with a pinned older detached verifier. On every CI run the current
verifiers MUST hold every frozen case, and the pinned older verifier MUST agree on every
current case at or before its release (each case carries `since`), MUST NOT accept anything
a later case expects rejected, and may only decline what it predates.
**Algorithm agility.** `algorithm` names a signature parameter set. Version 1 accepts
`"ML-DSA-65"` (NIST level 3, the default) and `"ML-DSA-87"` (level 5). A verifier MUST
verify under the declared parameter set: a signature that verifies only under another
set is invalid, and a value outside the accepted set (`"ML-DSA-44"` included, since it
is below the floor; any unknown value) MUST be rejected without guessing. Every key an
artifact lists (a manifest's `anchors`, a registry's `authorities` and their `keys`, a
trust list's `keys`) carries its own `algorithm`, so one federation can hold keys of both
sets and a registry advertises the set it accepts (`instance.protocol.algorithms`) beside
the set its publisher signs under (`instance.protocol.signing_algorithm`).

**Migration** is a key-lifecycle event (3.19), not a protocol change: an authority
registers a key under the new parameter set (it becomes the current signing key), issues
under it, and retires the old key from an instant. Evidence signed under the retired key
before that instant stays valid under long-term validation; a trust list signed under a
retired key is refused. The conformance suite carries vectors under both accepted sets, a
genuine ML-DSA-44 pack that MUST be refused, and a trust list recording such a migration.
A future parameter set or algorithm family is introduced by adding it to the accepted set
in a new version of this specification; until then a verifier MUST reject it.

**The FN-DSA family (FIPS 206, in development), since 1.0.0-rc.71, optional.** A verifier MAY accept
`"Falcon-padded-1024"`; one that does not MUST reject it like any value outside its accepted set,
and the conformance suite runs the genuine-Falcon case only for a verifier that declares the
family (`run_conformance.py --algorithm Falcon-padded-1024`). The algorithm is round-3 Falcon-1024 with fixed-length signatures (1,793-byte public key,
1,280-byte signature, NIST category 5), the scheme FN-DSA is derived from. The name is the scheme's,
not the standard's, because FIPS 206 is not final and its encoding may still change; a final
FN-DSA would be added under its own name. `"Falcon-512"` and `"Falcon-padded-512"` (category 1)
are below the floor and MUST be rejected. A verifier that predates this version declines such an
artifact, as the rule above allows. Polaris verifies the family and signs under it only as an experimental signer, never in a production deployment.

A new major is introduced with its own frozen set beside version 1's; a verifier that
implements both decides per artifact by its `format`, never by guessing.

## 7. Conformance

The conformance suite ([../../conformance/SPEC.md](../../conformance/SPEC.md)) drives an
external verifier over published cases and certifies it against this specification. In
this version it certifies the authenticity pack (section 3.7) and the issuer-trust
result; extending the published cases to the federation and transparency artifacts of
sections 3.1 to 3.6 and 4 is P8.1b. An implementation is conformant for an artifact when
it produces the same accept/reject decision as the suite over that artifact's cases,
importing no Polaris code.
