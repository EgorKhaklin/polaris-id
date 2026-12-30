# Timestamp transparency: evidence that survives a stolen authority key (P8.5b, v9.341)

**Status:** shipped in v9.341. **Invariant:** `check_timestamp_transparency` (#190).

## The problem

Long-term validation (v9.334) trusts a timestamp authority the verifier names. If that
authority's key is stolen, the thief can mint a timestamp dated a year ago, and nothing in the
signature distinguishes it from a genuine one; the trust list can mark the key compromised
from an instant, but a forgery simply claims an earlier instant. Every remedy at the authority
itself requires it to retain something, and the authority was built to retain
nothing. That made it a decision for the maintainer, who took it: anchoring as the caller's
choice.

## The design

- **Anchoring is the caller's choice.** `POST /api/v1/timestamp/<id>` with `anchor: true`
  (and `anchor_timestamp: true` at signing) appends the timestamp's SHA3-256 to
  `TimestampLog`, an append-only transparency log (migration 007, strict by trigger and
  privilege), and returns the timestamp with an unsigned `anchor`: the inclusion proof and
  the signed head, stapled so verification stays offline. The default request appends nothing,
  as before. What the authority retains for an anchored timestamp is one digest and one instant;
  no document, no requester.
- **The log is published like the others.** `/api/v1/transparency/timestamps/*` serve the head,
  consistency and inclusion proofs and the entries; the registry lists `polaris-timestamp-log`;
  the same monitor and witness daemons watch it.
- **The verifier decides the anchor offline.** `verify_timestamp_anchor` checks the proof is for
  this timestamp, the head is signed by the log key the relying party names (with none, nothing
  is anchored), the proof reconstructs it, and, when the relying party names witnesses, that the
  head is cosigned by its threshold of them. That last step is the substance: a thief whose stolen
  key signs the log's heads too can sign one over a fabricated log, but an independent witness
  cosigns only a head that extends the last one it accepted, and the fabricated head against the
  witnessed one of the same size is a caught split view. With witnesses named, a stolen key alone
  cannot anchor a timestamp: its hash has to be in the authority's own log.
- **Long-term validation gains three inputs.** `require_anchored` (with `trusted_witnesses` and
  `witness_threshold`), `timestamp_quorum` (distinct trusted, independent authorities among
  `ltv.timestamp` and `ltv.timestamps`; the no-retention alternative), and, with a trust list,
  each timestamp authority's key must have been active at the instant its timestamp states.
  `attach_ltv` takes further timestamps.
- **The signer's own timestamp is no witness of its time.** A signer can backdate one under each of its
  keys, so a timestamp counts only under another key than the signing key and, with a trust list, only
  when the list gives the two keys no name in common.
- **A timestamp from before the signing does not count.** That is one that states an instant more than
  five minutes before the document's own `signed_at`, and its entry in the verdict says so. `signed_at`
  is under the signer's signature, so whoever holds only a timestamp authority's key cannot move it.
- **Each timestamp counts at its own instant.** It shows that the signature existed by then and
  nothing of an earlier instant. Up to k-1 authorities of a quorum of k may be lying, so the document
  is shown to have existed at the instant by which k of them, and the anchored timestamp where one is
  asked for, have stamped it. The signer's evidence is asked for that instant or a later one of the
  document's timestamps, and the verdict names the earliest that passes. The order of the timestamps
  in the container decides nothing, and adding one never undoes a valid verdict. The rule is WIRE-SPEC
  section 3.12, and the package's tests hold the verifier to it on every choice and order of up to
  four timestamps from a set of six.

## What the drill proves under real ML-DSA-65

A genuine anchored timestamp verifies and is witnessed. After the theft, a backdated timestamp of
a document signed before the instant it states is authentic and trusted, so a verifier with no
anchoring policy still accepts it (the residual risk, stated), and one that requires an anchor
refuses it. One dated more than five minutes before the document's `signed_at` does not count, and
one exactly five minutes before does. The thief forges an anchor too: the
inclusion is self-consistent, but no trusted witness cosigned the head, so the witnessed policy
refuses it, and the fake head is a caught split view. The trust list refuses a forgery dated
after the compromise by the authority-key rule alone; one dated before it, and after this document's
signing, is caught only by the anchor. The same list, from a publisher the verifier does not trust, gives no long-term validity.
Two independent authorities meet a quorum of two, one does not, and two timestamps from
the same authority count once. With the signer's key stolen too, a trust list that records the theft
refuses the document under a quorum of two and under an anchored policy, in either order of its
timestamps: the honest timestamp says yesterday, and the key was not active then, whatever manifest the
thief signs. Without a list these policies never judge it at the backdated instant: with the manifest of
the backdated day it is refused. Two honest timestamps minutes apart pass both, and so does one made
months later when the list has the signer's key active then. A timestamp dated after its authority's key
was stolen does not count. Nor does one under a second key that the list gives to the signer's own
authority, alone or beside another. The two-instance drill anchors over HTTP and shows the unanchored
request leaving no row.

## Scope

- Anchor verification lives in the detached verifier. The Python and TypeScript SDKs verify a
  timestamp's authenticity and its head as artifacts.
- Witnesses are what make an anchor evidence against a stolen key. An anchor checked without
  witnesses proves inclusion in the authority's own log, and the verdict says so.
- Retention, when chosen, is a digest and an instant per anchored timestamp: a record of volume
  and timing, never of content. The readiness ledger states it.
