# Card profile v0

**Reader:** an engineer implementing a card applet, a reader, or a
personalization service. **Job:** the on-card data model, the dual-signature
layout, PIN and duress semantics, and succession, with the limits stated rather
than left to be discovered.

The schema has modelled the card since the beginning: serials, biometric binding
type, duress hash, succession. This profile is where the card stops being a set
of columns and becomes an object somebody else can implement.

The normative encoder is
[`polaris_card/card_profile.py`](../../polaris_card/card_profile.py) and the
vectors are [`polaris_card/vectors/`](../../polaris_card/vectors/). A profile
that exists only as prose is a profile two implementers read differently; where
this document and the vectors disagree, the vectors are right.

---

## 1. The constraint that shapes everything

ML-DSA on secure elements is bleeding-edge silicon. Certified parts that sign
FIPS 204 in hardware are not something an authority can buy in volume today.

So the profile does not pretend otherwise. A card carries **two issuer
signatures over the same body**: a classical one that today's certified silicon
can produce and verify, and a post-quantum one for the day it can. That is the
schema's own UC-6 model on the card, and it is why `TokenSignature` was a set of
rows per credential from the first version rather than a column.

## 2. What is on the card

A card is **a key and a signed reference**. It is not a copy of the record.

The token value, the holder's name and date of birth, biometric templates, and
the duress code in any form are refused **by name** in the encoder, not merely
left out of the field list. Absence is not a property: a vocabulary that happens
not to include a field stops excluding it the day somebody adds one.

The card carries a **credential reference**,
`SHA3-256("polaris-card-ref/1" || token_value)`, rather than the token value. A
card that emitted the token value would hand any reader the identifier the
relying-party API accepts, so one read of a card in a pocket would be as good as
holding it.

### The card object

Deterministic TLV: a one-byte tag, a two-byte big-endian length, the value. Tags
appear at most once and in ascending order, so one card object has exactly one
encoding. That matters because the object is signed, and a format with two valid
encodings of the same content is one where a signature can be moved onto
something it did not authorise.

| Tag | Field | Type | |
|---|---|---|---|
| `0x01` | `profile_version` | u8 | `2` |
| `0x02` | `doc_type` | text | `id.polaris.card.1` |
| `0x03` | `credential_ref` | 32 bytes | `SHA3-256("polaris-card-ref/1" \|\| token_value)` |
| `0x04` | `issuing_authority` | u32 | the agency id |
| `0x05` | `activation_sequence` | u32 | see §5 |
| `0x06` | `predecessor_ref` | 32 bytes | optional; the card this one supersedes |
| `0x07` | `issued_at` | u64 | unix seconds |
| `0x08` | `expires_at` | u64 | unix seconds |
| `0x09` | `card_key_classical` | 65 bytes | SEC1 uncompressed P-256; the key of identified mode (§6) |
| `0x0A` | `card_key_pq` | 1952 bytes | optional; ML-DSA-65 |
| `0x20` | `issuer_sig_classical` | bytes | over the body |
| `0x21` | `issuer_sig_pq` | bytes | over the body |

The **signing body** is the card object without tags `0x20` and `0x21`, and the
digest is SHA3-256 over it. Both signatures cover exactly the same bytes. If each
covered the other, only the second one written could be verified independently,
and a verifier would have to reconstruct an intermediate state to check the
first.

A reader **refuses an unknown tag** rather than skipping it. A reader that
skipped what it did not recognise would verify a signature over bytes it never
looked at.

## 3. The dual-signature rule

**When both signatures are present, both must verify.** The obvious alternative,
accept-if-either, hands the whole scheme to whoever breaks the weaker algorithm
first, which is the entire reason the card carries two.

**A verifier that requires post-quantum refuses a classical-only card.** That is
policy, not format: `require_pq` is what an authority sets once post-quantum
silicon is fielded, and until then a classical-only card is a valid card. Making
it a policy flag rather than a format version is what lets one population
contain both while the fleet turns over.

## 4. PIN and duress

Two PINs unlock the card. **The PIN check answers both with the same status
word and, within the drill's limit, in the same time**, and the retry counter,
the unblock procedure and the response shape are the same. Refusing is visible;
complying under duress must not be.

Mechanically, both PINs unlock **the same keys**, and every answer carries a
**seal** that says which PIN was used. The seal is made for the authority's
**reading key**, a P-256 public key every card is loaded with when it is
personalized, whether or not its holder enrolls a duress PIN. The authority keeps
the private half and opens the seal with it. The card object names the card's own
key and says nothing of a reading key or a duress PIN.

A seal is 65 bytes: a P-256 public key the card makes for this one answer (33
bytes, SEC1 compressed) and a 32-byte tag.

| | |
|---|---|
| `Z` | the x coordinate of the P-256 key agreement between that one-time key and the reading key, 32 bytes |
| `K` | `SHA-256(00000001 \|\| Z \|\| "polaris-card-seal-key/1" \|\| one-time key \|\| reading key)`, the one-step KDF of NIST SP 800-56C |
| tag | `HMAC-SHA256(K, "polaris-card-seal/1" \|\| pin \|\| head)`; `pin` is one byte, `00` for the normal PIN and `01` for the duress PIN |

`head` is the whole answer up to the tag (§6), and the card's signature covers the
seal.

**Two constraints the emulator established** (P4.2), both of them about what is on the wire
rather than what is in the card:

- **The two PINs must be the same length.** The PIN travels in the command's data field, so
  its length is observable. A six-digit duress PIN beside a four-digit normal one announces
  which class was entered without anyone needing to see the keypad. The emulator refuses the
  mismatch at construction.
- **The card emits a fixed-length raw `r||s` signature, never DER.** This is what a secure
  element returns; DER is something host software wraps around it. It also makes the
  equal length *exact* rather than statistical: a DER signature's length varies by a
  byte or two per signature, so with DER the claim "a duress response looks the same" is
  something you can only sample for. With a fixed length there is one response length and it
  carries no information at all. The reader wraps to DER on its own side, where a varying
  length costs nothing.

**Where the signal goes.** To the authority, which opens the seal and reads
`normal` or `duress`; a seal that does not open reads as neither. The response
has the same status word, shape and length as a normal one.

**An offline verifier cannot raise a duress alarm.**
There is nobody to raise it to. A card must therefore behave identically offline
whether the normal or the duress PIN was used, and must not, for instance, decline
to respond. A card that behaved differently offline would be a card that tells the
coercer which PIN was entered, which is worse than having no duress feature at
all.

## 5. Succession

`activation_sequence` counts up, and `predecessor_ref` points at the card this
one supersedes: the same shape as `IdentityToken.predecessor_token_id` and
`activation_sequence`, which the schema has carried since the beginning.

A **reserve card** is issued in advance and activated on loss (UC-4). It carries
the higher sequence from personalization.

**A card cannot prove offline that it is the current one.** Nothing in
the object says whether the authority has since activated a successor, because
activation is an event, not a date. Offline, a lost card and its replacement both
verify. That is resolved by the status layer and not by the card: a short-lived
signed status assertion carries the current sequence, and its freshness window
bounds how long a lost card can be presented. See
[status-distribution.md](status-distribution.md) and
[offline-verification.md](offline-verification.md).

Putting a validity date on the reserve card instead would be worse: it would fix
in advance a moment the holder cannot predict, and would leave a window where
neither card verified.

## 6. Presentation, and the one that needs a phone

**Key mode (the default).** The card emits a **pairwise handle**,
`SHA3-256("polaris-pairwise/1" || card_secret || reader_scope)`, the public half of
a **key it derives for this reader's scope**, the seal (§4), and a signature made
with that key. The private half is the first 32-byte output, with a counter byte
from 0, of `HMAC-SHA256(card_secret, "polaris-card-scope-key/1" || counter ||
scope_len || reader_scope)` that lies between 1 and the order of P-256 minus 1;
`scope_len` is two bytes there, big-endian.
The handle is one hash, within reach of any secure element, and it is the same construction the
presentation layer already uses, so two readers with different scopes get
different handles from one card. The challenge is what makes the response non-replayable; the scope is
what stops a reader relaying a response to a different reader and being believed.
Both are inside the signature, and both are length-prefixed so no concatenation
trick can shift the boundary between them.

The handle's preimage is NOT delimited, and every other implementation of this tag is: the application, both SDKs and the detached verifier all compute `SHA3-256("polaris-pairwise/1|" || value || "|" || scope)`. So the card does not interoperate with them on this handle, and its own preimage is ambiguous, since two different `(card_secret, reader_scope)` pairs whose concatenation matches produce one handle. Measured in [lab/linkability/pairwise_constructions.py](../../lab/linkability/pairwise_constructions.py), which also records why it is not an exploit today: the collision needs a card secret of varying length, which no shipped path supplies. Adopting the delimited form is the obvious repair and is a wire decision for hardware that does not exist yet, so it is written down here rather than taken quietly.

What the card signs, in either mode, with ECDSA over P-256 and SHA-256:

```
"polaris-card-response/2" || mode || challenge_len || challenge || scope_len || reader_scope
    || handle || scope key || one-time key || tag
```

The mode is one byte, `00` for key mode and `01` for identified mode; both lengths
are two bytes, big-endian. The scope key is 65 bytes (SEC1 uncompressed) in key mode
and absent in identified mode. Everything before the tag is the `head` of §4.

The reader challenge is **at least 16 bytes**. A challenge an attacker can wait
to see again is not a challenge.

**Identified mode.** The card signs with the key its card object names, and
presents the whole card object. The reader learns a
stable credential reference and can link its own sightings, exactly as with every
physical credential that exists. This is what a border post or a bank needs, and
the profile supports it without pretending it is unlinkable.

**Unlinkable proof of membership needs the holder's phone.** Proving membership
of an epoch without revealing which member requires a Plonky2 proof, and no
secure element on the market computes one. So in v0 the card is **the key** and
the wallet is **the prover**: the card unlocks the holder's proving secret and
the wallet produces the proof (P9.2, P9.3). A card alone cannot do it, and this
profile does not claim it can.

## 7. The card's behaviour, and the emulator

The object above says what a card holds. [`polaris_card/emulator.py`](../../polaris_card/emulator.py)
says what it *does*: ISO 7816-4 command and response pairs with real status words, published
in [`polaris_card/vectors/apdu-exchanges.json`](../../polaris_card/vectors/apdu-exchanges.json).

The interface is APDUs rather than a comfortable Python API on purpose. A reader written
against a method call has to be rewritten the day a card arrives; a reader written against
APDUs does not. That is what "everything downstream develops against the emulator" has to mean
if it is to mean anything.

| | |
|---|---|
| `SELECT` (`80 A4`) | Answers with doc type, profile version, attempts remaining. Nothing else answers before it, and selecting drops any previous authentication. |
| `VERIFY PIN` (`80 20`) | Both PINs answer `9000`. A wrong one answers `63Cx` with the attempts left. |
| `UNBLOCK` (`80 2C`) | The PUK restores the retry counter. |
| `GET CARD OBJECT` (`80 30`) | Identified mode. A separate command a verifier has to ask for, rather than what a card volunteers. |
| `SIGN CHALLENGE` (`80 34`) | `P1` is the mode: `00` for key mode, `01` for identified mode, and any other is refused with `6A86`. `scope_len ‖ scope ‖ challenge` in, with `scope_len` one byte; handle, scope key (key mode), seal and signature out. |

Three behaviours are load-bearing. The card **signs nothing before a PIN** and **refuses a
challenge under 16 bytes**, so it is never an oracle. The **retry counter survives a power
cycle**, or a wrong PIN would be free to retry forever. And a **blocked card refuses the
correct PIN**, both of them, identically.

The emulator fixes the protocol so that when a certified part exists, the readers and the
personalization service already work. A production applet adds an AID, file selection and
secure messaging around this command set. Constant-time execution, fault resistance and key
non-extractability are properties of a certified part (P4.6).

## Proven by

`polaris_card/test_emulator.py` (34 tests) walks the published APDU session against a real
card, so the vectors and the emulator cannot drift apart, and
`scripts/polaris-card-emulator-drill.py` runs a reader built from nothing but those vectors,
then attacks it: a captured response replayed under a fresh challenge and relayed to another
reader, a card asked to sign before a PIN, a brute-forced PIN, and a byte-level comparison of
the normal and duress transcripts.

`polaris_card/test_card_answer.py` (25 tests) covers the answer: the two modes, the key per
reader scope, the seal and who opens it, and the reader's use of each. One of them recomputes
the published answers with a second implementation of P-256
([`polaris_card/p256_witness.py`](../../polaris_card/p256_witness.py)).

`polaris_card/test_card_profile.py` (28 tests) on every push: the encoder and
decoder reproduce the published vectors byte for byte, the signing body excludes
the signatures and both signatures cover the same bytes, and every refusal holds
(the record off the card by name, unknown tags, repeated tags, descending tags,
truncation, wrong doc type, wrong version, wrong key length, no signature at
all). `scripts/polaris-card-profile-drill.py` runs the card end to end under real
signatures. `check_card_profile` pins the profile's invariants and this document.
