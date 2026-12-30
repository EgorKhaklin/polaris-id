# The verifier device

**Reader:** an engineer building the thing at the counter, or an assessor asking what a
"verified" light actually means. **Job:** what a device reads, what it decides, and what it
learns about the holder while doing it.

The implementation is
[`polaris_card/verifier_device.py`](../../polaris_card/verifier_device.py), and
[`scripts/polaris-verifier-device-drill.py`](../../scripts/polaris-verifier-device-drill.py)
runs it through the accept/reject matrix under real signatures on every push.

---

## 1. Three facts, kept apart

A device that reports only "accepted" teaches its operator nothing about what a refusal meant.
So a verdict carries three separate findings, and all three are required to accept:

| | What it establishes | What it does not |
|---|---|---|
| **Possession** | The card signed *this device's* challenge just now. | Nothing about whether the card is genuine or still valid. |
| **Authenticity** | The issuing authority signed this card object. | Nothing about whether the credential still stands. |
| **Authorization** | The credential is ACTIVE at an instant inside a window this device accepts. | Nothing about who is holding the card. |

**Possession alone is not acceptance.** A card that was revoked this morning still signs. The
device says so in as many words rather than returning a bare refusal.

**The device checks the card's answer itself.** In identified mode it does so under the key the
card object names, and in key mode under the key the card hands over for this device's scope.
The program that runs the device supplies neither the check nor a key for it.

**The status has to be this card's.** The device compares the credential the status names with
the `credential_ref` in the signed card object, offline and online, and refuses a status that
names another credential or none. The answer of `POST /api/v1/verify` does not name the
credential, so the caller adds the token value it asked about, as `token_value`.

**And it has to come from the card's own authority.** The device is given the keys each authority
signs status assertions with (`status_keys`). Offline, it accepts a status signed by a key of the
authority the card object names, and by no other key. Online, the answer has to say `accept`. One
that says `reject`, or leaves its decision out, is refused, also when it shows the stored status
`ACTIVE`. A device given both an assertion and an online answer accepts when both hold.

**Every signature on the card is checked.** A card object can carry a P-256 and an ML-DSA-65
issuer signature ([card-profile.md](card-profile.md) §3); the device is given a check for each
signature a card can carry, and refuses a card with one it was given no check for.

**And it counts only under the keys of the authority the card names.** The device is given the
keys each authority signs cards with (`card_keys`), and hands each check a key of the authority
the card object names. The check comes from the program that runs the device and has to verify
under the key it is handed: then a card signed with another authority's key is refused. So is a
card of an authority the device was given no keys for.

## 2. Replay to the same device

The reader's challenge and scope are both inside the card's signature, so a captured response
**relayed to a different device** fails on the scope and one **replayed later with a fresh
challenge** fails on the challenge.

Neither helps against a response **replayed to the same device**. The signature over that
challenge is perfectly valid the second time; nothing about the bytes says they have been seen
before. Only the device remembering its own outstanding challenges refuses that, so it does:
each challenge is answered exactly once, and a second attempt is refused with the reason.

A presentation refused for the *wrong scope* does not consume the challenge. Otherwise an
attacker could burn the challenges an honest holder is about to use, which is a denial of
service against the exchange rather than an attack on it.

## 3. The tension this row found

**A P3.6 status assertion signs the `token_value` in the clear**, because that is what binds it
to a credential. So a device that checks authorization offline **learns the stable credential
identifier**, and two such devices can tell they saw the same person.

The card's key mode gives a per-verifier pairwise handle and no credential identifier. But
nothing binds that handle to a status assertion, so a device using key mode alone cannot check
authorization offline at all.

That is a property of the protocol, not of any device, and pretending otherwise would let
"offline verification" quietly also mean "and everyone who does it can link you". So every
verdict carries `linkability`:

| Value | Meaning |
|---|---|
| `pairwise` | The device learned a handle and a key scoped to itself, and no credential identifier. |
| `credential-linkable` | The device learned a stable credential identifier, from the card object or from the status. |
| `unknown` | Nothing was established. |

**It is recorded before the assertion is verified, and that ordering is the point.** The device
read the token value the moment it held the assertion. A failed verification does not
un-disclose an identifier, so reporting linkability only on success would be accounting for
what the device accepted rather than for what it learned.

**Closing it** means a status assertion keyed to something other than the token value. The
card's `credential_ref` would stop a device learning the value the API accepts, but it is still
stable across devices, so it buys confidentiality rather than unlinkability. Genuine offline
unlinkability is the epoch membership proof (P9.3), and no fielded secure element computes one:
that path needs the holder's phone.

## 4. The transports, and the QR ceiling

**NFC** is the card's own APDU interface (P4.2). The device drives SELECT, the holder enters a
PIN at a pinpad, and the device asks for a signed challenge and, if it wants authenticity, the
card object.

**QR** is the holder's phone, because a card has no screen. The device displays
`PCQ1:<scope>:<challenge>`; the phone drives the card and displays
`PCR2:<mode>:<challenge>:<handle>:<seal>:<signature>:<last>` back. The mode is `k`, and the last
part the card's key for this scope, or the mode is `o`, and the last part the card object.

Measured with card profile version 2, after release 1.1.1 (30 December 2026;
`scripts/polaris-verifier-device-drill.py` prints the sizes), in characters of base64url:

| Payload | Characters | Fits a QR code |
|---|---|---|
| Presentation only (key mode) | 357 | yes, comfortably |
| With a classical-only card object | about 585 | yes |
| With a dual-signature card object | **7,609** | **no, at any version** |

The classical-only number moves by a few characters from card to card, with the length of the
issuer's DER signature.

A version-40 QR code holds 4,296 alphanumeric characters at the lowest error correction, which
is already past what a phone screen renders and a handheld scanner reads in one go; the
practical ceiling is nearer 1,800.

**So the QR path cannot carry a post-quantum card object.** A device that needs post-quantum
authenticity needs NFC. A QR-only device can establish possession, and authenticity only for a
classical-only card. That is a hard constraint with a number behind it, not a preference.

## 5. Scope

- **It does not interpret a PIN.** Both correct PINs answer `9000`, which is the design
  ([card-profile.md](card-profile.md) §4). The seal in the card's answer
  is for the authority, which holds the private half of the reading key; the device does not read it.
- **It does not re-implement verification.** Apart from the card's answer, which is its own to check, the card object goes to the profile's own verifier
  and the status assertion to the detached one. A second implementation of a decision that
  already has one is two answers to a question with nothing saying which is right.
- **It does not choose its own freshness.** `max_window_seconds` is the operator's, and an
  assertion whose window is wider than the device accepts is refused even when it is valid.

## Proven by

`polaris_card/test_verifier_device.py`, `polaris_card/test_card_answer.py` and
`scripts/polaris-verifier-device-drill.py` on every push: the accepting case under a real
ML-DSA status assertion, a replay to the same device, a relay to another, a revoked credential,
an expired window, an over-wide window, a tampered card object, a card with two issuer
signatures and one of them bad or unchecked, an answer beside another card's object, a card signed
with another authority's key, possession without authorization, a status about
another credential, a status signed with a key the device was not given for the card's
authority, an online `reject`, the reported linkability of every mode, two devices with different
scopes getting different handles and different keys from one card, the QR round trip, and the capacity numbers
above. `check_verifier_device` pins them.
