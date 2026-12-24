# 030: the holder's photo: Polaris issues none, and a checker that meets one follows rules

**Opened 2026-12-23.** STRATEGIC-BUILD under the [operating contract](../../docs/OPERATING-CONTRACT.md), admitted by
this record and only as far as it says: step 1, in the lab, on the checker's side.
**State: OPEN. Adopted for step 1, in the lab, 2026-12-23.** Step 1's code and tests are in [`030/`](030/STEP1.md);
its run with a wallet app on a phone is still to come. The counter page (step 2) and any picture issued by Polaris are
not admitted. File and line references are to the tree at commit 8d9b68b2, before this record.

## The falsifier, first

Written on 2026-12-23, after the probes in section 9 and before any lab build. What the probes measured is the
starting point: today one request that names a picture refuses a holder who withholds it. No criterion below is judged
on that.

- **(a) A person cannot say no.** By 2027-03-12, no outside wallet app has been seen to tell a person, on its screen,
  that the second request adds their picture, and to let them decline it after answering the first. A script that
  drives a wallet's interface does not count. Step 2 is not taken.
- **(b) Saying no is punished.** A named relying party that tries the two requests turns away people who decline the
  picture. The picture has become compulsory by another road. Stop, and withdraw the second request.
- **(c) Real documents are turned away.** By 2027-03-12, the drawing rule refuses the picture in an outside issuer's
  own test document, and the only repair is to accept something the rule exists to keep out. Stop.
- **(d) Nobody needs it.** By 2027-03-12, no named outside party has asked for a picture, or declined to give one, in
  an exchange with `polaris-oid4vp`, on a date, with a result. Running this repository's tests does not count. It
  stays in `lab/`.
  *Withdrawn 2026-12-24: [README](README.md#tests-withdrawn-on-2026-12-24).*

## The finding that started it

Two positions in the tree meet here.

[025](025-mdoc-dc-api.md) looked at a phone that is lent or taken, and settled it for the age page: "A portrait
comparison would mean processing a face, which this page refuses to ask for" (lines 1028 and 1029). The enrollment
record says the opposite about its own case. A trained operator comparing a document with the person carries no
ceiling, because that is "the method that actually binds a document to a person"
([identity-proofing](../../docs/design/identity-proofing.md), lines 123 to 129).

Documents with pictures already reach this verifier. The European Commission's reference PID issuer puts one in its
test PIDs, and such a PID was presented to `polaris-oid4vp` on 2026-10-04 with the picture withheld
([eudi-issuer](../interop/eudi-issuer/README.md), lines 42 and 50). Nothing in the tree says what a checker does when
one is shown.

- **Kept from 025:** the age page asks for no face. Neither does any unattended or online check.
- **Kept from enrollment:** a person comparing a face with a document is what ties the two together.
- **Dropped:** the reading that a Polaris checker never meets a face. 025 refused it for one page, and other issuers'
  documents reach the others.
- **The new position:** Polaris issues no picture, stores none, and compares none in software. Where another issuer's
  document carries one, and a person at a counter has a person to compare, the checker asks for it separately. The
  holder can decline and keep what was already settled. The picture is drawn under a rule. Forgetting it belongs to
  step 2.

The refusals already in the tree stay as they are: `image`, `photo` and `portrait` in a proofing record
(`polaris_web/proofing.py:102-107`), `face` and `biometric` on a card (`polaris_card/card_profile.py:72-77`),
`portrait` in a verification result (`polaris_web/vc.py:63-65`) and in the packaged verifier that reads one
(`packages/polaris-verify/polaris_verify_cli/verifier.py:4858-4860`), and any sixth claim in a wallet copy
(`polaris_web/wallet_copy.py:155`).

**Against the vocation.** Until 2026-12-24 [MISSION.md](../../MISSION.md) refused a feature that did not advance
anti-coercion, even by a margin. The margin here has two parts, both narrow. Declining a picture stops costing a
person the rest of their answer. And when somebody else carries the phone, the person at the counter has a reason to
stop. A picture does nothing for a holder who is made to stand at the counter in person, and a wallet copy carries no
duress signal ([oid4vci-issuer](../../docs/design/oid4vci-issuer.md), line 62).

## 1. What capability is being considered?

Two pieces on the checker's side, both in the lab.

### Asking twice

[OpenID4VP 1.0](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html), section 6.4.1, makes a list of
claims all or nothing: a wallet that cannot deliver them all "MUST NOT return the respective Credential".
`polaris-oid4vp` holds the same line (`packages/polaris-oid4vp/polaris_oid4vp/verifier.py:1665-1681`). `claim_sets` is
not the way out. The same section says it is "not intended to define options the End-User can choose from", and a test
keeps it out of the request because the German EUDI Wallet refuses it
(`packages/polaris-oid4vp/test_verifier.py:1035-1054`).

So the checker makes two requests:

1. **The facts it needs**, such as an age. They are judged and the answer stands.
2. **The same facts with the picture**, in a new request. If the holder declines, or nothing comes back, the first
   answer still stands.

A picture and the facts it vouches for are read from the second answer alone. Taking the age from the first and the
face from the second would let a borrower pair the owner's age with the borrower's own face (measured in section 9).
Repeating the facts also suits a wallet that uses a fresh copy for each showing, as in
[016](016-batch-wallet-copies.md), because neither answer depends on the other.

This needs no change to the product. `new_request(claims=...)` already takes the claims of one request for an SD-JWT
VC (lines 1290 to 1297 of that `verifier.py`). For an mdoc it refuses them (lines 1307 to 1310), so the lab uses a
second verifier object there.

The price is a second scan. The fallback is one request with a second Credential Query marked `"required": false`
(sections 6.4.2 and 6.4.3). It saves the scan, changes the request's shape, which the test above pins, and leaves to
each wallet whether the person sees a choice.

### Drawing

| Format | Name | Value | Source: [EU PID Rulebook](https://github.com/eu-digital-identity-wallet/eudi-doc-attestation-rulebooks-catalog/blob/main/rulebooks/pid/pid-rulebook.md) |
|---|---|---|---|
| SD-JWT VC | `picture` | `data:image/jpeg;base64,` and the JPEG | section 4.1.1 |
| mdoc | `portrait` | the JPEG's bytes | sections 2.2 and 3.1.2 |

- **No address is followed.** [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html),
  section 5.1, defines `picture` as a URL. Fetching one tells its host when and where a person was checked. Only the
  data URL or the bytes are read, and no connection is opened.
- **Baseline JPEG only**, one frame, one scan of each component, at most 512 KiB and 800 x 800 pixels in color.
- **The file received is never the file drawn, and none of it is copied.** Two decoders can read one JPEG in two ways.
  The rule computes the pixels itself, by the transform of ITU-T T.81 in floating point, and writes a PNG that holds
  them and nothing else. Every segment, table and scan is left behind, and so is whatever follows the end marker.
  Refusing metadata instead would turn away real people: the reference issuer's own test picture carries some. The
  exception is an APP2 segment, which that picture does not have. Color profiles and the index of further pictures
  stand there, and a program that reads them can show another face, so a file with one is refused. On the files
  compared, no value of a pixel was more than 2 from what `djpeg -dct float -nosmooth` shows.
- **A file whose samples run far out of range is refused.** A sample may lie at most 256 from the middle of the range.
  From about 512, some decoders wrap from white to black: `djpeg`, `djpeg -dct float` and macOS's `sips` were seen to
  show two faces of one such file. The scan has to hold the frame's blocks and nothing else.
- **The issuer comes first.** The rule settles what this checker shows. It does not promise what another program shows
  of the same file, which is why an issuer that receives a picture from an applicant signs a picture it has encoded
  itself, in sRGB and without a color profile, and whoever approves it looks at the drawn PNG, not at the file that came
  in. That is where a file with two faces is really stopped, and the checker's rule is the second line.
- **RGB is not shown as YCbCr, nor YCbCr as RGB.** A decoder tells them apart by the JFIF and Adobe segments and by the
  numbers of the components. Three components are drawn when they are numbered 1, 2 and 3 and no Adobe segment says
  anything but YCbCr. With no segment, `djpeg` and macOS's decoder read those numbers as YCbCr.
- **The picture stands upright.** A phone may store a portrait on its side and say so in Exif. That one number is read
  from the first Exif segment before the frame, and the pixels are turned by it.
- **Absence reads one way.** Declined, unanswered, not in the document, and the empty value an EU PID carries when its
  holder opted out
  ([ARF Annex 2.02](https://github.com/eu-digital-identity-wallet/eudi-doc-architecture-and-reference-framework/blob/main/docs/annexes/annex-2/annex-2.02-high-level-requirements-by-topic.md),
  PID_03) all show the same words: "no picture given".

## What step 1 does for the person who carries the document

- **The picture is asked for last**, in a request of its own, after the fact is settled.
- **Declining keeps the first answer.** So does not answering.
- **No verdict is given on a face.** The result holds the facts, the picture and the words to show. Comparing is a
  person's work, and it is hard: passport officers comparing photos with live bearers wrongly rejected 6% of the valid
  ones and wrongly accepted 14% of the fraudulent ones, and neither experience nor current training helped
  ([White and others, 2014](https://journals.plos.org/plosone/article?id=10.1371/journal.pone.0103510)).
- **The metadata received stays behind.** The new file holds pixels and nothing else. One number of the metadata counts,
  the orientation, and the pixels are turned by it.

For EU PIDs the framework adds a rule about keeping: a relying party "SHALL NOT retain the portrait", with stated
exceptions
([ARF Annex 2.02](https://github.com/eu-digital-identity-wallet/eudi-doc-architecture-and-reference-framework/blob/main/docs/annexes/annex-2/annex-2.02-high-level-requirements-by-topic.md),
PID_03a).

## The issuer's half, and why it is not built

A picture in the wallet copy would be an ordinary selectively disclosable claim: a probe signed one with the product's
own builder, and the signed part held only a digest. The signature is not the hard part. These are:

- **Nobody has asked.** No named issuer or holder wants a Polaris credential with a picture.
- **Declining would show.** A withheld picture can be counted, 6 digests against 5. The unanswered digests of
  [RFC 9901](https://www.rfc-editor.org/rfc/rfc9901.txt), section 4.2.5, repair that count and nothing else. The web
  server logs the length of every response (`polaris_web/gunicorn.conf.py:55` and `:62`), and a copy is 35,792
  characters with a picture and 2,115 without. Read beside the audit row that names the credential
  (`polaris_web/oid4vci_routes.py:296-300`), that log shows who declined.
- **There is nowhere to wait.** An offer is redeemed up to ten minutes after it is made. A database row reaches every
  backup (`scripts/polaris-backup.sh:192`). The cache login may touch only the rate limiter's keys
  (`scripts/polaris-generate-secrets.sh:126`).
- **An image decoder would sit beside the signing key.** A camera's file is too large to sign as it is, so something
  has to open it and shrink it.
- **The offer is a bearer value.** Its design record says "whoever holds it in that time can redeem it"
  ([oid4vci-issuer](../../docs/design/oid4vci-issuer.md), lines 86 and 87). They would get a signed face.
- **A copy lives thirty days** (`polaris_web/oid4vci_routes.py:53`). With nothing kept, the authority photographs the
  person every month.
- **The wallet may be a server.** Polaris decides what the issuer keeps, not what a wallet's operator keeps. One
  wallet that takes these copies keeps its credentials in a database on a server
  ([waltid](../interop/waltid/README.md), line 25). A hosted service for many people would hold the store of faces
  this project refuses to build.

It reopens by an amendment, when a named issuer asks, starting from a threat model that answers each line above.

## 2. What problem would it solve?

A checker can confirm that a phone holds a valid credential, and cannot confirm that the person holding the phone is
its owner. Where another issuer's document could settle that, the tree has no way to ask that a person can refuse.

## 3. Who would plausibly need it?

No named outside party has asked, and criterion (d) turns that into a test. The plausible need is a relying party that
uses `polaris-oid4vp` at a counter and receives EU PIDs. The Rulebook, section 2.2, makes the portrait mandatory 24
months after the amending regulation enters into force, except where the person opts out.

## 4. What existing systems already solve it?

Every passport and photo card, with a picture that cannot be withheld. The mdoc and EU PID formats define the withheld
one. The EU framework also requires the wallet to warn the person and get explicit approval before a portrait is shown
(ARF Annex 2.02, RPA_07c). No survey of other verifiers was made.

## 5. Can Polaris interoperate instead of rebuild?

Yes, and it does. The formats, the disclosure mechanism, the request and the wallet's warning are other people's and
are used as published. What is Polaris's own is the order of asking, the drawing rule and, in step 2, the forgetting.

## 6. What unique advantage could Polaris obtain?

A testable form of a sentence that is usually only policy: a person who declines the picture keeps the answer they
already gave. No claim is made that others lack it.

## 7. What happens if Polaris does NOT build it?

Nothing that runs today breaks. A relying party that wants a picture asks for everything at once, loses the people who
decline, and writes its own display, whose first version may follow a web address.

## 8. What other work would be delayed?

Little. Step 1 is lab code around the published verifier, and one session with a phone. The issuer certification
([026](026-haip-issuer.md)) and the wallet ([027](027-wallet.md)) come first where they compete for the same hands.

## 9. Can the idea be tested cheaply in LAB first?

Yes. Probes on 2026-12-23, before step 1, used the product's `build_copy`, `polaris-oid4vp`, a test certificate chain,
and crops of a photograph of a building. The reference issuer's test picture was read as bytes from its public source at
v0.11.1
(SHA-256 `e806ade4e88661e4ac6ed5353f930aa3ebb6c70228897c00b56192df2fd2d6f8`).

| Question | Result |
|---|---|
| One request for age and picture, picture withheld | 400: the holder is refused |
| Age, then age and picture in a second request | 200 and 200; the same picture comes back |
| The second request declined | recorded as `wallet_error`; the first answer unchanged |
| The owner answers first, a borrower who is a minor answers second with their own copy | both authentic. The first age beside the second picture reads "over 18"; the second answer alone reads "not over 18" |
| What does the verifier hand on as `picture`? | whatever the issuer signed: a web address, an SVG, an empty string and a number all passed |
| The reference issuer's test picture (626 x 626, 18,861 bytes) | a rule that refuses metadata turns it away; the rule above draws it, with the pixels that `djpeg -dct float -nosmooth` shows |
| A mark in a comment, before the frame, after the frame, after the end | drawn, with the mark left behind each time |
| A web address, an SVG, a progressive frame, 60,000 x 60,000 pixels, a file cut short | not drawn |
| Largest JPEG the verifier takes | 49,104 bytes in an SD-JWT VC; 522,951 in a two-element mdoc |

The probes ran the two requests for an SD-JWT VC only. Step 1 ran them for an mdoc too, with the unanswered request and
the check that no connection is opened: [030/STEP1.md](030/STEP1.md).

**Not testable without a phone:** criterion (a). Two wallet apps on a phone answered `polaris-oid4vp` on 2026-11-22
([mdoc](../interop/mdoc/README.md)). Neither was asked for a portrait.

## 10. What evidence would prove the bet was wrong?

Criteria (a) to (d), at the top of this record.

## Decision

1. **Step 1, admitted, lab only.** The two requests, the drawing rule, and the tests below
   ([results](030/STEP1.md)). Then one outside wallet app, in which a person declines on the screen, and at least two
   outside issuers' test pictures. No photograph of an enrolled person is used, and no photograph of a person enters
   the tree or a log.
2. **Step 2, not admitted.** The second request and a counter page in `polaris-oid4vp`. It enters by an amendment once
   (a) is met, or through EXT-INTEROP or EXT-USER when a named party requires it. The page would follow six rules:
   - ask only when a person stands there to be compared by a person, never on the age page, unattended or online;
   - ask last, repeat the facts, and read both from the one answer;
   - draw only the new file, only from an answer that verified, and offer no save and no print;
   - say "no picture given" and nothing more, and leave the first answer on the page;
   - forget the picture and the answer it came in at a button press, at the next request or after 60 seconds, and
     write neither to a file, a log or a database;
   - never compare faces in software.
3. **The issuer's half: not built.** Its section says what reopens it.

If step 2 ships, the sentence it would support is: "A checker can ask for a photo separately, and a person who declines
keeps the answer they already gave." It would not support "proves who is holding the phone".

## The first pull request

It adds this record, its row in the [strategy index](README.md), and `lab/strategy/030/`: `ask.py` (the two requests),
`draw.py` (the drawing rule), `test_030.py`, and `STEP1.md` with the results. One step beside the one that runs 007's
tests (`.github/workflows/ci.yml:4172`) runs these, and `scripts/polaris-ship.py` names them for the local gate, as it
does 007's. It changes nothing in `polaris_web/`, `polaris_sql/`, `polaris_card/` or `packages/`, issues no picture,
holds no photograph of a person, and makes no public claim. The wallet app run comes after it.

## What must fail

Each test is shown to go red with its mechanism removed. The step 1 rows are in
[`030/test_030.py`](030/test_030.py), which holds each removal beside the test it must turn red. It also holds rules
found while building; [030/STEP1.md](030/STEP1.md) names them.

| Test | Remove this, and it must fail | Step |
|---|---|---|
| A holder who declines the picture keeps the first answer | the second request (ask for everything in one) | 1 |
| A second request nobody answers leaves the first answer standing | the rule that silence counts as declining | 1 |
| The owner's phone first, a minor's own copy second: the result is "not over 18" | reading both facts from the second answer | 1 |
| Declined, unanswered, absent and empty give identical words | the single wording (name the reason) | 1 |
| A mark in a comment, before the frame, after it or after the end is absent from the file drawn, and the pixels are the same | the new file (draw the one received) | 1 |
| A picture with metadata, as the reference issuer ships it, is drawn | leaving metadata behind (refuse it instead) | 1 |
| A web address, an SVG, a progressive frame, an oversized image and a file cut short are not drawn, and no connection is opened | each guard, one at a time | 1 |
| After the check ends, neither the picture nor its answer is in the page or the session | the forget step | 2 |

Four refusals this work rests on are already tested, and are not written again: a claim nobody asked for
(`packages/polaris-oid4vp/test_verifier.py:445`), a holder's signature that does not verify and a nonce from another
request (the same file, lines 1699 and 1702), and an age page that asks for one element and nothing else
(`packages/polaris-oid4vp/test_age_page.py:186`).
