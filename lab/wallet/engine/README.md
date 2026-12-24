# The wallet engine (lab)

Lab work, experimental. A wallet engine on [Multipaz](https://github.com/openwallet-foundation/multipaz)
0.103.0 (its JVM target), built in slices.

## What slice 1 does

- **One dispatcher** signs and verifies JWS and COSE_Sign1 under ES256 and ML-DSA-65
  ([Dispatcher.kt](src/main/kotlin/engine/Dispatcher.kt)). The algorithm comes from the key and a row of one
  table ([Algorithms.kt](src/main/kotlin/engine/Algorithms.kt)), never from a header. The header is written
  from that row, and a verifier refuses a header whose label is not the key's row before any signature math.
  ML-DSA-65 is pure ML-DSA with an empty context (RFC 9964). Keys live in Multipaz's software secure area over
  in-memory storage, and a retired key signs nothing.
- **Profiles.** The HAIP profile admits ES256 only; the lab profile admits both. What each advertises is read
  from the same table.
- **No fallback.** Without the ML-DSA provider (Bouncy Castle 1.86, which no longer has the package Multipaz
  loads ML-DSA from), an ML-DSA-65 request is refused by name (exit 4,
  `ML-DSA-65 unavailable: refused, no fallback`) and writes nothing. The build pins Bouncy Castle 1.85 strictly.
- **The format interface** ([Formats.kt](src/main/kotlin/engine/Formats.kt)): per format version, a planner,
  a builder, an inspector that reads only the built bytes, and a verifier's input. No subject, serial, holder
  signature, identifier or online lookup is mandatory in any type it returns. The first format carries a
  membership proof made by the product's own prover.
- **Nothing at rest.** The engine prints where the JVM would write (`user.home`, `java.io.tmpdir`); a test
  starts it with fresh directories for both and requires them empty after a run.

## OpenID4VP 1.0, from a request to its one answer

`engine session` takes one request to what the holder is shown and, when the holder agrees, to one encrypted answer,
under HAIP 1.0, for `dc+sd-jwt` and `mso_mdoc` credentials. The request comes from a launch URL (the redirect flow,
`direct_post.jwt`) or from a web page through the phone's system (the Digital Credentials API, `dc_api.jwt`). The code is in
[`vp/`](src/main/kotlin/engine/vp/).

    engine session --request-anchors=PEMFILE [--transport=https|stdio] [--policy=NAME,...]

Ops are read from standard input and events written to standard output, one JSON object a line. The ops are
`provision-begin`, `provision-finish`, `unlock`, `open` or `open-for-page`, then `grant` or `deny`. With `--transport=stdio` the engine
opens no connection: it writes its one fetch and its one post as events and reads the replies as the ops `fetched` and
`posted`. A refusal names a code and ends the session with exit code 4; a refused request also names its stage and waits
for one `dismiss`. The policies are `clause-error`, `quiet-error`, `haip-defaults`, `strict-verifier-rules`,
`response-host-rule` and `localhost-origin`.

- **One request, checked in one order.** The rules on the request run in a fixed order and the first that fails names
  the refusal. The credentials are not read before the request has passed them all.
- **Who asked** is the certificate that signed the request: a chain to an anchor the caller named, whose leaf hashes
  to `client_id`. The view takes no name from the client metadata or `verifier_info`.
- **What is asked.** The engine selects claims by OpenID4VP 1.0 section 7.1.1 itself. A second query for one claim is
  ignored (section 6.1), and a claim set that names it is never met.
- **What the holder sees** is every claim about the person that would leave, with its value, in three groups: what was
  asked for, what goes along because the issuer bundled it, and what the credential always shows. The header of the
  issuer's signature always leaves, so it is read as well. What is about the credential or its signature is listed by
  name only. These are the names, and anything else is taken to be about the person:
  - SD-JWT VC, top level and header: `iss`, `vct`, `vct#integrity`, `iat`, `nbf`, `exp`, `cnf` and `status`. Header
    only (RFC 7515 section 4.1): `alg`, `jku`, `jwk`, `kid`, `x5u`, `x5c`, `x5t`, `x5t#S256`, `typ`, `cty` and `crit`.
  - mdoc, mobile security object: `version`, `digestAlgorithm`, `valueDigests`, `deviceKeyInfo` with `deviceKey` and
    `keyAuthorizations`, `docType`, `validityInfo` with `signed`, `validFrom`, `validUntil` and `expectedUpdate`, and
    `status`. Headers (RFC 9052 section 3.1, RFC 9360 section 2, RFC 9596 section 2): `alg`, `crit`, `content type`,
    `kid`, `IV`, `Partial IV`, `typ`, `x5bag`, `x5chain`, `x5t` and `x5u`.
- **Which credentials it takes.** An issuer may put `iat` in a disclosure; an SD-JWT VC that hides one of the other
  seven is not accepted. An mdoc is accepted only if no map in it gives a name twice and its text is UTF-8 (RFC 8949
  section 5.3.1), if each name is an integer or text in one piece, if each item has exactly its four members, `digestID`
  an unsigned integer and `random` a byte string, and if each value shown keeps its meaning in JSON (section 6.1). How an
  issuer writes a length is its own choice.
- **One view, one answer.** `grant` names the view by its digest and is good once, for two minutes. A `deny` uses up the
  same view and sends `access_denied`. No op names a destination or bytes to sign: the answer goes to the address in the
  signed request, and what is signed is made from the view that was agreed to.
- **Built once, then read back.** The engine puts the answer together from the issuer's own bytes. A second piece, which
  calls neither the code that chose the claims nor the code that built the answer, then reads the finished text as a
  verifier would: the issuer's bytes, every claim and value against the record made with the view, the holder's signature
  and what it covers. Any difference ends the session, and nothing is sent.
- **Encrypted to one key.** The engine takes the first P-256 key for ECDH-ES in the request's `jwks`, one marked
  `"use": "enc"` before one that is not, and A256GCM before A128GCM. A private key anywhere in the list refuses the request.
- **Which error leaves.** A clause's own word leaves only where a clause calls the request itself wrong: `invalid_request`
  or `invalid_transaction_data` (OpenID4VP 1.0 section 8.5, which builds on RFC 6749). Such a fault is found before the
  store is read, so the word cannot depend on what the holder has. A query that nothing held answers and a `deny` send
  the same `access_denied`, and so does every other refusal that may be answered.
- **Sent once.** The reply must be a 200 with a JSON object. A `redirect_uri` in it must be https; it comes out as the
  event `redirect`, and the engine does not follow it. An error carries its code and the request's `state` alone.
- **What a verifier can make it read is bounded.** The limits are in `Bounds`
  ([Policy.kt](src/main/kotlin/engine/vp/Policy.kt)).
- **The network** is one file, `HttpsTransport`: public addresses only, no redirect, no proxy, one time limit for the
  whole exchange.

### A request from a web page

`open-for-page` takes what the phone's system hands over: the page's origin and the call's `requests` (OpenID4VP 1.0
Appendix A). Selecting the claims, the view, the grant and the reading back are the ones above. The rest differs:

- **Three kinds of request**: `openid4vp-v1-unsigned`, `openid4vp-v1-signed` and `openid4vp-v1-multisigned`. The first
  request in one of the three counts. When it is refused, no later one is tried.
- **Who asked** is the origin, and the system names it. A signed request must list that origin in `expected_origins`, and its
  signer is named only then. An unsigned request names nobody: the view says `"verifier": null` beside the origin.
- **Several signatures.** The first that passes every check counts, and the others are passed over. All of them sign the one
  payload. What stands in an unprotected header is not read.
- **What is ignored.** What Appendix A.2 does not list, and in an unsigned request `client_id` and `expected_origins`.
- **What the holder picked** in the phone's list goes to `Session` as `picked`, by reference. The request then reaches those
  credentials and no others. The command line takes no pick.
- **Bound to the origin.** The key binding's `aud` is `origin:` and the origin. The mdoc's session transcript carries
  `OpenID4VPDCAPIHandover` over the origin, the nonce and the key's thumbprint (Appendix B.2.6.2).
- **The answer goes back to the system** as the event `answer`, with the request's protocol and the encrypted `response`. The
  engine opens no connection on this route.
- **A no and a refusal are the same to the page.** It gets the event `cancel` with no code and no reason, once and
  only after the holder acted (section 15.9.2): after a `deny`, and after the `dismiss` of a refusal. A `grant` that comes too
  late, or whose answer does not pass the reading back, is such a refusal here. An op out of order, or on a session that was
  not unlocked, is the caller's mistake and ends the run without an event for the page. The app unlocks the session first and
  gives the page the same cancellation however a run ends without an answer.
- **A request of any length** gets that end. `open-for-page` may be longer than the 2 MiB of a line if the line begins exactly
  as `{"op":"open-for-page","origin":"https://...","request":`, with no space and no escaped slash (`https:\/\/`): no more than
  the 2 MiB is kept, and the request is refused as too long. Any other line over 2 MiB is a `bad_op`, which ends the run.
- **`localhost-origin`** lets a page at `http://localhost` with a port ask, for a page on a developer's own machine. Without it
  the origin must be https.

| Component | Behavior | JVM tests |
|---|---|---:|
| `LaunchUrl`, `AddressRule` | Check the launch query, the `x509_hash` prefix and the request URI, and select GET or POST (OpenID4VP 1.0 section 5, HAIP 1.0 section 5) | 44 |
| `RequestGate` | Fetches the Request Object and checks its type, certificate chain, signature, client, times, address, nonce, state and encryption key, in order. Each row changes one thing in a good request and expects one refusal, or none | 372 |
| `X509Trust` | Checks the `x5c` chain against the anchors with the JDK's PKIX validator, and the leaf's hash | 37 |
| `ResponseKey` | Picks the key and the content encryption the response will use | 52 |
| `Dcql`, `ClaimsPath` | Parse the query within its limits, select the claims, and match type, values, authority and algorithms (OpenID4VP 1.0 sections 6 and 7) | 44 and 16 |
| `Consent`, `Held`, `StrictCbor` | Take a credential whose claims the view can show, and build the view and its digest from it | 14 and 12 |
| `Grants` | Turns one view into one grant, by its digest and within its time, or into one denial | 12 |
| `Custody`, `Assembler` | Hold the keys, sign only what a grant covers, and build the answer from the issuer's bytes | 91 |
| `Inspector` | Reads the finished answer and the encrypted message back, and refuses either if it differs from what was agreed | 138 |
| `Responder` | Encrypts the answer, posts it once and reads the reply once. Its tests run whole sessions from the grant to the reply | 15 |
| `Session`, `Provision` | Read the ops strictly and accept a credential only for a key the engine made | 12, and 4 against the engine as a process |
| `Transport`, `HttpsTransport` | Write the fetch and the response form byte for byte, and perform them over TLS | 5 and 15 |
| `StrictJson` | Checks RFC 8259 syntax, Unicode, duplicate names after unescaping, UTF-8 size and nesting | 6 |
| `Thumbprint` | Hashes the four required P-256 public JWK members in RFC 7638 order | 4 |
| `Transcript` | Encodes both handovers in deterministic CBOR (OpenID4VP 1.0 Appendix B.2.6.1 and B.2.6.2) | 8 |
| `PlatformRequest`, and `RequestGate` for a page | Read the system's request in its three kinds, check the origin and the signatures, and give one answer or one `cancel`. Each row changes one thing in a good request, for each kind it applies to and for both formats | 16 |

The requests in [Templates.kt](src/test/kotlin/engine/vp/Templates.kt) are written from two verifiers' public sources,
not captures: eudi-srv-verifier-endpoint v0.12.1 (`CreateJarNimbus.kt`, `RequestObject.kt`, `WalletApi.kt`) and
waltid-identity v1.3.2 (`VerificationSessionCreator.kt`, `Verifier2RequestUriPostHandler.kt`, `JwsAlgorithm.kt`,
`ClientMetadata.kt`). The queries in [`dcql/`](src/test/resources/dcql/) are the OpenID Foundation conformance suite's
at commit `62da7473b2642de75547ae3b3bfa4c593975eb5c`, unchanged, under [its license](src/test/resources/dcql/LICENSE.txt).

## What checks it

The JVM suite has 944 tests in 28 classes. For a page's request the tests play the phone's system.

| Where | What |
|---|---|
| `src/test/kotlin/engine/` | 26 tests in 7 classes cover round trips, label refusals, a retired key, three outside vectors (RFC 7515 A.3, RFC 9052 C.2.1, RFC 9964's ML-DSA-65 COSE example), the pinned versions, the refusal under Bouncy Castle 1.86 and its twin under 1.85, the profiles, a source scan and a `javap` scan for library functions that are not used, source scans for file writes, for connections outside `HttpsTransport`, for a rule on addresses other than its own, for keys outside two files and for the packages the engine uses of its library, the format interface's types read by reflection and nothing at rest |
| [`src/test/kotlin/engine/vp/`](src/test/kotlin/engine/vp/) | 918 tests in 21 classes cover the components above, including the SessionTranscript bytes from the examples in OpenID4VP 1.0 Appendix B.2.6.1 and B.2.6.2, and the handover bytes of the first. The verifiers in the engine's library read what the engine builds |
| `witness/test_round_trip.py` | `polaris-oid4vp`, the verifier package in this tree, makes a request, the engine answers it, and the verifier accepts the answer, once for each format. The test opens the answer itself, with `cryptography` and the package's CBOR reader: every claim and element about the person that it reads there is one the view showed, with the same value, and none is missing. The issuer's header and the mdoc's security object are held to the view by the JVM tests. The same answer is refused where another request asked. Both programs are this repository's, so this shows that they agree |
| `witness/verify_engine.py` | Every signature the engine emits, verified by code that shares none with the engine's library: ES256 with `cryptography`; ML-DSA-65 with liboqs and with `cryptography` (OpenSSL), which must agree. Each output changed five ways is refused for its stated reason by every witness. Every case carries its twin: a change undone on the changed bytes gives back the genuine output byte for byte and is accepted, and the genuine output's twin, a signature byte flipped, is refused. Counts written by hand: 72 verdicts, 20 twin identities |
| `witness/test_end_to_end.py` | Import, select, consent, sign, seal, independent open and verify, across four wallet profiles, six key plans and both CWT kinds: 48 parameters, each an expected failure that may fail only for a stage not yet built. The four under ES256 alone for the two profiles above run through that verifier and stop at the CWT; the other 44 stop at import. A separate test in the file signs through the engine: ML-DSA-65 outputs presented to the HAIP profile are refused by name, and ES256 outputs are read |
| `witness/test_zk_contract.py` | A membership proof through the format interface and the product's verifier: nothing that crosses names a token or a subject, and a verified proof records one zero-knowledge event with no token identifier |

## Run it

Docker, Python 3.12 with `pytest`, `cryptography` and liboqs-python, and an installed liboqs:

    OQS_INSTALL_PATH=/abs/path/to/liboqs PYTHON=/path/to/python lab/wallet/engine/run.sh

The engine builds and its JVM tests run in a JDK image pinned by digest, every dependency checked against
`gradle/verification-metadata.xml`; the engine then runs with no network and a read-only root. The contract
test also needs what the product's database tests need and `POLARIS_ZK_BINARY`, a build of this tree's
`polaris_zk` (its docstring lists them). CI runs all of it in one job, on an empty Gradle cache. To run
from an empty cache here, name a volume Docker has not seen in `GRADLE_CACHE_VOLUME`; write a new
dependency's pins from such a run, because a warm cache skips files that only a cold resolve fetches.

[`live/`](live/README.md) runs the built engine over a network against a verifier, by hand.
