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

## OpenID4VP 1.0, up to the holder's view

`engine session` takes one request of the redirect flow from its launch URL to what the holder is shown, under
HAIP 1.0, for `dc+sd-jwt` and `mso_mdoc` credentials. It ends there: the holder's answer and the response to the
verifier come in the next slice, and nothing is sent to a response address. The code is in
[`vp/`](src/main/kotlin/engine/vp/).

    engine session --request-anchors=PEMFILE [--transport=https|stdio] [--policy=NAME,...]

Ops are read from standard input and events written to standard output, one JSON object a line. The ops are
`provision-begin`, `provision-finish`, `unlock` and `open`. With `--transport=stdio` the engine opens no connection:
it writes its one fetch as an event and reads the reply as a `fetched` op. A refusal names a code and a stage and ends
the session with exit code 4. The policies are `clause-error`, `quiet-error`, `haip-defaults`, `strict-verifier-rules`
and `response-host-rule`.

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
  section 5.3.1), if each name is an integer or text in one piece, if each item has exactly its four members, and if
  each value shown keeps its meaning in JSON (section 6.1). How an issuer writes a length is its own choice.
- **What a verifier can make it read is bounded.** The limits are in `Bounds`
  ([Policy.kt](src/main/kotlin/engine/vp/Policy.kt)).
- **The network** is one file, `HttpsTransport`: public addresses only, no redirect, no proxy, one time limit for the
  whole exchange.

| Component | Behavior | JVM tests |
|---|---|---:|
| `LaunchUrl`, `AddressRule` | Check the launch query, the `x509_hash` prefix and the request URI, and select GET or POST (OpenID4VP 1.0 section 5, HAIP 1.0 section 5) | 44 |
| `RequestGate` | Fetches the Request Object and checks its type, certificate chain, signature, client, times, address, nonce, state and encryption key, in order. Each row changes one thing in a good request and expects one refusal, or none | 346 |
| `X509Trust` | Checks the `x5c` chain against the anchors with the JDK's PKIX validator, and the leaf's hash | 37 |
| `ResponseKey` | Picks the key and the content encryption the response will use, and is held to Multipaz's own choice | 48 |
| `Dcql`, `ClaimsPath` | Parse the query within its limits, select the claims, and match type, values, authority and algorithms (OpenID4VP 1.0 sections 6 and 7) | 44 and 16 |
| `Consent`, `Held`, `StrictCbor` | Take a credential whose claims the view can show, and build the view and its digest from it | 14 and 11 |
| `Session`, `Provision` | Read the ops strictly and accept a credential only for a key the engine made | 11, and 4 against the engine as a process |
| `Transport`, `HttpsTransport` | Write the fetch and the response form byte for byte, and perform them over TLS | 5 and 15 |
| `StrictJson` | Checks RFC 8259 syntax, Unicode, duplicate names after unescaping, UTF-8 size and nesting | 6 |
| `Thumbprint` | Hashes the four required P-256 public JWK members in RFC 7638 order | 4 |
| `Transcript` | Encodes the full client ID and optional binary thumbprint in deterministic CBOR (OpenID4VP 1.0 Appendix B.2.6.1) | 7 |

The requests in [Templates.kt](src/test/kotlin/engine/vp/Templates.kt) are written from two verifiers' public sources,
not captures: eudi-srv-verifier-endpoint v0.12.1 (`CreateJarNimbus.kt`, `RequestObject.kt`, `WalletApi.kt`) and
waltid-identity v1.3.2 (`VerificationSessionCreator.kt`, `Verifier2RequestUriPostHandler.kt`, `JwsAlgorithm.kt`,
`ClientMetadata.kt`). The queries in [`dcql/`](src/test/resources/dcql/) are the OpenID Foundation conformance suite's
at commit `62da7473b2642de75547ae3b3bfa4c593975eb5c`, unchanged, under [its license](src/test/resources/dcql/LICENSE.txt).

## What checks it

The JVM suite has 637 tests in 23 classes.

| Where | What |
|---|---|
| `src/test/kotlin/engine/` | 25 tests in 7 classes cover round trips, label refusals, a retired key, three outside vectors (RFC 7515 A.3, RFC 9052 C.2.1, RFC 9964's ML-DSA-65 COSE example), the pinned versions, the refusal under Bouncy Castle 1.86 and its twin under 1.85, the profiles, a source scan and a `javap` scan for two library functions that are not used, source scans for file writes and for connections outside `HttpsTransport`, the format interface's types read by reflection and nothing at rest |
| [`src/test/kotlin/engine/vp/`](src/test/kotlin/engine/vp/) | 612 tests in 16 classes cover the components above, including the handover and SessionTranscript bytes from the example in OpenID4VP 1.0 Appendix B.2.6.1 |
| `witness/verify_engine.py` | Every signature the engine emits, verified by code that shares none with Multipaz: ES256 with `cryptography`; ML-DSA-65 with liboqs and with `cryptography` (OpenSSL), which must agree. Each output changed five ways is refused for its stated reason by every witness. Every case carries its twin: a change undone on the changed bytes gives back the genuine output byte for byte and is accepted, and the genuine output's twin, a signature byte flipped, is refused. Counts written by hand: 72 verdicts, 20 twin identities |
| `witness/test_end_to_end.py` | Import, select, consent, sign, seal, independent open and verify, across four wallet profiles, six key plans and both CWT kinds: 48 parameters, each an expected failure that may fail only for a stage not yet built. All 48 stop at import, the first stage, today. A separate test in the file signs through the engine: ML-DSA-65 outputs presented to the HAIP profile are refused by name, and ES256 outputs are read |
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
