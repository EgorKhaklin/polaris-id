# The wallet engine (lab)

Lab work, experimental. A wallet engine on [Multipaz](https://github.com/openwallet-foundation/multipaz)
0.103.0 (its JVM target), built in slices. This is the first.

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

## What checks it

| Where | What |
|---|---|
| `src/test/kotlin/engine/` | The JVM tests: round trips, label refusals, a retired key, three outside vectors (RFC 7515 A.3, RFC 9052 C.2.1, RFC 9964's ML-DSA-65 COSE example), the pinned versions, the refusal under Bouncy Castle 1.86 and its twin under 1.85, the profiles, a source scan and a `javap` scan for two library functions that are not used, the format interface's types read by reflection, nothing at rest |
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
