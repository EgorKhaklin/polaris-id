# docs/reference/: technical reference

**Reader:** an integrator shipping against Polaris, or a reviewer checking
a technical claim. **Job:** the source of truth for Polaris's interfaces
and measured characteristics, written so a third party can build against
the system without reading its source. For runbooks see
[../operator/](../operator/README.md); for the architecture narrative see
[../ARCHITECTURE-OVERVIEW.md](../ARCHITECTURE-OVERVIEW.md).

| Document | What it covers |
|---|---|
| [`SYSTEM-MAP.md`](SYSTEM-MAP.md) | The map: every directory, every package, every CI job, and who reads what |
| [`SECURITY-DECISIONS.md`](SECURITY-DECISIONS.md) | Where each security decision is actually made: the file, the symbol, which layer is authoritative when one is split, and the check that pins it |
| [`API.md`](API.md) | Every `/api/*` route, the health and metrics contracts, rate limits, error shape |
| [`openapi.yaml`](openapi.yaml) | The machine-readable OpenAPI 3.1 contract for every `/api/v1` and OpenID4VCI route: the same surface as API.md, in the form a client generator reads |
| [`API-CLIENTS.md`](API-CLIENTS.md) | Generate a typed client in any language from `openapi.yaml`, and the shape of a verification call |
| [`WIRE-SPEC.md`](WIRE-SPEC.md) | The normative wire specification (P8.1): every signed artifact's format, signed-field list, canonical construction, and verification rules, and the federation trust decision, so an implementation importing no Polaris code can interoperate |
| [`claims.json`](claims.json) | Every picture and badge on the README and at the top of SPEC-COMPLIANCE.md, the status sentences it lists from the README, INTEROP.md, the site, `site/llms.txt` and [what Polaris works with](../../lab/EXTERNAL-NOUNS.md), and the OpenID certification wording on each page that states it: where each is published, the evidence behind it and how a stranger reproduces it; `check_claims_manifest` holds it to those surfaces and that record |
| [`SPEC-COMPLIANCE.md`](SPEC-COMPLIANCE.md) | Which standards Polaris implements (OpenID4VP, HAIP, SD-JWT VC, OpenID4VCI, Token Status List, ML-DSA-65), in what role, and how it is certified, each line scoped so a standard is not a certification and a certification is not the whole system |
| [`INTEROP.md`](INTEROP.md) | Each outside implementation's latest measured run: version, date, what ran, the result and the controls refused, each row linking its evidence |
| [`DATA-MODEL.md`](DATA-MODEL.md) | Every table in the schema and its migrations, grouped, with the invariant that guards it |
| [`PQC-POSTURE.md`](PQC-POSTURE.md) | Which primitives are post-quantum and which are still classical, against the NIST 2030/2035 timeline |
| [`PERFORMANCE-BASELINE.md`](PERFORMANCE-BASELINE.md) | Issuance and verification throughput and Atlas latency, measured end to end on stated hardware and re-run by CI |
| [`SCALING.md`](SCALING.md) | The Atlas and the verification log at 10 million events: indexes, caps, rollups |
| [`BENCHMARK.md`](BENCHMARK.md) | The committed load certification: the national simulation driven at scale, with throughput, latency, Atlas query times, and invariants under load |
| [`NIST-800-63-MAPPING.md`](NIST-800-63-MAPPING.md) | IAL, AAL and FAL mapped to what this tree actually does, with every row citing a check, test, drill or schema object that a drill resolves and runs; gaps named with reasons rather than rounded away, and the front matter refusing the conformance reading |
| [`dirm-sample/`](dirm-sample/README.md) | A sample SP 800-63-4 risk assessment for a fictional permit office, in the file format of NIST's DIRM tool, which imports it and produces its acceptance statement |
| [`COST-MODEL.md`](COST-MODEL.md) | Infrastructure cost per million persons per year, as a script you re-run rather than a table you are asked to believe: every input labelled measured, computed, assumed or priced, and the finding that the cryptographic cost of verification is not the cost driver at any realistic national scale |
| [`DYNO.md`](DYNO.md) | Real numbers from a real box: single-core ML-DSA-65 sign/verify and ZK prove/verify at a stated tree depth, measured by `scripts/polaris-dyno.py` and re-measured every release |
| [`GLOSSARY.md`](GLOSSARY.md) | Defined terms |

**Reading order.** [SYSTEM-MAP.md](SYSTEM-MAP.md) first. Building against
the API: [API.md](API.md) and [API-CLIENTS.md](API-CLIENTS.md), then [DATA-MODEL.md](DATA-MODEL.md) for the
schema behind it. Sizing a deployment: [PERFORMANCE-BASELINE.md](PERFORMANCE-BASELINE.md),
then [SCALING.md](SCALING.md).

**Conventions.** One file, one surface. Tables where the structure repeats.
Every cross-reference is a Markdown link, so the link checker sees it. A
version stamp appears only beside a measured number, naming the version it
was measured at; bodies carry no ticket identifiers. Project-wide
conventions are in [../CONVENTIONS.md](../CONVENTIONS.md).
