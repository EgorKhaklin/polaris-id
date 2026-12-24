# docs/: the documentation index

**Reader:** anyone who has read the root README and needs the next document.
**Job:** one row per document in this directory and one row per
sub-directory, each delegating to its own index. `check_docs_index_coverage`
fails the build when a document under `docs/` is not listed by the index of
its own directory.

The constitution ([MISSION.md](../MISSION.md)), the build plan
([ROADMAP.md](../ROADMAP.md)), the release log ([CHANGELOG.md](../CHANGELOG.md))
and the contributor guide ([CONTRIBUTING.md](../CONTRIBUTING.md)) stay at the repository
root.

## Documents in this directory

| Document | Reader and job |
|---|---|
| [PRODUCTION-READINESS.md](PRODUCTION-READINESS.md) | The bound on every claim in this repository: what an operator must still decide before real identity data, and the check behind every closed engineering item. Read this first if you are deciding whether to deploy. |
| [ARCHITECTURE-OVERVIEW.md](ARCHITECTURE-OVERVIEW.md) | An engineer or auditor evaluating the system: what it is and what it refuses, the layers, the identity flow, the cryptography, the deployment paths, and a walkthrough of the constraints refusing bad writes. |
| [INTEGRATION.md](INTEGRATION.md) | Someone connecting a system to Polaris (a relying party, a wallet, an issuing authority, or a peer authority): the four doors, the tools for each, and the self-test that proves an integration before touching a live instance. |
| [REVIEW-PACKET.md](REVIEW-PACKET.md) | What each subsystem guarantees, what holds it, what does not, and the attacks the maintainers would most like attempted; every citation is re-checked on every push |
| [ASSURANCE-CASE.md](ASSURANCE-CASE.md) | Anyone judging the security argument: the requirements, the threat model, the trust boundaries, the design principles applied and the common weaknesses countered, each pointing at its evidence. |
| [RED-TEAM-SCOPE.md](RED-TEAM-SCOPE.md) | The security firm to be commissioned: engagement type, threat actors, in-scope surfaces, deliverables, disclosure timeline. |
| [DESIGN-INTENT-REVIEW.md](DESIGN-INTENT-REVIEW.md) | An outside reviewer's five observations, 2026-09-17, each classified as intentional or defective with the measurement behind it: the OID4VP key search, issuer_authentic against usable, what the source-text checks actually detect, the rc.1 artifact against this tree, and what 282 green checks do and do not establish. |
| [THESIS.md](THESIS.md) | The claim behind the project, the test that would have confirmed it, and the record that the window closed unactioned. |
| [SEED_DATA.md](SEED_DATA.md) | The notional individuals, agencies, tokens and events the sample database loads, and what each demonstrates. |
| [STRANGER-PATH.md](STRANGER-PATH.md) | Somebody who has never seen this repository: from a clean machine to one accepted presentation from an external wallet, in about ten minutes, without asking anyone a question. Nine steps, one of which is a diagnostics command for when it does not work. Run start to finish before it was written. |
| [RELEASING.md](RELEASING.md) | Whoever decides a version of a product artifact should exist outside this repository: what must hold first, the one-time Trusted Publishing setup per registry, and the manual dry-run-by-default workflow. Not the tree version in `polaris_web/__version__.py` (a 1.0.0 release candidate), which is released on GitHub and goes to no registry. |
| [CONVENTIONS.md](CONVENTIONS.md) | A contributor: naming, file layout, CHANGELOG shape, cross-reference and prose rules. |
| [OPERATING-CONTRACT.md](OPERATING-CONTRACT.md) | Anyone deciding whether a piece of work should exist: the unit of progress, the product and lab boundary, the merge rule and its seven qualifying reasons, versioning, the scoreboard, the ninety-day objective and the 180-day line. |

## Sub-directories

| Directory | What it holds |
|---|---|
| [design/](design/README.md) | Why it is built this way: the threat model, the concurrency catalogue, the substrate manifest, and one record per mechanism. |
| [operator/](operator/README.md) | The runbooks: install, deploy, operate, secure, back up, recover, and the drill ledgers. |
| [reference/](reference/README.md) | The technical reference: the API, the data model, the post-quantum posture, the performance baseline, scaling, the glossary, the system map. |
| [paper/](paper/README.md) | The academic report, TeX and PDF. |
| [timestamps/](timestamps/README.md) | Two RFC 3161 timestamps over the hashes of the paper PDFs and the `v1.0.0` release assets, and how to check them. |
| [history/](history/README.md) | The changelog archive: every entry older than the root CHANGELOG keeps, split by major version, unchanged. |

Design notes that explain why things are built the way they are live in
[DEVNOTES/](../DEVNOTES/README.md); structural records (the redaction proof,
the TLA+ model) live in [meta/](../meta/README.md).

Each package and directory outside `docs/` carries its own README naming its
reader: [`polaris_sql/`](../polaris_sql/README.md),
[`polaris_web/`](../polaris_web/README.md),
[`polaris_cli/`](../polaris_cli/README.md),
[`polaris_zk/`](../polaris_zk/README.md),
[`polaris_checks/`](../polaris_checks/README.md),
[`scripts/`](../scripts/README.md),
[`deploy/`](../deploy/README.md) and
[`site/`](../site/README.md).
