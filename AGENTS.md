# AGENTS.md

For coding assistants and the people who use them: what Polaris ID is, how to use it from your own
code, and how to work in this repository.

## What it is

Polaris ID is an open-core identity token system. An authority signs an ID, a person holds it, and
anyone can check the signature offline. It runs on test data today;
[docs/PRODUCTION-READINESS.md](docs/PRODUCTION-READINESS.md) lists what is in place and what an
authority decides before real people's data goes in. The ten constraints every change keeps are in
[MISSION.md](MISSION.md), and the map of the code is [docs/reference/SYSTEM-MAP.md](docs/reference/SYSTEM-MAP.md).

## Use it from your own code

| To do this | Use | Start here |
|---|---|---|
| Check an EU Digital Identity Wallet in Python | `polaris-oid4vp` | [commands and an example](https://polaris-id.org/eu-wallet-python) |
| Check that someone is over 18 without seeing their name | `polaris-oid4vp` | [one question, one signed answer](https://polaris-id.org/over-18-without-name) |
| Check an ID signed with ML-DSA-65, offline | `polaris-verify` | [a genuine and a tampered example](https://polaris-id.org/post-quantum-signature) |
| Check one from TypeScript | `polaris-sdk-ts` | [sdk/typescript/README.md](sdk/typescript/README.md) |
| Write a verifier of your own | the published vectors | [conformance/SPEC.md](conformance/SPEC.md) |

Three things to get right with `polaris-verify`:

- **Name the cryptography.** It starts only with `--pqc-provider` or `--dev-placeholder`. The second
  does no real cryptography and is for development.
- **Give it the authority's key.** Without a key you trust (`--issuer-anchor` or `--trusted-anchor`) it
  abstains and exits 2: a genuine signature does not say whether you trust who signed.
  `--signature-only` asks for the signature alone.
- **Read the exit code.** Only 0 is an acceptance. 2 not accepted, 3 the check could not run, 4 refused
  to start.

## Work in this repository

```bash
python3 -m polaris_checks.run            # the invariant checks
./scripts/polaris-link-check.sh --ci     # every link and code path
python3 scripts/polaris-ship.py plan     # the suites and drills this change needs
```

- A change to what Polaris does names one of the seven reasons in
  [docs/OPERATING-CONTRACT.md](docs/OPERATING-CONTRACT.md); a pull request without one is closed.
  Documents, dependency updates and refactoring need none.
- A change that weakens one of the constraints C1 to C10 is refused, however it is submitted.
- A check is never loosened to let a change through. New behavior carries a test that fails without it.
- Released migrations in `polaris_sql/migrations/` and the frozen protocol in `conformance/frozen/v1`
  are never edited. A correction is a new migration.
- Payments are outside the project (C10), and so is anything that follows people: link analysis,
  scoring, bulk profiles.
- Whoever submits a change is responsible for it, however it was written: run it, be able to explain it,
  and sign it off (`git commit -s`).
- Write plainly, in the present tense and without em dashes, and state only what the code shows.
- A vulnerability goes the private way that [SECURITY.md](SECURITY.md) describes, not into an issue.

The full rules, and what happens to a pull request, are in [CONTRIBUTING.md](CONTRIBUTING.md).
