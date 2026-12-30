# RELEASING.md: publishing the product artifacts

**Reader:** whoever decides that a version of a Polaris product artifact should exist
outside this repository. **Job:** say exactly what has to be true first, what the one-time
setup is, and what the command is.

This covers the four artifacts a stranger installs, and the operator CLI, `polaris-id-cli`
(`polaris_cli/`), for someone already running a Polaris instance: its commands need a running
Polaris PostgreSQL, and the few that need the application tree refuse from a package install and
name the clone to run them from. It does not cover the tree version in
`polaris_web/__version__.py`, which is released on GitHub, goes to no registry, and moves only
when something externally observable changes.

| Artifact | Registry | Name | On the registry | Before it |
|---|---|---|---|---|
| `packages/polaris-verify/` | PyPI | `polaris-verify` | 1.0.0rc11, 2026-12-26 | 1.0.0rc10, 2026-10-28 |
| `packages/polaris-oid4vp/` | PyPI | `polaris-oid4vp` | 1.5.2, 2026-12-30 | 1.5.1, 2026-12-30 |
| `sdk/python/` | PyPI | `polaris-sdk-python` | 1.0.0rc11, 2026-12-26 | 1.0.0rc10, 2026-10-28 |
| `polaris_cli/` | PyPI | `polaris-id-cli` | 1.0.0rc3, 2026-12-26 | 1.0.0rc2, 2026-12-26 |
| `sdk/typescript/` | npm | `polaris-sdk-ts` | 1.0.0-rc.11, 2026-10-28 | 1.0.0-rc.10, 2026-10-28 |

> **2026-10-04:** `polaris-oid4vp` 1.0.0rc16, approved at the environment gate and read back from PyPI:
> a clean virtual environment installed it and ran the package's 422 tests, all passing. The EU
> reference OpenID4VP library for iOS, configured as the EUDI iOS wallet kit 0.54.5 configures it
> (the request object encrypted to the wallet's key), was accepted with four controls refused, where
> 1.0.0rc15 refused it at the request stage; the OpenWallet Foundation's 2^20-entry status list with 10%
> revoked was decided, where 1.0.0rc15 refused it as malformed. The weekly canary's twenty jobs passed
> against it (run 37220600561), the OpenID Foundation suite's eleven modules among them with both
> controls noticed, and the stranger's quick path was walked as written with macOS's system Python
> 3.9.6.
>
> **2026-10-04:** `polaris-oid4vp` 1.0.0rc15, approved at the environment gate and read back from PyPI:
> a clean virtual environment installed it and ran the package's 378 tests, all passing. It verifies an
> issuer `x5c` through the intermediate CAs it carries, as eudi-dev v2.5's own issuer sends: eudi-dev
> v2.5.1 presented a PID signed under an intermediate CA and 1.0.0rc15 answered `200 authentic`, with all
> four controls refused, where 1.0.0rc14 refused the same presentation (`issuer_key`).
>
> **2026-10-03:** `polaris-sdk-ts` 1.0.0-rc.9, staged under `next` and approved by the maintainer with a
> second factor (shasum `8ad830518a2dd4877da956b233cd986eb6681971`), read back from the live registry: its
> `engines` now require Node >= 20.19.0, the floor its dependencies require (1.0.0-rc.8 declared >= 18 and
> did not load there).
>
> **2026-10-03:** `polaris-oid4vp` 1.0.0rc14, approved at the environment gate and read back from PyPI:
> it carries the `--public-base-url` and `--no-local-tls` flags for a verifier behind a proxy or tunnel,
> which 1.0.0rc13 predated. docs/STRANGER-PATH.md was re-walked against it from outside the repository:
> eudi-dev v2.3.7's own binary (no Docker, system Python 3.9.6, macOS) presented a PID credential and the
> verifier answered `200 authentic`, with all three controls refused.
>
> **2026-10-02:** `polaris-oid4vp` 1.0.0rc13, approved at the environment gate and read back from the
> live registry: a clean virtual environment installed it from PyPI and ran the package's 359 tests, all
> passing. It carries the RFC 7515, RFC 9901 and HAIP 1.0 checks (#157) and the JWK `use`/`key_ops`/`alg`
> rule (#168) that the 04:56 build behind 1.0.0rc12 lacked.
>
> **2026-10-01, later still:** `polaris-verify` and `polaris-sdk-python` 1.0.0rc7, each approved
> at the environment gate, and `polaris-sdk-ts` 1.0.0-rc.8, staged under `next` and approved by
> the maintainer with a second factor (shasum `00555b86875e58f6ee07ec1d89f7226424bdcc41`), each
> read back from the live registry. Installed from the registries, both SDKs pass all 281
> conformance cases. They carry the value rules all three verifiers now share and the command
> line's exit codes (SECURITY.md lists what 1.0.0rc6 and 1.0.0-rc.7 got wrong).
>
> **2026-10-01, later:** `polaris-oid4vp` 1.0.0rc12, approved at the environment gate and read
> back from the live registry, with STRANGER-PATH walked against it. It refuses a credential its
> status resolver checked as revoked, a presentation withholding a requested claim, a W3C
> `vc+sd-jwt` credential, and an expired request object. The run that published it was dispatched
> at 04:56 and built at 7bfd26ed, before the RFC 7515, RFC 9901 and HAIP checks and the JWK `use`
> rule merged, so it carries neither; 1.0.0rc13 does.
>
> **2026-10-01:** `polaris-verify` and `polaris-sdk-python` 1.0.0rc6, each approved at the environment
> gate, and `polaris-sdk-ts` 1.0.0-rc.7, staged under `next` and approved by the maintainer with a
> second factor (shasum `e86011abae989848bcaa6ecc7041804ae50ab605`), each read back from the live
> registry. Installed from the registries, both SDKs pass all 219 conformance cases (1.0.0rc5 and
> 1.0.0-rc.6 fail 20 each), and the `polaris-verify` wheel's verifier is byte-identical to the
> tree's and passes its contract run.
>
> **2026-09-30, evening:** `polaris-oid4vp` 1.0.0rc11, which takes ISO 18013-5's document
> signer as an issuer certificate usage, and the first
> `polaris-id-cli`, 1.0.0rc1, each held at the environment gate until the maintainer approved
> the run, then read back from the live registry.
>
> **2026-09-30, later:** `polaris-verify` and `polaris-sdk-python` 1.0.0rc5 and `polaris-oid4vp`
> 1.0.0rc10 went out the same way, each read back from the live registry, carrying the fixes
> SECURITY.md lists against their predecessors.
>
> **2026-09-30:** `polaris-oid4vp` 1.0.0rc9 went out through trusted publishing over OIDC and was
> read back from the live registry. It carries the fixes a review found in 1.0.0rc8.
>
> **2026-09-28:** `polaris-verify` and `polaris-sdk-python` 1.0.0rc4 and `polaris-oid4vp`
> 1.0.0rc8 went out through trusted publishing over OIDC, each read back from the live
> registry. `polaris-sdk-ts` 1.0.0-rc.4 was staged under `next`, approved by the maintainer and
> read back (shasum `09964827b3aedb66c23a19bb89aed0c0156ab42a`). It predated the TypeScript format fix,
> so `polaris-sdk-ts` 1.0.0-rc.5 followed the same day, staged, approved and read back the same way
> (shasum `c77a33fe0014e0ab7a0cf20bae7b99964cbe9d34`; the installed package passes all 184 conformance
> cases).
>
> **npm now takes two people-steps, and the first one lies.** `npm stage publish` uploads the
> tarball and stops; the job exits 0 while nothing is installable. A maintainer then approves
> it from their own machine with a second factor. Three things cost time here and are worth
> knowing before the next release:
>
> - The workflow's own `npm stage list` step returns `401 Unauthorized`: the OIDC token can
>   publish that package but cannot list stages. Cosmetic, but it reads like a failure.
> - `npm stage` needs npm >= 11.15.0, and `npm install -g npm@latest` fetches npm 12, which
>   requires node `^22.22.2 || ^24.15.0 || >=26.0.0`. On an older node that install fails and
>   the command stays missing. `npm install -g npm@11.19.1` has `stage` and runs on
>   node >= 22.9.0, so it is the smaller change.
> - Several auth attempts in quick succession trip `E429 ... rate limited otp`. The passkey is
>   fine; the rate is not. Wait, then retry ONCE.
>
> The approval is what makes it real, and the tarball's shasum is the thing to check before
> approving: `npm stage view <id>` must match what the build published. For rc.3 that was
> `7bc35e6dbaf0e505b9bb7a4f6c90f5e79e3ffcad`, and the registry serves the same digest; for
> rc.4 it is `09964827b3aedb66c23a19bb89aed0c0156ab42a`.
> Verify from the registry rather than the exit code, always: a green workflow and an
> unpublished package look identical from outside.

All four names were unclaimed when checked (the first three on 2026-09-13, `polaris-oid4vp`
on 2026-09-14, each against a calibration that tells an absent name from a present one) and
are held by this project now. The npm package was `@polaris/verify` until then and had to
change: `@polaris` resolves to an existing npm organisation that this project could never
have published under.

---

## Installing

From the registries. Nothing here needs this repository:

```bash
pip install --pre "polaris-verify[cryptography]"
pip install polaris-oid4vp
pip install --pre polaris-sdk-python
npm install polaris-sdk-ts@next
```

`polaris-oid4vp` has full releases, so pip installs the newest. The others take `--pre` because their current version is a release
candidate and pip skips pre-releases unless told; without it pip installs 0.1.0, the previous release, which also works. npm refuses to
publish a prerelease without a dist-tag, so a candidate goes out under `next`: `latest` stays
on the last full release, and the candidate is `polaris-sdk-ts@next`.

Every publish is verified the same way, and recorded only after that: install from the live
registry into an environment with none of Polaris present, then run the thing. For
`polaris-oid4vp` that is `keygen` producing a working HAIP certificate set, which is the
package an outside verifier operator reaches for. The rows are in
[`lab/EXTERNAL-NOUNS.md`](../lab/EXTERNAL-NOUNS.md).

A branch install exists for someone evaluating a change before it is released. Both forms
were run from the public URL on 2026-09-14 in an empty environment:

```bash
pip install "polaris-verify[cryptography] @ git+https://github.com/EgorKhaklin/polaris-id#subdirectory=packages/polaris-verify"
pip install "polaris-oid4vp @ git+https://github.com/EgorKhaklin/polaris-id#subdirectory=packages/polaris-oid4vp"
```

The `#subdirectory=` fragment is not optional: the repository root has no `pyproject.toml`,
so `pip install git+https://github.com/EgorKhaklin/polaris-id` fails with *"does not appear
to be a Python project"*. This installs whatever is on the default branch, not a fixed
version. npm has no `#subdirectory=` and no one-line form, so for the TypeScript SDK a branch
install is a clone: `cd sdk/typescript && npm ci`, then `npm install
/path/to/polaris-id/sdk/typescript` from your project.

---

## What the version number says

The packages went to 1.0.0-rc.1 on 15 September 2026 (`1.0.0rc1` in the Python metadata, which
is how PEP 440 spells the same thing). Five conditions hold for 1.0.0:

1. A clean-machine install works: the product boundary drill, on every push and before every
   publish, and the registry installs above.
2. The cryptographic mode is explicit and safe: `polaris-verify` refuses to start without
   `--pqc-provider`; there is no default and no environment variable for it.
3. A named external client completed a presentation: walt.id `wallet-api2:1.0.0`, unmodified,
   on 2026-09-15.
4. A named external conformance suite has been run: the OpenID Foundation's hosted suite,
   `oid4vp-1final-verifier-haip-test-plan`, across the open internet.
5. That result is published: of 11 modules, 7 PASSED and 4 in REVIEW, where the suite asks a person
   to look at a screenshot ([the record](../lab/EXTERNAL-NOUNS.md#conformance-profile)).

1.0.0 went out on 2026-10-11: the tree and polaris-oid4vp. The other four packages keep their release
candidates.
The next candidate is cut as a release, one tag and one GitHub Release that collect every defect
fixed since the last one, and not per fix (2026-09-26; rc.4 to rc.62 moved per fix, untagged, and
v1.0.0-rc.62 was released as one candidate covering all of them).

The PyPI maturity classifier is `4 - Beta`. There is no classifier for a candidate, and
`5 - Production/Stable` would say more than has happened.

What must hold for any publish:

1. `python scripts/polaris-product-boundary-drill.py` passes. The workflow runs it and will
   not publish past a failure. It builds each wheel, installs it into a throwaway environment
   with none of Polaris present, verifies real signed material, packs and installs the npm
   tarball into a bare project, and opens a conformance-suite response with `polaris-oid4vp`
   from outside the repository. It carries three negative controls.
2. `python -m twine check` passes on every distribution. The distributions are built by the
   toolchain pinned with hashes in `.github/publish/requirements.txt` (build, setuptools,
   twine), without build isolation, so no unpinned setuptools is fetched into the build.
3. The version was bumped. **A version number on a registry can never be reused**, even
   after a yank, so a mistake costs a number rather than being undone.

---

## One-time setup, per registry

Done for all five, and written down so that the next artifact gets the same shape. No
long-lived token exists for any of them, and the workflow contains no `secrets.` reference.

### PyPI (Trusted Publishing)

Each of the four projects has a trusted publisher: owner `EgorKhaklin`, repository
`polaris-id`, workflow `publish.yml`, environment `pypi`. The `pypi` environment exists in
this repository's settings and requires a reviewer, the maintainer: every PyPI publish since
`polaris-oid4vp` 1.0.0rc11 (2026-09-30) was approved at that gate, after `PUBLISH` was typed
into `confirm`.

For a new project name, add a *pending* publisher at
<https://pypi.org/manage/account/publishing/> before the first publish, with exactly those
four values. Two things cost time on 2026-09-15 and are worth knowing:

- The environment must match the workflow's `environment: pypi` exactly. `polaris-oid4vp` was
  first registered with environment *(Any)*, and PyPI refused the publish as an invalid
  publisher (run 34938539770) until it was re-registered with `pypi`.
- PyPI holds one pending publisher per (owner, repository, workflow, environment) at a time
  (pypi/warehouse#16920), so register a name, publish it, then register the next.

### npm (Trusted Publishing)

`polaris-sdk-ts` has a trusted publisher, created on the package's access page on 2026-09-16
(this file had claimed one existed since 0.1.0; the registry's identity exchange answered
`package not found` until it was actually created, two refused runs later). Its fields, which
npm does not let you edit afterwards: publisher GitHub Actions, organization or user
`EgorKhaklin`, repository `polaris-id`, workflow filename `publish.yml`, environment name
`npm`, direct `npm publish` allowed (switched off 2026-09-28, below). npm cannot do any of this for a package's *first* publish: the
publisher is configured on a package page that does not exist until something has been
published (npm/cli#8544). 0.1.0 therefore went out under a granular token scoped to the one
package, held as a repository secret for that one run and revoked within the hour. The secret
is gone and the workflow no longer reads one; 1.0.0-rc.1 went out through the trusted
publisher on 2026-09-16, the first token-free npm publish, under the `next` dist-tag.

`polaris-negative-vectors` (`packages/polaris-negative-vectors/`, the two files of
`lab/interop/negative-vectors` as data) takes the same route for the same reason. Its first version
is staged by a maintainer from their own npm login, with no token: `python3
packages/polaris-negative-vectors/stage.py OUT` (it stages and checks, and prints `done`), then in
OUT `npm stage publish --access public` and `npm stage approve <stage-id>` with a second factor. npm
stages a name that does not exist yet behind a public placeholder version, `0.0.0-stage`
(<https://docs.npmjs.com/staged-publishing>). Its trusted publisher is then created on its access
page with the fields above, and every later version goes through the `polaris-negative-vectors
(npm)` target of `publish.yml`, which stages it again from the commit and checks it before the upload.

The npm job also learned three things the hard way that day, each recorded below: a
prerelease is refused without a dist-tag; `setup-node` with a `registry-url` writes a
placeholder token into the npm config, which the CLI then uses instead of the identity
exchange; and the exchange needs npm 11.5.1 or later, so the job upgrades the CLI first and
publishes verbose so the exchange's answer is in the log.

#### The npm job stages; it does not publish (2026-09-16)

**A green npm job means STAGED, not published.** The step runs `npm stage publish`, which
uploads the tarball and stops. The version is not on the registry, `npm install` cannot
reach it, and it becomes available only when a maintainer approves it with a 2FA code that
no workflow can produce. So the workflow, compromised or merely run by mistake with
`confirm: PUBLISH`, cannot put code in front of an installer by itself. `npm stage publish`
needs npm 11.15.0 and Node 22.14.0. The job installs one exact npm (12.1.0), checked against
its registry sha512 integrity before it runs, and asserts both floors: a silent fall back to a
direct publish is the one outcome staging exists to prevent.

Finish it from your own machine, where the 2FA code lives:

```bash
npm stage list polaris-sdk-ts       # the stage-id of what the run uploaded
npm stage view <stage-id>           # what is in it, before approving anything
npm stage download <stage-id>       # or unpack the tarball and read it
npm stage approve <stage-id> --otp <code>
npm stage reject <stage-id>         # to abandon it instead
```

Then verify from the live registry as below. Until `approve` runs, the verification will
correctly find nothing, and that is the staging working rather than a failed publish.

**Direct `npm publish` is off (2026-09-28).** The trusted publisher was created with it
allowed, which left that path open beside staging and made the approval optional. "Allow `npm
publish`" is now unchecked on the package's access page, so a staged publish approved with a
second factor is the only path. Nothing in the tree can enforce this: the staging in
`publish.yml` is half of the control, and that setting is the other half. Keep it unchecked.

---

## Publishing

Actions → **Publish product artifacts** → Run workflow.

- **Dry run** (the default): leave `target` at `dry-run-everything` and `confirm` empty.
  Everything is built, gated and validated, and the distributions are attached to the run as
  an artifact. Nothing leaves the runner. Do this first, every time.
- **Real publish**: set `target` to the one artifact, and type `PUBLISH` into `confirm`.
  Anything other than that exact string stays a dry run. The publish job then waits for the
  maintainer to approve the run (the `pypi` and `npm` environments require it since
  2026-09-30), so a dispatch alone publishes nothing.

One artifact per run, on purpose. A publish that half-succeeded across three registries is a
worse state to be in than three runs.

**The record** (all from this workflow):

| Run | Date | Target | Result |
|---|---|---|---|
| 34761304289 | 2026-09-13 | dry run | built five files; predates `polaris-oid4vp` |
| 34859291906 | 2026-09-14 | dry run | built all seven; every wheel `twine check PASSED` |
| 34936298068 | 2026-09-15 | dry run | built and gated; nothing published |
| 34938127694 | 2026-09-15 | `polaris-sdk-python` 0.1.0 | published to PyPI |
| 34938379181 | 2026-09-15 | `polaris-verify` 0.1.0 | published to PyPI |
| 34938539770 | 2026-09-15 | `polaris-oid4vp` 0.1.0 | refused by PyPI, publisher environment mismatch |
| 34939353013 | 2026-09-15 | `polaris-oid4vp` 0.1.0 | published to PyPI |
| 34940499289 | 2026-09-15 | `polaris-sdk-ts` 0.1.0 | published to npm, under the bootstrap token |
| 35052310852 | 2026-09-16 | dry run | built and gated all seven rc.1 files; nothing published |
| 35147578684 | 2026-09-16 | `polaris-sdk-python` 1.0.0rc1 | published to PyPI |
| 35147739226 | 2026-09-16 | `polaris-verify` 1.0.0rc1 | published to PyPI |
| 35147945583 | 2026-09-16 | `polaris-oid4vp` 1.0.0rc1 | published to PyPI |
| 35148098228 | 2026-09-16 | `polaris-sdk-ts` 1.0.0-rc.1 | refused by npm: a prerelease needs a dist-tag; nothing uploaded |
| 35148829860 | 2026-09-16 | `polaris-sdk-ts` 1.0.0-rc.1 | refused by npm on the upload (404): the CLI used a placeholder token instead of the identity exchange; nothing uploaded |
| 35149358665 | 2026-09-16 | `polaris-sdk-ts` 1.0.0-rc.1 | refused by npm at the identity exchange (`package not found`): no trusted publisher matched the workflow; nothing uploaded |
| 35150720818 | 2026-09-16 | `polaris-sdk-ts` 1.0.0-rc.1 | refused again at the identity exchange, same answer; nothing uploaded |
| 35151803855 | 2026-09-16 | `polaris-sdk-ts` 1.0.0-rc.1 | published to npm under `next` by trusted publishing, no token |
| 35296615756 | 2026-09-18 | dry run | built and gated all seven rc.3 files; nothing published |
| 35298509935 | 2026-09-18 | `polaris-verify` 1.0.0rc3 | published to PyPI by trusted publishing over OIDC; version read back from the live registry |
| 35298624742 | 2026-09-18 | `polaris-sdk-python` 1.0.0rc3 | published to PyPI the same way; version read back from the live registry |
| 35298734112 | 2026-09-18 | `polaris-oid4vp` 1.0.0rc3 | published to PyPI the same way; read back, and STRANGER-PATH walked end to end against it |
| 35298838076 | 2026-09-18 | `polaris-sdk-ts` 1.0.0-rc.3 | staged (id b399d351), not published by the job; npm requires a maintainer's second factor to finish |
| (by hand) | 2026-09-18 | `polaris-sdk-ts` 1.0.0-rc.3 | approved with a passkey via `npm stage approve` and published under `next`; shasum 7bc35e6d matches the staged tarball, and `npm install polaris-sdk-ts@next` into a clean directory runs |
| 35946054368 | 2026-09-24 | dry run | built and gated; nothing published |
| 35946206199 | 2026-09-24 | dry run | the PyPI job skipped: target or confirm did not match exactly; nothing published |
| 35946434707 | 2026-09-24 | dry run | the same; nothing published |
| 35946558589 | 2026-09-24 | `polaris-oid4vp` 1.0.0rc7 | published to PyPI by trusted publishing; read back from the live registry and installed into a clean environment outside the tree. Published so the OpenID Foundation certification run tests the version a stranger installs, not 0.1.0. This version is OpenID Certified by Egor Khaklin to the OpenID4VP 1.0 + HAIP 1.0 Verifier profile |
| 36448334875 | 2026-09-28 | dry run | built and gated all four at the new versions; nothing published |
| 36448595804 | 2026-09-28 | `polaris-verify` 1.0.0rc4 | published to PyPI by trusted publishing; read back from the live registry |
| 36448937187 | 2026-09-28 | `polaris-sdk-python` 1.0.0rc4 | published to PyPI the same way; read back from the live registry |
| 36449355751 | 2026-09-28 | `polaris-oid4vp` 1.0.0rc8 | published to PyPI the same way; read back from the live registry |
| 36449564786 | 2026-09-28 | `polaris-sdk-ts` 1.0.0-rc.4 | staged (id 24f2675d); approved by the maintainer with a second factor, then read back from the live registry under `next` |
| 36467934686 | 2026-09-28 | `polaris-sdk-ts` 1.0.0-rc.5 | staged (id 0af1ec71); approved by the maintainer with a second factor, then read back from the live registry under `next`; the installed package passes all 184 conformance cases |
| 36673380963 | 2026-09-30 | dry run | built and gated all four; nothing published |
| 36673624400 | 2026-09-30 | `polaris-oid4vp` 1.0.0rc9 | published to PyPI by trusted publishing; read back from the live registry and installed into a clean environment outside the tree |
| 36700255631 | 2026-09-30 | dry run | built and gated all four at the new versions; nothing published |
| 36702201606 | 2026-09-30 | `polaris-verify` 1.0.0rc5 | published to PyPI by trusted publishing; read back from the live registry |
| 36702209438 | 2026-09-30 | `polaris-sdk-python` 1.0.0rc5 | published to PyPI the same way; read back from the live registry |
| 36702217173 | 2026-09-30 | `polaris-oid4vp` 1.0.0rc10 | published to PyPI the same way; read back, and STRANGER-PATH walked against it |
| 36743013280 | 2026-09-30 | dry run | built and gated the four Python packages, polaris-id-cli among them, and the npm tarball; nothing published |
| 36743023024 | 2026-09-30 | `polaris-oid4vp` 1.0.0rc11 | approved by the maintainer at the environment gate, published by trusted publishing; read back, and STRANGER-PATH walked against it |
| 36743032972 | 2026-09-30 | `polaris-id-cli` 1.0.0rc1 | the first: approved at the gate, published the same way; read back, installed alone, `--version` and the clone-only refusals checked |
| 36712332414 | 2026-09-30 | `polaris-sdk-ts` 1.0.0-rc.6 | staged (id d1d7abd7-f1ed-47ab-adb6-5f62497f3f0c); not published by the job; npm requires a maintainer's second factor |
| (by hand) | 2026-09-30 | `polaris-sdk-ts` 1.0.0-rc.6 | approved by the maintainer with a second factor and read back from the live registry under `next`; shasum e57ef6929e7bf809efccd51c325a0592ca53b88d |
| 36807822852 | 2026-10-01 | dry run | built and gated the four Python packages and the npm tarball at the new versions; nothing published |
| 36807850646 | 2026-10-01 | `polaris-verify` 1.0.0rc6 | approved by the maintainer at the environment gate, published by trusted publishing; read back: the wheel's verifier is byte-identical to the tree's, passes its contract run, and refuses the forged agent-grant chain 1.0.0rc5 accepts |
| 36807880510 | 2026-10-01 | `polaris-sdk-python` 1.0.0rc6 | approved at the gate, published the same way; read back, and the installed package passes all 219 conformance cases (1.0.0rc5 fails 20) |
| 36807922993 | 2026-10-01 | `polaris-sdk-ts` 1.0.0-rc.7 | staged (id 86ef20ea-2998-42c0-aaa6-681207109235); not published by the job; npm requires a maintainer's second factor |
| (by hand) | 2026-10-01 | `polaris-sdk-ts` 1.0.0-rc.7 | approved by the maintainer with a second factor and read back from the live registry under `next`; shasum e86011abae989848bcaa6ecc7041804ae50ab605; the installed package passes all 219 conformance cases (1.0.0-rc.6 fails 20) |
| 36817451155 | 2026-10-01 | `polaris-oid4vp` 1.0.0rc12 | dispatched 04:56, approved by the maintainer at the environment gate 12:56, published by trusted publishing from 7bfd26ed (before #157 and #168); read back, and STRANGER-PATH walked against it |
| 36865073345 | 2026-10-01 | `polaris-oid4vp` 1.0.0rc12 | dispatched again from df252fef; PyPI refused the upload, the version already existed, and nothing changed |
| 36865574554 | 2026-10-01 | `polaris-verify` 1.0.0rc7 | approved by the maintainer at the environment gate, published by trusted publishing; read back: the wheel's verifier is byte-identical to the tree's and passes its contract run |
| 36865603134 | 2026-10-01 | `polaris-sdk-python` 1.0.0rc7 | approved at the gate, published the same way; read back, and the installed package passes all 281 conformance cases |
| 36865643449 | 2026-10-01 | `polaris-sdk-ts` 1.0.0-rc.8 | staged (id 970e5352-5353-4765-a995-ec90f0462198); not published by the job; npm requires a maintainer's second factor |
| 36949202765 | 2026-10-02 | `polaris-oid4vp` 1.0.0rc13 | approved by the maintainer at the environment gate, published by trusted publishing from main; read back: a clean venv install passes all 359 package tests. Carries #157 and #168, which 1.0.0rc12 lacked |
| (by hand) | 2026-10-01 | `polaris-sdk-ts` 1.0.0-rc.8 | approved by the maintainer with a second factor and read back from the live registry under `next`; shasum 00555b86875e58f6ee07ec1d89f7226424bdcc41; the installed package passes all 281 conformance cases |
| 37139232183 | 2026-10-03 | `polaris-sdk-ts` 1.0.0-rc.9 | staged (id 14d906c5-a442-46be-8da0-e658069057c6); not published by the job; npm requires a maintainer's second factor |
| (by hand) | 2026-10-03 | `polaris-sdk-ts` 1.0.0-rc.9 | approved by the maintainer with a second factor and read back from the live registry under `next`; shasum 8ad830518a2dd4877da956b233cd986eb6681971; its `engines` require Node >= 20.19.0, which 1.0.0-rc.8 declared as >= 18 and did not satisfy |
| 37139167517 | 2026-10-03 | `polaris-oid4vp` 1.0.0rc14 | approved by the maintainer at the environment gate, published by trusted publishing from main; read back: installable from PyPI, carries the `--public-base-url` / `--no-local-tls` proxy-tunnel flags that 1.0.0rc13 predated, and STRANGER-PATH re-walked against it (eudi-dev v2.3.7, `200 authentic`, all three controls refused) |
| 37164429676 | 2026-10-04 | `polaris-oid4vp` 1.0.0rc14 | dispatched from 44c369a0, before 1.0.0rc15 reached main, and approved at the gate; PyPI refused the upload, the version already existed, and nothing changed |
| 37165550840 | 2026-10-04 | `polaris-oid4vp` 1.0.0rc15 | approved by the maintainer at the environment gate, published by trusted publishing from main (3003f1a9); read back: a clean venv install passes all 378 package tests, and eudi-dev v2.5.1's intermediate-CA PID is accepted (`200 authentic`, all four controls refused) where 1.0.0rc14 refused it |
| 37214911849 | 2026-10-04 | `polaris-oid4vp` 1.0.0rc15 | dispatched from 8a351b21, before 1.0.0rc16 reached main, and approved at the gate; PyPI refused the upload, the version already existed, and nothing changed |
| 37215403979 | 2026-10-04 | `polaris-oid4vp` 1.0.0rc15 | the same, from 8a351b21 again; refused, nothing changed |
| 37219760678 | 2026-10-04 | `polaris-oid4vp` 1.0.0rc16 | approved by the maintainer at the environment gate, published by trusted publishing from main (794a5c43); read back: a clean venv install passes all 422 package tests; the EU iOS library with the wallet kit's encryption setting and the OpenWallet Foundation's large status list are accepted where 1.0.0rc15 refused them; the wallet canary passes against it (run 37220600561) |
| 38091215489 | 2026-10-10 | dry run | built and gated all four Python packages and the npm tarball at the new versions (polaris-verify 1.0.0rc8, polaris-sdk-python 1.0.0rc8, polaris-oid4vp 1.0.0rc18); nothing published |
| 38091364797 | 2026-10-11 | `polaris-verify` 1.0.0rc8 | approved by the maintainer account under the owner's standing publish grant, published by trusted publishing from main (dbc708a8); read back from the live registry and installed into a clean environment outside the tree |
| 38091377062 | 2026-10-11 | `polaris-sdk-python` 1.0.0rc8 | approved and published the same way; read back from the live registry and installed into a clean environment outside the tree |
| 38091379847 | 2026-10-11 | `polaris-oid4vp` 1.0.0rc18 | approved and published the same way; read back from the live registry and installed into a clean environment outside the tree; the wallet canary passes against it (run 38099791825) |
| 38113072995 | 2026-10-11 | `polaris-oid4vp` 1.0.0rc20 | dispatched from main (84a805ff), approved and published the same way; read back from the live registry: the stranger's path, walked from empty directories outside the tree, installed 1.0.0rc20 from PyPI, and its one-minute script (with Docker and without) and its ten-minute half each answered `200 authentic`, with all three controls refused |
| 38131929094 | 2026-10-11 | `polaris-oid4vp` 1.0.0 | dispatched from main (6f2b890a, tagged v1.0.0), approved and published the same way; read back from the live registry: a bare `pip install polaris-oid4vp` from an empty directory installs 1.0.0 (wheel sha256 34542f4d82753901303cb040a9d158a489559d5bef46059c2ab6c2c48f193afe), and the stranger's path, walked from empty directories outside the tree, installed 1.0.0 from PyPI; its one-minute script (with Docker and without) and its ten-minute half (without `--pre`) each answered `200 authentic`, with all three controls refused |
| 40663758226 | 2026-10-28 | `polaris-verify` 1.0.0rc9 | approved by the maintainer at the environment gate, published by trusted publishing from main (4d5091a9); read back from the live registry and installed into a clean environment outside the tree |
| 40676854791 | 2026-10-28 | `polaris-sdk-python` 1.0.0rc9 | approved by the maintainer at the environment gate, published by trusted publishing from main (b13ed828); read back from the live registry and installed into a clean environment outside the tree |
| 40688905626 | 2026-10-28 | `polaris-sdk-ts` 1.0.0-rc.10 | staged (id 1338492c-1577-486e-ab05-b8477c234b80); not published by the job; npm requires a maintainer's second factor |
| (by hand) | 2026-10-28 | `polaris-sdk-ts` 1.0.0-rc.10 | approved by the maintainer with a second factor and read back from the live registry under `next`; shasum 824c5ad11f8961d8e61001f584801e4ed207b16c |
| 40750718846 | 2026-10-28 | `polaris-verify` 1.0.0rc10 | approved by the maintainer at the environment gate, published by trusted publishing from main (5336bde7); read back from the live registry and installed into a clean environment outside the tree |
| 40750723101 | 2026-10-28 | `polaris-sdk-python` 1.0.0rc10 | approved by the maintainer at the environment gate, published by trusted publishing from main (5336bde7); read back from the live registry and installed into a clean environment outside the tree |
| 40751319961 | 2026-10-28 | `polaris-sdk-ts` 1.0.0-rc.11 | staged (id cc678fcb-9905-439a-bd02-a0984221a7ef) from main (5336bde7); not published by the job; npm requires a maintainer's second factor |
| (by hand) | 2026-10-28 | `polaris-sdk-ts` 1.0.0-rc.11 | approved by the maintainer with a second factor and read back from the live registry under `next`; shasum c28a0aac7ac87795fc00dbe5015af3f4a7b8cef3 |
| 41136783592 | 2026-10-30 | `polaris-oid4vp` 1.1.0 | approved by the maintainer at the environment gate, published by trusted publishing from main (23a910bf); read back from the live registry and installed into a clean environment outside the tree |
| 44274746749 | 2026-11-18 | `polaris-oid4vp` 1.2.0 | after dry run 44274473730 on the same commit; approved at the environment gate, published by trusted publishing from main (6afe4e03); read back from the live registry: a bare `pip install polaris-oid4vp` from an empty directory installs 1.2.0 (wheel sha256 4fd19a31ad7a414d06b9c1ade2f31b2ebc1b20272eb8c3ada647e995e4d1b715); 20 jobs of the wallet canary (run 44275363040) installed 1.2.0 and passed, ERICA's on a re-run of its job; the stranger's path, walked from empty directories outside the tree, installed 1.2.0 from PyPI, its one-minute script answered 200 and accepted with all three controls refused, with Docker and without, and its ten-minute half answered `200 authentic` |
| 44557464033 | 2026-11-19 | `polaris-oid4vp` 1.3.0 | after dry run 44556946027 on the same commit; approved at the environment gate, published by trusted publishing from main (8bcdf0ea); read back from the live registry: a bare `pip install polaris-oid4vp` from an empty directory installs 1.3.0 under Python 3.9.6 and 3.12.13 (wheel sha256 9084517c7a8d85b8e881daafa7a0afc6932c49229d17d4251aea77cca134457f, the same file the build job attached to the run), and that copy judges a captured mdoc response with `verdict --experimental` and refuses it without the flag; the wallet canary (run 44562402623) passed all 22 jobs, and the 20 that print the version they installed print 1.3.0; the stranger's path, walked from empty directories outside the tree, installed 1.3.0 from PyPI, its one-minute script accepted with all three controls refused, with Docker and without, and its ten-minute half answered `200 authentic` |
| 45832933999 | 2026-11-26 | `polaris-oid4vp` 1.4.0 | dispatched from main (fb6b4555); approved at the environment gate, published by trusted publishing; read back from the live registry: PyPI serves exactly the two files the build job attached to the run (wheel sha256 f78c0332c16c3169fbdbcd838ab03c77fe1472a0e4fcc7a0732976627999fa0b, sdist sha256 036c88871ed052fb275b8191fcb25c3843ff9781ef4b3a77d902b0e2ea63956a), and a bare `pip install polaris-oid4vp` in a new virtual environment under Python 3.9.6 installs 1.4.0; the stranger's path, walked from empty directories outside the tree, installed 1.4.0 from PyPI, its one-minute script accepted with all three controls refused, with Docker and without, and its ten-minute half answered `200 authentic` |
| 45846835481 | 2026-11-26 | `polaris-negative-vectors` 0.1.1 | staged by the `polaris-negative-vectors (npm)` target from main (32a683bb); approved by the maintainer with a second factor, live on 2026-11-27 under `latest` with SLSA provenance; read back from the live registry: shasum 8efb99282134a26e85d354dbd932259b487532d7, and the tarball's `vectors.json` and `mdoc-vectors.json` are the tracked files' blobs at that commit (095267bb, ada8bc8a) |
| 50085813934 | 2026-12-17 | `polaris-oid4vp` 1.5.0 | after dry run 50078860958 on the same commit; dispatched from main (81cc1d80, 73 checks green); approved at the environment gate, published by trusted publishing; read back from the live registry: PyPI serves exactly the two files the build job attached to the run (wheel sha256 7dcc31fee0149b5a682c62012838ee6c70478513c091694bb53d785120001f2a, sdist sha256 c59e0140e7f41cf85a650a39cb81a61c0a605402e7b7db3ebf9ee80918fb31c2), and a bare `pip install polaris-oid4vp` from an empty directory installs 1.5.0 under Python 3.9.6 and 3.12.16, whose console answers `--help` and whose `serve --help` names `--status-same-key-prefix` and `--mdoc-status` |
| 51872700139 | 2026-12-26 | dry run | built every artifact on the release's merge commit (06f2fa8e) and proved each installs; nothing published |
| 51872929839 | 2026-12-26 | `polaris-verify` 1.0.0rc11 | approved at the environment gate, published by trusted publishing from main (06f2fa8e); read back from the live registry: PyPI serves exactly the two files the build job attached to the run (wheel sha256 5a689a46151af557a027e49dcb2a125542c60e1055de25ced063e40ba9b0e945, sdist sha256 07bccb38e5dcc66ef83c23170a898f41f008f9ee3a5a40e479013face0474234); installed into a clean environment outside the tree, where it accepts the published vector and refuses the tampered one |
| 51873128285 | 2026-12-26 | `polaris-sdk-python` 1.0.0rc11 | approved at the environment gate, published by trusted publishing from main (06f2fa8e); read back from the live registry: PyPI serves exactly the two files the build job attached to the run (wheel sha256 5e658465bafa670452a1b78abbe5feae6d1c10d69eacdacb0b4702755f7da626, sdist sha256 1f4bb6f14883665c305a65912232088ff9da3abec97da9943764aeccdb703084); installed into a clean environment outside the tree |
| 51873300051 | 2026-12-26 | `polaris-id-cli` 1.0.0rc2 | approved at the environment gate, published by trusted publishing from main (06f2fa8e); read back from the live registry: PyPI serves exactly the two files the build job attached to the run (wheel sha256 7a4be79c57a6489d29bafe1dbac5c833d4425c33db98630bc91202064f9f9ca6, sdist sha256 e96116fea97b0e78c4057ea8f382788dc7a6f6f2bdad8a17709d3c37399a9999); installed into a clean environment outside the tree, `--version` checked |
| 51940210711 | 2026-12-26 | dry run | built every artifact on the release's merge commit (ece7f9d0) and proved each installs; nothing published |
| 51940449739 | 2026-12-26 | `polaris-id-cli` 1.0.0rc3 | approved at the environment gate, published by trusted publishing from main (ece7f9d0); read back from the live registry: PyPI serves exactly the two files the build job attached to the run (wheel sha256 1def5e45d9a5bdbaf87eccdb215cee85bc8ebe87239804995d026411ed0ac780, sdist sha256 42f49795424bef4e639d29254915f9cd55bf142c256910f0add9164799549442); installed into a clean environment outside the tree, `--version` checked |
| 52647311520 | 2026-12-30 | `polaris-oid4vp` 1.5.1 | dispatched from main (497955d6, pull request 827 with 113 checks green); approved at the environment gate, published by trusted publishing; read back from the live registry: PyPI serves exactly the two files the build job attached to the run (wheel sha256 20bb539082cd5e833c483914fc7b3f5d534bc53e706357ee1195d8ef56a3f4e4, sdist sha256 ca5e5832b77201b441e6079f013031c3a3213eaa48b4111381eb66602673025d), a bare `pip install polaris-oid4vp` in a new virtual environment installs 1.5.1 under Python 3.12.16, and the first commands of the package's page, run as printed in an empty home, start the verifier |
| 52667472506 | 2026-12-30 | `polaris-oid4vp` 1.5.2 | dispatched from main (d298db81, pull request 829 with 64 checks green); approved at the environment gate, published by trusted publishing; read back from the live registry: PyPI serves exactly the two files the build job attached to the run (wheel sha256 26c39ebcc7780f7c8736c3cc104c2bccbab08d51c4956a1db67b4c4778cdd390, sdist sha256 b7aebef8f699566e6fa79e92263e55519c6a04f817305c5bc325a4a401d69413), a bare `pip install polaris-oid4vp` in a new virtual environment installs 1.5.2 under Python 3.12.16, and docs/STRANGER-PATH.md was walked with it |

The first dry run was once cited as cover for all four artifacts, and it had not built one of
them. A dry run that did not build the thing being published is a rehearsal of a different
performance; the table names what each run built so that cannot happen by reading.

---

## The server images and the Helm chart

Actions → **Release images and chart** → Run workflow, from the release tag
([`release-images.yml`](../.github/workflows/release-images.yml)); from a terminal,
`gh workflow run release-images.yml --ref <tag> -f confirm=PUBLISH`.

- **Dry run** (the default, `confirm` empty), from any branch or tag: all five images build on
  amd64 and arm64. Nothing is pushed, signed or attested. It also reads each image's release
  tag, read-only, and reports what a publish would meet there (on a branch, the tag this tree's
  version would publish as).
- **Real publish**: from a version tag, with `PUBLISH` typed into `confirm`. The run waits at the
  `ghcr` environment for the maintainer's approval before anything builds. Then each image is
  pushed to `ghcr.io/egorkhaklin/polaris-<name>` by digest, its two architectures are joined into
  one index, the index is signed keyless with cosign and given SLSA build provenance, and each
  architecture's image an SPDX SBOM that meets the NTIA minimum elements, all at the registry.
  The chart is then pinned to those digests
  ([`scripts/polaris-pin-chart-images.py`](../scripts/polaris-pin-chart-images.py)), pushed to
  `oci://ghcr.io/egorkhaklin/charts/polaris` and signed.

A published digest cannot be withdrawn, so each publish is the maintainer's decision. One-time
setup: create the `ghcr` environment with the maintainer as its required reviewer, deployments
limited to tags matching `v*`. The six packages came up public on the first publish: published by
this public repository's workflow, they are linked to it (2026-10-11, ghcr.io answered an anonymous
pull of each). The workflow runs from
the tag, so the first tag it can publish is the first one cut after it reached `main`. Operators
verify with [docs/operator/VERIFY-RELEASE.md](operator/VERIFY-RELEASE.md).

**A published tag never moves.** Before the publish job joins an image's index under the tag,
[`scripts/polaris-release-tag-guard.py`](../scripts/polaris-release-tag-guard.py) reads the tag
at the registry: an absent tag proceeds, an index of exactly the run's two digests proceeds, and
anything else, or an answer it cannot read, stops the job before the tag can move. If a publish
fails part way, use **Re-run failed jobs** in that same run: the build jobs that succeeded are not
re-run, their digests are reused, and the tag lands where it was. Never dispatch a fresh run on a
published tag (the guard refuses it). A change to what was built is a new version, and its entry
here records the earlier version's digests that no tag names any more.

**The record:**

| Run | Date | Tag | What happened |
|---|---|---|---|
| 38131951637 | 2026-10-11 | v1.0.0 | dispatched on the tag and approved at the `ghcr` environment; the tag guard proceeded for each image (the tag was absent); published polaris-app `sha256:0368d5eb21a1bf391db166abca2af97d3b769de7ca342c02ea4f8631ff419a05`, polaris-caddy `sha256:147cfdc0abd76c09ffca19eefb31850cf5cc6a89a222c1d6d136b580cea474f2`, polaris-pgbouncer `sha256:29ad959d93b21d22dc9838e9cd86dfe8367f53d3c77a8a6f0c1bfff71253b768`, polaris-postgres `sha256:7568d73a3ceb2e9eccb4bb655a1cec59e3a948b5e92ad7808229e34913c1ecc6`, polaris-etcd `sha256:9329f0e6600ae7badd0ae3740a03cbd4ac9d19c96bdc65c223ba26975ebbb285` and the chart 1.0.0 `sha256:4ced715b9c22c25903259229dce74fa9f4cd5d3737bfac9e2f378350be8cce6f`; the run's verify job passed with both controls refused. Verified again from outside the run, anonymously (no registry login, cosign 3.1.3): each digest under the tag is the one above, each index's signature and SLSA provenance and each architecture's SBOM verify against the tag's identity, and so does the chart's signature; with a GitHub login, `gh attestation verify` passes and refuses provenance asked of an architecture's digest or under another tag |
| 51869399461 | 2026-12-26 | v1.1.0 | dispatched on the tag and approved at the `ghcr` environment; published polaris-app `sha256:c8862ebae11ee2a05def7547e69a49d2ad86c40654524862572939955a3680f8`, polaris-caddy `sha256:72dc39163e8b3ede2119c6f883669706ee823e6a16a17502dd1d89d7cf05da9b`, polaris-pgbouncer `sha256:6efa97ffeb5bcc785d0aef38296e3744476296a123bda176c7d98c4936e6dba6`, polaris-postgres `sha256:8069d9c8291e36544d6b5f3cbfa9dafd59c269abf470c2af666fa517f6389296`, polaris-etcd `sha256:64f6178e09db3016cb60d3b426c8944e029065d107d56b28cf4514d6e7c20756` and the chart 1.1.0 `sha256:1d0c4898c350e40c995c522805793c1c663cb5032aa58b055781b93560c01570`; the run's verify job passed with both controls refused for each image and the chart's control refused. Read again from outside the run, with no registry login: each digest under the tag is the one above, and each image's index names amd64 and arm64 |
| 51937518064 | 2026-12-26 | v1.1.1 | dispatched on the tag and approved at the `ghcr` environment; published polaris-app `sha256:728c0c720365991db4684e0fb958c4756d6381b20fa1f6f5ce4a767b7f3df5eb`, polaris-caddy `sha256:81ca77345850d1113580d58e054cdb5b53891df6fc58a95634bbb66af0caf1fd`, polaris-pgbouncer `sha256:2afd887ba60db9ff1f7cb26e2a0053a14c2d1cbb5fce3194d7d83336f50979ef`, polaris-postgres `sha256:16f58de47d7932cedf1c0e58e8b5316534f274ae4d363eebdbfd9f269d885e1b`, polaris-etcd `sha256:22481816dfa83fb91968941e85d4072e16fc82c7104fbe08302b16540b9dad16` and the chart 1.1.1 `sha256:0a27599eb0d479e784337d3599c972de65013d73d1cb0c56c4093b1d54540802`; the run's verify job passed with both controls refused for each image and the chart's control refused. Read again from outside the run, with no registry login: each digest under the tag is the one above, and each image's index names amd64 and arm64 |

The commit that adds a publish to this record also brings SECURITY.md's images paragraph and
VERIFY-RELEASE.md's status line to that release.

---

## The polaris-oid4vp image

[`packages/polaris-oid4vp/image`](../packages/polaris-oid4vp/image/README.md) installs the released
`polaris-oid4vp` wheel from PyPI, by hash; nothing in the image is built from this repository. Its
tag is `v` and the version its `requirements.in` pins, read by the workflow and never typed. A new
package release reaches the image by a pull request that moves that pin and recompiles
`requirements.txt`. A rebuild of the same package release (a new base digest, a dependency, a
system package) is dispatched with `-f revision=2`, then `3`, and published as `v<version>-2`,
`v<version>-3`.

Actions → **Release the polaris-oid4vp image** → Run workflow, from `main`
([`release-oid4vp-image.yml`](../.github/workflows/release-oid4vp-image.yml)); from a terminal,
`gh workflow run release-oid4vp-image.yml --ref main -f confirm=PUBLISH`.

- **Dry run** (the default, `confirm` empty), from any branch: the image builds on amd64 and
  arm64, the package suite's wallet presents to each build
  ([`scripts/polaris-oid4vp-image-drill.py`](../scripts/polaris-oid4vp-image-drill.py)) and each
  is scanned for fixable CRITICAL CVEs. Nothing is pushed, signed or attested. It also reads the
  image's tag, read-only, and reports what a publish would meet there.
- **Real publish**: from `main`, with `PUBLISH` typed into `confirm`. The run waits at the `ghcr`
  environment for the maintainer's approval before anything builds. Then each architecture's
  build passes the same drill and scan and is pushed to `ghcr.io/egorkhaklin/polaris-oid4vp` by
  digest, the two are joined into one index, the index is signed keyless with cosign and given
  SLSA build provenance, and each architecture's image an SPDX SBOM that meets the NTIA minimum
  elements, all at the registry.

One-time setup: in the `ghcr` environment's deployment rules, allow the branch `main` beside the
`v*` tags. The server images still publish only from a version tag: their workflow refuses any
other ref before the approval is asked. A published tag never moves here either: the same tag
guard runs before the index is joined, and a publish that fails part way is finished with
**Re-run failed jobs** in that same run. Verifying the image:
[its README](../packages/polaris-oid4vp/image/README.md).

---

## After publishing

A version run against an outside implementation gets a dated row in
[what Polaris works with](../lab/EXTERNAL-NOUNS.md).
