# polaris-sdk-ts (TypeScript SDK)

[![npm](https://img.shields.io/npm/v/polaris-sdk-ts/next?label=npm&color=cb3837&labelColor=0a1421&style=flat-square)](https://www.npmjs.com/package/polaris-sdk-ts)
[![Project site: polaris-id.org](https://img.shields.io/badge/site-polaris--id.org-c9a352?labelColor=0a1421&style=flat-square)](https://polaris-id.org/)
[![CI](https://img.shields.io/github/actions/workflow/status/EgorKhaklin/polaris-id/ci.yml?branch=main&label=CI&labelColor=0a1421&style=flat-square)](https://github.com/EgorKhaklin/polaris-id/actions/workflows/ci.yml)
[![GitHub stars](https://img.shields.io/github/stars/EgorKhaklin/polaris-id?label=stars&labelColor=0a1421&style=flat-square)](https://github.com/EgorKhaklin/polaris-id)
[![Discord](https://img.shields.io/badge/Discord-join_the_server-5865F2?logo=discord&logoColor=white&labelColor=0a1421&style=flat-square)](https://discord.gg/ragewuCKj)

The TypeScript counterpart of the Python reference SDK: a server-side library for a
relying party to verify Polaris identity credentials. It answers one narrow question
about a credential a holder presented -- is it authentic, and is it authoritative
right now? -- and never returns a person's data.

- **Authenticity** (offline, cacheable): the ML-DSA-65 signature over
  `SHA3-256(token_value)`, verified with [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum)
  (which agrees with liboqs and OpenSSL on the published `vectors/`), optionally
  against trusted issuer anchor keys.
- **Authorization** (online, fresh): the issuer's `POST /api/v1/verify`,
  authenticating as a registered organization with OAuth2 client-credentials.

`accept` requires both; without a reachable issuer the verdict is `provisional`.
Runtime-agnostic: only `@noble/post-quantum` plus the platform's `fetch`/`btoa`
(Node >= 22.6, Deno, Bun, browsers and workers).

```ts
import { PolarisVerifier } from "polaris-sdk-ts";

const v = new PolarisVerifier({
  issuerUrl: "https://issuer.example",
  clientId: "rp_...", clientSecret: "...",          // from `polaris rp-register`
  anchors: ["<issuer public key hex>"],             // optional trust anchors
});
const verdict = await v.verifyPresentation(presentation);   // a wallet presentation, or a bare pack
console.log(verdict.decision);                              // "accept" | "reject" | "provisional"
console.log(verdict.tokenValue);                            // the credential the decision is about
```

Read which credential was decided from `verdict.tokenValue`, not from the object that came in; it
is `null` when no authentic credential was found.

`verifyAuthenticity(pack, anchors?)` exposes the offline check directly.

`issuerUrl` must be `https`: the status check sends the client secret and a bearer token.
`allowInsecureHttp: true` admits `http` for a local test issuer. No redirect is followed, so
neither secret reaches another host; configure the issuer's final URL.

A first run needs no issuer and no credential of your own: the repository publishes test
vectors. In an empty directory:

```bash
npm install polaris-sdk-ts@next
base=https://raw.githubusercontent.com/EgorKhaklin/polaris-id/main/vectors
curl -sO $base/ml-dsa-65-valid.json && curl -sO $base/ml-dsa-65-tampered-signature.json
cat > first-run.mjs <<'JS'
import { readFileSync } from "node:fs";
import { verifyAuthenticity } from "polaris-sdk-ts";
for (const f of ["ml-dsa-65-valid.json", "ml-dsa-65-tampered-signature.json"]) {
  console.log(f, (await verifyAuthenticity(JSON.parse(readFileSync(f, "utf8")))).authentic);
}
JS
node first-run.mjs
```

The first prints `true`, the second `false`. Walked on 2026-09-23 in an empty directory against
the package on npm, with Node 24.

## What it verifies

Everything below is offline and self-contained. Signatures are accepted under two FIPS 204
parameter sets, ML-DSA-65 (the default) and ML-DSA-87; ML-DSA-44 and any other value are
refused (wire spec section 6).

Both SDKs, and the detached verifier, read the values they compare one way (wire spec section 1):
a key or a digest is a hex string in any case; an agency or context id is a string or an integer
of at most 2^53 - 1; a grant id, a nonce, an action or a token value is a string or such an
integer, read as text. Anything else matches nothing, so the same bytes get one answer in every
language.

- `verifyAuthenticity(pack, anchors?)`: the authenticity pack.
- `verifyStatusAssertion(assertion, now?)`: the short-lived signed status assertion.
- `verifyPresentation(presentation, ...)`: a wallet presentation, or a bare pack.
- `verifySignedArtifact(obj, now?)`: every other signed artifact of the wire spec: the epoch
  checkpoint, revocation feed, federation manifest, status bundle, transparency STH,
  timestamp, registry, exchange request, exchange receipt, mint statement, signed document
  and trust list (authenticity, and the artifact's commitment or self-consistency). Its
  `fresh` comes only from fields the artifact signs: the validity window it signs, or, for the
  holder proof, its signed `issued_at` within the format's replay window; for any other format
  it is `null`.
- `verifyIdToken(tok, audience?, nonce?, now?, anchors?)`: the ID token (authenticity,
  audience, nonce, and freshness from its signed `iat` and `exp`). Whether the issuing agency
  is one you trust is `issuerTrusted`, answered only against the agency keys you pass in
  `anchors`; without them it is `null`.
- `verifyCrossAuthority(...)`: the federation trust decision (accept / reject) under the relying party's trust anchors; with none, no manifest is trusted. By default it accepts a trust edge the attesting agency did not sign, as version 1 manifests carry; a relying party should pass `requireSignedAttestation` as `true` to require that agency's signature.
  Pass the `trustList` you hold: it is read for the issuer's key and for the key of the authority
  that vouches for the issuer (below).
- `keyStatusAt(trustList, publicKeyHex, instant?)`: what a trust list says of a key at an instant:
  `active`, `retired`, `compromised`, `unknown` for a status word outside the vocabulary, or `null`
  for a key it does not carry then. An instant the list states and that cannot be read
  counts against the key. Verify the list first.
- `verifyExchangeRequest(...)`, `verifyExchangeReceipt(...)`, `verifyExchangeMint(...)`: an
  exchange artifact in use: whether it is by the party expected, whether the requester was
  attested in its context at a stated instant (and by whom, for a receipt), and whether the
  bodies held match the commitments.

A credential of another authority, decided with the trust list
(`GET /api/v1/trust-list/<agency_id>`) of an authority you trust. Where you trust more than one
authority, take the list from one other than the authority that vouches; with several lists, decide
with each and accept only when every decision accepts.

```ts
import { verifyCrossAuthority } from "polaris-sdk-ts";

const verdict = verifyCrossAuthority(credential, contextId, manifests, anchors, revocationFeed,
  null /* now: the current time */, true /* requireSignedAttestation */, trustList);
console.log(verdict.decision, verdict.keyStatus, verdict.voucherKeyStatus);
```

A credential whose issuer key the list says is compromised is refused. A compromised key vouches for
nobody, whether it signed the manifest or the attestation in it, and another authority you trust may
vouch in its place. A list that is not authentic, in date and signed by one of your anchors, or that
has an entry whose key cannot be read, refuses too. The two fields say what the list knew of the
issuer's key and of the voucher's, on an accept as well; a key it does not carry reads `unlisted` and
is not refused. With no list both are `null`.

The SDK passes every case of the conformance suite (343 cases, measured against the repository on 2026-12-23) and every case of the frozen
version-1 set under `scripts/polaris-compat-suite.py --typescript-only`, which runs on every CI push.

## Running and building

The source is erasable TypeScript: Node >= 22.6 runs it directly (type stripping),
so `npm test` and the conformance CLI need no build step. `npx tsc --noEmit`
type-checks it, and `tsc` emits JavaScript + `.d.ts` for publishing.

```bash
npm ci
npm test                      # node --test
npx tsc --noEmit              # type-check
```

## Conformance

`node src/conformance.ts` implements the language-agnostic verifier CLI the Polaris
[conformance suite](https://github.com/EgorKhaklin/polaris-id/blob/main/conformance/SPEC.md) drives; passing it is the integration
contract. Both this SDK and the Python reference SDK pass the same cases with the
same runner:

```bash
python3 ../../conformance/run_conformance.py --verifier "node src/conformance.ts"
```

## Installing

```bash
npm install polaris-sdk-ts@next
```

This is release candidate 1.0.0-rc.11. Candidates are published under the `next` dist-tag; an install
without the tag resolves npm's `latest`, 0.1.0, until 1.0.0.

It needs Node >= 20.19.0: the post-quantum crypto dependencies (`@noble/post-quantum` and the
`@noble` ciphers, curves and hashes it rests on) require it, so the package does not load on
Node 18. Deno, Bun, browsers and workers are unaffected.

From a clone, if you are working on the SDK itself (`npm install github:...` does not work, because
the repository root is not a package):

```bash
cd sdk/typescript && npm ci
cd /your/project && npm install /path/to/polaris-id/sdk/typescript   # `prepare` builds dist/
```
