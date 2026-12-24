// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { sha3_256 } from "@noble/hashes/sha3.js";
import { verifyAuthenticity, PolarisVerifier, pairwiseHandle, handlesLink,
         nullifiersLink, grantCovers, grantInContext, grantWithinLimits, revocationEndsGrant, agentProofProves, grantPrincipalBound,
         verifyExchangeRequest, verifyExchangeReceipt, verifyExchangeMint,
         verifyInclusion, verifyStatusAssertion, verifyIdToken, verifyHolder, verifyTimestampAnchor,
         verifySignedArtifact, verifyCosignature,
         verifyAttestation, verifyCrossAuthority, keyStatusAt,
         __canonicalJsonForTest, __isoToEpochForTest, __hexInForTest, expiresIn, tokenValueSerialProblem } from "../src/index.ts";
import { decide } from "../src/conformance.ts";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const vec = (n: string) => JSON.parse(readFileSync(join(ROOT, "vectors", n), "utf8"));

test("genuine signature is authentic", () => {
  assert.equal(verifyAuthenticity(vec("ml-dsa-65-valid.json")).authentic, true);
});

test("tampered and wrong-key are not authentic", () => {
  for (const n of ["ml-dsa-65-tampered-signature.json", "ml-dsa-65-tampered-token.json", "ml-dsa-65-wrong-key.json"]) {
    assert.equal(verifyAuthenticity(vec(n)).authentic, false, n);
  }
});

test("placeholder is not authenticatable offline", () => {
  assert.equal(verifyAuthenticity(vec("placeholder.json")).authentic, false);
});

test("anchor trust", () => {
  const valid = vec("ml-dsa-65-valid.json");
  assert.equal(verifyAuthenticity(valid).issuerTrusted, null);
  assert.equal(verifyAuthenticity(valid, [valid.public_key_hex]).issuerTrusted, true);
  assert.equal(verifyAuthenticity(valid, ["00"]).issuerTrusted, false);
});

test("a presentation that names a credential and supplies none is not read as a bare pack", async () => {
  // 2026-10-01: `{credential: null, ...pack}` was decided as the pack itself (provisional) here
  // and rejected by the Python SDK. A `credential` key that is present decides; a bare pack,
  // with no such key, is still the credential itself.
  const v = new PolarisVerifier();
  const { format, ...pack } = vec("ml-dsa-65-valid.json"); // a pack's format is not a presentation's
  assert.equal((await v.verifyPresentation(pack)).decision, "provisional");
  for (const credential of [null, "", 0, false]) {
    assert.equal((await v.verifyPresentation({ ...pack, credential })).decision, "reject", String(credential));
  }
});

// 2026-10-01: the two reference SDKs answered differently on these inputs, and no published case
// constrained the answer. Each test pins the answer both now give.
test("only the JSON boolean true is currently authoritative", async () => {
  const pres = { credential: vec("ml-dsa-65-valid.json") };
  for (const [answer, decision] of [[true, "accept"], [{}, "reject"], ["true", "reject"], [1, "reject"]] as const) {
    const v = new PolarisVerifier({ issuerUrl: "https://x" });
    (v as any).onlineStatus = async () => ({ currently_authoritative: answer, status: "ACTIVE" });
    assert.equal((await v.verifyPresentation(pres)).decision, decision, JSON.stringify(answer));
  }
});

test("every limit value that is present is a finite number, read alone", () => {
  assert.equal(grantWithinLimits({ limits: { max_amount: "100" } }, 0)[0], false);
  assert.equal(grantWithinLimits({ limits: {} }, 0, Number.NaN)[0], false);
  assert.equal(grantWithinLimits({ limits: { max_amount: 100 } }, 0)[0], true, "control");
});

test("an agent proof's nonce, action and grant id are read as text, and must be named", () => {
  const grant = { grant_id: "g-1", agent_public_key_hex: "ab",
                  issued_at: "2026-05-01T00:00:00Z", expires_at: "2026-05-01T06:00:00Z" };
  const proof = { format: "polaris-agent-proof/1", grant_id: "g-1", public_key_hex: "ab", service_nonce: 0, action: "read",
                  issued_at: "2026-05-01T00:00:00Z" };
  assert.equal(agentProofProves(proof, grant, "read", 0), true, "nonce 0 is a nonce");
  assert.equal(agentProofProves(proof, grant, "read", "0"), true, "and its text is 0");
  assert.equal(agentProofProves({ ...proof, service_nonce: 1.5 }, grant, "read", "1.5"), false, "a fraction is not text");
  assert.equal(agentProofProves({ ...proof, grant_id: undefined }, { ...grant, grant_id: undefined }, "read", 0), false,
               "a proof that names no grant binds none");
});

test("a pairwise handle needs text that has a UTF-8 encoding", () => {
  for (const [name, scope] of [["\ud800", "s"], ["a\udfffb", "s"], ["ab", "\ud800"], ["ab", "s\udc00"]]) {
    assert.equal(pairwiseHandle(name, scope), null, JSON.stringify([name, scope]));
  }
  // The control: a surrogate pair and U+FFFD itself are text, hashed as they stand.
  assert.equal(pairwiseHandle("\u{1f600}", "\ufffd"), Buffer.from(
    sha3_256(Buffer.from("polaris-pairwise/1|\u{1f600}|\ufffd", "utf8"))).toString("hex"));
});

test("a pairwise handle trims ASCII whitespace only", () => {
  const key = "ab".repeat(32);
  assert.equal(pairwiseHandle(key, " scope\t"), pairwiseHandle(key, "scope"));
  assert.notEqual(pairwiseHandle(key, "scope\ufeff"), pairwiseHandle(key, "scope"), "a byte-order mark stays");
  assert.notEqual(pairwiseHandle(key, "\u001cscope"), pairwiseHandle(key, "scope"), "so does a file separator");
});

test("a use count is a finite number whether or not the grant limits uses", () => {
  for (const uses of [Number.NaN, "3", true]) {
    assert.equal(grantWithinLimits({ limits: {} }, uses as any)[0], false, String(uses));
  }
  assert.equal(grantWithinLimits({ limits: {} }, 1.5)[0], true, "no use limit, so no whole-number rule");
  assert.equal(grantWithinLimits({ limits: {} }, 0)[0], true, "control");
});

test("a value with no wire text matches nothing, and nor does an integer beyond 2**53", () => {
  const grant = { grant_id: "g-1", agent_public_key_hex: "ab",
                  issued_at: "2026-05-01T00:00:00Z", expires_at: "2026-05-01T06:00:00Z" };
  const proof = { format: "polaris-agent-proof/1", grant_id: "g-1", public_key_hex: "ab", action: "read",
                  issued_at: "2026-05-01T00:00:00Z" };
  for (const nonce of [1.5, true, [1], {}]) {
    assert.equal(agentProofProves(proof, grant, "read", nonce), false, JSON.stringify(nonce));
  }
  const big = 2 ** 53 + 2;
  assert.equal(agentProofProves({ ...proof, grant_id: big }, { ...grant, grant_id: String(big) }, "read"), false);
  const top = Number.MAX_SAFE_INTEGER;
  assert.equal(agentProofProves({ ...proof, grant_id: top }, { ...grant, grant_id: String(top) }, "read"), true,
               "the largest integer both hold is one");
});

test("a value with no hex text is in no collection, even one holding null", () => {
  for (const x of [null, undefined, "", ["ab"], 0]) {
    assert.equal(__hexInForTest(x, [null, "ab", ""]), false, JSON.stringify(x));
    assert.equal(__hexInForTest(x, new Set<string | null>([null, "ab"])), false, JSON.stringify(x));
  }
  assert.equal(__hexInForTest("AB", ["ab"]), true, "case is not a key");
});

test("a key is hex text: a key held in a list is not the key", () => {
  const grant = { grant_id: "g-1", agent_public_key_hex: "ab",
                  issued_at: "2026-05-01T00:00:00Z", expires_at: "2026-05-01T06:00:00Z" };
  const proof = { format: "polaris-agent-proof/1", grant_id: "g-1", public_key_hex: "ab", action: "read",
                  issued_at: "2026-05-01T00:00:00Z" };
  assert.equal(agentProofProves(proof, { ...grant, agent_public_key_hex: ["ab"] }, "read"), false);
  assert.equal(agentProofProves(proof, { ...grant, agent_public_key_hex: "AB" }, "read"), true, "case is not a key");
  const rev = { format: "polaris-grant-revocation/1", grant_id: "g-1" };
  assert.equal(revocationEndsGrant({ ...rev, public_key_hex: ["cd"] }, { grant_id: "g-1", public_key_hex: "cd" }), false);
  assert.equal(revocationEndsGrant({ ...rev }, { grant_id: "g-1" }), false, "two missing keys are not one holder");
});

test("anchors that are not text are skipped, not thrown on", () => {
  const cred = vec("ml-dsa-65-valid.json");
  const v = verifyAuthenticity(cred, [null as any, 7 as any, cred.public_key_hex.toUpperCase()]);
  assert.equal(v.authentic, true);
  assert.equal(v.issuerTrusted, true);
  assert.equal(verifyAuthenticity(cred, [null as any]).issuerTrusted, false);
});

test("a revocation names its grant as text", () => {
  const rev = { format: "polaris-grant-revocation/1", public_key_hex: "cd" };
  const grant = { public_key_hex: "cd" };
  assert.equal(revocationEndsGrant({ ...rev, grant_id: 7 }, { ...grant, grant_id: "7" }), true);
  for (const [rid, gid] of [[0, undefined], [true, "true"], [null, null], [2 ** 53 + 2, String(2 ** 53 + 2)]] as const) {
    assert.equal(revocationEndsGrant({ ...rev, grant_id: rid }, { ...grant, grant_id: gid }), false, String(rid));
  }
});

test("trimming is linear in a run of whitespace inside the input", () => {
  // A holder key arrives in a presentation. The first trim was a regular expression that took
  // about 75 seconds on 400,000 tabs between two letters; a scan takes milliseconds.
  const hostile = "a" + "\t".repeat(400000) + "b";
  const start = performance.now();
  assert.equal(pairwiseHandle(hostile, "scope") === null, false);
  assert.equal(handlesLink(hostile, hostile), true);
  assert.ok(performance.now() - start < 3000, "took " + Math.round(performance.now() - start) + " ms");
});

test("verifyAuthenticity answers input that is not an object", () => {
  for (const pack of [null, "x", 1, []]) {
    assert.equal(verifyAuthenticity(pack as any).authentic, false, JSON.stringify(pack));
  }
});

test("offline presentation is provisional", async () => {
  const v = new PolarisVerifier();
  const out = await v.verifyPresentation({ credential: vec("ml-dsa-65-valid.json") });
  assert.equal(out.decision, "provisional");
});

test("active presentation is accepted; revoked is rejected but authentic", async () => {
  const mk = (authoritative: boolean) => {
    const v = new PolarisVerifier({ issuerUrl: "https://x" });
    (v as any).onlineStatus = async () => ({ currently_authoritative: authoritative, status: authoritative ? "ACTIVE" : "REVOKED" });
    return v;
  };
  const pres = { credential: vec("ml-dsa-65-valid.json") };
  assert.equal((await mk(true).verifyPresentation(pres)).decision, "accept");
  const rej = await mk(false).verifyPresentation(pres);
  assert.equal(rej.decision, "reject");
  assert.equal(rej.authentic, true);
});

test("untrusted issuer is rejected without a status call", async () => {
  const v = new PolarisVerifier({ issuerUrl: "https://x", anchors: ["00"] });
  (v as any).onlineStatus = async () => { throw new Error("must not be called"); };
  assert.equal((await v.verifyPresentation({ credential: vec("ml-dsa-65-valid.json") })).decision, "reject");
});

// --- P9.3 / P9.4: the two per-verifier handles -------------------------------

test("a pairwise handle differs at every verifier", () => {
  const key = "ab".repeat(32);
  const clinic = pairwiseHandle(key, "rp_clinic_0000000000000001");
  const library = pairwiseHandle(key, "rp_library_000000000000001");
  assert.notEqual(clinic, library, "two verifiers must not receive the same handle");
  assert.equal(handlesLink(clinic, library), false,
    "comparing handles across scopes must not report a match");
});

test("a pairwise handle is stable at one verifier, so the account works", () => {
  const key = "ab".repeat(32);
  assert.equal(pairwiseHandle(key, "rp_clinic"), pairwiseHandle(key, "rp_clinic"));
  assert.equal(handlesLink(pairwiseHandle(key.toUpperCase(), "rp_clinic"),
                           pairwiseHandle(key, "rp_clinic")), true,
    "hex case must not split one holder into two accounts");
});

test("a pairwise handle refuses unusable input rather than hashing nothing", () => {
  // The hash of an empty string is a perfectly good hex value, and keying records on
  // it would collide every holder into one record.
  assert.equal(pairwiseHandle("", "rp_x"), null);
  assert.equal(pairwiseHandle("ab".repeat(32), "  "), null);
  assert.equal(pairwiseHandle(null, "rp_x"), null);
  assert.equal(pairwiseHandle("ab".repeat(32), undefined), null);
});

test("the Python SDK and this one derive the same handle", () => {
  // Pinned to the value the Python SDK and the detached verifier produce, so a drift in
  // any of the three is a failing test here rather than an integrator's mystery later.
  assert.equal(pairwiseHandle("ab".repeat(32), "rp_clinic_0000000000000001"),
    "2115deb30abcf45aa7e05244051abb1cc81d21ad8197d70b34327d4c56572de7");
});

test("nullifiers link only on exact hex", () => {
  assert.equal(nullifiersLink("AB".repeat(32), "ab".repeat(32)), true);
  assert.equal(nullifiersLink("ab".repeat(32), "ab".repeat(31) + "ff"), false);
  assert.equal(nullifiersLink(null, 1), false);
});

// --- P9.8: the delegated agent grant ------------------------------------------

const GRANT = {
  format: "polaris-agent-grant/1", grant_id: "g1",
  actions: ["read:status"], limits: { max_uses: 2 }, public_key_hex: "ab".repeat(32),
};

test("a grant covers only the actions it names", () => {
  assert.equal(grantCovers(GRANT, "read:status"), true);
  assert.equal(grantCovers(GRANT, "transfer:funds"), false);
});

test("a grant naming no actions grants nothing, not everything", () => {
  // The dangerous reading: an empty list as "unrestricted". Everything would work, and the
  // grant would silently be the credential hand-over it exists to replace.
  assert.equal(grantCovers({ ...GRANT, actions: [] }, "read:status"), false);
  assert.equal(grantCovers({ ...GRANT, actions: undefined }, "read:status"), false);
  assert.equal(grantCovers(null, "read:status"), false);
});

test("a grant is usable only in the context its holder signed", () => {
  const scoped = { ...GRANT, context_id: 1 };
  assert.equal(grantInContext(scoped, 1), true);
  for (const ctx of [2, "1", true, 1.5, null]) assert.equal(grantInContext(scoped, ctx), false, String(ctx));
  for (const g of [null, [], "1", GRANT]) assert.equal(grantInContext(g, 1), false, JSON.stringify(g));
});

test("limits are enforced, and unknown limits are refused rather than ignored", () => {
  assert.equal(grantWithinLimits(GRANT, 0)[0], true);
  assert.equal(grantWithinLimits(GRANT, 2)[0], false);
  const [ok, note] = grantWithinLimits({ limits: { max_transfers: 3 } });
  assert.equal(ok, false);
  assert.match(String(note), /does not understand/);
});

// 2026-09-30: `limits` as a string or a number read as no limits here, and the Python verifiers
// read a list that way too, so one signed grant got two answers. Present and not a plain object
// is refused; absent still means unlimited.
test("limits that are not an object are refused, and absent limits still mean unlimited", () => {
  for (const limits of [[{ max_uses: 1 }], [], "max_uses=1", 1, 0, true]) {
    const [ok, note] = grantWithinLimits({ limits }, 5, 1e9);
    assert.equal(ok, false, JSON.stringify(limits));
    assert.match(String(note), /not an object/);
  }
  for (const grant of [null, [], "grant", 3]) assert.equal(grantWithinLimits(grant, 0)[0], false);
  for (const grant of [{}, { limits: null }, { limits: {} }]) {
    assert.deepEqual(grantWithinLimits(grant, 1e6, 1e9), [true, null], JSON.stringify(grant));
  }
});

test("only the holder who signed a grant can revoke it", () => {
  const rev = { format: "polaris-grant-revocation/1", grant_id: "g1", public_key_hex: "AB".repeat(32) };
  assert.equal(revocationEndsGrant(rev, GRANT), true, "hex case must not defeat a revocation");
  assert.equal(revocationEndsGrant({ ...rev, public_key_hex: "cd".repeat(32) }, GRANT), false,
    "a stranger's key must not end someone else's grant");
  assert.equal(revocationEndsGrant({ ...rev, grant_id: "other" }, GRANT), false,
    "a revocation naming another grant must not end this one");
  assert.equal(revocationEndsGrant({ ...rev, format: "polaris-status-assertion/1" }, GRANT), false);
});

test("a grant speaks for a principal only under an active binding", () => {
  const conf = (n: string) => JSON.parse(readFileSync(join(ROOT, "conformance", "vectors", n), "utf8"));
  const cred = conf("grant-principal-credential.json");
  const grant = conf("grant-principal-grant.json");
  const active = conf("grant-principal-binding-active.json");
  const now = "2026-05-01T00:00:30Z";
  assert.equal(grantPrincipalBound(grant, active, cred, now), true);
  assert.equal(grantPrincipalBound(grant, conf("grant-principal-binding-revoked.json"), cred, now), false,
    "a binding the issuer revoked (the lost-device case) speaks for nobody");
  assert.equal(grantPrincipalBound(conf("grant-principal-grant-stranger.json"), active, cred, now), false,
    "a grant signed by a key no issuer bound");
  assert.equal(grantPrincipalBound(grant, active, { ...cred, token_value: "OTHER" }, now), false,
    "a binding for another credential");
  assert.equal(grantPrincipalBound(grant, { ...active, holder_public_key_hex: "aa".repeat(32) }, cred, now), false,
    "a binding edited after signing");
  assert.equal(grantPrincipalBound(grant, conf("grant-principal-binding-wrong-type.json"), cred, now), false,
    "a genuine issuer-signed object of another type, carrying a binding's fields, is not a binding");
  assert.equal(grantPrincipalBound(grant, "binding", cred, now), false);
});

// The exchange in use (1.0.0-rc.64): the same questions the detached verifier answers.
test("the conformance adapter gives a grant's handle only for a bound key", () => {
  // conformance/SPEC.md: the handle is "of the bound holder key", so it is null when
  // `principal_bound` is false.
  const conf = (n: string) => JSON.parse(readFileSync(join(ROOT, "conformance", "vectors", n), "utf8"));
  const own = conf("grant-principal-binding-active.json");
  const other = conf("trust-root-binding-windowed.json");
  const base = { artifact: "agent-grant-use", grant: conf("grant-principal-grant.json"),
    credential: conf("grant-principal-credential.json"), binding: own,
    verifier_scope: "https://rp.example", now: "2026-05-01T00:00:30Z" };
  const said = (change: object) => {
    const v: any = decide({ ...base, ...change });
    return [v.principal_bound, v.pairwise_handle, v.correlation];
  };
  assert.deepEqual(said({}), [true, pairwiseHandle(own.holder_public_key_hex, "https://rp.example"), "exposed"]);
  for (const [label, change] of [
    ["another holder's genuine binding", { binding: other }],
    ["a grant by a key no issuer bound", { grant: conf("grant-principal-grant-stranger.json") }],
    ["a binding its issuer did not sign", { binding: { ...own, signature_hex: other.signature_hex } }],
    ["an object with a format and a key, unsigned",
      { binding: { format: own.format, holder_public_key_hex: own.holder_public_key_hex } }],
    ["not an object", { binding: "binding" }],
  ] as [string, object][]) {
    assert.deepEqual(said(change), [false, null, "exposed"], label);
  }
  assert.equal(said({ verifier_scope: null })[1], null);
  assert.deepEqual(said({ verifier_scope: "\ud800" }), [true, null, "exposed"]);

  // Every one-field change of what the grant's holder sends, and of the scope, gets a verdict.
  const odd = [null, true, 0, 7, 1.5, "", "  ", "ab", [], [1], {}, { a: 1 }, "\ud800"];
  const changes: object[] = [];
  for (const value of odd) {
    for (const part of ["grant", "binding", "credential", "verifier_scope"]) changes.push({ [part]: value });
    for (const part of ["grant", "binding", "credential"] as const) {
      for (const field of Object.keys(base[part])) changes.push({ [part]: { ...base[part], [field]: value } });
    }
  }
  assert.ok(changes.length > 400);
  for (const change of changes) {
    assert.doesNotThrow(() => said(change), JSON.stringify(change).slice(0, 120));
  }
});

const xch = (n: string) => JSON.parse(readFileSync(join(ROOT, "conformance", "vectors", `exchange-use-${n}.json`), "utf8"));
const XNOW = "2026-05-01T00:00:30Z";

test("an exchange request answers who, whether authorized and what body", () => {
  const env = xch("request"); const man = xch("manifest");
  const me = env.requester.public_key_hex;
  const body = { ask: "balance", account: "notional-7" };
  const v = verifyExchangeRequest(env, me.toUpperCase(), [man], body, XNOW);
  assert.deepEqual([v.authentic, v.requesterMatches, v.requesterAuthorized, v.bodyBound], [true, true, true, true]);
  assert.equal(verifyExchangeRequest(env).requesterAuthorized, null, "no manifests is no answer");
  assert.equal(verifyExchangeRequest(env, "aa".repeat(32), null, null, XNOW).requesterMatches, false);
  assert.equal(verifyExchangeRequest(env, 7 as any, null, null, XNOW).requesterMatches, false);
  const closed = { ...man, attestations: man.attestations.map((a: any) => ({ ...a, valid_until: "whenever" })) };
  const refusals: [string, any, any, string][] = [
    ["a context the requester is not attested in", xch("request-context-3"), [man], XNOW],
    ["an attestation added after the authority signed", xch("request-context-3"), [xch("manifest-forged")], XNOW],
    ["an attestation whose own window closed", xch("request-context-2"), [man], XNOW],
    ["a manifest that expired before the instant decided", env, [man], "2026-05-03T00:00:00Z"],
    ["a manifest decided before it was issued", env, [man], "2026-04-01T00:00:00Z"],
    ["an attestation window nobody can read", env, [closed], XNOW],
    ["manifests that are not a list", env, man, XNOW],
    ["a manifest that is not an object", env, ["manifest"], XNOW]];
  for (const [label, e, mans, at] of refusals) {
    assert.equal(verifyExchangeRequest(e, null, mans, null, at).requesterAuthorized, false, label);
  }
  assert.equal(verifyExchangeRequest(env, null, null, { ...body, account: "x" }).bodyBound, false);
  for (const [label, bad] of [["a stranger's signature in the requester's name", xch("request-stranger")],
                              ["edited after signing", xch("request-tampered")],
                              ["another format", { ...env, format: "polaris-exchange-receipt/1" }],
                              ["not an object", "envelope"]] as [string, any][]) {
    const b = verifyExchangeRequest(bad, me, [man], body, XNOW);
    assert.deepEqual([b.authentic, b.requesterMatches, b.requesterAuthorized, b.bodyBound],
      [false, null, null, null], label + " answers nothing");
  }
});

test("an exchange receipt answers who, whether authorized, by whom and what bodies", () => {
  const rc = xch("receipt"); const man = xch("manifest");
  const req = '{"account":"notional-7","ask":"balance"}';
  const resp = '{"balance":"notional"}';
  const v = verifyExchangeReceipt(rc, XNOW, [man], rc.public_key_hex, req, new TextEncoder().encode(resp));
  assert.deepEqual([v.authentic, v.responderMatches, v.requesterAuthorized, v.via, v.requestBound, v.responseBound, v.responder],
    [true, true, true, man.authority, true, true, rc.responder]);
  assert.equal(verifyExchangeReceipt(rc, null, null, "aa".repeat(32)).responderMatches, false);
  assert.equal(verifyExchangeReceipt(rc, null, null, null, " " + req).requestBound, false,
    "the body is hashed as given, never re-serialized");
  assert.equal(verifyExchangeReceipt(rc, null, null, null, null, "{}").responseBound, false);
  const refusals: [string, any, any][] = [
    ["a receipt that states no context, beside an attestation in context 1", xch("receipt-no-context"), [man]],
    ["a context the requester is not attested in", xch("receipt-context-3"), [man]],
    ["a manifest that is not genuine", rc, [xch("manifest-forged")]],
    ["a genuine manifest that names no authority, so `via` could name nobody", rc, [xch("manifest-nameless")]]];
  for (const [label, r, mans] of refusals) {
    const b = verifyExchangeReceipt(r, XNOW, mans);
    assert.deepEqual([b.requesterAuthorized, b.via], [false, null], label);
  }
  for (const [label, bad] of [["edited after signing", xch("receipt-tampered")],
                              ["another format", { ...rc, format: "polaris-exchange-request/1" }],
                              ["not an object", ["receipt"]]] as [string, any][]) {
    const b = verifyExchangeReceipt(bad, XNOW, [man], rc.public_key_hex, req, resp);
    assert.deepEqual([b.authentic, b.responderMatches, b.requesterAuthorized, b.via, b.requestBound, b.responseBound, b.responder],
      [false, null, null, null, null, null, null], label + " answers nothing and names no responder");
  }
});

test("an exchange mint answers whose it is", () => {
  const m = xch("mint");
  assert.equal(verifyExchangeMint(m, m.public_key_hex.toUpperCase()).responderMatches, true);
  assert.equal(verifyExchangeMint(m).responderMatches, null);
  assert.equal(verifyExchangeMint(m, "aa".repeat(32)).responderMatches, false);
  for (const bad of [xch("mint-tampered"), { ...m, format: "polaris-exchange-receipt/1" }, "mint"]) {
    const b = verifyExchangeMint(bad, m.public_key_hex);
    assert.deepEqual([b.authentic, b.responderMatches], [false, null]);
  }
});

test("an agent proof must bind this grant, this action and this nonce", () => {
  const grant = { grant_id: "g1", agent_public_key_hex: "AA".repeat(32), agent_algorithm: "ML-DSA-65",
                  issued_at: "2026-05-01T00:00:00Z", expires_at: "2026-05-01T06:00:00Z" };
  const good = { format: "polaris-agent-proof/1", grant_id: "g1", public_key_hex: "aa".repeat(32),
                 algorithm: "ML-DSA-65", action: "read:status", service_nonce: "n-1", issued_at: "2026-05-01T00:00:00Z" };
  assert.equal(agentProofProves(good, grant, "read:status", "n-1"), true, "the matching proof proves the agent");
  assert.equal(agentProofProves(good, grant), true);
  assert.equal(agentProofProves({ ...good, format: "polaris-grant-revocation/1" }, grant), false);
  assert.equal(agentProofProves({ ...good, grant_id: "g2" }, grant), false, "another grant's proof");
  assert.equal(agentProofProves({ ...good, public_key_hex: "bb".repeat(32) }, grant), false,
    "a key the grant does not name: a copied grant is not a bearer token");
  assert.equal(agentProofProves({ ...good, algorithm: "ML-DSA-87" }, grant), false,
    "an algorithm the holder did not authorize");
  assert.equal(agentProofProves(good, grant, "read:status", "n-2"), false, "a replay to another service");
  assert.equal(agentProofProves(good, grant, "transfer:funds", "n-1"), false, "another action");
  assert.equal(agentProofProves("proof", grant), false);
});

// ---------------------------------------------------------------------------
// Every refusal in this file, exercised so that inverting it goes red.
//
// scripts/polaris-sdk-mutation-drill.py turns each `return false` into `return true`
// and each `throw` into nothing, then asks whether these tests and the conformance
// suite notice. The first run over this file answered 9 of 14 unprotected, among them
// sameBytes's length guard -- inverted, two byte arrays of DIFFERENT lengths compare
// as equal, so a 32-byte Merkle root matches a five-byte value.
//
// sameBytes and hexToBytes are internal, so they are reached through the public API
// rather than exported for a test: exporting them would widen a published SDK's
// surface to suit its own suite.
// ---------------------------------------------------------------------------

test("a leaf index outside the tree does not verify", () => {
  const leaf = new Uint8Array(32).fill(0x11), root = new Uint8Array(32).fill(0x22);
  for (const [idx, size] of [[-1, 4], [4, 4], [99, 4], [1.5, 4]] as [number, number][]) {
    assert.equal(verifyInclusion(idx, size, leaf, root, []), false, `idx=${idx} size=${size}`);
  }
});

test("a malformed proof node does not verify", () => {
  const leaf = new Uint8Array(32).fill(0x11), root = new Uint8Array(32).fill(0x22);
  assert.equal(verifyInclusion(0, 4, leaf, root, ["nope" as any]), false,
               "a path element that is not bytes must not verify");
  assert.equal(verifyInclusion(0, 1, leaf, root, [new Uint8Array(32)]), false,
               "a one-leaf tree admits no path; a supplied one must not verify");
});

test("a root of the wrong length does not match (sameBytes length guard)", () => {
  // A single-leaf tree: the computed root IS the leaf, so this isolates the comparison.
  const leaf = new Uint8Array(32).fill(0x11);
  assert.equal(verifyInclusion(0, 1, leaf, leaf, []), true, "the leaf is the root of a 1-leaf tree");
  assert.equal(verifyInclusion(0, 1, leaf, new Uint8Array(5).fill(0x11), []), false,
               "a root of a different LENGTH must not compare equal");
  assert.equal(verifyInclusion(0, 1, leaf, new Uint8Array(0), []), false,
               "an empty root must not compare equal");
});

test("malformed hex is refused rather than parsed", () => {
  // hexToBytes throws on odd-length or non-string input; verifyAuthenticity must turn
  // that into a verdict of not-authentic, never a pass and never an escaping throw.
  const pack = vec("ml-dsa-65-valid.json");
  for (const bad of ["abc", "zz", "", null, 1234]) {
    const broken = { ...pack, public_key_hex: bad as any };
    let verdict: any;
    assert.doesNotThrow(() => { verdict = verifyAuthenticity(broken); },
                        `public_key_hex=${String(bad)} must not throw out of the SDK`);
    assert.notEqual(verdict.authentic, true, `public_key_hex=${String(bad)} must not verify`);
  }
  for (const bad of ["abc", "zz", ""]) {
    const broken = { ...pack, signature_hex: bad };
    let verdict: any;
    assert.doesNotThrow(() => { verdict = verifyAuthenticity(broken); });
    assert.notEqual(verdict.authentic, true, `signature_hex=${bad} must not verify`);
  }
});

test("linking refuses anything that is not a pair of strings", () => {
  for (const fn of [nullifiersLink, handlesLink]) {
    for (const [a, b] of [[null, "ab"], ["ab", null], [1, 2], [{}, []], [undefined, "ab"]]) {
      assert.equal((fn as any)(a, b), false,
                   `${fn.name} must not answer for non-strings`);
    }
  }
});

test("a revocation must be an object, and name this grant", () => {
  const grant = { grant_id: "g-1", public_key_hex: "AA".repeat(32) };
  const good = { format: "polaris-grant-revocation/1", grant_id: "g-1",
                 public_key_hex: "aa".repeat(32) };
  assert.equal(revocationEndsGrant(good, grant), true, "the matching revocation ends it");
  for (const [label, bad] of [["not an object", "revoked"],
                              ["null", null],
                              ["wrong format", { ...good, format: "polaris-grant/1" }],
                              ["another grant's id", { ...good, grant_id: "g-2" }],
                              ["a different key", { ...good, public_key_hex: "bb".repeat(32) }]] as [string, any][]) {
    assert.equal(revocationEndsGrant(bad, grant), false, `${label} must not end this grant`);
  }
  assert.equal(revocationEndsGrant(good, "grant" as any), false, "a non-object grant ends nothing");
});

// Every structural refusal, driven from a table. The mutation drill reached only
// `return false` and `throw` until 2026-09-13; the refusals expressed as a returned
// VERDICT OBJECT -- `return { authentic: false, note: "not a polaris-status-assertion/1" }`
// -- were never inverted, and there are 29 of them. Flipped, each reports material the
// verifier exists to reject as AUTHENTIC.
const PLACEHOLDER = "DETERMINISTIC-PLACEHOLDER-SHA3-256";
const KEY = "ab".repeat(1952);
const SIG = "cd".repeat(3309);

const STRUCTURAL_REFUSALS: Array<[string, (o: any) => any]> = [
  ["status assertion in the wrong format", verifyStatusAssertion],
  ["status assertion with the dev placeholder", verifyStatusAssertion],
  ["id token in the wrong format", verifyIdToken],
  ["artifact of an unknown type", verifySignedArtifact],
  ["artifact with the dev placeholder", verifySignedArtifact],
  ["artifact with an unaccepted algorithm", verifySignedArtifact],
  ["cosignature in the wrong format", verifyCosignature],
  ["cosignature with the dev placeholder", verifyCosignature],
  ["cosignature with an unaccepted algorithm", verifyCosignature],
  ["attestation with no signature at all", verifyAttestation],
  ["attestation in the wrong format", verifyAttestation],
  ["attestation with the dev placeholder", verifyAttestation],
  ["attestation with an unaccepted algorithm", verifyAttestation],
  ["status assertion with an unaccepted algorithm", verifyStatusAssertion],
];

const STRUCTURAL_INPUTS: Record<string, any> = {
  "status assertion in the wrong format":
    { format: "not-a-status-assertion", algorithm: "ML-DSA-65", public_key_hex: KEY, signature_hex: SIG },
  "status assertion with the dev placeholder":
    { format: "polaris-status-assertion/1", algorithm: PLACEHOLDER, public_key_hex: KEY, signature_hex: SIG },
  "id token in the wrong format":
    { format: "not-an-id-token", algorithm: "ML-DSA-65", public_key_hex: KEY, signature_hex: SIG },
  "artifact of an unknown type":
    { format: "polaris-nonesuch/1", algorithm: "ML-DSA-65", public_key_hex: KEY, signature_hex: SIG },
  "artifact with the dev placeholder":
    { format: "polaris-revocation-feed/1", algorithm: PLACEHOLDER, public_key_hex: KEY, signature_hex: SIG },
  "artifact with an unaccepted algorithm":
    { format: "polaris-revocation-feed/1", algorithm: "ML-DSA-44", public_key_hex: KEY, signature_hex: SIG },
  "cosignature in the wrong format":
    { format: "not-a-cosignature", algorithm: "ML-DSA-65", public_key_hex: KEY, signature_hex: SIG },
  "cosignature with the dev placeholder":
    { format: "polaris-transparency-cosignature/1", algorithm: PLACEHOLDER, public_key_hex: KEY, signature_hex: SIG },
  "cosignature with an unaccepted algorithm":
    { format: "polaris-transparency-cosignature/1", algorithm: "ML-DSA-44", public_key_hex: KEY, signature_hex: SIG },
  "attestation with no signature at all":
    { format: "polaris-trust-attestation/1", algorithm: "ML-DSA-65" },
  "attestation in the wrong format":
    { format: "not-an-attestation", algorithm: "ML-DSA-65", public_key_hex: KEY, signature_hex: SIG },
  "attestation with the dev placeholder":
    { format: "polaris-trust-attestation/1", algorithm: PLACEHOLDER, public_key_hex: KEY, signature_hex: SIG },
  "attestation with an unaccepted algorithm":
    { format: "polaris-trust-attestation/1", algorithm: "ML-DSA-44", public_key_hex: KEY, signature_hex: SIG },
  "status assertion with an unaccepted algorithm":
    { format: "polaris-status-assertion/1", algorithm: "ML-DSA-44", public_key_hex: KEY, signature_hex: SIG },
};

// The two DECISION paths that reject because the credential underneath is not authentic.
// Inverted, a presentation or a cross-authority check ACCEPTS a credential whose own
// signature never verified, which is the decision both functions exist to make.
const NOT_AUTHENTIC_PACK = {
  format: "polaris-authenticity-pack/1", token_value: "T", algorithm: "ML-DSA-65",
  public_key_hex: KEY, signature_hex: SIG,
};

test("a cross-authority decision rejects a credential that is not authentic", () => {
  const v = verifyCrossAuthority(NOT_AUTHENTIC_PACK, 1, []);
  assert.strictEqual(v.decision, "reject",
    "a pack whose signature does not verify must not cross an authority boundary");
  assert.strictEqual(v.authentic, false);
});

test("a presentation is rejected when its credential is not authentic", async () => {
  const verdict = await new PolarisVerifier().verifyPresentation({ credential: NOT_AUTHENTIC_PACK });
  assert.strictEqual(verdict.decision, "reject",
    "a presentation carrying an unverifiable credential must be rejected");
  assert.strictEqual(verdict.authentic, false);
});

test("every structural refusal refuses (table-driven)", async () => {
  for (const [label, fn] of STRUCTURAL_REFUSALS) {
    const v = await fn(STRUCTURAL_INPUTS[label]);
    assert.strictEqual(
      v.authentic, false,
      `${label} must not be reported authentic; the verifier returned ${v.authentic}`);
  }
});

test("a broken commitment reports freshness the same way in every artifact", () => {
  // Five formats in verifySignedArtifact check a commitment that rides outside the signed
  // statement. Four fell through to the tail and reported the window's answer for `fresh`;
  // epoch-leaves returned early with `fresh: null`. Same class of failure, two different
  // verdicts, inside one implementation, and the Python SDK fell through for all five, so
  // the two published reference SDKs disagreed. No conformance case constrains `fresh` on
  // that artifact, so the suite could not see it: scripts/polaris-sdk-agreement-drill.py
  // found it by comparing the SDKs to each other instead of to the contract.
  const swapped = JSON.parse(readFileSync(
    join(ROOT, "conformance", "vectors", "epoch-leaves-swapped.json"), "utf8"));
  const feed = JSON.parse(readFileSync(
    join(ROOT, "conformance", "vectors", "revocation-feed-commitment-mismatch.json"), "utf8"));
  const now = "2026-05-01T00:00:30Z";

  const leaves = verifySignedArtifact(swapped, now);
  const revocation = verifySignedArtifact(feed, now);
  assert.equal(leaves.authentic, false, "a swapped leaf set is not authentic");
  assert.equal(revocation.authentic, false, "a mismatched feed commitment is not authentic");
  assert.equal(typeof leaves.fresh, typeof revocation.fresh,
    `epoch-leaves reported fresh=${JSON.stringify(leaves.fresh)} while revocation-feed ` +
    `reported ${JSON.stringify(revocation.fresh)}: the same failure answering differently`);
  assert.equal(leaves.note, "the published leaves do not match the committed set",
    "falling through must not lose the reason");
});


// 2026-09-17: an adversarial review compared this SDK against the Python reference and found
// them disagreeing on inputs a federation of national agencies produces every day. Two
// divergences made this SDK REJECT genuinely-signed artifacts; two made it accept what the
// reference refuses. Every case below was executed against both sides first.

test("canonical JSON escapes non-ASCII the way the wire format does", () => {
  // The comment on canonicalJson claimed it matched Python byte for byte. It did not, for
  // any non-ASCII byte: JSON.stringify emits raw UTF-8 and json.dumps escapes to uXXXX.
  // Measured with real ML-DSA-65 signatures: an artifact whose signer carries an accent
  // verified in Python and was REJECTED here. No JSON fixture in the tree has a non-ASCII
  // byte, which is why nothing caught it, and an accent in an agency name is ordinary.
  const cases: [unknown, string][] = [
    [{ signer: "Ministere des Affaires \u00c9trang\u00e8res" },
     '{"signer":"Ministere des Affaires \\u00c9trang\\u00e8res"}'],
    [{ purpose: "\u6771\u4eac" },
     '{"purpose":"\\u6771\\u4eac"}'],
    [{ emoji: "\u{1F600}" },
     '{"emoji":"\\ud83d\\ude00"}'],
    [{ del: "\u007f", ctl: "\u001f" },
     '{"ctl":"\\u001f","del":"\\u007f"}'],
    [{ "\u00e9": "an accented KEY" },
     '{"\\u00e9":"an accented KEY"}'],
    [{ z: 1, a: [1, { y: "\u00ff", x: null }] },
     '{"a":[1,{"x":null,"y":"\\u00ff"}],"z":1}'],
    // 2026-10-01: Python writes a non-integral number below 1e-4 in exponent form with two
    // exponent digits, and sorts keys by code point; this wrote 0.000015 and sorted by UTF-16.
    [{ x: 0.000015 }, '{"x":1.5e-05}'],
    [{ x: 1e-7 }, '{"x":1e-07}'],
    [{ x: -2.5e-5 }, '{"x":-2.5e-05}'],
    [{ x: 0.5, y: 123.25 }, '{"x":0.5,"y":123.25}'],
    [{ "\uffff": 1, "\u{1F600}": 2 }, '{"\\uffff":1,"\\ud83d\\ude00":2}'],
  ];
  for (const [value, expected] of cases) {
    assert.equal(__canonicalJsonForTest(value), expected,
      "canonical form must equal Python json.dumps(sort_keys=True, separators=(',',':'))");
  }
});

test("an instant with no offset is read as UTC, not as local time", () => {
  // Date.parse reads an offset-less date-time as LOCAL. The Python reference stamps it UTC.
  // Measured: an epoch checkpoint whose window closed three hours earlier verified as FRESH
  // for any verifier west of UTC. The wire spec requires issued_at <= now < expires_at, and
  // a window that means something different depending on where the verifier stands is not
  // that window.
  assert.equal(__isoToEpochForTest("2026-09-17T09:00:00"), Date.UTC(2026, 8, 17, 9) / 1000,
    "no offset must mean UTC, whatever the machine timezone is");
  assert.equal(__isoToEpochForTest("2026-09-17T09:00:00Z"), Date.UTC(2026, 8, 17, 9) / 1000);
  assert.equal(__isoToEpochForTest("2026-09-17T09:00:00+02:00"), Date.UTC(2026, 8, 17, 7) / 1000);
  assert.equal(__isoToEpochForTest("2026-09-17T09:00:00-05:00"), Date.UTC(2026, 8, 17, 14) / 1000);
  assert.equal(__isoToEpochForTest("2026-09-17"), Date.UTC(2026, 8, 17) / 1000);
});

test("date shapes the Python reference refuses are refused here too", () => {
  // Date.parse accepted forms fromisoformat does not, so the two sides disagreed on 12 of
  // 33 freshness cases. A verifier that reads more date formats than the signer wrote is
  // not being generous; it is disagreeing about when things expire.
  for (const bad of ["Thu, 17 Sep 2026 13:00:00 GMT", "09/17/2026", "2026-09-17T09",
                     "not a date", "", "2026-9-7T09:00:00Z"]) {
    assert.equal(__isoToEpochForTest(bad), null, bad + " must not parse");
  }
});

test("verifyInclusion refuses arguments that are not bytes", () => {
  // sameBytes had no type check, so two equal-length hex STRINGS compared EQUAL at every
  // position and reported the leaf INCLUDED. Hex is the form these values arrive in inside
  // the proof JSON, so passing it is the natural mistake rather than an exotic one. The
  // Python reference returns false for all of them.
  const bytes = new Uint8Array([1, 2, 3]);
  assert.equal(verifyInclusion(0, 1, "deadbeef" as any, "cafebabe" as any, []), false);
  assert.equal(verifyInclusion(0, 1, "x" as any, new Uint8Array([0]) as any, []), false);
  assert.equal(verifyInclusion(0, 1, ["a"] as any, ["b"] as any, []), false);
  // And the documented totality: false, never a throw.
  assert.equal(verifyInclusion(0, 1, null as any, null as any, []), false);
  assert.equal(verifyInclusion(0, 1, bytes, bytes, {} as any), false);
  // The positive control: a one-leaf tree whose root IS the leaf still verifies, so the
  // guards refuse the wrong TYPE rather than refusing everything.
  assert.equal(verifyInclusion(0, 1, bytes, bytes, []), true);
});

test("a grant limit is refused when either side is not a whole finite number", () => {
  // Number.isFinite guarded maxUses and not usesSoFar, so a NaN use count cleared the limit
  // here exactly as a NaN limit cleared it in the Python reference: each SDK had a hole the
  // other did not, and limits is inside the SIGNED statement.
  assert.equal(grantWithinLimits({ limits: { max_uses: 3 } }, NaN)[0], false);
  assert.equal(grantWithinLimits({ limits: { max_uses: Infinity } }, 0)[0], false);
  assert.equal(grantWithinLimits({ limits: { max_uses: [2] as any } }, 0)[0], false);
  assert.equal(grantWithinLimits({ limits: { max_uses: 1.9 } }, 1)[0], false);
  assert.equal(grantWithinLimits({ limits: { max_amount: NaN } }, 0, 1e9)[0], false);
  assert.equal(grantWithinLimits({ limits: { max_amount: 100 } }, 0, NaN)[0], false);
  // Positive controls, or a function that refused everything would pass all of the above.
  assert.equal(grantWithinLimits({ limits: { max_uses: 3 } }, 1)[0], true);
  assert.equal(grantWithinLimits({ limits: { max_uses: 3 } }, 3)[0], false);
  assert.equal(grantWithinLimits({ limits: { max_amount: 100 } }, 0, 50)[0], true);
  assert.equal(grantWithinLimits({ limits: { max_amount: 100 } }, 0, 1000)[0], false);
});

test("the cached token lifetime is bounded, and matches the Python kit", () => {
  // `JSON.parse` here refuses the bare literals NaN and Infinity, which is stricter than
  // Python. It does NOT refuse `1e400`: that is ordinary JSON grammar and arrives as
  // Infinity in both languages, which is the half of this defect a reader assumes cannot
  // reach JavaScript.
  assert.equal(JSON.parse('{"a": 1e400}').a, Infinity,
    "if this ever throws, the exponent leg of this defect is gone and this test is stale");

  for (const bad of [Infinity, -Infinity, NaN, 0, -1, "300", null, undefined, {}, [], true]) {
    assert.equal(expiresIn(bad as unknown), 300,
      `an unusable expires_in (${String(bad)}) must fall back, not be believed`);
  }
  assert.equal(expiresIn(1e308), 24 * 3600, "an enormous lifetime is capped, not believed");
  assert.equal(expiresIn(99999999), 24 * 3600);
  assert.equal(expiresIn(300), 300, "an ordinary lifetime is used as given");
  assert.equal(expiresIn(3599.9), 3599, "a fractional lifetime truncates, never rounds up");
  assert.equal(expiresIn(24 * 3600), 24 * 3600, "the cap itself is admissible");
});


// 2026-09-23: ten semantic mutations written AFTER the refusal drill was green. Eight
// survived this suite and the conformance runner (a not-yet-valid window, a doubled replay
// window, a future-dated proof, an inclusion bound off by one, the exhausted-tree test
// skipped, a case-sensitive revocation lookup, a doubled amount limit, a cosignature from
// the wrong witness). The drill inverts refusals; none of these is an inverted refusal, it
// is a boundary moved. Each test pins one boundary where the mutation changes the answer.
// The Python SDK carries the same tests, against the same fixtures.
const conf = (n: string) => JSON.parse(readFileSync(join(ROOT, "conformance", "vectors", n), "utf8"));
// The log key a published case names (conformance/cases.json): the relying party's input, never
// read off the head being judged.
const caseLogKey = (name: string): string =>
  JSON.parse(readFileSync(join(ROOT, "conformance", "cases.json"), "utf8")).cases
    .find((c: any) => c.name === name).log_key;

test("held-out: a status assertion is not fresh before its window opens", () => {
  const a = conf("status-assertion-valid.json");   // [2026-01-01, 2027-01-01)
  assert.equal(verifyStatusAssertion(a, "2026-01-01T00:00:00Z").fresh, true);
  assert.equal(verifyStatusAssertion(a, "2025-12-31T23:59:59Z").fresh, false,
    "an assertion is not fresh one second before it was issued");
  assert.equal(verifyStatusAssertion(a, "2027-01-01T00:00:00Z").fresh, false,
    "the window is half-open: expires_at itself is outside it");
});

test("held-out: a holder proof is fresh for exactly its replay window", () => {
  const p = conf("holder-proof-valid.json");       // issued 2026-05-01T00:00:00Z
  assert.equal(verifySignedArtifact(p, "2026-05-01T00:05:00Z").fresh, true);
  assert.equal(verifySignedArtifact(p, "2026-05-01T00:05:01Z").fresh, false,
    "a holder proof 301 seconds old is a replay");
});

test("held-out: a holder proof from the future is fresh only within the skew", () => {
  const p = conf("holder-proof-valid.json");
  assert.equal(verifySignedArtifact(p, "2026-04-30T23:59:00Z").fresh, true);
  assert.equal(verifySignedArtifact(p, "2026-04-30T23:58:59Z").fresh, false,
    "a proof 61 seconds ahead of the verifier's clock is not fresh");
});

// 2026-10-21: verifySignedArtifact's `fresh` comes only from fields the format signs. Each vector
// is a published, genuine one with only the window fields it does not carry added (a published
// vector carries every field it signs). The controls are the windows that ARE signed. The
// Python SDK carries the same tests (FreshnessComesFromSignedFieldsTests).
const FR_NOW = "2026-10-21T00:00:00Z";
const withUnsignedWindow = (n: string) => {
  const o = conf(n);
  const added = Object.entries({ issued_at: "2026-01-01T00:00:00Z", expires_at: "2099-01-01T00:00:00Z" })
    .filter(([k]) => !(k in o));
  assert.ok(added.length > 0, n + " signs both ends of its window: a control, not a case");
  return { ...o, ...Object.fromEntries(added) };
};

test("a format signing no window reports no freshness with the window fields added", () => {
  for (const n of ["transparency-sth-valid.json", "timestamp-valid.json", "exchange-request-valid.json",
                   "signed-document-valid.json", "exchange-receipt-valid.json", "exchange-mint-valid.json",
                   "grant-revocation-valid.json", "agent-proof-valid.json", "trust-attestation-valid.json"]) {
    const v = verifySignedArtifact(withUnsignedWindow(n), FR_NOW);
    assert.equal(v.authentic, true, n + ": the added fields are outside the signed statement");
    assert.equal(v.fresh, null, n + ": fresh must not come from fields the format does not sign");
  }
});

test("the ID token answers freshness from its signed iat and exp", () => {
  const tok = conf("id-token-valid.json");   // iat 12:00:00Z, exp 12:05:00Z, 2026-05-01
  assert.equal(verifySignedArtifact(tok, "2026-05-01T12:01:00Z").fresh, true);
  assert.equal(verifySignedArtifact(tok, "2026-05-01T12:05:00Z").fresh, false,
    "the window is half-open: exp itself is outside it");
  const forged = withUnsignedWindow("id-token-valid.json");
  const v = verifySignedArtifact(forged, FR_NOW);
  assert.equal(v.authentic, true);
  assert.equal(v.fresh, false, "an expired token stays expired with issued_at and expires_at added");
  assert.equal(v.fresh, verifyIdToken(forged, null, null, FR_NOW).fresh);
});

test("controls: a window signed at both ends is unchanged", () => {
  const cp = conf("epoch-checkpoint-valid.json");   // [2026-01-01, 2027-01-01)
  assert.equal(verifySignedArtifact(cp, FR_NOW).fresh, true);
  assert.equal(verifySignedArtifact(cp, "2027-01-01T00:00:00Z").fresh, false);
});

test("controls: the holder proof keeps its replay window", () => {
  const p = { ...conf("holder-proof-valid.json"), expires_at: "2099-01-01T00:00:00Z" };   // issued 2026-05-01T00:00:00Z
  assert.equal(verifySignedArtifact(p, "2026-05-01T00:05:00Z").fresh, true);
  assert.equal(verifySignedArtifact(p, "2026-05-01T00:05:01Z").fresh, false,
    "an unsigned expires_at does not stretch a replay window");
});

test("held-out: an index equal to the tree size does not verify", () => {
  // A one-leaf tree whose root is the leaf: at idx == treeSize an empty path walks nothing
  // and the comparison alone would say yes.
  const leaf = new Uint8Array(32).fill(0x11);
  assert.equal(verifyInclusion(0, 1, leaf, leaf, []), true);
  assert.equal(verifyInclusion(1, 1, leaf, leaf, []), false);
});

test("held-out: a path too short for the tree does not verify", () => {
  const leaf = new Uint8Array(32).fill(0x11);
  assert.equal(verifyInclusion(0, 2, leaf, leaf, []), false,
    "a two-leaf tree needs one sibling; an empty path proves nothing");
});

test("held-out: an upper-case leaf in a genuine feed still revokes", () => {
  const fx = JSON.parse(readFileSync(join(ROOT, "sdk", "testdata", "revocation-uppercase-leaf.json"), "utf8"));
  const { now, context_id } = fx._fixture;
  assert.equal(verifySignedArtifact(fx.feed, now).authentic, true);
  const anchors = [fx.manifest.public_key_hex];   // the relying party trusts the manifest's signer
  const v = verifyCrossAuthority(fx.pack, context_id, [fx.manifest], anchors, fx.feed, now);
  assert.equal(v.decision, "reject", String(v.reason));
  assert.match(String(v.reason), /revoked/);
  assert.equal(verifyCrossAuthority(fx.pack, context_id, [fx.manifest], anchors, null, now).decision,
    "accept", "without the feed the same inputs are accepted");
});

test("held-out: a cosignature from another witness is refused", () => {
  const cos = conf("timestamp-anchor-witnessed.json").anchor.cosignatures;
  assert.equal(verifyCosignature(cos[0], cos[0].public_key_hex).authentic, true);
  assert.equal(verifyCosignature(cos[0], cos[1].public_key_hex).authentic, false);
});

test("held-out: a grant amount is bounded at its limit", () => {
  const g = { limits: { max_amount: 100 } };
  assert.equal(grantWithinLimits(g, 0, 100)[0], true);
  assert.equal(grantWithinLimits(g, 0, 100.01)[0], false);
  assert.equal(grantWithinLimits(g, 0, 150)[0], false);
});


// 2026-09-23: a held-out round on the online half of verifyPresentation. Five of six
// mutations survived: a status check that FAILED returned accept; the untrusted-issuer
// refusal deleted (the test above made the status call throw, so the failed call rejected
// instead); `current` read from the status string; an expired bearer reused; a non-OK
// answer from the verify endpoint parsed as a status. Each test below gives every other
// check a passing answer, so only the mechanism named can refuse.
const PRES = () => ({ credential: vec("ml-dsa-65-valid.json") });

test("held-out: a status check that fails rejects", async () => {
  const v = new PolarisVerifier({ issuerUrl: "https://x" });
  (v as any).onlineStatus = async () => { throw new Error("connection refused"); };
  const out = await v.verifyPresentation(PRES());
  assert.equal(out.decision, "reject");
  assert.equal(out.authentic, true);
});

test("held-out: an untrusted issuer is rejected even when the status says current", async () => {
  const v = new PolarisVerifier({ issuerUrl: "https://x", anchors: ["00"] });
  (v as any).onlineStatus = async () => ({ currently_authoritative: true, status: "ACTIVE" });
  assert.equal((await v.verifyPresentation(PRES())).decision, "reject");
});

test("held-out: only the authoritative flag makes a credential current", async () => {
  for (const status of [{ currently_authoritative: false, status: "SUSPENDED" },
                        { currently_authoritative: false, status: "ACTIVE" },
                        { status: "ACTIVE" }, {}]) {
    const v = new PolarisVerifier({ issuerUrl: "https://x" });
    (v as any).onlineStatus = async () => status;
    assert.equal((await v.verifyPresentation(PRES())).decision, "reject", JSON.stringify(status));
  }
});

test("held-out: a bearer is reused until five seconds before expiry and no later", async () => {
  const saved = globalThis.fetch;
  let calls = 0;
  globalThis.fetch = (async () => {
    calls++;
    return { ok: true, status: 200, json: async () => ({ access_token: "new", expires_in: 300 }) };
  }) as any;
  try {
    const v = new PolarisVerifier({ issuerUrl: "https://x", clientId: "c", clientSecret: "s" });
    (v as any).bearer = "old";
    (v as any).bearerExp = Date.now() + 60_000;
    assert.equal(await (v as any).accessToken(), "old");
    assert.equal(calls, 0);
    (v as any).bearerExp = Date.now() + 4_000;
    assert.equal(await (v as any).accessToken(), "new", "a token about to expire is replaced");
    (v as any).bearer = "old";
    (v as any).bearerExp = Date.now() - 1;
    assert.equal(await (v as any).accessToken(), "new", "an expired token is never reused");
  } finally {
    globalThis.fetch = saved;
  }
});

test("held-out: a non-OK answer from the verify endpoint is a failed check, not a status", async () => {
  const saved = globalThis.fetch;
  globalThis.fetch = (async (url: string) => String(url).endsWith("/oauth/token")
    ? { ok: true, status: 200, json: async () => ({ access_token: "t", expires_in: 300 }) }
    : { ok: false, status: 500, json: async () => ({ currently_authoritative: true, status: "ACTIVE" }) }) as any;
  try {
    const v = new PolarisVerifier({ issuerUrl: "https://x", clientId: "c", clientSecret: "s" });
    assert.equal((await v.verifyPresentation(PRES())).decision, "reject");
  } finally {
    globalThis.fetch = saved;
  }
});

test("held-out: a non-OK answer from the token endpoint is a failed check, not a token", async () => {
  // The SDK drill declared this guard and its sibling in onlineStatus unreachable, "no offline
  // suite reaches it". A stubbed fetch reaches both.
  const saved = globalThis.fetch;
  globalThis.fetch = (async (url: string) => String(url).endsWith("/oauth/token")
    ? { ok: false, status: 401, json: async () => ({ access_token: "t", expires_in: 300 }) }
    : { ok: true, status: 200, json: async () => ({ currently_authoritative: true, status: "ACTIVE" }) }) as any;
  try {
    const v = new PolarisVerifier({ issuerUrl: "https://x", clientId: "c", clientSecret: "s" });
    assert.equal((await v.verifyPresentation(PRES())).decision, "reject");
  } finally {
    globalThis.fetch = saved;
  }
});


// 2026-09-23: a held-out round on verifyHolder dropped each fact `proved` needs; 8 of 10
// survived. Only the key match and the nonce were ever isolated. Same tests as the Python
// SDK's, on the same two genuinely signed chains.
const EARLY = JSON.parse(readFileSync(join(ROOT, "sdk", "testdata", "holder-chain-early-binding.json"), "utf8"));
const flip = (o: any) => ({ ...o, signature_hex: (o.signature_hex[0] !== "0" ? "0" : "1") + o.signature_hex.slice(1) });
const earlyProved = (kw: any = {}) => verifyHolder(kw.credential ?? EARLY.credential, kw.binding ?? EARLY.binding,
  kw.proof ?? EARLY.proof, "held-out-nonce", kw.context ?? 1, kw.now ?? "2026-05-01T00:00:10Z").proved;

test("held-out: the genuine holder chain proves", () => {
  assert.equal(earlyProved(), true);
});

test("held-out: each link of the holder chain alone refuses", () => {
  for (const [label, kw] of [["binding not authentic", { binding: flip(EARLY.binding) }],
                             ["proof not authentic", { proof: flip(EARLY.proof) }],
                             ["binding about another token", { credential: { ...EARLY.credential, token_value: "X" } }],
                             ["binding by another issuer", { credential: { ...EARLY.credential, public_key_hex: "ab".repeat(1952) } }],
                             ["another context", { context: 2 }]] as [string, any][]) {
    assert.equal(earlyProved(kw), false, label);
  }
});

test("held-out: the holder proof window is five minutes and a minute of skew", () => {
  for (const [now, proved] of [["2026-05-01T00:05:00Z", true], ["2026-05-01T00:05:01Z", false],
                               ["2026-04-30T23:59:00Z", true], ["2026-04-30T23:58:59Z", false]] as [string, boolean][]) {
    assert.equal(earlyProved({ now }), proved, now);
  }
});

test("held-out: a binding not yet valid refuses while the proof is fresh", () => {
  const at = (now: string) => verifyHolder(conf("holder-credential.json"), conf("holder-binding-valid.json"),
    conf("holder-proof-valid.json"), "rp-nonce-1", null, now);
  assert.equal(at("2026-05-01T00:00:10Z").proved, true);
  const v = at("2026-04-30T23:59:30Z");
  assert.equal(v.bindingFresh, false);
  assert.equal(v.proved, false);
});


// 2026-09-23: the same held-out round on verifyCrossAuthority, over the same genuinely signed
// variants (sdk/testdata/federation-variants.json), each differing from the base in one way.
const FED = JSON.parse(readFileSync(join(ROOT, "sdk", "testdata", "federation-variants.json"), "utf8"));
const fedDecide = (kw: any = {}) => verifyCrossAuthority(
  FED.pack, FED._fixture.context_id, [FED.manifests[kw.manifest ?? "base"]],
  kw.anchors ?? [FED.trusted_anchor], FED.feeds[kw.feed ?? "clean"], FED._fixture.now,
  kw.requireSigned ?? false).decision;

test("held-out: the base federation setup is accepted", () => {
  assert.equal(fedDecide(), "accept");
});

test("held-out: each federation variant is refused", () => {
  for (const [label, kw] of [["a stale manifest", { manifest: "stale" }],
                             ["an attestation of another key", { manifest: "other_key" }],
                             ["a badly signed attestation", { manifest: "bad_attestation_signature" }],
                             ["trust in a RETIRED anchor", { anchors: [FED.retired_anchor] }],
                             ["an unsigned edge when signed edges are required", { requireSigned: true }],
                             ["a stale revocation feed", { feed: "stale" }],
                             ["a feed signed by another issuer", { feed: "other_issuer" }],
                             ["a feed that is not authentic", { feed: "not_authentic" }]] as [string, any][]) {
    assert.equal(fedDecide(kw), "reject", label);
  }
});


// 2026-09-30: verifyHolder read a proof's age with Date.parse, which reads an issued_at with no
// offset as LOCAL time, so the replay window moved with the machine's time zone: a proof seven
// hours old was stale under UTC and fresh in Los Angeles. The shared ISO grammar reads such an
// instant as UTC, as the Python SDK does. The zone is pinned away from UTC to show it.
test("a holder proof's age is read in UTC whatever the machine's time zone", async () => {
  const zone = process.env.TZ;
  process.env.TZ = "America/Los_Angeles";
  try {
    const { ml_dsa65 } = await import("@noble/post-quantum/ml-dsa.js");
    const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
    const enc = (x: string) => new TextEncoder().encode(x);
    const canon = (o: any, keys: string[]) =>
      enc(JSON.stringify(Object.fromEntries([...keys].sort().map((k) => [k, o[k] ?? null]))));
    const iss = ml_dsa65.keygen(new Uint8Array(32).fill(1));
    const hol = ml_dsa65.keygen(new Uint8Array(32).fill(2));
    const tv = "TS-HOLDER-OFFSET-0001";
    const cred = { format: "polaris-authenticity-pack/1", token_value: tv, algorithm: "ML-DSA-65",
      public_key_hex: hex(iss.publicKey), signature_hex: hex(ml_dsa65.sign(sha3_256(enc(tv)), iss.secretKey)) };
    const b: any = { format: "polaris-holder-binding/1", token_value: tv, holder_public_key_hex: hex(hol.publicKey),
      holder_algorithm: "ML-DSA-65", bound_at: "2026-04-30T00:00:00Z", status: "active",
      issued_at: "2026-05-01T00:00:00Z", expires_at: "2026-05-02T00:00:00Z", algorithm: "ML-DSA-65" };
    b.signature_hex = hex(ml_dsa65.sign(sha3_256(canon(b, ["format", "token_value", "holder_public_key_hex",
      "holder_algorithm", "bound_at", "status", "issued_at", "expires_at", "algorithm"])), iss.secretKey));
    b.public_key_hex = hex(iss.publicKey);
    const proof = (issuedAt: string) => {
      const p: any = { format: "polaris-holder-proof/1", token_value: tv, context_id: 1, verifier_nonce: "n-1",
        issued_at: issuedAt, algorithm: "ML-DSA-65" };
      p.signature_hex = hex(ml_dsa65.sign(sha3_256(canon(p, ["format", "token_value", "context_id",
        "verifier_nonce", "issued_at", "algorithm"])), hol.secretKey));
      p.public_key_hex = hex(hol.publicKey);
      return p;
    };
    const offsetless = proof("2026-05-01T00:00:00");
    assert.equal(verifyHolder(cred, b, offsetless, "n-1", 1, "2026-05-01T00:00:30Z").proved, true,
      "thirty seconds old, read in UTC");
    assert.equal(verifyHolder(cred, b, offsetless, "n-1", 1, "2026-05-01T07:00:00Z").proved, false,
      "seven hours old, read in UTC: stale, as the Python SDK decides it");
  } finally {
    if (zone === undefined) delete process.env.TZ; else process.env.TZ = zone;
  }
});

// 2026-09-30: a witness threshold is a whole number of at least one. -1 was met by no
// cosignature at all, and the two SDKs disagreed at 0.5.
test("a witness threshold is a whole number of at least one", () => {
  const ts = JSON.parse(readFileSync(join(ROOT, "conformance", "vectors", "timestamp-anchor-witnessed.json"), "utf8"));
  const both = ts.anchor.cosignatures.map((c: any) => c.public_key_hex);
  const key = caseLogKey("timestamp-anchor-witnessed");
  assert.equal(verifyTimestampAnchor(ts, key, both, 2).witnessed, true, "control");
  for (const bad of [0.5, -1, 0, "2" as any, true as any, NaN]) {
    const v = verifyTimestampAnchor(ts, key, both, bad);
    assert.equal(v.witnessed, false, String(bad));
    assert.match(v.note ?? "", /whole number/);
  }
});

// 2026-10-21, WIRE-SPEC section 1: a signed integer (a head's or a cosignature's tree_size, a
// revoked_count, member_count or leaf_count) is an integer from 0 to 2**53 - 1, read one way in every
// language. Each artifact is signed for real. Two cases are signed over the bytes a Python signer
// writes and read back as JSON.parse reads them: 1.0, which JavaScript cannot hold apart from 1, and
// 2**53 + 1, which JSON.parse reads as 2**53. A count must equal a list's length, so the bound shows
// only at the two sizes.
const SIGNED_INTS: [string, unknown][] = [["true", true], ["1.0", 1], ['"1"', "1"], ["null", null], ["-1", -1]];
const HEAD_RULE = "tree_size is not an integer from 0 to 2**53 - 1";
const COSIGNATURE_RULE = "the cosignature's tree_size is not an integer from 0 to 2**53 - 1";
const STH_KEYS = ["format", "log_id", "tree_size", "root_hash_hex", "timestamp"];
const COSIGNATURE_KEYS = ["format", "log_id", "tree_size", "root_hash_hex"];
// The sizes refused by the rule: [label, the value JavaScript holds, the JSON text signed when it differs].
const PAST_THE_RULE: [string, unknown, string?][] = [["true", true], ['"1"', "1"], ["null", null], ["-1", -1],
  ["1.5", 1.5], ["2**53", 2 ** 53], ["2**53 + 1", 2 ** 53, "9007199254740993"], ["2**53 + 2", 2 ** 53 + 2],
  ["10**20", 1e20]];
async function intSigner(seed: number) {
  const { ml_dsa65 } = await import("@noble/post-quantum/ml-dsa.js");
  const key = ml_dsa65.keygen(new Uint8Array(32).fill(seed));
  const pk = Buffer.from(key.publicKey).toString("hex");
  // `obj` under this key, signed over `keys`. With `spell` = [field, text], that field is written as
  // `text` in the signed bytes and in the artifact's JSON, and the artifact is read back by JSON.parse.
  const sign = (obj: any, keys: string[], spell?: [string, string]) => {
    const o = { ...obj, algorithm: "ML-DSA-65", public_key_hex: pk };
    const respell = (s: string) => {
      const from = `"${spell![0]}":${JSON.stringify(o[spell![0]])}`;
      assert.equal(s.split(from).length, 2, from);
      return s.replace(from, `"${spell![0]}":${spell![1]}`);
    };
    let text = __canonicalJsonForTest(Object.fromEntries(keys.map((k) => [k, o[k] ?? null])));
    if (spell) text = respell(text);
    o.signature_hex = Buffer.from(ml_dsa65.sign(sha3_256(new TextEncoder().encode(text)), key.secretKey)).toString("hex");
    return spell ? JSON.parse(respell(JSON.stringify(o))) : o;
  };
  return { pk, sign };
}
const sha3Text = (s: string) => Buffer.from(sha3_256(new TextEncoder().encode(s))).toString("hex");
const spelled = (field: string, text?: string): [string, string] | undefined => text === undefined ? undefined : [field, text];

test("a tree head checked alone is held to its size, an integer from 0 to 2**53 - 1", async () => {
  const log = await intSigner(21);
  const head = (size: unknown, text?: string) => verifySignedArtifact(log.sign(
    { format: "polaris-transparency-sth/1", log_id: "polaris-timestamp-log", tree_size: size,
      root_hash_hex: "cd".repeat(32), timestamp: "2026-05-01T00:00:10Z" }, STH_KEYS, spelled("tree_size", text)));
  for (const size of [1, 0, 2 ** 53 - 1]) {
    const v = head(size);
    assert.equal(v.authentic, true, "control: a head of size " + size + ": " + v.note);
  }
  assert.equal(JSON.parse("9007199254740993"), 2 ** 53, "JSON.parse reads 2**53 + 1 as 2**53");
  for (const [label, size, text] of PAST_THE_RULE) {
    const v = head(size, text);
    assert.deepEqual([v.authentic, v.note], [false, HEAD_RULE], label);
  }
  // 1.0 is read as 1, which the rule admits; the signature, over "1.0", refuses it, and says why.
  const one = head(1, "1.0");
  assert.equal(one.authentic, false, "1.0");
  assert.match(one.note ?? "", /^the signature does not verify, AND this statement carries a whole number/);
});

test("a cosignature checked alone is held to its size, an integer from 0 to 2**53 - 1", async () => {
  const witness = await intSigner(27);
  const cosignature = (size: unknown, text?: string) => verifyCosignature(witness.sign(
    { format: "polaris-transparency-cosignature/1", log_id: "polaris-timestamp-log", tree_size: size,
      root_hash_hex: "cd".repeat(32) }, COSIGNATURE_KEYS, spelled("tree_size", text)), witness.pk);
  for (const size of [1, 0, 2 ** 53 - 1]) {
    const v = cosignature(size);
    assert.equal(v.authentic, true, "control: a cosignature at size " + size + ": " + v.note);
  }
  for (const [label, size, text] of PAST_THE_RULE) {
    const v = cosignature(size, text);
    assert.deepEqual([v.authentic, v.note], [false, COSIGNATURE_RULE], label);
  }
  assert.equal(cosignature(1, "1.0").authentic, false, "1.0");
  // Controls: the rule is read after the placeholder and the algorithm, so a cosignature with
  // no size at all still gets each of those refusals by its own note.
  for (const [algorithm, note] of [[PLACEHOLDER, /placeholder cosignature/],
                                   ["ML-DSA-44", /unaccepted signature algorithm/]] as const) {
    const v = verifyCosignature({ format: "polaris-transparency-cosignature/1", algorithm,
                                  public_key_hex: KEY, signature_hex: SIG });
    assert.match(v.note ?? "", note, algorithm);
  }
});

test("an anchor refuses a head past 2**53 - 1 by the rule", async () => {
  const log = await intSigner(28);
  const anchor = (text?: string) => {
    const ts = conf("timestamp-anchor-variants-base.json");
    ts.anchor.proof.tree_size = 2 ** 53;
    ts.anchor.sth = log.sign({ ...ts.anchor.sth, tree_size: 2 ** 53 }, STH_KEYS, spelled("tree_size", text));
    return verifyTimestampAnchor(ts, log.pk);
  };
  for (const [label, text] of [["2**53", undefined], ["2**53 + 1", "9007199254740993"]] as const) {
    const v = anchor(text);
    assert.deepEqual([v.anchored, v.sthAuthentic, v.note], [false, false, HEAD_RULE], label);
  }
});

test("a cosignature counts only at its head's integer size", async () => {
  const log = await intSigner(22), witness = await intSigner(23);
  const base = conf("timestamp-anchor-variants-base.json");
  const sth = base.anchor.sth = log.sign(base.anchor.sth, STH_KEYS);
  const anchor = (size: unknown, label?: string) => {
    const ts = JSON.parse(JSON.stringify(base));
    ts.anchor.cosignatures = [witness.sign(
      { format: "polaris-transparency-cosignature/1", log_id: sth.log_id, tree_size: size, root_hash_hex: sth.root_hash_hex },
      COSIGNATURE_KEYS, label === "1.0" ? ["tree_size", "1.0"] : undefined)];
    return verifyTimestampAnchor(ts, log.pk, [witness.pk], 1);
  };
  const ok = anchor(sth.tree_size);
  assert.deepEqual([ok.anchored, ok.witnessed, ok.cosignerCount], [true, true, 1], String(ok.note));
  for (const [label, size] of SIGNED_INTS) {
    const v = anchor(size, label);
    assert.deepEqual([v.anchored, v.witnessed, v.cosignerCount], [true, false, 0], label);
  }
});

const LEAF = "ab".repeat(32);
const WINDOW = { issued_at: "2026-10-20T00:00:00Z", expires_at: "2026-10-21T00:00:00Z" };
async function countIsAnInteger(seed: number, field: string, body: any, keys: string[]) {
  const signer = await intSigner(seed);
  const authentic = (count: unknown, label?: string) =>
    verifySignedArtifact(signer.sign({ ...body, [field]: count }, keys, label === "1.0" ? [field, "1.0"] : undefined)).authentic;
  assert.equal(authentic(1), true, "control: one, counted as one");
  for (const [label, count] of SIGNED_INTS) assert.equal(authentic(count, label), false, label);
}

test("a revocation feed is held to an integer count", async () => {
  await countIsAnInteger(24, "revoked_count",
    { format: "polaris-revocation-feed/1", authority: { agency_id: 1, name: "A" }, epoch_number: 1,
      as_of: "2026-10-20T00:00:00Z", revoked_root_hex: sha3Text(LEAF), revoked_leaves: [LEAF], ...WINDOW },
    ["format", "authority", "epoch_number", "as_of", "revoked_root_hex", "revoked_count", "revoked_leaves",
     "issued_at", "expires_at", "algorithm"]);
});

test("a status bundle is held to an integer count", async () => {
  const member = { authority: { agency_id: 2 }, label: "member" };
  await countIsAnInteger(25, "member_count",
    { format: "polaris-federation-status-bundle/1", publisher: { agency_id: 9, name: "P" },
      members_root_hex: sha3Text(sha3Text(__canonicalJsonForTest(member))), members: [member], ...WINDOW },
    ["format", "publisher", "members_root_hex", "member_count", "issued_at", "expires_at", "algorithm"]);
});

test("an epoch leaves bundle is held to an integer count", async () => {
  await countIsAnInteger(26, "leaf_count",
    { format: "polaris-epoch-leaves/1", authority: { agency_id: 1 }, epoch_id: 1, context_id: 1,
      merkle_root: "cd".repeat(32), leaves_root_hex: sha3Text(LEAF), all_leaves_hex: [LEAF], ...WINDOW },
    ["format", "authority", "epoch_id", "context_id", "merkle_root", "leaf_count", "leaves_root_hex",
     "issued_at", "expires_at", "algorithm"]);
});

// 2026-09-30: trust comes from the relying party. With no anchors a cross-authority decision
// trusts nothing (the detached verifier takes its manifests by name, `trusted_manifests`), and
// a holder chain is held to the anchors it is given.
test("a cross-authority decision with no anchors trusts nothing", () => {
  const decide = (anchors: string[] | null) =>
    verifyCrossAuthority(FED.pack, FED._fixture.context_id, [FED.manifests.base], anchors, null, FED._fixture.now);
  assert.equal(decide([FED.trusted_anchor]).decision, "accept", "control: the relying party's anchor");
  const v = decide(null);
  assert.deepEqual([v.decision, v.authentic, v.issuerTrusted], ["reject", true, null]);
  assert.match(v.reason ?? "", /no trust anchors/);
});

test("a holder chain is held to the anchors it is given", () => {
  const [cred, b, p] = ["credential", "binding", "proof-this"].map((n) => conf("holder-token-" + n + ".json"));
  const now = "2026-05-01T00:00:30Z";
  assert.equal(verifyHolder(cred, b, p, "rp-nonce-1", 1, now).issuerTrusted, null, "no anchors, not evaluated");
  const ok = verifyHolder(cred, b, p, "rp-nonce-1", 1, now, 300, [cred.public_key_hex]);
  assert.deepEqual([ok.proved, ok.issuerTrusted], [true, true], "control: the issuer is trusted");
  const v = verifyHolder(cred, b, p, "rp-nonce-1", 1, now, 300, ["ab".repeat(1952)]);
  assert.deepEqual([v.proved, v.issuerTrusted], [false, false]);
  assert.match(v.note ?? "", /not in the anchors/);
  assert.equal(verifyHolder(cred, b, p, null, 1, now).proved, false, "no nonce, not proved");
});

// 2026-09-30: a manifest set that is not an array is no manifests, as in the detached
// verifier. `manifests ?? []` let `false`, a number or a lone object through to `.map`, which
// threw; the Python SDK threw on `true`. A verdict, never an exception.
test("a manifest set that is not an array is refused, never thrown", () => {
  for (const bad of [false, true, 5, "manifests", FED.manifests.base]) {
    const v = verifyCrossAuthority(FED.pack, FED._fixture.context_id, bad as any, [FED.trusted_anchor],
      FED.feeds.clean, FED._fixture.now);
    assert.equal(v.decision, "reject", String(bad));
  }
  assert.equal(fedDecide(), "accept", "control: the same setup with its manifest in an array");
});


// 2026-09-27: verifyCrossAuthority never read a signed edge's `valid_until`, so an edge its
// authority time-boxed kept granting acceptance after the box closed while the manifest carrying
// it was fresh (WIRE-SPEC 3.14). One signed edge in three windows, each under a fresh manifest.
const EDGE = JSON.parse(readFileSync(join(ROOT, "sdk", "testdata", "federation-edge-window.json"), "utf8"));
const edgeDecide = (w: string, requireSigned = false) => verifyCrossAuthority(EDGE.pack,
  EDGE._fixture.context_id, [EDGE.manifests[w]], [EDGE.trusted_anchor], null, EDGE._fixture.now,
  requireSigned).decision;

test("a signed edge counts only inside its own window", () => {
  assert.equal(edgeDecide("open"), "accept");
  assert.equal(edgeDecide("closed"), "reject", "an edge past its valid_until");
  assert.equal(edgeDecide("unreadable"), "reject", "an edge whose valid_until cannot be read");
});

// 2026-09-28: the window was read only for a SIGNED edge, so an unsigned (legacy) edge its
// authority's own manifest said had ended still granted acceptance. One stating no window is
// legacy and stays accepted, as the published cross-authority vectors require.
test("an unsigned edge is held to the window it states", () => {
  assert.equal(edgeDecide("unsigned-open"), "accept");
  assert.equal(edgeDecide("unsigned-closed"), "reject", "an unsigned edge past its valid_until");
  assert.equal(edgeDecide("unsigned-unreadable"), "reject", "an unsigned edge whose valid_until cannot be read");
  assert.equal(edgeDecide("unsigned-no-window"), "accept", "a legacy edge that states no window");
});

// 2026-10-15: version 1 manifests carry unsigned edges, so the default accepts one; a relying
// party that wants the attesting agency's own signature sets requireSignedAttestation.
test("requiring signed edges refuses only the unsigned one", () => {
  assert.equal(edgeDecide("unsigned-open"), "accept");
  assert.equal(edgeDecide("unsigned-open", true), "reject");
  assert.equal(edgeDecide("open", true), "accept", "a signed edge meets the requirement");
});

// 2026-10-15: the exchange paths counted any edge naming the requester's key, so a badly signed
// edge, or one signed by a key the manifest does not anchor, authorized the requester (WIRE-SPEC
// 3.14 refuses both). One exchange and four genuine, fresh manifests that differ only in the edge.
const XEDGE = JSON.parse(readFileSync(join(ROOT, "sdk", "testdata", "exchange-edge-signature.json"), "utf8"));
const xedgeVerdicts = (name: string) => {
  const m = [XEDGE.manifests[name]], now = XEDGE._fixture.now;
  const q = verifyExchangeRequest(XEDGE.request, null, m, undefined, now);
  const r = verifyExchangeReceipt(XEDGE.receipt, now, m);
  assert.ok(q.authentic && r.authentic, `${q.note} ${r.note}`);
  return [q, r];
};

test("a badly signed or unanchored edge authorizes no exchange", () => {
  for (const name of ["badly-signed", "stranger"]) {
    for (const v of xedgeVerdicts(name)) {
      assert.equal(v.requesterAuthorized, false, name);
      assert.equal(v.attestationSigned ?? null, null, name);
    }
  }
});

test("an exchange verdict says whether the edge was signed", () => {
  for (const [name, signed] of [["signed", true], ["unsigned", false]] as const) {
    for (const v of xedgeVerdicts(name)) {
      assert.deepEqual([v.requesterAuthorized, v.attestationSigned], [true, signed], name);
    }
  }
});

// 2026-10-21: a forged signature under its signer's key as the anchor reported issuerTrusted: true
// beside authentic: false, where polaris-verify reports signer_trusted null for the same signed
// document. Trust is answered for an authentic signature only. Signed for real.
const signedDocument = async () => {
  const { ml_dsa65 } = await import("@noble/post-quantum/ml-dsa.js");
  const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
  const s = ml_dsa65.keygen(new Uint8Array(32).fill(9));
  const doc: any = { format: "polaris-signed-document/1",
    document: { name: "report.txt", digest_algorithm: "SHA3-256",
                digest_hex: hex(sha3_256(new TextEncoder().encode("a notional report\n"))) },
    signer: { agency_id: 1, name: "Notional Authority" }, on_behalf_of: null,
    purpose: "approval", signed_at: "2026-05-01T00:00:00Z", algorithm: "ML-DSA-65" };
  const signed = Object.fromEntries(["format", "document", "signer", "on_behalf_of", "purpose", "signed_at", "algorithm"]
    .map((k) => [k, doc[k] ?? null]));
  doc.signature_hex = hex(ml_dsa65.sign(sha3_256(new TextEncoder().encode(__canonicalJsonForTest(signed))),
    s.secretKey));
  doc.public_key_hex = hex(s.publicKey);
  return doc;
};

test("control: an authentic signed document under its signer's anchor is trusted", async () => {
  const doc = await signedDocument();
  const v = verifySignedArtifact(doc, null, [doc.public_key_hex]);
  assert.deepEqual([v.authentic, v.issuerTrusted], [true, true], String(v.note));
});

test("a forged signed document reports no issuer trust under its signer's anchor", async () => {
  const doc = await signedDocument();
  const sig: string = doc.signature_hex;
  const forged = { ...doc, signature_hex: (sig.startsWith("00") ? "01" : "00") + sig.slice(2) };
  const v = verifySignedArtifact(forged, null, [doc.public_key_hex]);
  assert.deepEqual([v.authentic, v.issuerTrusted], [false, null]);
});

// 2026-09-23: a held-out round on verifyTimestampAnchor. The published witnessed anchor covers
// the rules a test can reach by editing unsigned fields; sdk/testdata/anchor-variants.json holds
// genuinely signed variants for the three it cannot (a head for another log, cosignatures over
// another tree size or root), because a signature verdict cannot be replaced from a test here.
const ANCH = JSON.parse(readFileSync(join(ROOT, "sdk", "testdata", "anchor-variants.json"), "utf8"));
const witnessedTs = () => JSON.parse(JSON.stringify(conf("timestamp-anchor-witnessed.json")));
const bothWitnesses = (ts: any) => ts.anchor.cosignatures.map((c: any) => c.public_key_hex);
const WITNESSED_LOG_KEY = caseLogKey("timestamp-anchor-witnessed");
const NO_LOG_KEY = "no log key was named: the head must be signed by a log key the caller names";

test("held-out: the genuine anchor is anchored and witnessed", () => {
  const ts = witnessedTs();
  const v = verifyTimestampAnchor(ts, WITNESSED_LOG_KEY, bothWitnesses(ts), 2);
  assert.equal(v.anchored, true);
  assert.equal(v.witnessed, true);
});

test("held-out: the genuine anchor with no log key named is not anchored", () => {
  const ts = witnessedTs();
  for (const none of [null, undefined]) {
    const v = verifyTimestampAnchor(ts, none, bothWitnesses(ts), 2);
    assert.equal(v.anchored, false, String(none));
    assert.equal(v.note, NO_LOG_KEY);
  }
});

test("held-out: an anchor refuses a proof for another entry, another root, a bad head, another log key", () => {
  const cases: [string, (ts: any) => void, string | null][] = [
    ["another entry", (ts) => { ts.anchor.proof.entry_hex = "00".repeat(32); }, WITNESSED_LOG_KEY],
    ["another root in the proof", (ts) => { ts.anchor.proof.root_hash_hex = "00".repeat(32); }, WITNESSED_LOG_KEY],
    ["an unauthentic head", (ts) => { const s = ts.anchor.sth.signature_hex; ts.anchor.sth.signature_hex = (s[0] !== "0" ? "0" : "1") + s.slice(1); }, WITNESSED_LOG_KEY],
    ["another log key", () => {}, "ab".repeat(1952)],
  ];
  for (const [label, edit, logKey] of cases) {
    const ts = witnessedTs();
    edit(ts);
    assert.equal(verifyTimestampAnchor(ts, logKey, bothWitnesses(ts), 2).anchored, false, label);
  }
});

test("held-out: only trusted, distinct witnesses over this exact head count", () => {
  const ts = witnessedTs();
  const one = verifyTimestampAnchor(ts, WITNESSED_LOG_KEY, bothWitnesses(ts).slice(0, 1), 2);
  assert.deepEqual([one.cosignerCount, one.witnessed], [1, false], "an untrusted cosigner counted");
  ts.anchor.cosignatures = [ts.anchor.cosignatures[0], { ...ts.anchor.cosignatures[0] }];
  const dup = verifyTimestampAnchor(ts, WITNESSED_LOG_KEY, bothWitnesses(witnessedTs()), 2);
  assert.deepEqual([dup.cosignerCount, dup.witnessed], [1, false], "one witness counted twice");
  for (const variant of ["cosig_other_size", "cosig_other_root"]) {
    const v = verifyTimestampAnchor(ANCH[variant], ANCH.log_key, ANCH.witnesses, 2);
    assert.deepEqual([v.anchored, v.cosignerCount, v.witnessed], [true, 1, false], variant);
  }
  assert.equal(verifyTimestampAnchor(ANCH.base, ANCH.log_key, ANCH.witnesses, 2).witnessed, true);
});

test("held-out: a genuinely signed head for another log does not anchor", () => {
  assert.equal(verifyTimestampAnchor(ANCH.other_log, ANCH.log_key, ANCH.witnesses, 2).anchored, false);
});

// A head anchors a timestamp only under the log key the caller names. The published base anchor,
// and the same anchor with its head re-signed by a key no case names
// (conformance/make_stranger_head_vectors.py): only the signer differs.
test("the log's head under its log key is anchored", () => {
  const v = verifyTimestampAnchor(conf("timestamp-anchor-variants-base.json"), caseLogKey("timestamp-anchor-variants-base"));
  assert.equal(v.anchored, true, String(v.note));
});

test("a stranger's head with no log key named is not anchored", () => {
  const ts = conf("timestamp-anchor-stranger-head.json");
  assert.equal(verifySignedArtifact(ts.anchor.sth).authentic, true, "control: authentic under its own key");
  const v = verifyTimestampAnchor(ts, null);
  assert.equal(v.anchored, false);
  assert.equal(v.note, NO_LOG_KEY);
});

test("a stranger's head under the log key is not anchored", () => {
  const v = verifyTimestampAnchor(conf("timestamp-anchor-stranger-head.json"), caseLogKey("timestamp-anchor-variants-base"));
  assert.equal(v.anchored, false);
  assert.equal(v.note, "the head is not signed by the expected log key");
});


test("held-out: grant actions are exact strings", () => {
  // A held-out mutation matching actions case-insensitively survived both SDKs (2026-09-23).
  for (const action of ["READ:STATUS", "read:status ", "read"]) {
    assert.equal(grantCovers(GRANT, action), false, action);
  }
});


test("an impossible date is refused, as the Python kit refuses it", () => {
  // Date.UTC rolled these over into real dates; datetime.fromisoformat refuses every one.
  for (const s of ["2026-02-31T00:00:00Z", "2026-13-01T00:00:00Z", "2026-01-01T25:00:00Z",
                   "2026-01-01T12:60:00Z", "2026-02-29T00:00:00Z"]) {
    assert.equal(__isoToEpochForTest(s), null, s);
  }
  assert.equal(__isoToEpochForTest("2028-02-29T00:00:00Z"), Date.UTC(2028, 1, 29) / 1000,
               "control: a real leap day is accepted");
});


test("the ISO instant grammar both reference SDKs share", () => {
  const cases = JSON.parse(readFileSync(join(ROOT, "sdk", "testdata", "iso-instants.json"), "utf8")).cases;
  for (const c of cases) {
    const got = __isoToEpochForTest(c.input);
    assert.equal(got === null ? null : Math.round(got), c.epoch, c.input);
  }
});

// WIRE-SPEC 3.7 (2026-09-27): a pack's token_value is a credential serial. A pack is signed over
// SHA3-256(token_value) and every other artifact over SHA3-256 of its canonical JSON statement,
// so without this rule an authority-signed artifact, its signature re-wrapped as a pack whose
// token_value is its canonical statement, verified as an authentic credential.
test("a token value is a credential serial (the same rule as the Python verifiers)", () => {
  for (const t of ["POLARIS-VECTOR-VALID-0001", "A".repeat(128), "TKN-\u00e9-1", "}{", "x{"]) {
    assert.equal(tokenValueSerialProblem(t), null, t);
  }
  for (const t of ['{"format":"x"}', "{", "", "A".repeat(129), "\u00e9".repeat(65), "TKN-\n", "TKN-\x7f",
                   "TKN-\u0085", "TKN-\ud800", null, 1, ["x"]]) {
    assert.notEqual(tokenValueSerialProblem(t), null, JSON.stringify(t));
  }
});

test("a transplanted artifact signature is not a credential", () => {
  const m = JSON.parse(readFileSync(join(ROOT, "conformance", "vectors", "federation-manifest-valid.json"), "utf8"));
  // Positive control: the manifest's own signature is genuine, so the refusal below is the
  // serial rule's and not a bad signature's.
  assert.equal(verifySignedArtifact(m).authentic, true);
  const keys = ["format", "authority", "anchors", "attestations", "epoch", "revocation", "issued_at", "expires_at", "algorithm"];
  const stmt: Record<string, unknown> = {};
  for (const k of keys) stmt[k] = m[k] ?? null;
  const pack = { token_value: __canonicalJsonForTest(stmt), algorithm: m.algorithm,
                 signature_hex: m.signature_hex, public_key_hex: m.public_key_hex };
  const v = verifyAuthenticity(pack, [m.public_key_hex]);
  assert.equal(v.authentic, false);
  assert.equal(v.issuerTrusted, null);
  assert.match(v.note ?? "", /not a credential serial/);
});

// WIRE-SPEC section 6: a consumer MUST reject an artifact whose major it does not implement. Before
// this change nothing here read a pack's `format`, so a pack naming major 2 was authentic, alone and
// inside every decision that reads a pack. The signature covers token_value alone, so every pack here
// is genuine and only its `format` differs. A pack that states none is read as version 1 (3.7).
const PACK_FORMAT = "polaris-authenticity-pack/1";
const OTHER_PACK_FORMATS: unknown[] = [
  "polaris-authenticity-pack/2", "polaris-trust-list/1", PACK_FORMAT + " ", PACK_FORMAT.toUpperCase(), "", null,
  1, 1.5, true, false, [], [PACK_FORMAT], {}, { format: PACK_FORMAT }];

test("every path that reads a pack accepts this format or none and refuses any other", async () => {
  const decisions = async (stated: { format?: unknown }) => {
    const restated = (p: any) => { const { format, ...rest } = p; return { ...rest, ...stated }; };
    const pack = restated(vec("ml-dsa-65-valid.json"));
    const verifier = new PolarisVerifier({ anchors: [pack.public_key_hex] });
    return {
      "alone": verifyAuthenticity(pack).authentic,
      "in a presentation": (await verifier.verifyPresentation({ credential: pack })).decision === "provisional",
      "as the presentation": (await verifier.verifyPresentation(pack)).decision === "provisional",
      "as a foreign credential": verifyCrossAuthority(restated(FED.pack), FED._fixture.context_id, [FED.manifests.base],
        [FED.trusted_anchor], null, FED._fixture.now).decision === "accept",
      "in a holder chain": verifyHolder(restated(EARLY.credential), EARLY.binding, EARLY.proof, "held-out-nonce", 1,
        "2026-05-01T00:00:10Z").proved,
      "under an agent grant": grantPrincipalBound(conf("grant-principal-grant.json"),
        conf("grant-principal-binding-active.json"), restated(conf("grant-principal-credential.json")), "2026-05-01T00:00:30Z"),
    };
  };
  const all = (d: Record<string, boolean>, want: boolean) => Object.fromEntries(Object.keys(d).map((k) => [k, want]));
  for (const stated of [{ format: PACK_FORMAT }, {}]) {
    const got = await decisions(stated);
    assert.deepEqual(got, all(got, true), JSON.stringify(stated));
  }
  for (const format of OTHER_PACK_FORMATS) {
    const got = await decisions({ format });
    assert.deepEqual(got, all(got, false), JSON.stringify(format));
  }
});

test("a pack that names another format is refused with that reason", async () => {
  const note = "not a polaris-authenticity-pack/1";
  for (const format of OTHER_PACK_FORMATS) {
    const pack = { ...vec("ml-dsa-65-valid.json"), format };
    assert.deepEqual(verifyAuthenticity(pack, [pack.public_key_hex]),
                     { authentic: false, issuerTrusted: null, algorithm: "ML-DSA-65", note }, JSON.stringify(format));
    assert.deepEqual((await new PolarisVerifier().verifyPresentation({ credential: pack })).reasons, [note]);
  }
});

// 2026-12-24: a presentation is one format and names one credential. A `format` it states is held to
// polaris-presentation/1, as polaris-verify holds it; a token_value beside the credential must
// be the credential's own; and the verdict names the credential it decided on.
const WRAPPER = JSON.parse(readFileSync(join(ROOT, "sdk", "testdata", "presentation-wrapper.json"), "utf8"));
const presented = (c: any) => c.without_credential ? c.outside : { ...c.outside, credential: vec("ml-dsa-65-valid.json") };

test("the wrapper around a credential: every shared case", async () => {
  // sdk/testdata/presentation-wrapper.json: the Python SDK runs the same ones.
  const pack = vec("ml-dsa-65-valid.json");
  for (const c of WRAPPER.cases) {
    const v = await new PolarisVerifier().verifyPresentation(presented(c));
    assert.deepEqual([v.decision, v.authentic, v.tokenValue],
                     [c.decision, c.authentic, c.names_the_credential ? pack.token_value : null], c.name);
    if ("reason" in c) assert.deepEqual(v.reasons, [c.reason], c.name);
  }
});

test("a refused wrapper is refused before the issuer is asked", async () => {
  for (const c of WRAPPER.cases) {
    let asked = 0;
    const v = new PolarisVerifier({ issuerUrl: "https://x" });
    (v as any).onlineStatus = async () => { asked++; return { currently_authoritative: true, status: "ACTIVE" }; };
    const out = await v.verifyPresentation(presented(c));
    assert.deepEqual([out.decision, asked], c.decision === "provisional" ? ["accept", 1] : ["reject", 0], c.name);
  }
});

test("the verdict names the credential on every path", async () => {
  const pack = vec("ml-dsa-65-valid.json");
  const paths: [string, (() => Promise<any>) | null, string[] | null, string][] = [
    ["offline", null, null, "provisional"],
    ["an anchor that is not its issuer", null, ["00"], "reject"],
    ["online, authoritative", async () => ({ currently_authoritative: true }), null, "accept"],
    ["online, revoked", async () => ({ currently_authoritative: false, status: "REVOKED" }), null, "reject"],
    ["online, no answer", async () => { throw new Error("connection refused"); }, null, "reject"]];
  for (const [path, status, anchors, decision] of paths) {
    for (const presentation of [{ format: "polaris-presentation/1", credential: pack }, pack]) {
      const v = new PolarisVerifier({ issuerUrl: status ? "https://x" : undefined, anchors });
      (v as any).onlineStatus = status;
      const out = await v.verifyPresentation(presentation);
      assert.deepEqual([out.decision, out.tokenValue], [decision, pack.token_value], path);
    }
  }
});

test("a verdict on no authentic credential names none", async () => {
  const forged = vec("ml-dsa-65-tampered-signature.json");
  for (const presentation of [{ credential: forged }, forged, { credential: null, token_value: "SOMEBODY-ELSE" },
                              "SOMEBODY-ELSE", null, [forged]]) {
    const out = await new PolarisVerifier().verifyPresentation(presentation);
    assert.deepEqual([out.decision, out.authentic, out.tokenValue], ["reject", false, null], JSON.stringify(presentation)?.slice(0, 60));
  }
});

test("an artifact whose format is not a string, or names a prototype member, is unknown", () => {
  const conf = (n: string) => JSON.parse(readFileSync(join(ROOT, "conformance", "vectors", n), "utf8"));
  const ck = conf("epoch-checkpoint-valid.json");
  const now = "2026-06-01T00:00:00Z";
  const good = verifySignedArtifact(ck, now);
  assert.equal(good.authentic, true, good.note ?? "");
  assert.equal(good.fresh, true);
  for (const format of [[ck.format], { a: 1 }, 5, "constructor", "toString", "__proto__", "hasOwnProperty"]) {
    const v = verifySignedArtifact({ ...ck, format }, now);
    assert.equal(v.authentic, false, String(format));
    assert.equal(v.fresh, null, "fresh is not evaluated for an unknown artifact: " + String(format));
    assert.match(v.note ?? "", /unknown or unsupported artifact/, String(format));
  }
});


// 2026-09-29: branches no unit test reached. The conformance runner drives most of these
// formats, but through `node src/conformance.ts` in a child process per case, which this
// suite's coverage does not see; each test pins one here, with a genuine artifact beside
// every refusal so the refusal is the rule's and not a broken fixture's.
test("a registry is authentic only when an active authority of its publisher signed it", () => {
  assert.equal(verifySignedArtifact(conf("registry-valid.json")).authentic, true);
  assert.equal(verifySignedArtifact(conf("registry-impostor.json")).authentic, false,
    "signed by a key the registry does not list for its publisher");
});

test("a trust list is authentic only when an active key of its publisher signed it", () => {
  assert.equal(verifySignedArtifact(conf("trust-list-valid.json")).authentic, true);
  assert.equal(verifySignedArtifact(conf("trust-list-impostor.json")).authentic, false);
});

test("a federation status bundle must commit to the members it carries", () => {
  assert.equal(verifySignedArtifact(conf("federation-status-bundle-valid.json")).authentic, true);
  assert.equal(verifySignedArtifact(conf("federation-status-bundle-commitment-mismatch.json")).authentic, false);
});

test("a pack without a token or signature, or under an unknown algorithm, is refused with its reason", () => {
  const good = vec("ml-dsa-65-valid.json");
  assert.equal(verifyAuthenticity(good).authentic, true);
  const bare = verifyAuthenticity({ ...good, token_value: "" });
  assert.equal(bare.authentic, false);
  assert.match(bare.note ?? "", /missing token_value or signature_hex/);
  const alien = verifyAuthenticity({ ...good, algorithm: "RSA-2048" });
  assert.equal(alien.authentic, false);
  assert.match(alien.note ?? "", /unknown or unaccepted signature algorithm/);
});

test("a signature or key that does not decode is a verification error, never a throw", () => {
  const now = "2026-06-01T00:00:00Z";
  const sa = conf("status-assertion-valid.json");
  assert.equal(verifyStatusAssertion(sa, now).authentic, true);
  const bad = verifyStatusAssertion({ ...sa, signature_hex: "abc" }, now);
  assert.equal(bad.authentic, false);
  assert.match(bad.note ?? "", /verification error/);
  const reg = conf("registry-valid.json");
  const art = verifySignedArtifact({ ...reg, public_key_hex: "abc" });
  assert.equal(art.authentic, false);
  assert.match(art.note ?? "", /verification error/);
});

test("an id-token of another format, or whose signature fails, carries the reason", () => {
  assert.equal(verifyIdToken(conf("id-token-valid.json")).authentic, true);
  const other = verifyIdToken({ format: "polaris-trust-list/1" });
  assert.equal(other.authentic, false);
  assert.match(other.note ?? "", /not a polaris-id-token\/1/);
  const forged = verifyIdToken(conf("id-token-tampered.json"));
  assert.equal(forged.authentic, false);
  assert.equal(forged.fresh, null, "freshness is not judged for a token that is not authentic");
});

test("a cosignature from another witness, or one that does not decode, is not authentic", () => {
  const c = conf("timestamp-anchor-witnessed.json").anchor.cosignatures[0];
  assert.equal(verifyCosignature(c).authentic, true);
  assert.equal(verifyCosignature(c, c.public_key_hex).authentic, true);
  const other = verifyCosignature(c, "00".repeat(32));
  assert.equal(other.authentic, false);
  assert.match(other.note ?? "", /not from the expected witness/);
  const bad = verifyCosignature({ ...c, signature_hex: "abc" });
  assert.equal(bad.authentic, false);
  assert.match(bad.note ?? "", /verification error/);
});

test("a timestamp anchor that is missing, misshapen, for another entry or another log is not anchored", () => {
  const ts = witnessedTs();
  assert.equal(verifyTimestampAnchor(ts, WITNESSED_LOG_KEY, bothWitnesses(ts), 2).anchored, true);
  const cases: [any, RegExp][] = [
    [null, /must be an object/],
    [{ ...ts, anchor: null }, /carries no anchor/],
    [{ ...ts, anchor: { ...ts.anchor, proof: null } }, /must be objects/],
    [{ ...ts, anchor: { ...ts.anchor, proof: { ...ts.anchor.proof, entry_hex: "00" } } }, /not for this timestamp/],
    [{ ...ts, anchor: { ...ts.anchor, proof: { ...ts.anchor.proof, log_id: "another-log" } } }, /is not a polaris-timestamp-log head/],
    [{ ...ts, anchor: { ...ts.anchor, proof: { ...ts.anchor.proof, proof_hex: ["abc"] } } }, /malformed proof/],
  ];
  for (const [t, why] of cases) {
    const v = verifyTimestampAnchor(t, WITNESSED_LOG_KEY, bothWitnesses(ts), 2);
    assert.equal(v.anchored, false, String(why));
    assert.match(v.note ?? "", why);
  }
});

test("a holder chain of the wrong formats, an unknown algorithm or an undecodable proof is not proved", () => {
  const cred = conf("holder-credential.json"), b = conf("holder-binding-valid.json"), p = conf("holder-proof-valid.json");
  const at = (binding: any, proof: any) => verifyHolder(cred, binding, proof, "rp-nonce-1", null, "2026-05-01T00:00:10Z");
  assert.equal(at(b, p).proved, true);
  const cases: [any, any, RegExp][] = [
    [{ ...b, format: "polaris-trust-list/1" }, p, /needs a polaris-holder-binding\/1/],
    [b, { ...p, algorithm: "RSA-2048" }, /unknown or unaccepted signature algorithm/],
    [b, { ...p, signature_hex: "abc" }, /verification error/],
  ];
  for (const [binding, proof, why] of cases) {
    const v = at(binding, proof);
    assert.equal(v.proved, false, String(why));
    assert.match(v.note ?? "", why);
  }
});

test("a trust attestation for another attesting agency or another key, or undecodable, is not authentic", () => {
  const a = conf("trust-attestation-valid.json");
  assert.equal(verifyAttestation(a, a.attesting_agency_id, a.attested_public_key_hex).authentic, true);
  const cases: [any, number | null, string | null, RegExp][] = [
    [a, a.attesting_agency_id + 1, null, /different attesting agency/],
    [a, a.attesting_agency_id, "00".repeat(32), /different attested key/],
    [{ ...a, signature_hex: "abc" }, null, null, /verification error/],
  ];
  for (const [att, agency, key, why] of cases) {
    const v = verifyAttestation(att, agency, key);
    assert.equal(v.authentic, false, String(why));
    assert.match(v.note ?? "", why);
  }
});

test("the right-most leaf of an unbalanced tree is proved by its one-node path", () => {
  // Size 5: the root is H(H(H(l0,l1),H(l2,l3)), l4), so leaf 4's path is the left subtree
  // alone, and the walk climbs the levels where leaf 4 has no sibling.
  const node = (a: Uint8Array, b: Uint8Array) => sha3_256(Uint8Array.of(1, ...a, ...b));
  const l = [0, 1, 2, 3, 4].map((i) => new Uint8Array(32).fill(i + 1));
  const left = node(node(l[0], l[1]), node(l[2], l[3]));
  const root = node(left, l[4]);
  assert.equal(verifyInclusion(4, 5, l[4], root, [left]), true);
  assert.equal(verifyInclusion(4, 5, l[4], node(l[4], left), [left]), false, "the order of a node's children matters");
  assert.equal(verifyInclusion(3, 5, l[4], root, [left]), false, "the same path does not prove another index");
});

// 2026-10-21: the walk read the index and the size with 32-bit operators. Past 2**31 `sn >>= 1`
// went negative and never reached 0, so index 0 of a tree of 2**31 + 1 leaves was false here and
// true in polaris-verify and the Python SDK; and at 2**32 + 1 leaves the size wrapped to 0 after
// one step, so a two-leaf tree's one-node path proved index 0 here alone. Index 0's siblings all
// sit to its right and the last leaf's to its left, so each root below is folded by RFC 6962 alone.
test("an index or a size past 2**31 is walked exactly, to 2**53 - 1", () => {
  const node = (a: Uint8Array, b: Uint8Array) => sha3_256(Uint8Array.of(1, ...a, ...b));
  const leaf = new Uint8Array(32).fill(0x11);
  const path = (k: number) => Array.from({ length: k }, (_, i) => new Uint8Array(32).fill(0x20 + i));
  const first = (k: number) => path(k).reduce((r, p) => node(r, p), leaf);
  const last = (k: number) => path(k).reduce((r, p) => node(p, r), leaf);
  for (const [n, k] of [[2 ** 31 - 1, 31], [2 ** 31, 31], [2 ** 31 + 1, 32], [2 ** 32, 32], [2 ** 53 - 1, 53]]) {
    assert.equal(verifyInclusion(0, n, leaf, first(k), path(k)), true, `index 0 of ${n}`);
    assert.equal(verifyInclusion(0, n, leaf, first(k + 1), path(k + 1)), false, `a path one node too long for ${n}`);
    assert.equal(verifyInclusion(0, n, leaf, first(k - 1), path(k - 1)), false, `a path one node short for ${n}`);
  }
  assert.equal(verifyInclusion(0, 2 ** 32 + 1, leaf, first(1), path(1)), false,
               "a two-leaf tree's one-node path does not prove index 0 of 2**32 + 1 leaves");
  // The last leaf of 2**31 + 1 has one sibling, the subtree of the first 2**31; that of 2**53 - 1
  // has 52, one for each full subtree to its left.
  assert.equal(verifyInclusion(2 ** 31, 2 ** 31 + 1, leaf, last(1), path(1)), true, "the last leaf of 2**31 + 1");
  assert.equal(verifyInclusion(2 ** 53 - 2, 2 ** 53 - 1, leaf, last(52), path(52)), true, "the last leaf of 2**53 - 1");
  assert.equal(verifyInclusion(2 ** 31 - 1, 2 ** 31 + 1, leaf, last(1), path(1)), false,
               "the same path does not prove another index");
});

test("an OK status answer decides the presentation: active accepts, anything else rejects", async () => {
  const saved = globalThis.fetch;
  const answer = (body: any) => (async (url: string) => String(url).endsWith("/oauth/token")
    ? { ok: true, status: 200, json: async () => ({ access_token: "t", expires_in: 300 }) }
    : { ok: true, status: 200, json: async () => body }) as any;
  try {
    const v = () => new PolarisVerifier({ issuerUrl: "https://x", clientId: "c", clientSecret: "s" });
    globalThis.fetch = answer({ currently_authoritative: true, status: "ACTIVE" });
    const yes = await v().verifyPresentation(PRES());
    assert.equal(yes.decision, "accept");
    assert.equal(yes.status, "ACTIVE");
    globalThis.fetch = answer({ currently_authoritative: false, status: "REVOKED" });
    const no = await v().verifyPresentation(PRES());
    assert.equal(no.decision, "reject");
    assert.match((no.reasons ?? []).join(" "), /status=REVOKED/);
  } finally {
    globalThis.fetch = saved;
  }
});

test("a hex field holds hex digits and nothing else", () => {
  // parseInt stops at the first character it cannot read, so "eg" decoded as 0x0e: a genuine
  // signature re-spelled that way verified here and in no other verifier. A space between
  // bytes, which the Python verifiers used to skip, is refused too.
  const good = vec("ml-dsa-65-valid.json");
  assert.equal(verifyAuthenticity(good).authentic, true);
  const sig: string = good.signature_hex, pk: string = good.public_key_hex;
  const zero = (h: string) => [...h].findIndex((c, k) => k % 2 === 0 && c === "0");
  const respell = (h: string) => { const i = zero(h); return h.slice(0, i) + h[i + 1] + "g" + h.slice(i + 2); };
  for (const pack of [{ ...good, signature_hex: respell(sig) }, { ...good, public_key_hex: respell(pk) },
                      { ...good, signature_hex: sig.slice(0, 2) + " " + sig.slice(2) }]) {
    const v = verifyAuthenticity(pack);
    assert.equal(v.authentic, false);
    assert.match(v.note ?? "", /bad hex/);
  }
});

// Code scanning (js/polynomial-redos, 2026-09-30): the constructor trimmed the issuer URL with
// /\/+$/, which takes time quadratic in a run of slashes that is not at the end. It is the
// caller's own configuration, so this is hygiene rather than an attack, but the replacement has
// to trim exactly what the expression trimmed, and in linear time.
test("the issuer URL loses its trailing slashes and nothing else", async () => {
  const saved = globalThis.fetch;
  const urls: string[] = [];
  globalThis.fetch = (async (url: string) => {
    urls.push(url);
    return { ok: true, status: 200, json: async () => ({ access_token: "t", expires_in: 300 }) };
  }) as any;
  try {
    for (const [given, base] of [["https://x", "https://x"], ["https://x/", "https://x"],
                                 ["https://x///", "https://x"], ["https://x/a//b/", "https://x/a//b"],
                                 ["https://x/a", "https://x/a"]]) {
      const v = new PolarisVerifier({ issuerUrl: given, clientId: "c", clientSecret: "s" });
      await (v as any).accessToken();
      assert.equal(urls.pop(), `${base}/api/v1/oauth/token`, given);
    }
  } finally {
    globalThis.fetch = saved;
  }
});

// The status check carries the client secret (Basic) and then a bearer. Until 2026-10-15 an http
// issuerUrl was used as given, and fetch followed redirects, dropping Authorization only on a
// cross-origin one. Now https is required unless the caller asks for http, and no redirect is
// followed. Real local servers: a stubbed fetch would not show what fetch itself does.
async function localIssuer(redirectTo?: string, code = 302) {
  const { createServer } = await import("node:http");
  const seen: [string, string, string | undefined][] = [];
  const server = createServer((req, res) => {
    seen.push([req.method ?? "", req.url ?? "", req.headers.authorization]);
    req.resume();
    req.on("end", () => {
      if (redirectTo) {
        res.writeHead(code, { Location: redirectTo + (req.url ?? ""), "Content-Length": "0" });
        res.end();
        return;
      }
      const body = JSON.stringify({ access_token: "t", expires_in: 300, currently_authoritative: true, status: "ACTIVE" });
      res.writeHead(200, { "Content-Type": "application/json", "Content-Length": String(Buffer.byteLength(body)) });
      res.end(body);
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as any).port;
  return { url: `http://127.0.0.1:${port}`, seen,
           close: () => new Promise<void>((resolve) => { server.closeAllConnections(); server.close(() => resolve()); }) };
}

test("an http issuerUrl is refused unless the caller asks for it", async () => {
  const issuer = await localIssuer();
  try {
    const refused = new PolarisVerifier({ issuerUrl: issuer.url, clientId: "c", clientSecret: "s" });
    const out = await refused.verifyPresentation(PRES());
    assert.equal(out.decision, "reject");
    assert.match((out.reasons ?? []).join(" "), /https/);
    assert.equal(issuer.seen.length, 0, "the secret went out over http");
    const asked = new PolarisVerifier({ issuerUrl: issuer.url, clientId: "c", clientSecret: "s", allowInsecureHttp: true });
    assert.equal((await asked.verifyPresentation(PRES())).decision, "accept");
    assert.deepEqual(issuer.seen.map(([m, p]) => [m, p]), [["POST", "/api/v1/oauth/token"], ["POST", "/api/v1/verify"]]);
  } finally {
    await issuer.close();
  }
});

test("a redirect is not followed and no request reaches the other host", async () => {
  const elsewhere = await localIssuer();
  try {
    for (const code of [301, 302, 303, 307, 308]) {
      const issuer = await localIssuer(elsewhere.url, code);
      try {
        const v = new PolarisVerifier({ issuerUrl: issuer.url, clientId: "c", clientSecret: "s", allowInsecureHttp: true });
        assert.equal((await v.verifyPresentation(PRES())).decision, "reject", String(code));
        (v as any).bearer = "bearer-secret";
        (v as any).bearerExp = Infinity;
        assert.equal((await v.verifyPresentation(PRES())).decision, "reject", String(code));
        assert.equal(issuer.seen.length, 2, String(code));
        assert.equal(elsewhere.seen.length, 0, `a ${code} carried a request to another host`);
      } finally {
        await issuer.close();
      }
    }
  } finally {
    await elsewhere.close();
  }
});

test("a long run of slashes inside the issuer URL is trimmed in linear time", () => {
  const url = "https://x" + "/".repeat(200_000) + "y" + "/".repeat(3);
  const started = Date.now();
  const v = new PolarisVerifier({ issuerUrl: url });
  assert.ok(Date.now() - started < 1000, `took ${Date.now() - started} ms`);
  assert.equal((v as any).issuerUrl, url.slice(0, -3));
});


test("the FN-DSA family (FIPS 206, in development): a genuine Falcon-padded-1024 pack verifies, and only that", () => {
  const conf = (n: string) => JSON.parse(readFileSync(join(ROOT, "conformance", "vectors", n), "utf8"));
  const good = conf("pack-fndsa1024-valid.json");
  assert.equal(verifyAuthenticity(good).authentic, true);
  assert.equal(verifyAuthenticity(conf("pack-fndsa1024-tampered.json")).authentic, false);
  // Category 1 is below the floor even when the signature is genuine.
  assert.equal(verifyAuthenticity(conf("pack-fndsa512-unaccepted.json")).authentic, false);
  // The same Falcon bytes claiming a different family must not verify.
  assert.equal(verifyAuthenticity({ ...good, algorithm: "ML-DSA-65" }).authentic, false);
});


// verifyCrossAuthority reads a supplied revocation feed only when its `format` is
// polaris-revocation-feed/1, and it, verifyExchangeRequest and verifyExchangeReceipt read trust
// edges only off a polaris-federation-manifest/1, as polaris-verify does. Every artifact here is
// signed by an ML-DSA-65 key the test makes.
const XA_NOW = "2026-05-01T00:00:30Z";
const XA_ISSUED = "2026-05-01T00:00:00Z";
const XA_EXPIRES = "2026-05-02T00:00:00Z";
const XA_HOME = { agency_id: 1, name: "Home Authority" };
const XA_ISSUER = { agency_id: 2, name: "Issuing Authority" };
const XA_KEYS: Record<string, string[]> = {
  "polaris-epoch-checkpoint/1": ["format", "authority", "epoch", "prev", "as_of", "issued_at", "expires_at", "algorithm"],
  "polaris-revocation-feed/1": ["format", "authority", "epoch_number", "as_of", "revoked_root_hex", "revoked_count",
    "revoked_leaves", "issued_at", "expires_at", "algorithm"],
  "polaris-federation-manifest/1": ["format", "authority", "anchors", "attestations", "epoch", "revocation",
    "issued_at", "expires_at", "algorithm"],
  "polaris-trust-attestation/1": ["format", "attesting_agency_id", "attested_agency_id", "attested_public_key_hex",
    "context_id", "attested_date", "valid_until", "algorithm"],
  "polaris-exchange-request/1": ["format", "requester", "target", "context_id", "request_hash", "nonce", "issued_at",
    "algorithm"],
  "polaris-exchange-receipt/1": ["format", "requester", "responder", "context_id", "request_hash", "response_hash",
    "authorized_via", "occurred_at", "algorithm"],
  "polaris-exchange-mint/1": ["format", "requester_public_key_hex", "context_id", "request_hash", "response_hash",
    "responder_agency_id", "occurred_at"],
  "polaris-trust-list/1": ["format", "publisher", "keys", "issued_at", "expires_at", "algorithm"],
  "polaris-registry/1": ["format", "publisher", "instance", "authorities", "contexts", "trust", "relying_parties",
    "issued_at", "expires_at", "algorithm"],
  "polaris-status-assertion/1": ["format", "token_value", "status", "issued_at", "expires_at"],
  "polaris-id-token/1": ["format", "iss", "sub", "aud", "nonce", "context_id", "disclosure_level", "acr",
    "enrollment", "auth_time", "iat", "exp", "algorithm"],
};
const xaHex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const xaEnc = (x: string) => new TextEncoder().encode(x);
const xaSha3Hex = (x: string) => xaHex(sha3_256(xaEnc(x)));

async function xaKey(seed: number) {
  const { ml_dsa65 } = await import("@noble/post-quantum/ml-dsa.js");
  const k = ml_dsa65.keygen(new Uint8Array(32).fill(seed));
  const pk = xaHex(k.publicKey);
  return {
    pk,
    sign(body: any) {
      const rest = { ...body };
      delete rest.signature_hex;
      delete rest.public_key_hex;
      const statement = Object.fromEntries(XA_KEYS[rest.format].map((f) => [f, rest[f] ?? null]));
      const digest = sha3_256(xaEnc(__canonicalJsonForTest(statement)));
      return { ...rest, signature_hex: xaHex(ml_dsa65.sign(digest, k.secretKey)), public_key_hex: pk };
    },
    pack(tv: string) {
      return { format: "polaris-authenticity-pack/1", token_value: tv, algorithm: "ML-DSA-65", public_key_hex: pk,
               signature_hex: xaHex(ml_dsa65.sign(sha3_256(xaEnc(tv)), k.secretKey)) };
    },
  };
}

const xaCheckpoint = (authority: any) => ({
  format: "polaris-epoch-checkpoint/1", authority,
  epoch: { number: 7, root_hex: "ab".repeat(32), committed_count: 3, valid_until: null },
  prev: { number: 6, root_hex: "cd".repeat(32) }, as_of: XA_ISSUED, issued_at: XA_ISSUED, expires_at: XA_EXPIRES,
  algorithm: "ML-DSA-65" });

function xaFeed(authority: any, leaves: string[], issued = XA_ISSUED, expires = XA_EXPIRES) {
  const uniq = [...new Set(leaves.map((x) => x.toLowerCase()))].sort();
  return { format: "polaris-revocation-feed/1", authority, epoch_number: 7, as_of: issued,
           revoked_root_hex: xaSha3Hex(uniq.join("\n")), revoked_count: uniq.length, revoked_leaves: uniq,
           issued_at: issued, expires_at: expires, algorithm: "ML-DSA-65" };
}

const xaManifest = (authority: any, anchorKeys: string[], attestations: any[]) => ({
  format: "polaris-federation-manifest/1", authority,
  anchors: anchorKeys.map((k) => ({ public_key_hex: k, status: "active" })), attestations,
  epoch: null, revocation: null, issued_at: XA_ISSUED, expires_at: XA_EXPIRES, algorithm: "ML-DSA-65" });

function xaEdge(attestedKey: string, signer?: { sign(b: any): any }) {
  const edge = { attesting_agency_id: XA_HOME.agency_id, attested_agency_id: 9, attested_public_key_hex: attestedKey,
                 context_id: 1 };
  if (!signer) return edge;
  return signer.sign({ ...edge, format: "polaris-trust-attestation/1", attested_date: "2026-04-30",
                       valid_until: "2026-06-01T00:00:00Z", algorithm: "ML-DSA-65" });
}

test("an artifact of another format signed by the issuer is refused as the revocation feed", async () => {
  const home = await xaKey(11), issuer = await xaKey(12);
  const pack = issuer.pack("XA-FEED-0001");
  const manifest = home.sign(xaManifest(XA_HOME, [home.pk], [xaEdge(issuer.pk)]));
  const checkpoint = issuer.sign(xaCheckpoint(XA_ISSUER));
  for (const [label, feed] of [
    ["the issuer's epoch checkpoint", checkpoint],
    ["the issuer's epoch checkpoint with an unsigned revoked_leaves", { ...checkpoint, revoked_leaves: [] }],
    ["a manifest the issuer's key signed", issuer.sign(xaManifest(XA_ISSUER, [issuer.pk], []))],
  ] as [string, any][]) {
    assert.equal(verifySignedArtifact(feed, XA_NOW).authentic, true, label + " is authentic as itself");
    const v = verifyCrossAuthority(pack, 1, [manifest], [home.pk], feed, XA_NOW);
    assert.deepEqual([v.decision, v.reason], ["reject", "the revocation feed is not a polaris-revocation-feed/1"], label);
  }
});

test("a real revocation feed decides as before", async () => {
  const home = await xaKey(11), issuer = await xaKey(12), stranger = await xaKey(13);
  const tv = "XA-FEED-0001";
  const pack = issuer.pack(tv);
  const manifest = home.sign(xaManifest(XA_HOME, [home.pk], [xaEdge(issuer.pk)]));
  const decide = (feed: any) => verifyCrossAuthority(pack, 1, [manifest], [home.pk], feed, XA_NOW);
  assert.equal(decide(null).decision, "accept", "no feed: the attestation decision alone");
  assert.equal(decide(issuer.sign(xaFeed(XA_ISSUER, ["ef".repeat(32)]))).decision, "accept",
    "the issuer's real feed listing another leaf");
  const revoked = decide(issuer.sign(xaFeed(XA_ISSUER, [xaSha3Hex(tv)])));
  assert.equal(revoked.decision, "reject");
  assert.match(revoked.reason ?? "", /revoked/);
  for (const [label, feed] of [
    ["a feed signed by a stranger", stranger.sign(xaFeed(XA_ISSUER, []))],
    ["an expired real feed", issuer.sign(xaFeed(XA_ISSUER, [], "2026-04-01T00:00:00Z", "2026-04-02T00:00:00Z"))],
  ] as [string, any][]) {
    const v = decide(feed);
    assert.equal(v.decision, "reject", label);
    assert.match(v.reason ?? "", /not authentic, fresh, and bound/, label);
  }
});

async function xaManifestFixture() {
  const home = await xaKey(21), own = await xaKey(22);
  const unsigned = xaEdge(own.pk), signed = xaEdge(own.pk, own);
  const ownAnchor = [{ public_key_hex: own.pk, status: "active" }];
  const checkpoint = home.sign(xaCheckpoint(XA_HOME));
  const feed = home.sign(xaFeed(XA_HOME, []));
  const substitutes: [string, any][] = [
    ["an epoch checkpoint carrying an edge", { ...checkpoint, attestations: [unsigned] }],
    ["a revocation feed carrying an edge", { ...feed, attestations: [unsigned] }],
    ["an epoch checkpoint carrying an anchor and an edge it signed",
     { ...checkpoint, anchors: ownAnchor, attestations: [signed] }],
    ["a revocation feed carrying an anchor and an edge it signed",
     { ...feed, anchors: ownAnchor, attestations: [signed] }],
  ];
  const body = { account: "notional-7", ask: "balance" };
  const request = own.sign({
    format: "polaris-exchange-request/1", requester: { agency_id: 9, public_key_hex: own.pk },
    target: { agency_id: 1 }, context_id: 1, request_hash: xaSha3Hex(__canonicalJsonForTest(body)),
    nonce: "n-1", issued_at: XA_ISSUED, algorithm: "ML-DSA-65" });
  const receipt = home.sign({
    format: "polaris-exchange-receipt/1", requester: { agency_id: 9, public_key_hex: own.pk },
    responder: { agency_id: 1 }, context_id: 1, request_hash: "aa".repeat(32), response_hash: "bb".repeat(32),
    authorized_via: null, occurred_at: XA_ISSUED, algorithm: "ML-DSA-65" });
  return { home, own, pack: own.pack("XA-MANIFEST-0001"), substitutes, request, receipt,
           real: home.sign(xaManifest(XA_HOME, [home.pk], [unsigned])),
           realSigned: home.sign(xaManifest(XA_HOME, [home.pk], [xaEdge(own.pk, home)])) };
}

test("another format carrying an edge is not a manifest for the cross-authority decision", async () => {
  const f = await xaManifestFixture();
  for (const [label, sub] of f.substitutes) {
    assert.equal(verifySignedArtifact(sub, XA_NOW).authentic, true, label + " is authentic as itself");
    for (const requireSigned of [false, true]) {
      const v = verifyCrossAuthority(f.pack, 1, [sub], [f.home.pk], null, XA_NOW, requireSigned);
      assert.deepEqual([v.decision, v.issuerTrusted, v.via ?? null], ["reject", false, null],
        `${label}, requireSignedAttestation ${requireSigned}`);
    }
  }
});

test("another format carrying an edge is not a manifest for an exchange request", async () => {
  const f = await xaManifestFixture();
  for (const [label, sub] of f.substitutes) {
    const v = verifyExchangeRequest(f.request, null, [sub], undefined, XA_NOW);
    assert.equal(v.authentic, true, v.note ?? "");
    assert.deepEqual([v.requesterAuthorized, v.attestationSigned], [false, null], label);
  }
});

test("another format carrying an edge is not a manifest for an exchange receipt", async () => {
  const f = await xaManifestFixture();
  for (const [label, sub] of f.substitutes) {
    const v = verifyExchangeReceipt(f.receipt, XA_NOW, [sub]);
    assert.equal(v.authentic, true, v.note ?? "");
    assert.deepEqual([v.requesterAuthorized, v.via, v.attestationSigned], [false, null, null], label);
  }
});

test("a real federation manifest decides as before", async () => {
  const f = await xaManifestFixture();
  const decide = (m: any, requireSigned: boolean) =>
    verifyCrossAuthority(f.pack, 1, [m], [f.home.pk], null, XA_NOW, requireSigned);
  let v = decide(f.real, false);
  assert.deepEqual([v.decision, v.via, v.attestationSigned], ["accept", XA_HOME, false]);
  assert.equal(decide(f.real, true).decision, "reject", "an unsigned edge, a signature required");
  v = decide(f.realSigned, true);
  assert.deepEqual([v.decision, v.via, v.attestationSigned], ["accept", XA_HOME, true]);
  for (const [m, signed] of [[f.real, false], [f.realSigned, true]] as [any, boolean][]) {
    const q = verifyExchangeRequest(f.request, null, [m], undefined, XA_NOW);
    assert.deepEqual([q.requesterAuthorized, q.attestationSigned], [true, signed]);
    const r = verifyExchangeReceipt(f.receipt, XA_NOW, [m]);
    assert.deepEqual([r.requesterAuthorized, r.via, r.attestationSigned], [true, XA_HOME, signed]);
  }
});


// WIRE-SPEC section 4, rule 4: verifyCrossAuthority reads the relying party's trust list for the
// issuer's key and for the key of the authority that vouches for the issuer, as polaris-verify
// does. H and K are trusted authorities, L the list's publisher, also trusted, I the issuer both
// vouch for, X an issuer H vouches for and no list carries, S a stranger, R a second active root of
// H. The Python SDK carries the same cases (TrustListGuardsTheDecisionTests).
const TL_COMPROMISED = { status: "compromised", compromised_at: "2026-04-01T00:00:00Z" };
const TL_RETIRED = { status: "retired", retired_at: "2026-04-01T00:00:00Z" };
const TL_UNREADABLE = "the supplied trust list has an entry whose key cannot be read";
const TL_ISSUER = "the issuer key is listed COMPROMISED by a trusted trust list";
const TL_VOUCHER = "the key of the authority that vouches for this issuer is listed COMPROMISED by a trusted trust list";

async function tlFixture() {
  const names = ["H", "K", "L", "I", "X", "S", "R"];
  const key: Record<string, any> = {}, who: Record<string, any> = {};
  for (const [i, n] of names.entries()) {
    key[n] = await xaKey(61 + i);
    who[n] = { agency_id: i + 1, name: n };
  }
  const manifest = (n: string, issuers: string[]) =>
    key[n].sign(xaManifest(who[n], [key[n].pk], issuers.map((i) => xaEdge(key[i].pk))));
  const h = manifest("H", ["I", "X"]), k = manifest("K", ["I"]);
  const pack: Record<string, any> = { I: key.I.pack("XA-LIST-I"), X: key.X.pack("XA-LIST-X") };
  // A manifest of H with two active roots, signed by the first, H, carrying edges [issuer, signer].
  const byTwoRoots = (...edges: [string, string | null][]) =>
    key.H.sign(xaManifest(who.H, [key.H.pk, key.R.pk], edges.map(([i, s]) => xaEdge(key[i].pk, s ? key[s] : undefined))));
  // `before` and `after` are further entries, [key, changes], under another agency.
  type More = [string, any][];
  const trustList = (changed: Record<string, any> = {}, signer = "L", issued = XA_ISSUED, expires = XA_EXPIRES,
                     before: More = [], after: More = []) => {
    const more = (entries: More) => entries.map(([n, c]) => ({ agency_id: 77, public_key_hex: key[n].pk, status: "active", ...c }));
    const keys: any[] = [...more(before), ...["H", "K", "L", "I"].map((n) => ({ agency_id: who[n].agency_id, public_key_hex: key[n].pk,
      status: "active", registered_at: "2026-01-01T00:00:00Z", ...(changed[n] ?? {}) })), ...more(after)];
    if (signer === "S") keys.push({ agency_id: who.S.agency_id, public_key_hex: key.S.pk, status: "active" } as any);
    return key[signer].sign({ format: "polaris-trust-list/1", publisher: who[signer], keys, issued_at: issued,
                              expires_at: expires, algorithm: "ML-DSA-65" });
  };
  const verdict = (tl: any, o: { who?: string; manifests?: any[]; now?: string; strict?: any } = {}) =>
    verifyCrossAuthority(pack[o.who ?? "I"], 1, o.manifests ?? [h], [key.H.pk, key.K.pk, key.L.pk], null,
                         o.now ?? XA_NOW, o.strict ?? false, tl);
  const also = (before: More, after: More, changed: Record<string, any> = {}) =>
    trustList(changed, "L", XA_ISSUED, XA_EXPIRES, before, after);
  return { key, who, h, k, pack, trustList, also, byTwoRoots, verdict };
}
const tlSaid = (v: any) => [v.decision, v.reason ?? null, v.keyStatus, v.voucherKeyStatus];

test("a trust list refuses a compromised issuer key and a compromised voucher key", async () => {
  const f = await tlFixture();
  let v = f.verdict(f.trustList({ I: TL_COMPROMISED }));
  assert.deepEqual(tlSaid(v), ["reject", TL_ISSUER, "compromised", "active"]);
  assert.equal(v.issuerTrusted, false);
  const voucher = f.trustList({ H: TL_COMPROMISED });
  for (const [who, listed] of [["I", "active"], ["X", "unlisted"]] as [string, string][]) {
    v = f.verdict(voucher, { who });
    assert.deepEqual(tlSaid(v), ["reject", TL_VOUCHER, listed, "compromised"], "issuer " + who);
    assert.deepEqual([v.issuerTrusted, v.via ?? null, v.attestationSigned ?? null], [false, null, null]);
  }
  v = f.verdict(f.trustList({ H: TL_COMPROMISED, I: TL_COMPROMISED }));
  assert.deepEqual(tlSaid(v), ["reject", TL_ISSUER, "compromised", "compromised"], "both");
});

test("a refused voucher is passed over for another that vouches", async () => {
  const f = await tlFixture();
  for (const state of [TL_COMPROMISED, { status: "suspended" }]) {
    for (const manifests of [[f.h, f.k], [f.k, f.h]]) {
      const v = f.verdict(f.trustList({ H: state }), { manifests });
      assert.deepEqual(tlSaid(v), ["accept", null, "active", "active"], state.status);
      assert.deepEqual(v.via, f.who.K);
    }
  }
});

test("the first voucher refused is the one named", async () => {
  // In the order the manifests, and the attestations in each, were given.
  const f = await tlFixture();
  const tl = f.trustList({ H: TL_COMPROMISED, K: { status: "suspended" } });
  const two = f.also([], [["R", TL_COMPROMISED], ["S", { status: "suspended" }]]);
  const oneManifest = (...signers: string[]) => [f.key.H.sign(xaManifest(f.who.H, [f.key.H.pk, f.key.R.pk, f.key.S.pk],
    signers.map((s) => xaEdge(f.key.I.pk, f.key[s]))))];
  for (const [label, given, manifests, word] of [
    ["H, K", tl, [f.h, f.k], "compromised"], ["K, H", tl, [f.k, f.h], "unknown"],
    ["R, S", two, oneManifest("R", "S"), "compromised"], ["S, R", two, oneManifest("S", "R"), "unknown"],
  ] as [string, any, any[], string][]) {
    const v = f.verdict(given, { manifests });
    assert.deepEqual([v.decision, v.keyStatus, v.voucherKeyStatus], ["reject", "active", word], label);
    assert.match(v.reason ?? "", word === "compromised" ? /listed COMPROMISED/ : /does not recognize/, label);
  }
});

test("a retirement or registration that cannot be read counts against the key, and refuses nothing", async () => {
  const f = await tlFixture();
  const early = "2026-04-01T00:00:00Z", late = "2027-01-01T00:00:00Z";
  for (const bad of ["soon", "", 5, false]) {
    for (const [state, word] of [
      [{ retired_at: bad }, "retired"], [{ retired_at: bad, registered_at: late }, "unlisted"],
      [{ registered_at: bad }, "unlisted"], [{ registered_at: bad, retired_at: early }, "retired"],
      [{ registered_at: bad, retired_at: late }, "unlisted"], [{ registered_at: bad, retired_at: bad }, "retired"],
      [{ registered_at: bad, status: "retired" }, "retired"],
    ] as [any, string][]) {
      const label = JSON.stringify(state);
      assert.deepEqual(tlSaid(f.verdict(f.trustList({ I: state }))), ["accept", null, word, "active"], label);
      assert.deepEqual(tlSaid(f.verdict(f.trustList({ H: state }))), ["accept", null, "active", word], label);
    }
    for (const [status, word] of [["compromised", "compromised"], ["suspended", "unknown"]]) {
      const v = f.verdict(f.trustList({ I: { registered_at: bad, status } }));
      assert.deepEqual([v.decision, v.keyStatus], ["reject", word], status + " " + JSON.stringify(bad));
    }
  }
  const none = f.verdict(f.trustList({ I: { registered_at: null, retired_at: null, compromised_at: null } }));
  assert.deepEqual(tlSaid(none), ["accept", null, "active", "active"], "null is absent, not unreadable");
});

test("a trust list that is not usable is never read as no list", async () => {
  const f = await tlFixture();
  const good = f.trustList();
  for (const [label, tl] of [
    ["forged", { ...good, signature_hex: f.h.signature_hex }],
    ["edited", { ...good, keys: good.keys.slice(0, -1) }],
    ["stale", f.trustList({}, "L", "2026-04-01T00:00:00Z", "2026-04-02T00:00:00Z")],
    ["published by a stranger", f.trustList({}, "S")],
    ["another artifact", f.h], ["an empty object", {}], ["not an object", "x"], ["an empty list", []], ["false", false],
  ] as [string, any][]) {
    const v = f.verdict(tl);
    assert.deepEqual(tlSaid(v), ["reject", "the supplied trust list is not authentic, fresh and trusted", null, null], label);
    assert.equal(v.issuerTrusted, false, label);
  }
});

test("a status word outside the vocabulary is refused for either key", async () => {
  const f = await tlFixture();
  for (const status of ["COMPROMISED", "suspended", null, 1]) {
    let v = f.verdict(f.trustList({ I: { status } }));
    assert.deepEqual([v.decision, v.keyStatus, v.voucherKeyStatus], ["reject", "unknown", "active"], String(status));
    assert.match(v.reason ?? "", /gives this issuer key a status this verifier does not recognize/);
    v = f.verdict(f.trustList({ H: { status } }));
    assert.deepEqual([v.decision, v.keyStatus, v.voucherKeyStatus], ["reject", "active", "unknown"], String(status));
    assert.match(v.reason ?? "", /gives the key of the authority that vouches for this issuer a status/);
  }
});

test("a compromise counts from its own instant", async () => {
  const f = await tlFixture();
  const at = { status: "compromised", compromised_at: "2026-05-01T12:00:00Z" };
  for (const [who, reason] of [["I", TL_ISSUER], ["H", TL_VOUCHER]] as [string, string][]) {
    const tl = f.trustList({ [who]: at });
    assert.deepEqual(tlSaid(f.verdict(tl)), ["accept", null, "active", "active"], who);
    const after = f.verdict(tl, { now: "2026-05-01T20:00:00Z" });
    assert.deepEqual([after.decision, after.reason], ["reject", reason], who);
  }
});

test("a trust list that carries a key for two agencies is read from every entry", async () => {
  const f = await tlFixture();
  const later = { registered_at: "2027-01-01T00:00:00Z" };
  for (const [label, one, other, word] of [
    ["active, compromised", {}, TL_COMPROMISED, "compromised"],
    ["retired, compromised", TL_RETIRED, TL_COMPROMISED, "compromised"],
    ["not registered yet, compromised", later, TL_COMPROMISED, "compromised"],
    ["active, an unknown word", {}, { status: "suspended" }, "unknown"],
    ["retired, active", TL_RETIRED, {}, "active"],
    ["not registered yet, retired", later, TL_RETIRED, "retired"],
  ] as [string, any, any, string][]) {
    const decision = ["compromised", "unknown"].includes(word) ? "reject" : "accept";
    for (const key of ["I", "H"]) {
      const want = key === "I" ? [decision, word, "active"] : [decision, "active", word];
      for (const tl of [f.also([[key, one]], [], { [key]: other }), f.also([], [[key, one]], { [key]: other })]) {
        const v = f.verdict(tl);
        assert.deepEqual([v.decision, v.keyStatus, v.voucherKeyStatus], want, key + ": " + label);
      }
    }
  }
});

test("a compromise counts whatever else its entry in the trust list says", async () => {
  const f = await tlFixture();
  const ahead = "2027-01-01T00:00:00Z";
  for (const [label, state, word] of [
    ["registered ahead", { ...TL_COMPROMISED, registered_at: ahead }, "compromised"],
    ["the word active", { ...TL_COMPROMISED, status: "active" }, "compromised"],
    ["the word retired", { ...TL_COMPROMISED, status: "retired" }, "compromised"],
    ["an unreadable instant", { compromised_at: "soon" }, "compromised"],
    ["an unknown word, registered ahead", { status: "suspended", registered_at: ahead }, "unknown"],
  ] as [string, any, string][]) {
    let v = f.verdict(f.trustList({ I: state }));
    assert.deepEqual([v.decision, v.keyStatus, v.voucherKeyStatus], ["reject", word, "active"], label);
    v = f.verdict(f.trustList({ H: state }));
    assert.deepEqual([v.decision, v.keyStatus, v.voucherKeyStatus], ["reject", "active", word], label);
  }
});

test("a trust list is read for the key that signed the edge too", async () => {
  const f = await tlFixture();
  const manifests = [f.byTwoRoots(["I", "R"], ["X", "R"])];
  for (const strict of [false, true]) {
    for (const [state, want] of [
      [[["R", {}]], ["accept", null, "active", "active"]],
      [[["R", TL_COMPROMISED]], ["reject", TL_VOUCHER, "active", "compromised"]],
      [[["R", TL_RETIRED]], ["accept", null, "active", "retired"]],
      [[], ["accept", null, "active", "unlisted"]],
    ] as [[string, any][], any[]][]) {
      assert.deepEqual(tlSaid(f.verdict(f.also([], state), { manifests, strict })), want);
    }
    // The other way round: an edge under the good root does not clear the manifest's key.
    assert.deepEqual(tlSaid(f.verdict(f.also([], [["R", {}]], { H: TL_COMPROMISED }), { manifests, strict })),
                     ["reject", TL_VOUCHER, "active", "compromised"]);
    assert.deepEqual(tlSaid(f.verdict(f.also([], [["R", {}]], { H: TL_RETIRED }), { manifests, strict })),
                     ["accept", null, "active", "retired"]);
    assert.deepEqual(tlSaid(f.verdict(f.also([], [["R", TL_COMPROMISED]]), { manifests, strict, who: "X" })),
                     ["reject", TL_VOUCHER, "unlisted", "compromised"]);
  }
  const tl = f.also([], [["R", TL_COMPROMISED]]);
  for (const [label, others, via] of [
    ["another edge of the same manifest", [f.byTwoRoots(["I", "R"], ["I", "H"])], "H"],
    ["an unsigned edge", [f.byTwoRoots(["I", "R"], ["I", null])], "H"],
    ["another authority", [f.byTwoRoots(["I", "R"]), f.k], "K"],
  ] as [string, any[], string][]) {
    const v = f.verdict(tl, { manifests: others });
    assert.deepEqual(tlSaid(v), ["accept", null, "active", "active"], label);
    assert.deepEqual(v.via, f.who[via], label);
  }
});

test("a trust list with an entry that names no readable key is not usable", async () => {
  const f = await tlFixture();
  const k = f.key.I.pk;
  for (const bad of [" " + k, k + "\n", "0x" + k, [k], "", null, 7]) {
    const v = f.verdict(f.trustList({ I: { ...TL_COMPROMISED, public_key_hex: bad } }));
    assert.deepEqual(tlSaid(v), ["reject", TL_UNREADABLE, null, null], String(bad).slice(0, 6));
  }
  const good = f.trustList();
  for (const junk of [null, "x", 1, []]) {
    const v = f.verdict(f.key.L.sign({ ...good, keys: [junk, ...good.keys] }));
    assert.deepEqual(tlSaid(v), ["reject", TL_UNREADABLE, null, null], JSON.stringify(junk));
  }
  const upper = f.verdict(f.trustList({ I: { ...TL_COMPROMISED, public_key_hex: k.toUpperCase() } }));
  assert.deepEqual(tlSaid(upper), ["reject", TL_ISSUER, "compromised", "active"], "upper case is readable");
  const odd = f.verdict(f.also([], [["I", { ...TL_COMPROMISED, public_key_hex: k.slice(0, -1) }]]));
  assert.deepEqual(tlSaid(odd), ["accept", null, "active", "active"], "hex digits that are no key");
});

test("a trust list in the place of requireSignedAttestation is refused", async () => {
  const f = await tlFixture();
  const manifests = [f.byTwoRoots(["I", "H"])];
  for (const wrong of [JSON.parse(JSON.stringify(f.trustList({ H: TL_COMPROMISED }))), {}, []]) {
    const v = f.verdict(undefined, { manifests, strict: wrong });
    assert.deepEqual(tlSaid(v), ["reject", "requireSignedAttestation is a yes or no and was given an object; " +
      "the trust list is the last argument", null, null]);
  }
  assert.equal(f.verdict(undefined, { manifests, strict: true }).decision, "accept", "control");
});

test("an accept says what the list knew of both keys, and no list leaves both empty", async () => {
  const f = await tlFixture();
  const retired = TL_RETIRED;
  for (const [label, who, tl, issuer, voucher] of [
    ["both active", "I", f.trustList(), "active", "active"],
    ["an unlisted issuer", "X", f.trustList(), "unlisted", "active"],
    ["a retired issuer key", "I", f.trustList({ I: retired }), "retired", "active"],
    ["a retired voucher key", "I", f.trustList({ H: retired }), "active", "retired"],
    ["null", "I", null, null, null], ["undefined", "I", undefined, null, null],
  ] as [string, string, any, string | null, string | null][]) {
    assert.deepEqual(tlSaid(f.verdict(tl, { who })), ["accept", null, issuer, voucher], label);
  }
  const nobody = f.verdict(f.trustList(), { who: "X", manifests: [f.k] });
  assert.deepEqual([nobody.decision, nobody.keyStatus, nobody.voucherKeyStatus], ["reject", "unlisted", null]);
  for (const v of [verifyCrossAuthority({}, 1, [f.h], [], null, XA_NOW, false, f.trustList()),
                   verifyCrossAuthority(f.pack.I, 1, [f.h], null, null, XA_NOW, false, f.trustList())]) {
    assert.deepEqual([v.decision, v.keyStatus, v.voucherKeyStatus], ["reject", null, null], "an early refusal");
  }
});

test("keyStatusAt reads a key's status at an instant", () => {
  const list = (entry: any) => ({ keys: [null, { public_key_hex: "AB", ...entry }] });
  const T = "2026-05-01T12:00:00Z", BEFORE = "2026-05-01T11:59:59Z";
  for (const [label, entry, at, want] of [
    ["active", { status: "active", registered_at: T }, T, "active"],
    ["before its registration", { status: "active", registered_at: T }, BEFORE, null],
    ["retired from its instant", { status: "retired", retired_at: T }, T, "retired"],
    ["before it retired", { status: "retired", retired_at: T }, BEFORE, "active"],
    ["retired with no instant", { status: "retired" }, BEFORE, "retired"],
    ["compromised from its instant", { status: "compromised", compromised_at: T }, T, "compromised"],
    ["before the compromise", { status: "compromised", compromised_at: T }, BEFORE, "active"],
    ["retired, then compromised", { status: "compromised", retired_at: T, compromised_at: "2026-06-01T00:00:00Z" }, T, "retired"],
    ["compromised with no instant", { status: "compromised" }, BEFORE, "compromised"],
    ["compromised at an unreadable instant", { status: "compromised", compromised_at: "yesterday" }, BEFORE, "compromised"],
    ["an instant with no offset is UTC", { status: "compromised", compromised_at: "2026-05-01T12:00:00" }, BEFORE, "active"],
    ["an instant with an offset", { status: "compromised", compromised_at: "2026-05-01T14:00:00+02:00" }, T, "compromised"],
    ["a word outside the vocabulary", { status: "suspended" }, T, "unknown"],
    ["the same before its registration", { status: "suspended", registered_at: T }, BEFORE, "unknown"],
    ["compromised before its registration", { status: "compromised", registered_at: T, compromised_at: BEFORE }, BEFORE, "compromised"],
    ["the word active, compromised from its instant", { status: "active", compromised_at: T }, T, "compromised"],
    ["the word active, before that instant", { status: "active", compromised_at: T }, BEFORE, "active"],
    ["the word active, retired from its instant", { status: "active", retired_at: T }, T, "retired"],
    ["a retirement that cannot be read", { status: "active", registered_at: T, retired_at: "soon" }, T, "retired"],
    ["the same before the registration", { status: "active", registered_at: T, retired_at: "soon" }, BEFORE, null],
    ["a registration that cannot be read", { status: "active", registered_at: "" }, T, null],
    ["the same, retired from its instant", { status: "active", registered_at: "soon", retired_at: T }, T, "retired"],
    ["the same, before it retired", { status: "retired", registered_at: "soon", retired_at: T }, BEFORE, null],
    ["the same, retired with no instant", { status: "retired", registered_at: "soon" }, BEFORE, "retired"],
    ["neither can be read", { status: "active", registered_at: "soon", retired_at: "soon" }, BEFORE, "retired"],
    ["a registration that cannot be read, compromised", { status: "active", registered_at: "soon", compromised_at: T }, T, "compromised"],
    ["the same with an unknown word", { status: "suspended", registered_at: "soon" }, T, "unknown"],
    ["null is absent, not unreadable", { status: "active", registered_at: null, retired_at: null, compromised_at: null }, T, "active"],
    ["no offset is UTC, to the second", { status: "active", registered_at: "2026-05-01T12:00:00" }, T, "active"],
    ["the same a second before", { status: "active", registered_at: "2026-05-01T12:00:00" }, BEFORE, null],
    ["an instant asked that does not parse", { status: "active" }, "never", null],
  ] as [string, any, string, string | null][]) {
    assert.equal(keyStatusAt(list(entry), "ab", at), want, label);
  }
  // Every two entries for one key: the first of these words that either gives is the answer.
  const gives: [string | null, any][] = [["compromised", { status: "compromised" }], ["unknown", { status: "suspended" }],
    ["active", { status: "active" }], ["retired", { status: "retired" }], [null, { status: "active", registered_at: "2027-01-01" }]];
  for (const [i, [one, a]] of gives.entries()) for (const [j, [other, b]] of gives.entries()) {
    const keys = [{ public_key_hex: "ab", ...a }, { public_key_hex: "cd", status: "compromised" }, { public_key_hex: "AB", ...b }];
    assert.equal(keyStatusAt({ keys }, "ab", T), gives[Math.min(i, j)][0], one + " then " + other);
  }
  assert.equal(keyStatusAt(list({ status: "active" }), "ab"), "active", "now, when no instant is asked");
  assert.equal(keyStatusAt(list({ status: "active" }), "cd", T), null, "a key the list does not carry");
  for (const [tl, k] of [[null, "ab"], ["x", "ab"], [{}, "ab"], [{ keys: 1 }, "ab"],
                         [{ keys: [{ public_key_hex: null, status: "active" }] }, null]] as [any, any][]) {
    assert.equal(keyStatusAt(tl, k, T), null);
  }
});
// 2026-10-29: a red-team pass re-signed a hostile field under a key the verifier checks, so the
// signature verifies and only the rule behind it can refuse. Each answer is the detached
// verifier's, which already gave it; the Python SDK carries the same cases
// (ReSignedHostileFieldsTests).
const rsWindow = { issued_at: XA_ISSUED, expires_at: XA_EXPIRES, algorithm: "ML-DSA-65" };

test("a signed collection that is not a list refuses rather than throws", async () => {
  const k = await xaKey(31);
  for (const [label, body, field] of [
    ["trust list", { format: "polaris-trust-list/1", publisher: { agency_id: 1 },
                     keys: [{ agency_id: 1, public_key_hex: k.pk, status: "active" }], ...rsWindow }, "keys"],
    ["registry", { format: "polaris-registry/1", publisher: { agency_id: 1 },
                   authorities: [{ agency_id: 1, public_key_hex: k.pk, status: "active" }], ...rsWindow }, "authorities"],
    ["manifest", xaManifest(XA_HOME, [k.pk], []), "anchors"],
  ] as [string, any, string][]) {
    assert.equal(verifySignedArtifact(k.sign(body), XA_NOW).authentic, true, label + ": control");
    for (const bad of [1, true, 1.5]) {
      assert.equal(verifySignedArtifact(k.sign({ ...body, [field]: bad }), XA_NOW).authentic, false,
        `${label} ${field}=${bad}`);
    }
  }
  const home = await xaKey(32), issuer = await xaKey(33);
  const pack = issuer.pack("XA-ATT-0001");
  const decide = (attestations: any) => verifyCrossAuthority(
    pack, 1, [home.sign(xaManifest(XA_HOME, [home.pk], attestations))], [home.pk], null, XA_NOW).decision;
  assert.equal(decide([xaEdge(issuer.pk)]), "accept", "control");
  for (const bad of [1, true]) assert.equal(decide(bad), "reject", `attestations=${bad}`);
});

test("a signed window that is not an instant is not fresh", async () => {
  const k = await xaKey(34);
  const body = { format: "polaris-trust-list/1", publisher: { agency_id: 1 },
                 keys: [{ agency_id: 1, public_key_hex: k.pk, status: "active" }], ...rsWindow };
  assert.equal(verifySignedArtifact(k.sign(body), XA_NOW).fresh, true, "control");
  for (const field of ["issued_at", "expires_at"]) {
    for (const bad of ["x", null, "2026-13-45T99:99:99Z"]) {
      const v = verifySignedArtifact(k.sign({ ...body, [field]: bad }), XA_NOW);
      assert.deepEqual([v.authentic, v.fresh], [true, false], `${field}=${bad}`);
      assert.match(v.note ?? "", /not valid instants/);
    }
  }
  const assertion = { format: "polaris-status-assertion/1", token_value: "T", status: "ACTIVE", ...rsWindow };
  for (const [bad, fresh] of [[XA_EXPIRES, true], ["x", false], [null, false]] as [string | null, boolean][]) {
    const v = verifyStatusAssertion(k.sign({ ...assertion, expires_at: bad }), XA_NOW);
    assert.deepEqual([v.authentic, v.fresh], [true, fresh], `status assertion expires_at=${bad}`);
  }
  assert.equal(verifySignedArtifact(k.sign(body), "not a time").fresh, null,
    "a caller's clock that does not parse is not the artifact's window");
});

test("a signed ID token window that is not an instant is not fresh", async () => {
  const k = await xaKey(35);
  const tok = { format: "polaris-id-token/1", iss: "https://issuer.example", sub: "ab".repeat(32), aud: "rp-1",
                nonce: "n-1", context_id: 1, disclosure_level: 1, acr: "urn:polaris:acr:1", enrollment: null,
                auth_time: XA_ISSUED, iat: XA_ISSUED, exp: XA_EXPIRES, algorithm: "ML-DSA-65" };
  assert.equal(verifyIdToken(k.sign(tok), null, null, XA_NOW).fresh, true, "control");
  assert.equal(verifyIdToken(k.sign({ ...tok, exp: XA_ISSUED }), null, null, XA_NOW).fresh, false, "expired");
  for (const [field, bad] of [["exp", null], ["exp", "x"], ["exp", 5], ["iat", null], ["iat", "x"]] as [string, unknown][]) {
    const v = verifyIdToken(k.sign({ ...tok, [field]: bad }), null, null, XA_NOW);
    assert.deepEqual([v.authentic, v.fresh], [true, false], `${field}=${bad}`);
    assert.match(v.note ?? "", /not valid instants/);
  }
  assert.equal(verifyIdToken(k.sign({ ...tok, exp: null }), null, null, "not a time").fresh, null,
    "a caller's clock that does not parse is not the token's window");
});

test("an agent proof is made inside its grant and not ahead of the clock", () => {
  const grant = { grant_id: "g-1", agent_public_key_hex: "ab", agent_algorithm: "ML-DSA-65",
                  issued_at: XA_ISSUED, expires_at: XA_EXPIRES };
  const proof = { format: "polaris-agent-proof/1", grant_id: "g-1", public_key_hex: "ab", algorithm: "ML-DSA-65",
                  action: "read", service_nonce: "n", issued_at: XA_NOW };
  const proves = (made: unknown, now: string = XA_NOW, g: any = grant) =>
    agentProofProves({ ...proof, issued_at: made }, g, "read", "n", now);
  assert.equal(proves(XA_NOW), true, "control");
  assert.equal(proves(XA_ISSUED), true, "made as the grant opens");
  assert.equal(proves("2026-05-01T00:01:30Z"), true, "60 seconds ahead of the clock");
  for (const [label, made, now] of [
    ["61 seconds ahead of the clock", "2026-05-01T00:01:31Z", XA_NOW],
    ["a second before the grant", "2026-04-30T23:59:59Z", XA_NOW],
    ["as the grant lapses", XA_EXPIRES, XA_EXPIRES],
    ["not an instant", "x", XA_NOW],
    ["absent", undefined, XA_NOW],
  ] as [string, unknown, string][]) {
    assert.equal(proves(made, now), false, label);
  }
  assert.equal(proves(XA_NOW, XA_NOW, { ...grant, expires_at: "x" }), false, "a grant window that is not an instant");
  assert.equal(proves(XA_NOW, XA_NOW, { ...grant, issued_at: "x" }), false, "a grant start that is not an instant");
  assert.equal(proves(XA_NOW, "not a time"), false, "a clock that is not an instant");
});

test("a mint without algorithm is under the set its key length identifies", async () => {
  const k = await xaKey(35);
  const body = { format: "polaris-exchange-mint/1", requester_public_key_hex: "ab".repeat(1952), context_id: 1,
                 request_hash: "cd".repeat(32), response_hash: "ef".repeat(32), responder_agency_id: 1,
                 occurred_at: XA_ISSUED };
  const mint = k.sign(body);
  assert.equal("algorithm" in mint, false);
  assert.equal(verifyExchangeMint(mint, k.pk).authentic, true, "control: no label, an ML-DSA-65 key");
  assert.equal(verifySignedArtifact({ ...mint, algorithm: null }).authentic, true, "null is no label");
  const { ml_dsa87 } = await import("@noble/post-quantum/ml-dsa.js");
  const k87 = ml_dsa87.keygen(new Uint8Array(32).fill(36));
  const statement = Object.fromEntries(XA_KEYS[body.format].map((f) => [f, (body as any)[f] ?? null]));
  const m87 = { ...body, public_key_hex: xaHex(k87.publicKey),
                signature_hex: xaHex(ml_dsa87.sign(sha3_256(xaEnc(__canonicalJsonForTest(statement))), k87.secretKey)) };
  assert.equal(verifyExchangeMint(m87).authentic, true, "no label, an ML-DSA-87 key");
  for (const [label, bad] of [
    ["a label outside the accepted set", { ...mint, algorithm: "ML-DSA-44" }],
    ["a label the key does not fit", { ...mint, algorithm: "ML-DSA-87" }],
    ["a key no accepted set fits", { ...mint, public_key_hex: "ab".repeat(1000) }],
  ] as [string, any][]) {
    assert.equal(verifyExchangeMint(bad).authentic, false, label);
  }
});

// #735, @noble/post-quantum 0.7.1 to 0.8.0: 0.8.0 throws on a signature or a key of the wrong
// length, where 0.7.1 returned false for a signature of any wrong length and for a Falcon key of
// a wrong length. The SDK's verdicts are held to the ones it gave on 0.7.1, cell by cell: three
// algorithms, a signature or a key one byte short, one long and empty, and both short, on the credential and on
// the holder proof, plus one cell on a trust attestation (the guard is in verifierFor, which
// every signature site calls, so it holds where these two tests do not reach).
test("a wrong-length signature or key gets the verdict the SDK gave on @noble/post-quantum 0.7.1", async () => {
  const { ml_dsa65, ml_dsa87 } = await import("@noble/post-quantum/ml-dsa.js");
  const { falcon1024padded } = await import("@noble/post-quantum/falcon.js");
  const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
  const enc = (x: string) => new TextEncoder().encode(x);
  const canon = (o: any, keys: string[]) =>
    enc(JSON.stringify(Object.fromEntries([...keys].sort().map((k) => [k, o[k] ?? null]))));
  const BINDING = ["format", "token_value", "holder_public_key_hex", "holder_algorithm", "bound_at", "status",
                   "issued_at", "expires_at", "algorithm"];
  const PROOF = ["format", "token_value", "context_id", "verifier_nonce", "issued_at", "algorithm"];
  const short = (h: string) => h.slice(0, -2), long = (h: string) => h + "00", empty = () => "";
  const CHAIN = "the holder proof does not chain";
  for (const [alg, impl, seed] of [["ML-DSA-65", ml_dsa65, 32], ["ML-DSA-87", ml_dsa87, 32],
                                   ["Falcon-padded-1024", falcon1024padded, 48]] as [string, any, number][]) {
    const iss = impl.keygen(new Uint8Array(seed).fill(1));
    const hol = impl.keygen(new Uint8Array(seed).fill(2));
    const tv = "TS-LENGTH-CELLS-" + alg;
    const cred = { format: "polaris-authenticity-pack/1", token_value: tv, algorithm: alg,
      public_key_hex: hex(iss.publicKey), signature_hex: hex(impl.sign(sha3_256(enc(tv)), iss.secretKey)) };
    const binding = (holderKey: string) => {
      const b: any = { format: "polaris-holder-binding/1", token_value: tv, holder_public_key_hex: holderKey,
        holder_algorithm: alg, bound_at: "2026-04-30T00:00:00Z", status: "active",
        issued_at: "2026-05-01T00:00:00Z", expires_at: "2026-05-02T00:00:00Z", algorithm: alg };
      b.signature_hex = hex(impl.sign(sha3_256(canon(b, BINDING)), iss.secretKey));
      b.public_key_hex = hex(iss.publicKey);
      return b;
    };
    const p: any = { format: "polaris-holder-proof/1", token_value: tv, context_id: 1, verifier_nonce: "n-1",
      issued_at: "2026-05-01T00:00:00Z", algorithm: alg };
    p.signature_hex = hex(impl.sign(sha3_256(canon(p, PROOF)), hol.secretKey));
    p.public_key_hex = hex(hol.publicKey);
    const holder = (b: any, pr: any) => verifyHolder(cred, b, pr, "n-1", 1, "2026-05-01T00:00:30Z");
    // The positive controls: each cell below differs from these in one length only.
    assert.equal(verifyAuthenticity(cred, null).authentic, true, alg);
    assert.equal(holder(binding(p.public_key_hex), p).proved, true, alg);
    const mlDsa = alg.startsWith("ML-DSA-");
    const keyLength = impl.lengths.publicKey;
    const keyError = (n: number) => `verification error: "publicKey" expected Uint8Array of length ${keyLength}, got length=${n}`;
    // [cell, the credential's [authentic, note], the holder proof's [proofAuthentic, keyMatchesBinding,
    //  nonceMatches, note]]; a note given as a prefix ends in "...".
    const cells: [string, () => [any, any, any], [boolean, string | undefined], [any, any, any, string]][] = [];
    for (const [name, f] of [["signature one byte short", short], ["signature one byte long", long]] as const) {
      cells.push([name, () => [{ ...cred, signature_hex: f(cred.signature_hex) }, binding(p.public_key_hex),
                               { ...p, signature_hex: f(p.signature_hex) }],
                  [false, undefined], [false, true, true, CHAIN + "..."]]);
    }
    cells.push(["signature empty", () => [{ ...cred, signature_hex: "" }, binding(p.public_key_hex),
                                          { ...p, signature_hex: "" }],
                [false, "pack missing token_value or signature_hex"], [false, true, true, CHAIN + "..."]]);
    for (const [name, f, n] of [["key one byte short", short, keyLength - 1],
                                ["key one byte long", long, keyLength + 1]] as const) {
      cells.push([name, () => [{ ...cred, public_key_hex: f(cred.public_key_hex) }, binding(f(p.public_key_hex)),
                               { ...p, public_key_hex: f(p.public_key_hex) }],
                  mlDsa ? [false, keyError(n)] : [false, undefined],
                  mlDsa ? [null, null, null, keyError(n)] : [false, true, true, CHAIN + "..."]]);
    }
    // Both wrong at once: 0.7.1 decoded an ML-DSA key before it looked at the signature's length.
    cells.push(["signature and key one byte short", () => [
                  { ...cred, signature_hex: short(cred.signature_hex), public_key_hex: short(cred.public_key_hex) },
                  binding(short(p.public_key_hex)),
                  { ...p, signature_hex: short(p.signature_hex), public_key_hex: short(p.public_key_hex) }],
                mlDsa ? [false, keyError(keyLength - 1)] : [false, undefined],
                mlDsa ? [null, null, null, keyError(keyLength - 1)] : [false, true, true, CHAIN + "..."]]);
    cells.push(["key empty", () => [{ ...cred, public_key_hex: "" }, binding(""), { ...p, public_key_hex: "" }],
                [false, "placeholder credential -- not authenticatable offline"],
                mlDsa ? [null, null, null, keyError(0)] : [false, false, true, CHAIN + "..."]]);
    const noteIs = (got: string | undefined, want: string | undefined, label: string) => {
      if (want !== undefined && want.endsWith("...")) assert.ok((got ?? "").startsWith(want.slice(0, -3)), `${label}: ${got}`);
      else assert.equal(got, want, label);
    };
    for (const [name, make, [authentic, credNote], [proofAuthentic, keyMatches, nonceMatches, holderNote]] of cells) {
      const [c, b, pr] = make();
      const label = `${alg}, ${name}`;
      const a = verifyAuthenticity(c, null);
      assert.equal(a.authentic, authentic, label + ", credential");
      noteIs(a.note, credNote, label + ", credential note");
      const v = holder(b, pr);
      assert.deepEqual([v.proved, v.bindingAuthentic, v.bindingFresh, v.credentialAuthentic],
                       [false, true, true, true], label + ", holder");
      assert.deepEqual([v.proofAuthentic, v.keyMatchesBinding, v.nonceMatches], [proofAuthentic, keyMatches, nonceMatches],
                       label + ", holder proof");
      noteIs(v.note, holderNote, label + ", holder note");
    }
  }
  const att = conf("trust-attestation-valid.json");
  const cut = verifyAttestation({ ...att, signature_hex: att.signature_hex.slice(0, -2) }, null, null);
  assert.deepEqual([cut.authentic, cut.note], [false, "the attestation signature is invalid"],
                   "a trust attestation's signature one byte short");
});
