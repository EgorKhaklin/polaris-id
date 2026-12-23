// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import engine.Refused
import engine.vp.ResponseKey.Chosen
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.bouncycastle.jce.ECNamedCurveTable
import org.junit.jupiter.api.TestInstance
import org.multipaz.cbor.Cbor
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPublicKey
import org.multipaz.openid.vp.AuthorizationRequest
import org.multipaz.util.toBase64Url
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull

@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class ResponseKeyTest {
    private val encField = "encrypted_response_enc_values_supported"

    private fun claims(kid: String) = buildJsonObject {
        put("kid", kid)
        put("use", "enc")
        put("alg", "ECDH-ES")
    }

    private fun key(curve: EcCurve, kid: String) = runBlocking {
        Crypto.createEcPrivateKey(curve).use { it.publicKey.toJwk(claims(kid)) }
    }

    private fun JsonObject.with(name: String, value: JsonElement) = JsonObject(this + (name to value))
    private fun JsonObject.with(name: String, value: String) = with(name, JsonPrimitive(value))
    private fun JsonObject.without(name: String) = JsonObject(this - name)
    private fun strings(vararg values: String) = JsonArray(values.map(::JsonPrimitive))

    private val privateJwk = runBlocking {
        Crypto.createEcPrivateKey(EcCurve.P256).use { it.toJwk(claims("k1")) }
    }
    private val k1 = privateJwk.without("d")
    private val k2 = key(EcCurve.P256, "k2")
    private val x25519 = key(EcCurve.X25519, "x1")
    private val p384 = key(EcCurve.P384, "p1")
    private val implicit = k1.without("use")
    private val offCurve = k1.with("y", ByteArray(32).toBase64Url())

    private fun keys(vararg entries: JsonElement) = buildJsonObject {
        put("jwks", buildJsonObject { put("keys", JsonArray(entries.toList())) })
        put(encField, strings("A128GCM", "A256GCM"))
    }

    private val control = keys(k1)
    private val chosen = Chosen(k1, "A256GCM")
    private val noKey = "ek_no_key"
    private val badKid = "ek_kid"
    private val badEnc = "ek_enc"

    private val query = Json.parseToJsonElement(
        """{"credentials":[{"id":"id","format":"mso_mdoc","meta":{"doctype_value":"org.iso.18013.5.1.mDL"}}]}"""
    )

    private val clientId = "x509_hash:" + "A".repeat(43)
    private val responseUri = "https://verifier.example/response"

    private fun resolve(metadata: JsonObject): Pair<AuthorizationRequest.ResponseEncryptionParameters, ByteArray>? {
        val request = buildJsonObject {
            put("response_mode", "direct_post.jwt")
            put("response_type", "vp_token")
            put("client_id", clientId)
            put("response_uri", responseUri)
            put("nonce", "nonce")
            put("dcql_query", query)
            put("client_metadata", metadata)
        }
        return try {
            val parsed = AuthorizationRequest.fromJson(request)
            val parameters = checkNotNull(parsed.resolveResponseEncryptionParameters())
            parameters to Cbor.encode(runBlocking { parsed.computeSessionTranscript() })
        } catch (_: IllegalArgumentException) {
            // Malformed metadata can fail during parsing, before the encrypted request resolves.
            null
        }
    }

    // Both sides see the original metadata. Specify the second result only for profile differences.
    private fun JsonObject.checkChoice(expected: Chosen) {
        checkMultipaz(expected)
        assertEquals(expected, ResponseKey.choose(this, Policy()))
        // The device signature covers the transcript, so both sides have to compute the same bytes.
        val transcript = Transcript.sessionTranscriptBytes(clientId, "nonce", Thumbprint.ecP256(expected.jwk), responseUri)
        assertContentEquals(resolve(this)!!.second, transcript)
    }

    private fun JsonObject.checkChoice(code: String, multipaz: Chosen? = null) {
        checkMultipaz(multipaz)
        assertEquals(code, assertFailsWith<Refused> { ResponseKey.choose(this, Policy()) }.code)
    }

    private fun JsonObject.checkMultipaz(multipaz: Chosen?) {
        val params = resolve(this)
        if (multipaz == null) {
            assertNull(params)
        } else {
            val chosen = assertNotNull(params).first
            assertEquals(multipaz.jwk["kid"]?.jsonPrimitive?.content, chosen.kid)
            assertEquals(multipaz.enc, chosen.encAlgorithm.joseAlgorithmIdentifier)
            assertEquals(EcPublicKey.fromJwk(multipaz.jwk), chosen.publicKey)
        }
    }

    // The control is the twin for each change below. M01 prefers A128GCM when both are offered.
    @Test fun control() = control.checkChoice(chosen)

    // M02 classifies absent keys as ek_no_key.
    @Test fun noJwks() = control.without("jwks").checkChoice("ek_jwks")

    // M03 drops the empty array check.
    @Test fun emptyKeys() = keys().checkChoice("ek_jwks")

    // M04 drops non-object entries before checking kids.
    @Test fun nonObjectEntry() = keys(k1, JsonNull).checkChoice("ek_jwks")

    // M05 allows an omitted kid.
    @Test fun missingKid() {
        val key = k1.without("kid")
        keys(key).checkChoice(badKid, Chosen(key, "A256GCM"))
    }

    // M06 checks for an empty kid instead of a blank one.
    @Test fun blankKid() = keys(k1.with("kid", "  ")).checkChoice(badKid)

    // M07 reads any primitive as a string.
    @Test fun numericKid() = keys(k1.with("kid", JsonPrimitive(1))).checkChoice(badKid)

    // M08 drops the uniqueness check.
    @Test fun duplicateKids() = keys(k1, k2.with("kid", "k1")).checkChoice(badKid, chosen)

    // M09 validates only the first kid.
    @Test fun missingKidOnUnusedKey() = keys(k1, k2.with("use", "sig").without("kid")).checkChoice(badKid, chosen)

    // M10 defaults an absent alg to ECDH-ES.
    @Test fun missingAlg() = keys(k1.without("alg")).checkChoice(noKey)

    // M11 accepts any present alg.
    @Test fun wrongAlg() = keys(k1.with("alg", "ECDH-ES+A128KW")).checkChoice(noKey)

    // M12 reports ek_jwks when the search is exhausted.
    @Test fun rsaOnly() {
        val rsa = runBlocking { Crypto.createRsaPrivateKey().use { it.publicKey.toJwk(claims("rsa")) } }
        keys(rsa).checkChoice(noKey)
    }

    // M13 removes the P-256 restriction.
    @Test fun p384Only() = keys(p384).checkChoice(noKey, Chosen(p384, "A256GCM"))

    // M14 admits every key agreement curve.
    @Test fun x25519Only() = keys(x25519).checkChoice(noKey, Chosen(x25519, "A256GCM"))

    // M15 skips OKP keys before applying the wallet profile.
    @Test fun x25519First() = keys(x25519, k1).checkChoice(noKey, Chosen(x25519, "A256GCM"))

    // M16 reverses the two passes.
    @Test fun explicitBeforeImplicit() = keys(implicit, k2).checkChoice(Chosen(k2, "A256GCM"))

    // M15 skips OKP keys before applying the wallet profile.
    @Test fun explicitX25519BeforeImplicit() = keys(implicit, x25519).checkChoice(noKey, Chosen(x25519, "A256GCM"))

    // M17 reverses array order within a pass.
    @Test fun firstExplicit() = keys(k1, k2).checkChoice(chosen)

    // M18 omits the second pass.
    @Test fun implicitOnly() = keys(implicit).checkChoice(Chosen(implicit, "A256GCM"))

    // M19 ignores use.
    @Test fun signingOnly() = keys(k1.with("use", "sig")).checkChoice(noKey)

    // M20 treats a JSON null as an omitted use.
    @Test fun nullUse() = keys(k1.with("use", JsonNull)).checkChoice(noKey)

    // M21 ignores key_ops.
    @Test fun signOnly() = keys(k1.with("key_ops", strings("sign"))).checkChoice(noKey)

    // M22 requires deriveKey.
    @Test fun deriveBits() {
        val key = k1.with("key_ops", strings("deriveBits"))
        keys(key).checkChoice(Chosen(key, "A256GCM"))
    }

    // M23 requires deriveBits.
    @Test fun deriveKey() {
        val key = k1.with("key_ops", strings("sign", "deriveKey"))
        keys(key).checkChoice(Chosen(key, "A256GCM"))
    }

    // M24 discards non-string operations.
    @Test fun malformedOps() = keys(k1.with("key_ops", JsonArray(listOf(JsonPrimitive("deriveKey"), JsonNull))))
        .checkChoice(noKey)

    // M25 omits the agreement capability check.
    @Test fun ed25519BeforeValid() = keys(key(EcCurve.ED25519, "ed"), k1).checkChoice(chosen)

    // M26 ignores the private member.
    @Test fun privateMember() = keys(privateJwk).checkChoice(noKey, chosen)

    // M27 skips private candidates before selection.
    @Test fun privateBeforeValid() = keys(privateJwk, k2).checkChoice(noKey, chosen)

    // M28 ends the search at the first parse failure.
    @Test fun offCurveBeforeValid() = keys(offCurve, k2).checkChoice(Chosen(k2, "A256GCM"))

    // M29 returns the unparsed JWK on a parse failure.
    @Test fun offCurveOnly() = keys(offCurve).checkChoice(noKey)

    // M44 admits a coordinate in another spelling. The handover would hash that spelling.
    @Test fun paddedCoordinate() {
        for (name in listOf("x", "y")) {
            val padded = k1.with(name, k1.getValue(name).jsonPrimitive.content + "=")
            keys(padded).checkChoice(noKey, Chosen(padded, "A256GCM"))
        }
    }

    // M45 stops at the first key on a curve this platform does not support.
    @Test fun unsupportedCurveBeforeValid() {
        val point = ECNamedCurveTable.getParameterSpec("brainpoolP256r1").g.normalize()
        val brainpool = buildJsonObject {
            for ((name, value) in claims("b1")) put(name, value)
            put("kty", "EC")
            put("crv", "brainpoolP256r1")
            put("x", point.affineXCoord.encoded.toBase64Url())
            put("y", point.affineYCoord.encoded.toBase64Url())
        }
        keys(brainpool, k1).checkChoice(chosen)
    }

    // M30 requires every JWK to be EC or OKP.
    @Test fun unusableKeysAroundValid() {
        val akp = runBlocking { Crypto.createMlDsaPrivateKey().use { it.publicKey.toJwk() } }.with("kid", "akp")
        val unknown = buildJsonObject {
            put("kid", "unknown")
            put("kty", "XYZ")
            put("x", ByteArray(32) { 7 }.toBase64Url())
        }
        keys(akp, k1, unknown).checkChoice(chosen)
    }

    // M31 defaults an omitted enc list to A256GCM.
    @Test fun absentEnc() = control.without(encField).checkChoice(Chosen(k1, "A128GCM"))

    // M32 drops A128GCM support.
    @Test fun only128() = control.with(encField, strings("A128GCM")).checkChoice(Chosen(k1, "A128GCM"))

    // M33 treats an empty list as an omitted list.
    @Test fun emptyEnc() = control.with(encField, strings()).checkChoice(badEnc)

    // M34 admits A192GCM.
    @Test fun only192() = control.with(encField, strings("A192GCM")).checkChoice(badEnc, Chosen(k1, "A192GCM"))

    // M-enc-skip-a192 passes over A192GCM instead of refusing the list. only128 is the twin.
    @Test fun a192Wins() = control.with(encField, strings("A128GCM", "A192GCM"))
        .checkChoice(badEnc, Chosen(k1, "A192GCM"))

    // M38 refuses any list that names A192GCM.
    @Test fun a256BeforeA192() = control.with(encField, strings("A192GCM", "A256GCM")).checkChoice(chosen)

    // M39 prefers the CBC modes to A128GCM.
    @Test fun a128BeforeCbc() = control.with(encField, strings("A256CBC-HS512", "A192CBC-HS384", "A128CBC-HS256", "A128GCM"))
        .checkChoice(Chosen(k1, "A128GCM"))

    // M40 admits a CBC mode.
    @Test fun onlyCbc() = control.with(encField, strings("A128CBC-HS256", "A256CBC-HS512"))
        .checkChoice(badEnc, Chosen(k1, "A256CBC-HS512"))

    // M35 defaults an unsupported list to A128GCM.
    @Test fun unknownEnc() = control.with(encField, strings("unknown")).checkChoice(badEnc)

    // M36 ignores malformed enc entries.
    @Test fun malformedEnc() = control.with(encField, JsonArray(listOf(JsonPrimitive("A256GCM"), JsonNull)))
        .checkChoice(badEnc)

    // M46 ignores a blank enc value.
    @Test fun blankEnc() = control.with(encField, strings("A256GCM", " ")).checkChoice(badEnc)

    private fun many(count: Int) = Array(count) { k2.with("kid", "k$it") }

    // M41 drops the bound on keys. Eight is the twin.
    @Test fun nineKeys() {
        keys(*many(8)).checkChoice(Chosen(many(1)[0], "A256GCM"))
        keys(*many(9)).checkChoice("ek_jwks", Chosen(many(1)[0], "A256GCM"))
    }

    // M42 drops the bound on enc values. Eight is the twin.
    @Test fun nineEncs() {
        val eight = Array(7) { "x$it" } + "A128GCM"
        control.with(encField, strings(*eight)).checkChoice(Chosen(k1, "A128GCM"))
        control.with(encField, strings("x7", *eight)).checkChoice(badEnc, Chosen(k1, "A128GCM"))
    }

    // M43 applies HAIP's default under strict-verifier-rules. absentEnc is the twin.
    @Test fun absentEncStrict() {
        val refused = assertFailsWith<Refused> {
            ResponseKey.choose(control.without(encField), Policy(strictVerifierRules = true))
        }
        assertEquals(badEnc, refused.code)
    }

    // M37 checks enc before the selected key's profile.
    @Test fun keyBeforeEnc() = keys(privateJwk).with(encField, strings()).checkChoice(noKey)
}
