// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import engine.Refused
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.EcPublicKeyDoubleCoordinate
import org.multipaz.util.toBase64Url

object ResponseKey {
    /** The verifier's encryption key and the content encryption the response is sealed under. */
    data class Chosen(val jwk: JsonObject, val enc: String)

    fun choose(clientMetadata: JsonObject, policy: Policy): Chosen {
        val jwks = clientMetadata["jwks"] as? JsonObject
        val entries = jwks?.get("keys") as? JsonArray
        if (entries == null || entries.size !in 1..Bounds.JWKS_KEYS || entries.any { it !is JsonObject }) {
            throw Refused("ek_jwks", "client_metadata.jwks.keys is not an array of 1 to ${Bounds.JWKS_KEYS} keys")
        }
        val keys = entries.map { it as JsonObject }

        val kids = mutableSetOf<String>()
        for (key in keys) {
            val kid = key["kid"]?.stringValue()
            if (kid.isNullOrBlank() || !kids.add(kid)) {
                throw Refused("ek_kid", "a key in client_metadata.jwks has no kid of its own")
            }
        }

        // Apply the profile only after selection. Skipping an ineligible winner here
        // would let Multipaz encrypt to a different key from the one we approved.
        val jwk = selectKey(keys)
        if (jwk == null || jwk["kty"] != JsonPrimitive("EC") || jwk["crv"] != JsonPrimitive("P-256") || "d" in jwk ||
            !isCanonical(jwk)
        ) {
            throw Refused("ek_no_key", "client_metadata.jwks offers no public ECDH-ES key on P-256 to encrypt to")
        }
        val enc = selectEnc(clientMetadata["encrypted_response_enc_values_supported"], policy)
            ?: throw Refused("ek_enc", "encrypted_response_enc_values_supported leads to neither A256GCM nor A128GCM")
        return Chosen(jwk, enc)
    }

    // OpenID4VPClientMetadata.selectEncryptionKey in Multipaz 0.103.0.
    private fun selectKey(keys: List<JsonObject>): JsonObject? {
        val supported = Crypto.supportedCurves
        for (use in listOf(JsonPrimitive("enc"), null)) {
            for (jwk in keys) {
                if (jwk["use"] != use) continue
                val operations = jwk["key_ops"]
                if (operations != null) {
                    val ops = operations.strings() ?: continue
                    if ("deriveKey" !in ops && "deriveBits" !in ops) continue
                }
                if (jwk["alg"] != JsonPrimitive("ECDH-ES")) continue
                val type = jwk["kty"]?.stringValue()
                if (type != "EC" && type != "OKP") continue
                val curve = try {
                    // fromJwk also validates the EC point on the declared curve.
                    EcPublicKey.fromJwk(jwk).curve
                } catch (_: IllegalArgumentException) {
                    continue
                }
                if (curve.supportsKeyAgreement && curve in supported) return jwk
            }
        }
        return null
    }

    /**
     * Whether x and y are written as RFC 7518 section 6.2.1.2 has them, without padding. The
     * mdoc handover hashes these strings, so another spelling of the same key is another transcript.
     */
    private fun isCanonical(jwk: JsonObject): Boolean {
        val key = EcPublicKey.fromJwk(jwk) as EcPublicKeyDoubleCoordinate
        return jwk["x"].text() == key.x.toBase64Url() && jwk["y"].text() == key.y.toBase64Url()
    }

    // Multipaz 0.103.0 encrypts under the first of these the verifier lists (JsonWebEncryption.kt,
    // OpenID4VPClientMetadata.kt). The profile judges that choice and never passes over it.
    private val encPreference =
        listOf("A256GCM", "A192GCM", "A128GCM", "A256CBC-HS512", "A192CBC-HS384", "A128CBC-HS256")

    private fun selectEnc(value: JsonElement?, policy: Policy): String? {
        if (value == null) return if (policy.strictVerifierRules) null else "A128GCM"
        val enc = value.strings() ?: return null
        if (enc.size > Bounds.ENC_VALUES || enc.any { it.isBlank() }) return null
        return encPreference.firstOrNull { it in enc }?.takeIf { it == "A256GCM" || it == "A128GCM" }
    }

    private fun JsonElement.stringValue() = (this as? JsonPrimitive)?.takeIf { it.isString }?.content

    private fun JsonElement.strings(): List<String>? {
        return (this as? JsonArray)?.map { it.stringValue() ?: return null }
    }
}
