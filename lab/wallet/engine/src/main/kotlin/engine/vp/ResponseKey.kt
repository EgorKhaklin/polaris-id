// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import engine.Refused
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import org.multipaz.crypto.EcPublicKey
import org.multipaz.util.toBase64Url
import java.util.Base64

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
            val kid = key["kid"].text()
            if (kid.isNullOrBlank() || !kids.add(kid)) {
                throw Refused("ek_kid", "a key in client_metadata.jwks has no kid of its own")
            }
        }

        // A verifier that publishes one private key gives no reason to trust the others.
        if (keys.any { "d" in it }) throw Refused("ek_no_key", "client_metadata.jwks has a private key in it")
        // Other keys are passed over, as RFC 7517 section 5 asks. A key that says it is for encryption goes first.
        val eligible = keys.filter(::isEligible)
        val jwk = eligible.firstOrNull { "use" in it } ?: eligible.firstOrNull()
            ?: throw Refused("ek_no_key", "client_metadata.jwks offers no public ECDH-ES key on P-256 to encrypt to")
        val enc = selectEnc(clientMetadata["encrypted_response_enc_values_supported"], policy)
            ?: throw Refused("ek_enc", "encrypted_response_enc_values_supported leads to neither A256GCM nor A128GCM")
        return Chosen(jwk, enc)
    }

    /** HAIP 1.0 section 5 names ECDH-ES on P-256; RFC 7517 sections 4.2 and 4.3 say what use and key_ops admit. */
    private fun isEligible(jwk: JsonObject): Boolean {
        val operations = if ("key_ops" in jwk) jwk.getValue("key_ops").strings().orEmpty() else listOf("deriveKey")
        return jwk["kty"].text() == "EC" && jwk["crv"].text() == "P-256" && jwk["alg"].text() == "ECDH-ES" &&
            ("use" !in jwk || jwk["use"].text() == "enc") && operations.any { it == "deriveKey" || it == "deriveBits" } && isPoint(jwk)
    }

    /**
     * Whether x and y are a point of the curve, each in the one spelling of RFC 7518 section
     * 6.2.1.2. The mdoc handover hashes these strings, so another spelling is another transcript.
     */
    private fun isPoint(jwk: JsonObject): Boolean = try {
        val wellFormed = listOf("x", "y").all { name ->
            val value = jwk[name].text().orEmpty()
            Base64.getUrlDecoder().decode(value).let { it.size == 32 && it.toBase64Url() == value }
        }
        // The library reads a key only if its point is on the curve.
        if (wellFormed) EcPublicKey.fromJwk(jwk)
        wellFormed
    } catch (_: IllegalArgumentException) {
        false
    }

    private fun selectEnc(value: JsonElement?, policy: Policy): String? {
        if (value == null) return if (policy.strictVerifierRules) null else "A128GCM"
        val enc = value.strings() ?: return null
        if (enc.size > Bounds.ENC_VALUES || enc.any { it.isBlank() }) return null
        // HAIP 1.0 section 5: a wallet that supports both should use A256GCM.
        return listOf("A256GCM", "A128GCM").firstOrNull { it in enc }
    }

    private fun JsonElement.strings(): List<String>? {
        return (this as? JsonArray)?.map { it.text() ?: return null }
    }
}
