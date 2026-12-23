// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import java.security.MessageDigest

object Thumbprint {
    /** RFC 7638 sections 3.1 and 3.2. The redirect handover uses the raw digest (OpenID4VP 1.0 Appendix B.2.6.1). */
    fun ecP256(jwk: JsonObject): ByteArray {
        require(jwk["kty"] == JsonPrimitive("EC") && jwk["crv"] == JsonPrimitive("P-256"))
        val required = buildJsonObject {
            for (name in listOf("crv", "kty", "x", "y")) {
                val value = jwk[name]
                require(value is JsonPrimitive && value.isString) { "Missing or non-string JWK member $name" }
                put(name, value)
            }
        }
        return MessageDigest.getInstance("SHA-256").digest(required.toString().encodeToByteArray())
    }
}
