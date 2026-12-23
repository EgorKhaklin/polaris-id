// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import java.util.HexFormat
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertFailsWith

// OpenID4VP 1.0 Appendix B.2.6.1 uses this key to encrypt the response.
internal val redirectExampleJwk = Json.parseToJsonElement(
    """{
        "kty":"EC", "crv":"P-256",
        "x":"DxiH5Q4Yx3UrukE2lWCErq8N8bqC9CHLLrAwLz5BmE0",
        "y":"XtLM4-3h5o3HUH0MHVJV0kyq0iBlrBwlh8qEDMZ4-Pc",
        "use":"enc", "alg":"ECDH-ES", "kid":"1"
    }"""
).jsonObject

class ThumbprintTest {
    // Public coordinates from RFC 7515 A.3. The optional members are outside the RFC 7638 input.
    private val jwk = Json.parseToJsonElement(
        """{
            "kty":"EC", "use":"enc", "alg":"ECDH-ES", "kid":"1",
            "y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
            "crv":"P-256", "x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU"
        }"""
    ).jsonObject
    private val expected = HexFormat.of().parseHex("a0a232c2f194a53553cb1310ddbc0821e414b9d7ebfc290b323084d7d1020fe5")

    @Test
    fun thumbprintMatchesVpExample() {
        assertContentEquals(
            HexFormat.of().parseHex("4283ec927ae0f208daaa2d026a814f2b22dca52cf85ffa8f3f8626c6bd669047"),
            Thumbprint.ecP256(redirectExampleJwk),
        )
    }

    @Test
    fun thumbprintIgnoresOptionalMembers() {
        assertContentEquals(expected, Thumbprint.ecP256(jwk))
    }

    @Test
    fun requiredMembersAloneGiveTheSameThumbprint() {
        val required = JsonObject(jwk - setOf("use", "alg", "kid"))
        assertContentEquals(expected, Thumbprint.ecP256(required))
    }

    @Test
    fun onlyEcP256WithStringCoordinatesIsAccepted() {
        for (name in listOf("crv", "kty", "x", "y")) {
            assertFailsWith<IllegalArgumentException> { Thumbprint.ecP256(JsonObject(jwk - name)) }
            assertFailsWith<IllegalArgumentException> { Thumbprint.ecP256(JsonObject(jwk + (name to JsonPrimitive(1)))) }
        }
        for ((name, value) in listOf("kty" to "RSA", "crv" to "P-384")) {
            assertFailsWith<IllegalArgumentException> { Thumbprint.ecP256(JsonObject(jwk + (name to JsonPrimitive(value)))) }
        }
    }
}
