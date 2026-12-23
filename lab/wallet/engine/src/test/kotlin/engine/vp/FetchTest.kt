// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import engine.vp.W.W1
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals

/** The bytes of the request that fetches the Request Object, OpenID4VP 1.0 section 5.10. */
class FetchTest {
    private val wallet = Wallet.full()

    private fun fetched(method: String): HttpRequest =
        Exchange(Templates.eudi(W1, method)).also { it.open(wallet) }.events.single()

    private val metadata =
        """{"issuer":"https://self-issued.me/v2","response_types_supported":["vp_token"],"response_modes_supported":["direct_post.jwt"],"vp_formats_supported":{"dc+sd-jwt":{"sd-jwt_alg_values":["ES256"],"kb-jwt_alg_values":["ES256"]},"mso_mdoc":{"issuerauth_alg_values":[-7,-9],"deviceauth_alg_values":[-7,-9]}},"client_id_prefixes_supported":["x509_hash"],"request_object_signing_alg_values_supported":["ES256"],"authorization_encryption_alg_values_supported":["ECDH-ES"],"authorization_encryption_enc_values_supported":["A128GCM","A256GCM"]}"""

    // Twin getRequest. M-post-as-get. M-meta-instance: a member that differs by instance. M-ua: a User-Agent header.
    @Test
    fun postBody() {
        val request = fetched("post")
        val fields = Exchange.form(request.body)
        assertEquals("POST", request.method)
        assertEquals(listOf("wallet_nonce", "wallet_metadata"), fields.keys.toList())
        assertEquals(1, request.body.decodeToString().count { it == '&' })
        assert(Regex("[A-Za-z0-9_-]{43}").matches(fields.getValue("wallet_nonce")))
        assertEquals(metadata, fields["wallet_metadata"])
        assertEquals(
            listOf(
                "Host" to VERIFIER_HOST,
                "Accept" to "application/oauth-authz-req+jwt",
                "Content-Type" to "application/x-www-form-urlencoded",
                "Content-Length" to request.body.size.toString(),
                "Connection" to "close",
            ),
            request.headers,
        )
    }

    // Twin postBody. M-always-post.
    @Test
    fun getRequest() {
        val request = fetched("get")
        assertEquals("GET", request.method)
        assertEquals(0, request.body.size)
        assertEquals(
            listOf("Host" to VERIFIER_HOST, "Accept" to "application/oauth-authz-req+jwt", "Connection" to "close"),
            request.headers,
        )
    }

    // M-fixed-nonce: every fetch carries the same wallet_nonce.
    @Test
    fun walletNonceIsFresh() {
        val (one, two) = List(2) { Exchange.form(fetched("post").body)["wallet_nonce"] }
        assertNotEquals(one, two)
    }

    // The port is part of the Host header when the URL names one (RFC 9110 section 7.2).
    @Test
    fun hostWithAPort() {
        val launch = Launch("x", "https://$VERIFIER_HOST:8443/request", Method.GET)
        assertEquals("$VERIFIER_HOST:8443", Requests.fetch(launch, null).headers.toMap()["Host"])
    }
}

/** The bytes of the request that posts a sealed response, OpenID4VP 1.0 section 8.3.1. */
class FormTest {
    // The body is the one field. M-state-outside: state is sent beside it.
    @Test
    fun postBytes() {
        val jwe = "eyJhbGciOiJFQ0RILUVTIn0..aXY.Y2lwaGVydGV4dA.dGFn"
        val request = Requests.response("https://$VERIFIER_HOST/post?id=1", jwe)
        assertEquals("POST https://$VERIFIER_HOST/post?id=1", "${request.method} ${request.url}")
        assertContentEquals("response=$jwe".encodeToByteArray(), request.body)
        assertEquals(
            listOf(
                "Host" to VERIFIER_HOST,
                "Accept" to "application/json",
                "Content-Type" to "application/x-www-form-urlencoded",
                "Content-Length" to (jwe.length + 9).toString(),
                "Connection" to "close",
            ),
            request.headers,
        )
    }
}
