// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import engine.Refused
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.JsonWebEncryption
import java.net.URI
import java.net.URISyntaxException

/** Seals an answer, and posts it once to the address a Request Object gave (OpenID4VP 1.0 sections 8.2 and 8.3). */
class Responder(private val transport: Transport) {
    /** Sends [text]. What comes back is where the holder goes next, or null. Nothing is sent a second time. */
    suspend fun send(text: String, key: ResponseKey.Chosen, responseUri: String): String? =
        next(transport.post(Requests.response(responseUri, seal(text, key)), sha256(text)))

    suspend fun seal(text: String, key: ResponseKey.Chosen): String =
        encrypt(text, key).also { Inspector.checkSealed(it, key) }

    private suspend fun encrypt(text: String, key: ResponseKey.Chosen): String = JsonWebEncryption.encrypt(
        claimsSet = Json.parseToJsonElement(text) as JsonObject,
        recipientPublicKey = EcPublicKey.fromJwk(key.jwk),
        encAlg = if (key.enc == "A256GCM") Algorithm.A256GCM else Algorithm.A128GCM,
        apu = null,
        apv = null,
        kid = key.jwk["kid"].text(),
    )

    private fun next(reply: HttpReply): String? {
        if (reply.status != 200) throw Refused("post_status", "the answer was sent and response_uri did not answer 200")
        val types = reply.headers.filter { it.first.equals("Content-Type", ignoreCase = true) }.map { it.second }
        val body = try {
            StrictJson.parse(reply.body.decodeToString(throwOnInvalidSequence = true), Bounds.REPLY_BODY_BYTES, Bounds.JSON_DEPTH)
        } catch (_: IllegalArgumentException) {
            null
        }
        if (body !is JsonObject || !types.singleOrNull()?.substringBefore(';')?.trim().equals("application/json", ignoreCase = true)) {
            throw malformed()
        }
        val uri = body["redirect_uri"] ?: return null
        val address = uri.text()?.takeIf { it.length <= Bounds.URI_BYTES } ?: throw malformed()
        val parsed = try {
            URI(address)
        } catch (_: URISyntaxException) {
            throw malformed()
        }
        if (parsed.scheme == null) throw malformed()
        if (!parsed.scheme.equals("https", ignoreCase = true)) {
            throw Refused("redirect_not_https", "the answer was sent and the reply's redirect_uri is not https")
        }
        if (parsed.host == null) throw malformed()
        return address
    }

    private fun malformed() = Refused("reply_malformed", "the answer was sent and the reply is not the JSON object OpenID4VP 1.0 asks for")
}
