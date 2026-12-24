// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import engine.Refused
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import java.net.URI
import java.net.URISyntaxException

/** What the platform hands over from a call of the Digital Credentials API (OpenID4VP 1.0 Appendix A). */
class PlatformRequest private constructor(val page: Destination.Page, val asked: Asked) {
    sealed interface Asked {
        /** Appendix A.3.1: the parameters themselves. No certificate stands behind them. */
        class Unsigned(val parameters: JsonObject) : Asked

        /** Appendix A.3.2.1: one Request Object in compact form. */
        class Signed(val compact: String) : Asked

        /** Appendix A.3.2.2: one payload and its signatures, each written here as the compact form it stands for. */
        class MultiSigned(val compacts: List<String>) : Asked
    }

    companion object {
        private const val UNSIGNED = "openid4vp-v1-unsigned"
        private const val SIGNED = "openid4vp-v1-signed"
        private const val MULTI_SIGNED = "openid4vp-v1-multisigned"

        /**
         * Reads [text], the call's `{"requests":[{"protocol":..,"data":{..}}]}`. The first request in a protocol the engine
         * knows is the one that counts. If it is refused, no later one is tried: a page could put an unsigned one there.
         */
        fun parse(origin: String, text: String): PlatformRequest {
            val call = try {
                StrictJson.parse(text, Bounds.PLATFORM_REQUEST_BYTES, Bounds.JSON_DEPTH) as? JsonObject
            } catch (_: StrictJsonException) {
                null
            }
            val requests = (call?.get("requests") as? JsonArray)?.map { it as? JsonObject ?: throw malformed() } ?: throw malformed()
            val request = requests.firstOrNull { it["protocol"].text() in setOf(UNSIGNED, SIGNED, MULTI_SIGNED) }
                ?: throw Refused("dc_protocol", "the page asks in no protocol this wallet knows")
            val protocol = request["protocol"].text()!!
            val data = request["data"] as? JsonObject ?: throw malformed()
            val asked = when (protocol) {
                UNSIGNED -> {
                    if ("request" in data) throw Refused("dc_shape", "an unsigned request carries a signed one")
                    Asked.Unsigned(data)
                }
                SIGNED -> Asked.Signed(data["request"].text() ?: throw notSigned())
                else -> Asked.MultiSigned(compacts(data["request"] as? JsonObject ?: throw notSigned()))
            }
            return PlatformRequest(Destination.Page(origin, protocol), asked)
        }

        /** RFC 7515 section 7.2.1. The unprotected `header` is not read: whoever carries the request can write it. */
        private fun compacts(jws: JsonObject): List<String> {
            val payload = jws["payload"].text() ?: throw notSigned()
            val signatures = jws["signatures"] as? JsonArray ?: throw notSigned()
            if (signatures.size !in 1..Bounds.SIGNATURES) {
                throw Refused("dc_signatures", "the request does not have 1 to ${Bounds.SIGNATURES} signatures")
            }
            return signatures.map {
                val entry = it as? JsonObject ?: throw notSigned()
                val (protected, signature) = listOf("protected", "signature").map { name -> entry[name].text() ?: throw notSigned() }
                "$protected.$payload.$signature"
            }
        }

        /** An https origin in its one spelling: a host in lower case, a port only where it is not 443, and nothing after it. */
        fun checkOrigin(origin: String, policy: Policy) {
            val uri = try {
                URI(origin)
            } catch (_: URISyntaxException) {
                null
            }
            val host = uri?.host?.lowercase()
            val port = uri?.port?.takeIf { it != -1 }
            val spelled = "https://$host" + port?.let { ":$it" }.orEmpty()
            val local = policy.localhostOrigin && host == "localhost" && port != null && origin == "http://localhost:$port"
            if (host == null || port == 443 || port !in 1..65535 && port != null || (origin != spelled && !local)) {
                throw Refused("dc_origin", "the caller is not a page with an https origin")
            }
        }

        private fun malformed() = Refused("dc_request", "the platform's request is not the JSON object Appendix A describes")
        private fun notSigned() = Refused("dc_shape", "the request does not have the form its protocol names")
    }
}
