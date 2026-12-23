// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import engine.Refused
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.put
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64Url
import java.net.URI
import java.net.URLEncoder

/** The whole request: [headers] is every header sent, in order. */
class HttpRequest(val method: String, val url: String, val headers: List<Pair<String, String>>, val body: ByteArray)

class HttpReply(val status: Int, val headers: List<Pair<String, String>>, val body: ByteArray)

/** The two things the engine sends. Each call is one exchange: nothing is retried or followed. */
interface Transport {
    fun fetch(request: HttpRequest): HttpReply

    /** [plaintextSha256] is of the text sealed in [request], for a caller that performs the exchange itself. */
    fun post(request: HttpRequest, plaintextSha256: String): HttpReply
}

object Requests {
    private const val FORM = "application/x-www-form-urlencoded"

    /**
     * What the engine tells a verifier about itself, the same bytes from every instance.
     * OpenID4VP 1.0 section 10 and RFC 8414 section 2 name the members.
     */
    const val WALLET_METADATA =
        """{"issuer":"https://self-issued.me/v2","response_types_supported":["vp_token"],""" +
            """"response_modes_supported":["direct_post.jwt"],"vp_formats_supported":{""" +
            """"dc+sd-jwt":{"sd-jwt_alg_values":["ES256"],"kb-jwt_alg_values":["ES256"]},""" +
            """"mso_mdoc":{"issuerauth_alg_values":[-7,-9],"deviceauth_alg_values":[-7,-9]}},""" +
            """"client_id_prefixes_supported":["x509_hash"],"request_object_signing_alg_values_supported":["ES256"],""" +
            """"authorization_encryption_alg_values_supported":["ECDH-ES"],""" +
            """"authorization_encryption_enc_values_supported":["A128GCM","A256GCM"]}"""

    /** The one fetch of the Request Object, a POST with [walletNonce] or a GET (OpenID4VP 1.0 section 5.10). */
    fun fetch(launch: Launch, walletNonce: String?): HttpRequest {
        val accept = "application/oauth-authz-req+jwt"
        if (launch.method == Method.GET) return request("GET", launch.requestUri, accept, null)
        val metadata = URLEncoder.encode(WALLET_METADATA, Charsets.UTF_8)
        return request("POST", launch.requestUri, accept, "wallet_nonce=$walletNonce&wallet_metadata=$metadata")
    }

    /** The one post of a sealed response (OpenID4VP 1.0 section 8.3.1). A compact JWE needs no form encoding. */
    fun response(responseUri: String, jwe: String): HttpRequest =
        request("POST", responseUri, "application/json", "response=$jwe")

    private fun request(method: String, url: String, accept: String, form: String?): HttpRequest {
        val body = form?.encodeToByteArray() ?: ByteArray(0)
        val headers = buildList {
            add("Host" to URI(url).rawAuthority)
            add("Accept" to accept)
            if (form != null) {
                add("Content-Type" to FORM)
                add("Content-Length" to body.size.toString())
            }
            add("Connection" to "close")
        }
        return HttpRequest(method, url, headers, body)
    }
}

/** The caller performs the exchange: the request goes out as an event and the reply comes in as an op. */
class StdioTransport(private val nextOp: () -> JsonObject?, private val emit: (JsonObject) -> Unit) : Transport {
    override fun fetch(request: HttpRequest) = exchange("fetch", "fetched", request)
    override fun post(request: HttpRequest, plaintextSha256: String) =
        exchange("post", "posted", request, "plaintext_sha256" to JsonPrimitive(plaintextSha256))

    private fun exchange(event: String, answer: String, request: HttpRequest, vararg more: Pair<String, JsonElement>): HttpReply {
        emit(buildJsonObject {
            put("event", event)
            put("method", request.method)
            put("url", request.url)
            put("headers", buildJsonArray {
                for ((name, value) in request.headers) add(buildJsonArray { add(name); add(value) })
            })
            put("body", request.body.toBase64Url())
            for ((name, value) in more) put(name, value)
        })
        val op = nextOp() ?: throw Refused("${event}_failed", "the caller closed the session before it answered")
        Ops.check(op, answer, "status", "headers", "body")
        val status = (op["status"] as? JsonPrimitive)?.takeIf { !it.isString }?.intOrNull
        val headers = (op["headers"] as? JsonArray)?.map { pair ->
            val strings = (pair as? JsonArray)?.map { it.text() }
            if (strings?.size != 2 || strings.any { it == null }) throw Ops.malformed(answer, "headers")
            strings[0]!! to strings[1]!!
        }
        val body = try {
            op["body"].text()?.fromBase64Url()
        } catch (_: IllegalArgumentException) {
            null
        }
        return HttpReply(
            status ?: throw Ops.malformed(answer, "status"),
            headers ?: throw Ops.malformed(answer, "headers"),
            body ?: throw Ops.malformed(answer, "body"),
        )
    }
}
