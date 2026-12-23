// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import engine.Refused
import java.net.URLDecoder

data class Launch(val clientId: String, val requestUri: String, val method: Method)
enum class Method { GET, POST }

object LaunchUrl {
    fun parse(url: String, policy: Policy): Launch {
        // U2, policy. Bound the original URL before decoding anything.
        val limit = Bounds.LAUNCH_URL_BYTES
        if (url.length > limit || url.encodeToByteArray().size > limit) {
            throw Refused("url_oversize", "the launch URL is over $limit bytes")
        }

        // U1, policy. Require a valid form query with unique decoded names, including unknown names.
        val query = url.substringBefore('#').substringAfter('?', "")
        val params = form(query)
            ?: throw Refused("url_param_duplicate", "the launch URL's query is malformed or repeats a parameter")

        // U3, OpenID4VP 1.0 section 5.2, lines 333-334. "client_id" is "REQUIRED. Defined in [RFC6749]."
        // Treat an empty value as missing.
        val clientId = params["client_id"]
        if (clientId.isNullOrEmpty()) throw Refused("url_client_id_missing", "the launch URL has no client_id")

        // U4, HAIP 1.0 section 5. "Signed Authorization Requests MUST be used by utilizing
        // JWT-Secured Authorization Request (JAR) [RFC9101] with the request_uri parameter."
        if ("request" in params) {
            if ("request_uri" in params) throw Refused("url_request_and_uri", "the launch URL has both request and request_uri")
            throw Refused("url_request_by_value", "the launch URL carries the request by value")
        }
        val requestUri = params["request_uri"]
            ?: throw Refused("url_request_uri_missing", "the launch URL has no request_uri")

        // U5, OpenID4VP 1.0 section 5.1, line 306. "Two case-sensitive valid values are defined
        // in this specification: get and post." GET is the "default behavior as defined in [RFC9101]".
        val method = when (params["request_uri_method"]) {
            null, "get" -> Method.GET
            "post" -> Method.POST
            else -> throw Refused("url_request_uri_method", "request_uri_method is neither get nor post")
        }

        // U6, OpenID4VP 1.0 section 5.9.1, line 401. "The Client Identifier Prefix is defined
        // as the string before the (first) : character." HAIP 1.0 section 5 requires x509_hash support.
        // Section 5.9.2, line 406. Without a colon, "the Wallet MUST treat the Client Identifier as
        // referencing a pre-registered client." This profile's policy allows only x509_hash and
        // has no pre-registered clients.
        if (clientId.substringBefore(':', "") != "x509_hash") {
            throw Refused("url_prefix", "the client_id prefix is not x509_hash")
        }

        // U7, policy. Check the decoded URI without resolving its host.
        when (AddressRule.fault(requestUri, policy)) {
            null -> Unit
            AddressRule.Fault.ADDRESS ->
                throw Refused("url_request_uri_address", "request_uri names a host outside public address space")
            else -> throw Refused("url_request_uri_scheme", "request_uri is not an absolute https URI")
        }

        // U8, OpenID4VP 1.0 section 5.10.1, line 452. "The Wallet MUST only use the parameters
        // in this Request Object, even if the same parameter was provided in an Authorization
        // Request query parameter." Keep the full client_id for the required comparison on retrieval.
        return Launch(clientId, requestUri, method)
    }

    private fun form(query: String): Map<String, String>? {
        val params = mutableMapOf<String, String>()
        for (field in query.splitToSequence('&')) {
            if (field.isEmpty()) continue
            try {
                val name = decode(field.substringBefore('='))
                val value = decode(field.substringAfter('=', ""))
                if (params.put(name, value) != null) return null
            } catch (_: IllegalArgumentException) {
                return null
            } catch (_: CharacterCodingException) {
                return null
            }
        }
        return params
    }

    /** Form decoding that refuses malformed UTF-8. URLDecoder replaces it, which would change an address. */
    private fun decode(text: String): String {
        val bytes = String(text.encodeToByteArray(), Charsets.ISO_8859_1)
        return URLDecoder.decode(bytes, Charsets.ISO_8859_1).toByteArray(Charsets.ISO_8859_1)
            .decodeToString(throwOnInvalidSequence = true)
    }
}
