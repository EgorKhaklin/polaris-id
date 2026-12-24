// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import engine.vp.Kind.MULTI
import engine.vp.Kind.SIGNED
import engine.vp.Kind.UNSIGNED
import kotlinx.serialization.json.JsonObject
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Simple
import org.multipaz.cbor.buildCborArray
import org.multipaz.util.toBase64Url

/** The page the requests below come from, unless a test says otherwise. */
const val ORIGIN = "https://$VERIFIER_HOST"

enum class Kind(val protocol: String) {
    UNSIGNED("openid4vp-v1-unsigned"), SIGNED("openid4vp-v1-signed"), MULTI("openid4vp-v1-multisigned")
}

/** One call of a page: a request like the redirect flow's, with the parameters OpenID4VP 1.0 Appendix A.2 lists. */
class Call(val w: W = W.W1, val kind: Kind = SIGNED, var origin: String = ORIGIN) {
    val exchange = Exchange(Templates.eudi(w)).apply {
        for (name in listOf("state", "response_uri")) remove(name)
        set("response_mode", "dc_api.jwt")
        set("expected_origins", arr(origin))
        if (kind == UNSIGNED) for (name in listOf("client_id", "aud", "iat", "expected_origins", "verifier_info")) remove(name)
    }

    /** The signatures of a multi-signed request, before each is written as an entry. */
    var signers = listOf<Exchange.() -> Unit>({})
    var payload: (JsonObject) -> JsonObject = { JsonObject(it - "client_id" - "verifier_info") }
    var entry: (JsonObject) -> JsonObject = { it }
    var data: (JsonObject) -> Any? = { it }
    var requests: (JsonObject) -> Any? = { arr(it) }
    var text: (String) -> String = { it }

    fun set(path: String, value: Any?) = exchange.set(path, value)
    fun remove(path: String) = exchange.remove(path)

    private fun multiSigned(): JsonObject {
        val body = payload(exchange.claims)
        val entries = signers.map { change ->
            val one = Exchange(Templates.eudi(w))
            one.header = exchange.header
            one.signer = exchange.signer
            one.wire = exchange.wire
            one.claims = exchange.claims
            one.change()
            one.claims["client_id"]?.let { one.setHeader("client_id", it) }
            one.claims = body
            val (protected, _, signature) = one.sign(ByteArray(0)).split('.')
            entry(obj("protected" to protected, "signature" to signature))
        }
        return obj("payload" to body.toString().encodeToByteArray().toBase64Url(), "signatures" to entries)
    }

    /** What the platform hands over. */
    fun request(): String {
        val made = when (kind) {
            UNSIGNED -> exchange.claims
            SIGNED -> obj("request" to exchange.sign(ByteArray(0)))
            MULTI -> obj("request" to multiSigned())
        }
        return text(obj("requests" to requests(obj("protocol" to kind.protocol, "data" to data(made)))).toString())
    }
}

/** The session transcript of OpenID4VP 1.0 Appendix B.2.6.2, by hand. */
fun pageTranscript(origin: String, nonce: String): DataItem {
    val info = Cbor.encode(buildCborArray { add(origin); add(nonce); add(Bstr(Thumbprint.ecP256(ecJwk(Pki.encryption)))) })
    return buildCborArray {
        add(Simple.NULL)
        add(Simple.NULL)
        add(buildCborArray { add("OpenID4VPDCAPIHandover"); add(sha256(info)) })
    }
}
