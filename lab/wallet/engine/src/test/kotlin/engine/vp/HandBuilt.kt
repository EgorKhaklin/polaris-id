// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.RawCbor
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.buildCborArray
import org.multipaz.cbor.buildCborMap
import org.multipaz.cbor.toDataItem
import org.multipaz.crypto.EcPublicKey
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64Url
import java.lang.reflect.Modifier
import java.security.KeyPair

// Answers put together by hand, with holder keys of the test's own, so that one fault can stand in
// any one place. Nothing here calls the code that builds or inspects an answer.

const val NONCE = "nonce-of-a-hand-built-request"
const val STATE = "state-of-a-hand-built-request"
val CLIENT_ID = "x509_hash:${x509Hash(Pki.leaf)}"
const val RESPONSE_URI = "https://$VERIFIER_HOST/post"
val RESPONSE_JWK = JsonObject(ecJwk(Pki.encryption) + obj("use" to "enc", "alg" to "ECDH-ES", "kid" to "key-1"))

/** What the holder agrees to when [queries] ask for what [held] has. */
fun agreed(
    held: List<Held>, vararg queries: JsonObject, state: String? = STATE, formats: JsonObject? = null, enc: String = "A256GCM",
    times: Times = Times(null, null, null), nonce: String = NONCE, clientId: String = CLIENT_ID,
    responseUri: String = RESPONSE_URI, jwk: JsonObject = RESPONSE_JWK,
): Consented {
    val query = Dcql.parse(obj("credentials" to arr(*queries)))
    val key = ResponseKey.Chosen(jwk, enc)
    val request = VerifiedRequest(Destination.Address(clientId, responseUri), nonce, state, key, query, formats, Pki.leaf, times)
    return Consented.of(request, Dcql.select(query, held, formats))
}

fun askSdJwt(id: String, vararg paths: JsonArray, type: String = PID_TYPE) = ask(id, "dc+sd-jwt", obj("vct_values" to arr(type)), paths)
fun askMdoc(id: String, vararg names: String) =
    ask(id, "mso_mdoc", obj("doctype_value" to MDL_TYPE), names.map { arr(MDL_NAMESPACE, it) }.toTypedArray())

private fun ask(id: String, format: String, meta: JsonObject, paths: Array<out JsonArray>): JsonObject {
    val query = obj("id" to id, "format" to format, "meta" to meta)
    return if (paths.isEmpty()) query else JsonObject(query + ("claims" to arr(*paths.map { obj("path" to it) }.toTypedArray())))
}

/** A copy of the record with one thing in it other than the engine would have written it. */
fun Consented.with(shares: List<Share>): Consented =
    rebuild(this, view, digest, to, nonce, state, responseKey, times, shares)

fun Share.with(
    issuerPart: ByteArray = this.issuerPart, pieces: List<Piece> = this.pieces, told: List<Located> = this.told,
    technical: Set<String> = this.technical, holderAlg: JsonPrimitive = this.holderAlg,
): Share = rebuild(this, query, credential, format, type, holderAlg, issuerPart, pieces, told, technical)

@Suppress("UNCHECKED_CAST")
private fun <T : Any> rebuild(like: T, vararg members: Any?): T =
    like.javaClass.declaredConstructors.single { Modifier.isPrivate(it.modifiers) && it.parameterCount == members.size }
        .apply { isAccessible = true }.newInstance(*members) as T

fun envelope(vararg answers: Pair<String, Any?>, state: String? = STATE): String =
    obj("vp_token" to obj(*answers), *(if (state == null) emptyArray() else arrayOf("state" to state))).toString()

/** The [credential] with [more] in its issuer's header, signed again. */
fun withHeader(credential: String, vararg more: Pair<String, Any?>): String {
    val (header, payload) = credential.substringBefore('~').split('.').take(2)
        .map { Json.parseToJsonElement(it.fromBase64Url().decodeToString()) }
    val jwt = signJws(JsonObject(header as JsonObject + obj(*more)), payload as JsonObject, Pki.sdJwtSigner.keys.private)
    return "$jwt~${credential.substringAfter('~')}"
}

/** A disclosure's name and value; the name is null for an array element. */
fun disclosed(raw: String): Pair<String?, Any?> {
    val parts = Json.parseToJsonElement(raw.fromBase64Url().decodeToString()) as JsonArray
    return (if (parts.size == 3) parts[1].text() else null) to parts.last()
}

/** An SD-JWT with its key binding, part by part. */
class SdJwtAnswer(credential: String, private val holder: KeyPair, shown: (Int, String) -> Boolean) {
    constructor(credential: String, holder: KeyPair, vararg names: String) :
        this(credential, holder, { _, raw -> disclosed(raw).first in names })

    var jwt = credential.substringBefore('~')
    val held = credential.split('~').drop(1).dropLast(1)
    var disclosures = held.filterIndexed(shown)
    var header = obj("alg" to "ES256", "typ" to "kb+jwt")
    var claims = obj("iat" to T0.epochSecond, "aud" to CLIENT_ID, "nonce" to NONCE)
    var hashed: (String) -> String = { it }
    var keys = holder

    fun text(): String {
        val presented = (listOf(jwt) + disclosures).joinToString("~", postfix = "~")
        val hash = "sd_hash" to json(sha256(hashed(presented).encodeToByteArray()).toBase64Url())
        val body = if ("sd_hash" in claims) claims else JsonObject(claims + hash)
        return presented + signJws(header, body, keys.private)
    }
}

/** The SessionTranscript of OpenID4VP 1.0 Appendix B.2.6.1, written by the library's CBOR code. */
fun sessionTranscript(
    clientId: String = CLIENT_ID, nonce: String = NONCE, thumbprint: DataItem = Bstr(Thumbprint.ecP256(RESPONSE_JWK)),
    responseUri: String = RESPONSE_URI,
): DataItem {
    val info = Cbor.encode(buildCborArray { add(clientId); add(nonce); add(thumbprint); add(responseUri) })
    return buildCborArray {
        add(Simple.NULL)
        add(Simple.NULL)
        add(buildCborArray { add("OpenID4VPHandover"); add(sha256(info)) })
    }
}

/** Where [part] stands in these bytes, or -1. */
fun ByteArray.find(part: ByteArray): Int = (0..size - part.size).firstOrNull { at -> part.indices.all { this[at + it] == part[it] } } ?: -1

/** A DeviceResponse, part by part. [credential] is the IssuerSigned structure as provisioned. */
class MdocAnswer(credential: String, holder: KeyPair, vararg names: String) {
    private val issued = Cbor.decode(credential.fromBase64Url())
    var issuerAuth: DataItem = issued["issuerAuth"]
    val held = issued["nameSpaces"][MDL_NAMESPACE].asArray
    var items: List<DataItem> = held.filter { elementName(it) in names }
    var docType = MDL_TYPE
    var deviceNamespaces: DataItem = Tagged(Tagged.ENCODED_CBOR, Bstr(byteArrayOf(0xa0.toByte())))
    var protected = Cbor.encode(buildCborMap { put(1L, -7) })
    var unprotected = buildCborMap { }
    var payload: DataItem = Simple.NULL
    var keys = holder
    var clientId = CLIENT_ID
    var nonce = NONCE
    var thumbprint: DataItem = Bstr(Thumbprint.ecP256(RESPONSE_JWK))
    var responseUri = RESPONSE_URI
    var signature: (ByteArray) -> ByteArray = { es256(keys.private, it) }
    var issuerSigned: (DataItem) -> DataItem = { it }
    var deviceSigned: (DataItem) -> DataItem = { it }
    var document: (DataItem) -> DataItem = { it }
    var response: (DataItem) -> DataItem = { it }

    fun deviceAuthentication(): ByteArray = Cbor.encode(Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(buildCborArray {
        add("DeviceAuthentication")
        add(sessionTranscript(clientId, nonce, thumbprint, responseUri))
        add(docType)
        add(deviceNamespaces)
    }))))

    fun text(): String {
        val input = Cbor.encode(buildCborArray { add("Signature1"); add(protected); add(ByteArray(0)); add(deviceAuthentication()) })
        val signed = buildCborMap {
            if (items.isNotEmpty()) put("nameSpaces", buildCborMap { put(MDL_NAMESPACE, buildCborArray { items.forEach { add(it) } }) })
            put("issuerAuth", issuerAuth)
        }
        val device = buildCborMap {
            put("nameSpaces", deviceNamespaces)
            put("deviceAuth", buildCborMap {
                put("deviceSignature", buildCborArray { add(protected); add(unprotected); add(payload); add(signature(input)) })
            })
        }
        val one = document(buildCborMap {
            put("docType", docType)
            put("issuerSigned", issuerSigned(signed))
            put("deviceSigned", deviceSigned(device))
        })
        return Cbor.encode(response(buildCborMap {
            put("version", "1.0")
            put("documents", buildCborArray { add(one) })
            put("status", 0L)
        })).toBase64Url()
    }

    companion object {
        fun elementName(item: DataItem) = Cbor.decode(item.asTagged.asBstr)["elementIdentifier"].asTstr
    }
}

/** A copy of a CBOR map with [value] under [name], or without [name]. */
fun DataItem.with(name: String, value: DataItem?): DataItem = buildCborMap {
    for ((key, member) in asMap) if (key != Tstr(name)) put(key, member)
    if (value != null) put(name, value)
}

/** The item of [credential] called [name], in the issuer's bytes. */
fun raw(bytes: ByteArray): DataItem = RawCbor(bytes)

fun sdJwtHeld(ref: String, credential: String, holder: KeyPair, type: String = PID_TYPE): Held =
    HeldSdJwt.parse(ref, type, EcPublicKey.fromJwk(ecJwk(holder)), credential)

fun mdocHeld(ref: String, credential: String, holder: KeyPair): Held =
    HeldMdoc.parse(ref, MDL_TYPE, EcPublicKey.fromJwk(ecJwk(holder)), credential)
